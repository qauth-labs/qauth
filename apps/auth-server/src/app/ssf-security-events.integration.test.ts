import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  createLocalJWKSet,
  decodeProtectedHeader,
  type JSONWebKeySet,
  type JWTPayload,
  jwtVerify,
} from 'jose';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  createDatabaseUsers,
  databaseUrlAs,
  grantDatabaseUsers,
  PERMISSION_ERROR,
} from '../testing/database-users';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { SIGNER_LISTENER } from '../testing/service-role-env';
import {
  API_FAMILY_AUDIENCES,
  API_FAMILY_SCOPES,
} from './api-conventions/families';
import type { ServiceRole } from './service-roles';

/**
 * QAUTH'S SECURITY EVENTS ON SSF STREAMS, END TO END (issue #540).
 *
 * The real app boots with Postgres, Redis, the in-process signer and the
 * delivery role; receivers are local HTTPS servers behind the egress
 * client's two network edges, as in the transmitter suite of #410.
 *
 * Covers the integration acceptance criteria of #540: signing out a
 * subscribed user delivers a CAEP `session-revoked` SET with an `iss_sub`
 * `sub_id`, `event_timestamp` and `initiating_entity`; revoking an API key
 * delivers `credential-change`; withdrawing a consent delivers
 * `token-claims-change`, to the consent's own client only; an RFC 7009
 * revocation delivers the QAuth-defined event, whose identifier is a
 * versioned `urn:qauth:` one; a receiver cannot add a user with no consent
 * for and no token from its client, and can add one who has either; a
 * resource server can add a user who holds a live token for it; and a user
 * subject ends by the sweep once the consent is withdrawn and its SET is
 * delivered, not before. Every delivered SET is checked for the claims
 * RFC 8417 §2.2 requires.
 *
 * And #1842: a passkey an admin removes from a user's account through the
 * admin API is delivered as `credential-change` with `initiating_entity`
 * `admin`, though the stored event is a user event.
 *
 * And the user half of #893: disabling an account with the operator tool
 * ends its browser sessions and its refresh tokens at once, and delivers
 * RISC `account-disabled` and one CAEP `session-revoked` naming each session
 * it ended.
 *
 * The suite runs twice. Once as one process holding every role on one
 * database user; once with the roles apart, each process on a database user
 * of its own that `db:grants` gave exactly its roles' grants (#498): `api`
 * manages the streams and runs the subject sweep, which reads the event
 * store only through `ssf_subject_events_pending` (migration 0055), and
 * `delivery` fans the events out and pushes the SETs, or keeps those of a poll
 * stream (#1659), which `api` hands out and never signs. Both hold the signer
 * too, on a user given the signer's grants as well, as nothing else signs a
 * token or a SET until the signer service ships (#497). A permission error
 * either logs fails the test.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const current = (): EgressTransport => {
      if (network.current === undefined) throw new Error('no fixture network');
      return network.current;
    };
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

const ISSUER = 'https://auth.example.com';
const PUSH = 'urn:ietf:rfc:8935';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
const SESSION_REVOKED = `${CAEP}session-revoked`;
const CREDENTIAL_CHANGE = `${CAEP}credential-change`;
const TOKEN_CLAIMS_CHANGE = `${CAEP}token-claims-change`;
const TOKEN_REVOKED = 'urn:qauth:secevent:token-revoked:v1-rc.0';
const ACCOUNT_DISABLED =
  'https://schemas.openid.net/secevent/risc/event-type/account-disabled';
const ALL_EVENTS = [
  SESSION_REVOKED,
  CREDENTIAL_CHANGE,
  TOKEN_CLAIMS_CHANGE,
  TOKEN_REVOKED,
];

/** The operator tools' library, and the `tsx` that runs one as an operator does. */
const DB_LIB = path.resolve(process.cwd(), 'libs/infra/db');
const TSX_CLI = createRequire(path.join(DB_LIB, 'package.json')).resolve(
  'tsx/cli'
);

/** Public addresses the fixture DNS hands out; each is served by a local server. */
const RECEIVER_ADDRESS = '93.184.215.14';
const OTHER_RECEIVER_ADDRESS = '151.101.1.140';
const FLAKY_RECEIVER_ADDRESS = '104.16.132.229';

interface Receiver {
  readonly clientId: string;
  /** The receiver's `oauth_clients.id`. */
  readonly id: string;
  readonly secret: string;
  readonly token: string;
}

/** How the suite deploys the server: see the file's comment. */
type Deployment = 'one process' | 'split roles';

/** The split deployment's database users: one per role, and two that add the signer's grants. */
const USERS: Readonly<Record<ServiceRole, string>> = {
  web: 'qauth_ssfsec_web',
  api: 'qauth_ssfsec_api',
  admin: 'qauth_ssfsec_admin',
  signer: 'qauth_ssfsec_signer',
  delivery: 'qauth_ssfsec_delivery',
};
const API_SIGNER = 'qauth_ssfsec_api_signer';
const DELIVERY_SIGNER = 'qauth_ssfsec_delivery_signer';

/**
 * The deployment's own settings, on every process the suite boots: the
 * owner's signer fixture runs beside the tested processes, and a node whose
 * deployment-wide settings differ from a running node's refuses to boot (the
 * configuration digest, #499).
 */
const DEPLOYMENT_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  SSF_TRANSMITTER_ENABLED: 'true',
  EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1',
  EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
});

/** A delivered SET, verified with the transmitter's own keys. */
interface DeliveredSet {
  readonly header: ReturnType<typeof decodeProtectedHeader>;
  readonly claims: JWTPayload & Record<string, unknown>;
}

describe.each<Deployment>(['one process', 'split roles'])(
  'security events on SSF streams (%s, real containers)',
  (deployment) => {
    let infra: E2eInfrastructure | undefined;
    let jwt: PemKeyPair | undefined;
    let net: FixtureNetwork | undefined;
    let receiver: FixtureServer;
    let otherReceiver: FixtureServer;
    /** A receiver that answers `flakyStatus`: a test makes it fail, then accept. */
    let flakyReceiver: FixtureServer;
    let flakyStatus = 202;
    let dockerUp = false;
    const booted: BootedAuthServer[] = [];
    /** Split: the owner's process, which created the default realm and its keys. */
    let fixture: BootedAuthServer | undefined;
    /** The pool of the tables' owner: the fixtures' reads and writes, past any role's grants. */
    let owner: FastifyInstance['dbPool'] | undefined;
    /** Split: what the role processes logged, `warn` and up. */
    const logLines: string[] = [];

    beforeAll(async () => {
      dockerUp = await requireDockerOrSkip();
      if (!dockerUp) return;
      infra = await startE2eInfrastructure();
      jwt = await generateJwtPem();
      net = await createFixtureNetwork();
      const accept = (
        _req: IncomingMessage,
        _body: Buffer,
        res: ServerResponse
      ) => {
        res.writeHead(202);
        res.end();
      };
      receiver = await net.serve(RECEIVER_ADDRESS, accept);
      otherReceiver = await net.serve(OTHER_RECEIVER_ADDRESS, accept);
      flakyReceiver = await net.serve(
        FLAKY_RECEIVER_ADDRESS,
        (_req, _body, res) => {
          res.writeHead(flakyStatus);
          res.end();
        }
      );
      if (deployment === 'split roles') {
        // The owner's deployment, as the migration runner's user: the signer
        // alone, so it creates the default realm and its keys and delivers
        // nothing.
        fixture = await bootAuthServer({
          ...baseEnvironment(infra, jwt),
          ...DEPLOYMENT_SETTINGS,
          ...SIGNER_LISTENER,
          SERVICE_ROLES: 'signer',
        });
        await createDatabaseUsers(fixture.app.dbPool, [
          ...Object.values(USERS),
          API_SIGNER,
          DELIVERY_SIGNER,
        ]);
        // A user a run does not name keeps its grants: the last two runs give
        // a role's user and the signer's one user.
        const connectionString = infra.postgres.connectionString;
        await grantDatabaseUsers(connectionString, USERS);
        await grantDatabaseUsers(connectionString, {
          ...USERS,
          api: API_SIGNER,
          signer: API_SIGNER,
        });
        await grantDatabaseUsers(connectionString, {
          ...USERS,
          delivery: DELIVERY_SIGNER,
          signer: DELIVERY_SIGNER,
        });
      }
    }, 240_000);

    afterAll(async () => {
      await net?.close();
      await fixture?.close();
      await infra?.teardown();
    });

    beforeEach((ctx) => {
      if (!dockerUp || !net) {
        ctx.skip();
        return;
      }
      net.dns.clear();
      net.dns.set('receiver.egress.test', [RECEIVER_ADDRESS]);
      net.dns.set('other.egress.test', [OTHER_RECEIVER_ADDRESS]);
      net.dns.set('flaky.egress.test', [FLAKY_RECEIVER_ADDRESS]);
      for (const server of [receiver, otherReceiver, flakyReceiver])
        server.requests.length = 0;
      flakyStatus = 202;
      network.current = net.transport;
    });

    afterEach(async () => {
      await Promise.all(booted.splice(0).map((server) => server.close()));
      const denied = logLines.filter((line) => PERMISSION_ERROR.test(line));
      logLines.length = 0;
      expect(denied).toEqual([]);
    });

    /** The owner's pool, once a test booted. */
    function ownerPool(): FastifyInstance['dbPool'] {
      if (owner === undefined) throw new Error('not booted');
      return owner;
    }

    /** Split: boot a process with `roles` on its own database user. */
    async function bootRole(roles: string, user: string): Promise<void> {
      if (!infra || !jwt) throw new Error('infrastructure not started');
      booted.push(
        await bootAuthServer(
          {
            ...baseEnvironment(infra, jwt),
            ...DEPLOYMENT_SETTINGS,
            ...SIGNER_LISTENER,
            SERVICE_ROLES: roles,
            DATABASE_URL: databaseUrlAs(infra.postgres.connectionString, user),
          },
          { logStream: { write: (line) => void logLines.push(line) } }
        )
      );
    }

    /**
     * Boot the server with the transmitter on; the database keeps earlier
     * tests' rows, so every id is new. Split, it boots `api` and `delivery`,
     * each with the signer and on its user, and returns the `api` process: the
     * one a receiver, a user and the sweep call.
     *
     * With `adminApi` the one process serves the admin API too, as `admin`;
     * the split deployment boots no `admin` role.
     */
    async function boot(options: { readonly adminApi?: true } = {}): Promise<{
      app: FastifyInstance;
      admin: FastifyInstance | undefined;
      realmId: string;
    }> {
      if (!infra || !jwt) throw new Error('infrastructure not started');
      const adminApi = options.adminApi === true;
      const environment: Record<string, string> = {
        ...baseEnvironment(infra, jwt),
        ...DEPLOYMENT_SETTINGS,
        ...(adminApi ? ADMIN_LISTENER_ENVIRONMENT : {}),
      };
      let processes: FastifyInstance[];
      if (deployment === 'split roles') {
        // One at a time: each boot sets the process environment its app reads.
        await bootRole('api,signer', API_SIGNER);
        await bootRole('delivery,signer', DELIVERY_SIGNER);
        processes = booted.map((server) => server.app);
        owner = defined(fixture).app.dbPool;
      } else {
        const server = await bootAuthServer(
          environment,
          adminApi ? { adminListener: async () => ({}) } : {}
        );
        booted.push(server);
        processes = [server.app];
        owner = server.app.dbPool;
      }
      const { rows } = await ownerPool().query<{ id: string }>(
        'UPDATE realms SET ssf_transmitter_enabled = true WHERE name = $1 RETURNING id::text AS id',
        [E2E_REALM_NAME]
      );
      for (const app of processes) app.realmHostCache.clear();
      return {
        app: defined(processes[0]),
        admin: booted[0]?.admin,
        realmId: defined(rows[0]).id,
      };
    }

    /**
     * A receiver: the client users sign in through, given `client_credentials`
     * and `ssf:stream` as well, and an access token it got with its own
     * credentials. Its users' relation to it is seeded by each test.
     */
    async function newReceiver(
      app: FastifyInstance,
      realmId: string,
      options: { developerId?: string; audience?: string[] } = {}
    ): Promise<Receiver> {
      const clientId = `receiver-${randomUUID()}`;
      const secret = `secret-${randomUUID()}`;
      const client = await app.repositories.oauthClients.create({
        realmId,
        clientId,
        clientSecretHash: await app.passwordHasher.hashPassword(secret),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'SSF receiver',
        redirectUris: ['https://receiver.example.com/callback'],
        scopes: ['openid', 'ssf:stream'],
        grantTypes: [
          'authorization_code',
          'refresh_token',
          'client_credentials',
        ],
        audience: options.audience ?? [ISSUER],
        enabled: true,
        requirePkce: true,
        ...(options.developerId === undefined
          ? {}
          : { developerId: options.developerId }),
      });
      const response = await app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: clientId,
          client_secret: secret,
          scope: 'ssf:stream',
        }).toString(),
      });
      expect(response.statusCode, response.body).toBe(200);
      return {
        clientId,
        id: client.id,
        secret,
        token: response.json<{ access_token: string }>().access_token,
      };
    }

    function call(
      app: FastifyInstance,
      who: Receiver,
      url: string,
      payload: unknown
    ) {
      return app.inject({
        method: 'POST',
        url,
        headers: { authorization: `Bearer ${who.token}` },
        payload: payload as Record<string, unknown>,
      });
    }

    async function createStream(
      app: FastifyInstance,
      who: Receiver,
      endpoint = 'https://receiver.egress.test/events',
      events: readonly string[] = ALL_EVENTS
    ): Promise<string> {
      const response = await call(app, who, '/ssf/stream', {
        events_requested: events,
        delivery: { method: PUSH, endpoint_url: endpoint },
      });
      expect(response.statusCode, response.body).toBe(201);
      const created = response.json<{
        stream_id: string;
        events_delivered: string[];
      }>();
      expect([...created.events_delivered].sort()).toEqual([...events].sort());
      return created.stream_id;
    }

    async function addSubject(
      app: FastifyInstance,
      who: Receiver,
      streamId: string,
      subject: Record<string, string>
    ): Promise<LightMyRequestResponse> {
      return call(app, who, '/ssf/subjects/add', {
        stream_id: streamId,
        subject,
      });
    }

    const userSubject = (userId: string) => ({
      format: 'iss_sub',
      iss: ISSUER,
      sub: userId,
    });

    /**
     * Wait until the fan-out has a position in the realm. The first fan-out
     * that sees an SSF stream in a realm starts at the horizon: an event
     * committed before it is not offered to the realm's streams, so a test acts
     * only once the position exists, after adding its subjects.
     */
    async function fanOutStarted(realmId: string): Promise<void> {
      await vi.waitFor(
        async () => {
          const { rows } = await ownerPool().query(
            `SELECT 1 FROM event_delivery_positions WHERE realm_id = $1 AND destination_kind = 'ssf'`,
            [realmId]
          );
          expect(rows).toHaveLength(1);
        },
        { timeout: 10_000, interval: 100 }
      );
    }

    /** A verified user, consented to `clientRowId` when given, and the token the developer portal holds for them. */
    async function newUser(
      app: FastifyInstance,
      realmId: string,
      consentTo?: string
    ) {
      const email = `ssf-${randomUUID()}@example.test`;
      const userId = await registerPasswordAccount(app, email);
      const consent =
        consentTo === undefined
          ? undefined
          : await app.repositories.oauthConsents.upsertGrant(
              realmId,
              userId,
              consentTo,
              ['openid']
            );
      return {
        userId,
        consent,
        token: await developerPortalToken(app, userId),
      };
    }

    /** A write token for the account API, as the account console's backend holds it. */
    async function accountToken(
      app: FastifyInstance,
      realmId: string,
      userId: string
    ): Promise<string> {
      return signTestAccessToken(
        app,
        { id: realmId },
        {
          sub: userId,
          clientId: 'account-console',
          aud: API_FAMILY_AUDIENCES.account,
          scope: API_FAMILY_SCOPES.account.write,
        }
      );
    }

    /** The SETs a receiver server got, verified with the keys at the metadata's `jwks_uri`. */
    async function deliveredSets(
      app: FastifyInstance,
      server: FixtureServer,
      audience: string
    ) {
      const metadata = await app.inject({
        method: 'GET',
        url: '/.well-known/ssf-configuration',
      });
      const jwksUri = new URL(metadata.json<{ jwks_uri: string }>().jwks_uri);
      const keys = createLocalJWKSet(
        (
          await app.inject({ method: 'GET', url: jwksUri.pathname })
        ).json<JSONWebKeySet>()
      );
      const sets: DeliveredSet[] = [];
      for (const request of server.requests) {
        expect(request.headers['content-type']).toBe(
          'application/secevent+jwt'
        );
        const token = request.body.toString('utf8');
        const { payload } = await jwtVerify(token, keys, {
          issuer: ISSUER,
          audience,
          typ: 'secevent+jwt',
        });
        sets.push({
          header: decodeProtectedHeader(token),
          claims: payload as DeliveredSet['claims'],
        });
      }
      return sets;
    }

    /** Wait for a SET of `eventUri` to reach `server`, and return it. */
    async function waitForSet(
      app: FastifyInstance,
      server: FixtureServer,
      audience: string,
      eventUri: string
    ): Promise<DeliveredSet> {
      let found: DeliveredSet | undefined;
      await vi.waitFor(
        async () => {
          const sets = await deliveredSets(app, server, audience);
          found = sets.find((set) =>
            Object.hasOwn(set.claims['events'] as object, eventUri)
          );
          expect(found, `no ${eventUri} SET yet`).toBeDefined();
        },
        { timeout: 20_000, interval: 200 }
      );
      return found as DeliveredSet;
    }

    /** The id of the latest event of `type` about `userId`: the SET's `jti`. */
    async function eventIdOf(type: string, subjectId: string) {
      const { rows } = await ownerPool().query<{ id: string }>(
        `SELECT id::text AS id FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq DESC LIMIT 1`,
        [type, subjectId]
      );
      return rows[0]?.id;
    }

    /**
     * RFC 8417 §2.2: `iss`, `iat` and `jti` are REQUIRED, and `events` holds
     * one event object; SSF 1.0 §4.1 forbids `sub` and `exp` and requires
     * explicit typing.
     */
    function expectRfc8417Claims(set: DeliveredSet): void {
      expect(set.header).toMatchObject({
        typ: 'secevent+jwt',
        kid: expect.any(String),
      });
      expect(set.claims['iss']).toBe(ISSUER);
      expect(set.claims['iat']).toEqual(expect.any(Number));
      expect(set.claims['jti']).toEqual(expect.any(String));
      const events = set.claims['events'] as Record<string, unknown>;
      expect(Object.keys(events)).toHaveLength(1);
      expect(Object.values(events)[0]).toEqual(expect.any(Object));
      expect(set.claims).not.toHaveProperty('sub');
      expect(set.claims).not.toHaveProperty('exp');
    }

    it('delivers a sign-out of a subscribed user as session-revoked, with iss_sub, event_timestamp and initiating_entity', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const streamId = await createStream(app, who);
      const user = await newUser(app, realmId, who.id);
      const added = await addSubject(
        app,
        who,
        streamId,
        userSubject(user.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      await fanOutStarted(realmId);

      // "Sign out everywhere", as the account console's backend asks for it.
      const signedOut = await app.inject({
        method: 'POST',
        url: '/account/v1-rc.1/sessions/end-all',
        headers: {
          authorization: `Bearer ${await accountToken(app, realmId, user.userId)}`,
        },
      });
      expect(signedOut.statusCode, signedOut.body).toBe(204);

      const set = await waitForSet(
        app,
        receiver,
        who.clientId,
        SESSION_REVOKED
      );
      expectRfc8417Claims(set);
      const eventId = await eventIdOf(
        'urn:qauth:event:user.signed_out:v1-rc.0',
        user.userId
      );
      expect(set.claims).toMatchObject({
        jti: eventId,
        aud: who.clientId,
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
      });
      const members = (
        set.claims['events'] as Record<string, Record<string, unknown>>
      )[SESSION_REVOKED];
      expect(members).toEqual({
        event_timestamp: set.claims['iat'],
        initiating_entity: 'user',
      });
    });

    /**
     * Run the `db:disable-user` operator tool as an operator does, on the
     * tables' owner's connection: its exit code and what it printed.
     */
    async function disableWithTheTool(
      userId: string
    ): Promise<{ code: number | null; stdout: string; stderr: string }> {
      if (!infra) throw new Error('infrastructure not started');
      const child = spawn(
        process.execPath,
        [
          TSX_CLI,
          'src/scripts/disable-user.ts',
          `--realm=${E2E_REALM_NAME}`,
          `--user-id=${userId}`,
        ],
        {
          cwd: DB_LIB,
          env: {
            PATH: process.env['PATH'] ?? '',
            DATABASE_URL: infra.postgres.connectionString,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        }
      );
      let stdout = '';
      let stderr = '';
      child.stdout.on(
        'data',
        (chunk: Buffer) => (stdout += chunk.toString('utf8'))
      );
      child.stderr.on(
        'data',
        (chunk: Buffer) => (stderr += chunk.toString('utf8'))
      );
      const code = await new Promise<number | null>((resolve, reject) => {
        child.on('error', reject);
        child.on('close', resolve);
      });
      return { code, stdout, stderr };
    }

    it('ends a disabled account’s sessions and refresh tokens at once, and delivers account-disabled and a session-revoked naming each session (#893)', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const streamId = await createStream(
        app,
        who,
        'https://receiver.egress.test/events',
        [SESSION_REVOKED, ACCOUNT_DISABLED]
      );
      const user = await newUser(app, realmId, who.id);
      // Two browser sessions and a refresh token the receiver's client holds,
      // written as the sign-in and the code exchange write them.
      const sids: string[] = [];
      for (let i = 0; i < 2; i++) {
        const { rows } = await ownerPool().query<{ id: string }>(
          `INSERT INTO sessions (realm_id, user_id, auth_time, amr, expires_at)
           VALUES ($1, $2, $3, '["pwd"]', $4) RETURNING id::text AS id`,
          [realmId, user.userId, Date.now(), Date.now() + 3_600_000]
        );
        sids.push(defined(rows[0]).id);
      }
      const token = await app.repositories.refreshTokens.create({
        userId: user.userId,
        oauthClientId: who.id,
        tokenHash: app.jwtUtils.hashRefreshToken(`rt-${randomUUID()}`),
        familyCreatedAt: Date.now(),
        familySessionExpiresAt: null,
        consentBasis: 'user' as const,
        authTime: null,
        amr: null,
        upstream: null,
        treeId: null,
        grantedAud: null,
        authorizationDetails: null,
        agentId: null,
        expiresAt: Date.now() + 3_600_000,
      });
      const added = await addSubject(
        app,
        who,
        streamId,
        userSubject(user.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      await fanOutStarted(realmId);

      const run = await disableWithTheTool(user.userId);
      expect(run.code, run.stderr).toBe(0);
      expect(run.stdout).toContain('Ended 2 browser sessions');

      // Ended in the disabling transaction, not at their next use.
      const sessions = await ownerPool().query<{
        id: string;
        revoked_reason: string | null;
      }>(
        `SELECT id::text AS id, revoked_reason FROM sessions WHERE user_id = $1 ORDER BY id`,
        [user.userId]
      );
      expect(sessions.rows).toEqual(
        [...sids]
          .sort()
          .map((id) => ({ id, revoked_reason: 'account_disabled' }))
      );
      const revoked = await ownerPool().query<{
        revoked: boolean;
        revoked_reason: string | null;
      }>('SELECT revoked, revoked_reason FROM refresh_tokens WHERE id = $1', [
        token.id,
      ]);
      expect(revoked.rows).toEqual([
        { revoked: true, revoked_reason: 'account_disabled' },
      ]);

      // RISC account-disabled for the account, as before (#892).
      const disabled = await waitForSet(
        app,
        receiver,
        who.clientId,
        ACCOUNT_DISABLED
      );
      expectRfc8417Claims(disabled);
      expect(disabled.claims).toMatchObject({
        jti: await eventIdOf(
          'urn:qauth:event:user.disabled:v1-rc.0',
          user.userId
        ),
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
      });
      expect(
        (disabled.claims['events'] as Record<string, Record<string, unknown>>)[
          ACCOUNT_DISABLED
        ]
      ).toEqual({
        event_timestamp: disabled.claims['iat'],
        initiating_entity: 'admin',
      });

      // And one CAEP session-revoked per ended session, naming it, so a
      // receiver that acts per session ends each.
      let revokedSets: DeliveredSet[] = [];
      await vi.waitFor(
        async () => {
          revokedSets = (
            await deliveredSets(app, receiver, who.clientId)
          ).filter((set) =>
            Object.hasOwn(set.claims['events'] as object, SESSION_REVOKED)
          );
          expect(revokedSets).toHaveLength(2);
        },
        { timeout: 20_000, interval: 200 }
      );
      const { rows: recorded } = await ownerPool().query<{
        id: string;
        sid: string;
      }>(
        `SELECT id::text AS id, data->>'sid' AS sid FROM events
         WHERE type = 'urn:qauth:event:user.session_revoked:v1-rc.0' AND subject_id = $1`,
        [user.userId]
      );
      const eventOf = new Map(recorded.map((row) => [row.sid, row.id]));
      expect([...eventOf.keys()].sort()).toEqual([...sids].sort());
      const named = revokedSets.map((set) => {
        expectRfc8417Claims(set);
        const subject = set.claims['sub_id'] as { session: { id: string } };
        expect(set.claims).toMatchObject({
          jti: eventOf.get(subject.session.id),
          aud: who.clientId,
          sub_id: {
            format: 'complex',
            user: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
            session: { format: 'opaque', id: subject.session.id },
          },
        });
        expect(
          (set.claims['events'] as Record<string, Record<string, unknown>>)[
            SESSION_REVOKED
          ]
        ).toEqual({
          event_timestamp: set.claims['iat'],
          initiating_entity: 'admin',
          reason_admin: {
            en: 'The account was disabled; every session it held was revoked.',
          },
        });
        return subject.session.id;
      });
      expect(named.sort()).toEqual([...sids].sort());
    });

    it('delivers a revoked API key as credential-change to its own client’s stream, and to no other receiver', async () => {
      const { app, realmId } = await boot();
      const developer = await newUser(app, realmId);
      const who = await newReceiver(app, realmId, {
        developerId: developer.userId,
      });
      const other = await newReceiver(app, realmId);
      const streamId = await createStream(app, who);
      const otherStream = await createStream(
        app,
        other,
        'https://other.egress.test/events'
      );
      const key = await app.repositories.apiKeys.create({
        realmId,
        clientId: who.id,
        developerId: developer.userId,
        name: 'ci',
        keyHash: createHash('sha256').update(randomUUID()).digest('hex'),
        prefix: `qk_${randomUUID().slice(0, 8)}`,
        last4: 'abcd',
      });
      // Both add the key's client; only its own stream may learn of its keys.
      for (const [receiverOf, stream] of [
        [who, streamId],
        [other, otherStream],
      ] as const) {
        const added = await addSubject(app, receiverOf, stream, {
          format: 'opaque',
          id: who.clientId,
        });
        expect(added.statusCode, added.body).toBe(200);
      }
      await fanOutStarted(realmId);

      const revoked = await app.inject({
        method: 'DELETE',
        url: `/api/clients/${who.id}/api-keys/${key.id}`,
        headers: { authorization: `Bearer ${developer.token}` },
      });
      expect(revoked.statusCode, revoked.body).toBe(200);

      const set = await waitForSet(
        app,
        receiver,
        who.clientId,
        CREDENTIAL_CHANGE
      );
      expectRfc8417Claims(set);
      expect(set.claims).toMatchObject({
        jti: await eventIdOf('urn:qauth:event:api_key.revoked:v1-rc.0', key.id),
        sub_id: { format: 'opaque', id: who.clientId },
        events: {
          [CREDENTIAL_CHANGE]: {
            credential_type: 'api-key',
            change_type: 'revoke',
            event_timestamp: expect.any(Number),
            initiating_entity: 'admin',
          },
        },
      });
      const rows = await ownerPool().query<{ count: number }>(
        `SELECT count(*)::int AS count FROM event_deliveries
         WHERE destination_kind = 'ssf' AND destination_id = $1`,
        [otherStream]
      );
      expect(rows.rows[0]?.count).toBe(0);
      expect(otherReceiver.requests).toHaveLength(0);
    });

    /**
     * Remove a user's passkey through the admin API as an admin does
     * (`users.passkeys.delete`): read the account's version, file an approval
     * of exactly this removal, give it with the test factor, and call.
     */
    async function removePasskeyAsAdmin(
      { app, admin, realmId }: Awaited<ReturnType<typeof boot>>,
      userId: string,
      credentialId: string
    ): Promise<{ adminId: string; response: LightMyRequestResponse }> {
      if (admin === undefined) throw new Error('admin listener not booted');
      const adminId = (
        await app.repositories.users.create(
          { realmId },
          testPrimaryCredential()
        )
      ).id;
      await app.repositories.adminGrants.create({
        userId: adminId,
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: realmId,
        createdBy: null,
      });
      const token = await signBoundAccessToken(
        app,
        { id: realmId },
        {
          sub: adminId,
          clientId: 'admin-console',
          aud: API_FAMILY_AUDIENCES.admin,
          scope: 'qauth:admin:read qauth:admin:security',
        }
      );
      const send = async (
        method: 'GET' | 'POST' | 'DELETE',
        url: string,
        payload?: Record<string, unknown>,
        headers: Record<string, string> = {}
      ) =>
        admin.inject({
          method,
          url,
          headers: {
            ...(await adminCallHeaders(token, method, url)),
            ...headers,
          },
          ...(payload === undefined ? {} : { payload }),
        });

      const realm = `/admin/v1-rc.0/realms/${realmId}`;
      const account = await send('GET', `${realm}/users/${userId}`);
      expect(account.statusCode, account.body).toBe(200);
      const filed = await send('POST', `${realm}/approvals`, {
        operation: 'users.passkeys.delete',
        params: { userId, credentialId },
        reason: 'The person lost the device, ticket OPS-1842.',
      });
      expect(filed.statusCode, filed.body).toBe(201);
      const approvalId = filed.json<{ id: string }>().id;

      // Imported once the boot reset the modules, as the instances the
      // listener loaded.
      const engine = await import('./admin/approvals/engine');
      const { createTestApprovalFactor } =
        await import('../testing/approval-factor');
      const test = createTestApprovalFactor();
      const approver = { realmId, accountId: adminId };
      const decision = {
        realmId,
        approvalId,
        approver,
        sessionIssuedAtMs: Date.now(),
      };
      const { challenge } = await engine.startApproval(
        app,
        test.factor,
        decision
      );
      const given = await engine.completeApproval(app, test.factor, {
        ...decision,
        response: test.answer(challenge, approver),
      });
      expect(given.status).toBe('approved');

      return {
        adminId,
        response: await send(
          'DELETE',
          `${realm}/users/${userId}/passkeys/${credentialId}`,
          undefined,
          {
            'if-match': String(account.headers['etag']),
            'qauth-approval': approvalId,
          }
        ),
      };
    }

    // The stored event is a user event, by the admin: who acted on whose
    // account decides what the SET says, not the category.
    it.runIf(deployment === 'one process')(
      'delivers an admin’s removal of a passkey as credential-change with initiating_entity admin (#1842)',
      async () => {
        const server = await boot({ adminApi: true });
        const { app, realmId } = server;
        const who = await newReceiver(app, realmId);
        const streamId = await createStream(app, who);
        const user = await newUser(app, realmId, who.id);
        const passkey = await app.repositories.userCredentials.create({
          userId: user.userId,
          realmId,
          providerType: 'webauthn',
          externalSub: randomBytes(16).toString('base64url'),
          credentialData: {
            public_key: 'pQECAyYgASFYIK_voW-Xypst',
            algorithm: -7,
            sign_count: 0,
            transports: ['internal'],
            backup_eligible: true,
            backed_up: true,
            aaguid: '00000000-0000-0000-0000-000000000000',
            rp_id: 'auth.example.com',
            user_handle: randomBytes(16).toString('base64url'),
            nickname: null,
            created_at: Date.now(),
            last_used_at: null,
            sign_counter_regressed_at: null,
          },
        });
        const added = await addSubject(
          app,
          who,
          streamId,
          userSubject(user.userId)
        );
        expect(added.statusCode, added.body).toBe(200);
        await fanOutStarted(realmId);

        const { adminId, response } = await removePasskeyAsAdmin(
          server,
          user.userId,
          passkey.id
        );
        expect(response.statusCode, response.body).toBe(200);

        const set = await waitForSet(
          app,
          receiver,
          who.clientId,
          CREDENTIAL_CHANGE
        );
        expectRfc8417Claims(set);
        const { rows } = await ownerPool().query<{
          id: string;
          category: string;
          actor_id: string;
        }>(
          `SELECT id::text AS id, category, actor_id FROM events
           WHERE type = 'urn:qauth:event:user.credential_removed:v1-rc.0' AND subject_id = $1`,
          [user.userId]
        );
        expect(rows).toEqual([
          { id: set.claims['jti'], category: 'user', actor_id: adminId },
        ]);
        expect(set.claims).toMatchObject({
          sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
          events: {
            [CREDENTIAL_CHANGE]: {
              credential_type: 'fido2-platform',
              change_type: 'delete',
              event_timestamp: expect.any(Number),
              initiating_entity: 'admin',
            },
          },
        });
      }
    );

    it('delivers a withdrawn consent as token-claims-change to that client’s stream only', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const other = await newReceiver(app, realmId);
      const streamId = await createStream(app, who);
      const otherStream = await createStream(
        app,
        other,
        'https://other.egress.test/events'
      );
      const user = await newUser(app, realmId, who.id);
      // Related to the other receiver too, through its own consent.
      await app.repositories.oauthConsents.upsertGrant(
        realmId,
        user.userId,
        other.id,
        ['openid']
      );
      for (const [receiverOf, stream] of [
        [who, streamId],
        [other, otherStream],
      ] as const) {
        const added = await addSubject(
          app,
          receiverOf,
          stream,
          userSubject(user.userId)
        );
        expect(added.statusCode, added.body).toBe(200);
      }
      await fanOutStarted(realmId);

      const withdrawn = await app.inject({
        method: 'DELETE',
        url: `/account/v1-rc.1/consents/${user.consent?.id}`,
        headers: {
          authorization: `Bearer ${await accountToken(app, realmId, user.userId)}`,
        },
      });
      expect(withdrawn.statusCode, withdrawn.body).toBeLessThan(300);

      const set = await waitForSet(
        app,
        receiver,
        who.clientId,
        TOKEN_CLAIMS_CHANGE
      );
      expectRfc8417Claims(set);
      expect(set.claims).toMatchObject({
        jti: await eventIdOf(
          'urn:qauth:event:consent.revoked:v1-rc.0',
          user.userId
        ),
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
        events: {
          [TOKEN_CLAIMS_CHANGE]: {
            claims: { scope: '' },
            event_timestamp: expect.any(Number),
            initiating_entity: 'user',
          },
        },
      });
      // The other receiver added the same user, but the consent was not its
      // own: no SET, and no delivery row that could become one.
      const rows = await ownerPool().query<{ count: number }>(
        `SELECT count(*)::int AS count FROM event_deliveries
         WHERE destination_kind = 'ssf' AND destination_id = $1`,
        [otherStream]
      );
      expect(rows.rows[0]?.count).toBe(0);
      expect(otherReceiver.requests).toHaveLength(0);
    });

    it('delivers an RFC 7009 revocation as the QAuth-defined token-revoked event', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const streamId = await createStream(app, who);
      const user = await newUser(app, realmId);
      // A refresh token the receiver's client was issued for the user: it
      // relates the user to the client, with no consent.
      const refreshToken = `rt-${randomUUID()}`;
      await app.repositories.refreshTokens.create({
        userId: user.userId,
        oauthClientId: who.id,
        tokenHash: app.jwtUtils.hashRefreshToken(refreshToken),
        familyCreatedAt: Date.now(),
        familySessionExpiresAt: null,
        consentBasis: 'user' as const,
        authTime: null,
        amr: null,
        upstream: null,
        treeId: null,
        grantedAud: null,
        authorizationDetails: null,
        agentId: null,
        expiresAt: Date.now() + 3_600_000,
      });
      const added = await addSubject(
        app,
        who,
        streamId,
        userSubject(user.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      await fanOutStarted(realmId);

      const revoked = await app.inject({
        method: 'POST',
        url: '/oauth/revoke',
        headers: FORM,
        payload: new URLSearchParams({
          token: refreshToken,
          token_type_hint: 'refresh_token',
          client_id: who.clientId,
          client_secret: who.secret,
        }).toString(),
      });
      expect(revoked.statusCode, revoked.body).toBe(200);

      const set = await waitForSet(app, receiver, who.clientId, TOKEN_REVOKED);
      expectRfc8417Claims(set);
      // A versioned QAuth identifier, a release candidate until 1.0.0.
      expect(TOKEN_REVOKED).toMatch(
        /^urn:qauth:[a-z:-]+:v[1-9][0-9]*(-rc\.(0|[1-9][0-9]*))?$/
      );
      expect(set.claims).toMatchObject({
        jti: await eventIdOf(
          'urn:qauth:event:token.revoked:v1-rc.0',
          user.userId
        ),
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
        events: {
          [TOKEN_REVOKED]: {
            token_type_hint: 'refresh_token',
            event_timestamp: expect.any(Number),
          },
        },
      });
    });

    it('refuses to add a user with no consent for and no token from the receiver’s client, and adds one who has', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const streamId = await createStream(app, who);
      const stranger = await newUser(app, realmId);
      const consented = await newUser(app, realmId, who.id);
      // Consented to another client only: still a stranger to this one.
      const elsewhere = await newReceiver(app, realmId);
      const otherwise = await newUser(app, realmId, elsewhere.id);

      for (const userId of [stranger.userId, otherwise.userId, randomUUID()]) {
        const refused = await addSubject(
          app,
          who,
          streamId,
          userSubject(userId)
        );
        expect(refused.statusCode, refused.body).toBe(403);
        expect(refused.headers['content-type']).toMatch(
          /^application\/problem\+json/
        );
        expect(refused.json()).toMatchObject({
          status: 403,
          code: 'forbidden',
        });
      }
      // An unknown user and an unrelated one get the same answer.
      const unknown = await addSubject(
        app,
        who,
        streamId,
        userSubject(randomUUID())
      );
      const unrelated = await addSubject(
        app,
        who,
        streamId,
        userSubject(stranger.userId)
      );
      const comparable = (response: LightMyRequestResponse) =>
        Object.fromEntries(
          Object.entries(response.json<Record<string, unknown>>()).filter(
            ([member]) => member !== 'trace_id'
          )
        );
      expect(comparable(unknown)).toEqual(comparable(unrelated));

      const added = await addSubject(
        app,
        who,
        streamId,
        userSubject(consented.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      const { rows } = await ownerPool().query<{ event_subject_id: string }>(
        'SELECT event_subject_id FROM ssf_stream_subjects WHERE stream_id = $1',
        [streamId]
      );
      expect(rows.map((row) => row.event_subject_id)).toEqual([
        consented.userId,
      ]);
    });
    /** The event subjects of a stream's subjects. */
    async function subjectsOf(streamId: string): Promise<string[]> {
      const { rows } = await ownerPool().query<{ event_subject_id: string }>(
        'SELECT event_subject_id FROM ssf_stream_subjects WHERE stream_id = $1 ORDER BY 1',
        [streamId]
      );
      return rows.map((row) => row.event_subject_id);
    }

    /** The delivery of `eventId` to `streamId`, as the queue holds it. */
    async function deliveryOf(streamId: string, eventId: string) {
      const { rows } = await ownerPool().query<{
        status: string;
        attempt_count: number;
        last_status_code: number | null;
      }>(
        `SELECT status, attempt_count, last_status_code FROM event_deliveries
         WHERE destination_kind = 'ssf' AND destination_id = $1 AND event_id = $2`,
        [streamId, eventId]
      );
      return rows[0];
    }

    // Decided 2026-10-31: a user subject ends when its relation ends, by a
    // sweep, and never before the event that ended it reached the stream.
    it('ends a user subject by the sweep once the consent is withdrawn and its SET delivered (#540)', async () => {
      const { app, realmId } = await boot();
      const who = await newReceiver(app, realmId);
      const streamId = await createStream(
        app,
        who,
        'https://flaky.egress.test/events'
      );
      const user = await newUser(app, realmId, who.id);
      const added = await addSubject(
        app,
        who,
        streamId,
        userSubject(user.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      await fanOutStarted(realmId);
      const sweep = () =>
        app.repositories.ssfStreams.sweepUserSubjects(Date.now());

      // Related through the consent: the sweep keeps the subject.
      await sweep();
      expect(await subjectsOf(streamId)).toEqual([user.userId]);

      // The receiver fails for now, so the withdrawal's SET waits, retried.
      flakyStatus = 503;
      const withdrawn = await app.inject({
        method: 'DELETE',
        url: `/account/v1-rc.1/consents/${user.consent?.id}`,
        headers: {
          authorization: `Bearer ${await accountToken(app, realmId, user.userId)}`,
        },
      });
      expect(withdrawn.statusCode, withdrawn.body).toBeLessThan(300);
      const eventId = await eventIdOf(
        'urn:qauth:event:consent.revoked:v1-rc.0',
        user.userId
      );
      expect(eventId).toBeDefined();
      await vi.waitFor(
        async () => {
          expect(await deliveryOf(streamId, eventId as string)).toMatchObject({
            status: 'pending',
            last_status_code: 503,
          });
        },
        { timeout: 20_000, interval: 200 }
      );

      // The relation has ended, but the SET about it has not gone out: the
      // sweep keeps the subject.
      expect(
        await app.repositories.ssfStreams.isRelatedUser(
          realmId,
          who.id,
          user.userId,
          Date.now()
        )
      ).toBe(false);
      await sweep();
      expect(await subjectsOf(streamId)).toEqual([user.userId]);

      // The receiver accepts it now: the SET is delivered, and the next sweep
      // ends the subject.
      flakyStatus = 202;
      const set = await waitForSet(
        app,
        flakyReceiver,
        who.clientId,
        TOKEN_CLAIMS_CHANGE
      );
      expect(set.claims).toMatchObject({
        jti: eventId,
        sub_id: { format: 'iss_sub', iss: ISSUER, sub: user.userId },
      });
      await vi.waitFor(
        async () => {
          expect(await deliveryOf(streamId, eventId as string)).toMatchObject({
            status: 'delivered',
          });
        },
        { timeout: 20_000, interval: 200 }
      );
      await sweep();
      expect(await subjectsOf(streamId)).toEqual([]);
    });

    it.each(['enabled', 'paused'] as const)(
      'sends nothing about a user after the sweep saw their withdrawn consent: stream %s',
      async (status) => {
        const { app, realmId } = await boot();
        const who = await newReceiver(app, realmId);
        const streamId = await createStream(app, who);
        const user = await newUser(app, realmId, who.id);
        const added = await addSubject(
          app,
          who,
          streamId,
          userSubject(user.userId)
        );
        expect(added.statusCode, added.body).toBe(200);
        await fanOutStarted(realmId);
        const setStatus = async (next: 'enabled' | 'paused') => {
          const set = await call(app, who, '/ssf/status', {
            stream_id: streamId,
            status: next,
          });
          expect(set.statusCode, set.body).toBe(200);
        };
        const fannedOut = async (eventId: string) => {
          await vi.waitFor(
            async () => {
              const { rows } = await ownerPool().query<{ passed: boolean }>(
                `SELECT (e.xid, e.seq) <= (p.xid, p.seq) AS passed
                   FROM events e JOIN event_delivery_positions p
                     ON p.realm_id = e.realm_id AND p.destination_kind = 'ssf'
                  WHERE e.id = $1`,
                [eventId]
              );
              expect(rows[0]?.passed).toBe(true);
            },
            { timeout: 20_000, interval: 100 }
          );
        };
        if (status === 'paused') await setStatus('paused');

        // The user withdraws the consent; its SET is delivered, or held.
        const withdrawn = await app.inject({
          method: 'DELETE',
          url: `/account/v1-rc.1/consents/${user.consent?.id}`,
          headers: {
            authorization: `Bearer ${await accountToken(app, realmId, user.userId)}`,
          },
        });
        expect(withdrawn.statusCode, withdrawn.body).toBeLessThan(300);
        const withdrawal = (await eventIdOf(
          'urn:qauth:event:consent.revoked:v1-rc.0',
          user.userId
        )) as string;
        await fannedOut(withdrawal);
        if (status === 'enabled') {
          await vi.waitFor(
            async () =>
              expect(await deliveryOf(streamId, withdrawal)).toMatchObject({
                status: 'delivered',
              }),
            { timeout: 20_000, interval: 100 }
          );
        }
        expect(
          await app.repositories.ssfStreams.isRelatedUser(
            realmId,
            who.id,
            user.userId,
            Date.now()
          )
        ).toBe(false);
        // The hourly job runs.
        await app.repositories.ssfStreams.sweepUserSubjects(Date.now());
        const subjectsAfterSweep = (await subjectsOf(streamId)).length;

        // Later, the user signs out of a session they had at QAuth.
        const session = await app.sessionService.create({
          realmId,
          userId: user.userId,
          authTime: Date.now(),
          amr: ['pwd'],
          ipAddress: null,
          userAgent: null,
        });
        const ended = await app.inject({
          method: 'POST',
          url: '/account/v1-rc.1/sessions/end-all',
          headers: {
            authorization: `Bearer ${await accountToken(app, realmId, user.userId)}`,
          },
          payload: {},
        });
        expect(ended.statusCode, ended.body).toBeLessThan(300);
        expect(
          await app.sessionService.get({ realmId, sid: session.sid })
        ).toBeNull();
        const { rows: later } = await ownerPool().query<{
          id: string;
          type: string;
        }>(
          `SELECT id::text AS id, type FROM events
            WHERE subject_id = $1 AND seq > (SELECT seq FROM events WHERE id = $2) ORDER BY seq`,
          [user.userId, withdrawal]
        );
        expect(later.length).toBeGreaterThan(0);
        for (const event of later) await fannedOut(event.id);
        const queuedLater: string[] = [];
        for (const event of later) {
          if ((await deliveryOf(streamId, event.id)) !== undefined)
            queuedLater.push(event.type);
        }

        // The receiver enables the stream; the held rows' next look is brought
        // forward rather than waited for.
        if (status === 'paused') {
          await setStatus('enabled');
          await ownerPool().query(
            `UPDATE event_deliveries SET next_attempt_at = 0
              WHERE destination_id = $1 AND status = 'pending'`,
            [streamId]
          );
        }
        await vi.waitFor(
          async () => {
            const { rows } = await ownerPool().query(
              `SELECT 1 FROM event_deliveries WHERE destination_id = $1 AND status = 'pending'`,
              [streamId]
            );
            expect(rows).toEqual([]);
          },
          { timeout: 20_000, interval: 100 }
        );
        const received = (await deliveredSets(app, receiver, who.clientId)).map(
          (set) => Object.keys(set.claims['events'] as object).join()
        );
        expect({
          subjectsAfterSweep,
          queuedLater,
          received: received.sort(),
        }).toEqual({
          subjectsAfterSweep: status === 'enabled' ? 0 : expect.any(Number),
          queuedLater: [],
          received: [TOKEN_CLAIMS_CHANGE],
        });
      },
      90_000
    );

    it('signs a poll stream’s SETs on the delivery role alone, and hands them out and ends them on api (#1659)', async () => {
      const { app, realmId } = await boot();
      if (deployment === 'split roles') {
        // Only `api` runs, which holds a signer here too.
        await defined(booted.pop()).close();
      }
      const who = await newReceiver(app, realmId);
      const created = await call(app, who, '/ssf/stream', {
        events_requested: ALL_EVENTS,
      });
      expect(created.statusCode, created.body).toBe(201);
      const streamId = created.json<{ stream_id: string }>().stream_id;
      const poll = async (body: Record<string, unknown> = {}) => {
        const answer = await call(app, who, `/ssf/poll/${streamId}`, body);
        expect(answer.statusCode, answer.body).toBe(200);
        return answer.json<{ sets: Record<string, string> }>().sets;
      };
      const verify = async () => {
        await app.redis.del(`ssf:verification:${realmId}:${who.id}`);
        const asked = await call(app, who, '/ssf/verify', {
          stream_id: streamId,
        });
        expect(asked.statusCode, asked.body).toBe(204);
      };

      await verify();
      if (deployment === 'split roles') {
        // The event waits for the delivery role: `api` signs nothing for it.
        await new Promise((resolve) => setTimeout(resolve, 2500));
        expect(await poll({ returnImmediately: true })).toEqual({});
        const { rows } = await ownerPool().query('SELECT 1 FROM ssf_poll_sets');
        expect(rows).toEqual([]);
        await bootRole('delivery,signer', DELIVERY_SIGNER);
      }
      const first = await poll();
      const [[jti, token] = ['', '']] = Object.entries(first);
      const keys = await app.inject({ method: 'GET', url: '/ssf/jwks.json' });
      await jwtVerify(token, createLocalJWKSet(keys.json<JSONWebKeySet>()), {
        issuer: ISSUER,
        audience: who.clientId,
        typ: 'secevent+jwt',
      });

      // Paused, refused, expired and acknowledged, each on api's own grants.
      await vi.waitFor(
        async () =>
          expect(await deliveryOf(streamId, jti)).toMatchObject({
            status: 'delivered',
          }),
        { timeout: 10_000, interval: 100 }
      );
      for (const status of ['paused', 'enabled']) {
        const set = await call(app, who, '/ssf/status', {
          stream_id: streamId,
          status,
        });
        expect(set.statusCode, set.body).toBe(200);
      }
      // An attempt that saw the pause holds the delivery for 30 seconds,
      // whenever it records that: bring it forward until the SET is back.
      await vi.waitFor(
        async () => {
          await ownerPool().query(
            `UPDATE event_deliveries SET next_attempt_at = 0
             WHERE destination_id = $1 AND status = 'pending' AND locked_until IS NULL`,
            [streamId]
          );
          expect(Object.keys(await poll({ returnImmediately: true }))).toEqual([
            jti,
          ]);
        },
        { timeout: 20_000, interval: 250 }
      );
      await vi.waitFor(
        async () =>
          expect(await deliveryOf(streamId, jti)).toMatchObject({
            status: 'delivered',
          }),
        { timeout: 10_000, interval: 100 }
      );
      await poll({
        setErrs: { [jti]: { err: 'invalid_key' } },
        returnImmediately: true,
      });
      expect(await deliveryOf(streamId, jti)).toMatchObject({
        status: 'failed',
      });
      await verify();
      const [last = ''] = Object.keys(await poll());
      expect(
        await app.repositories.ssfPollSets.expire(
          'not_acknowledged',
          10,
          Date.now()
        )
      ).toEqual([]);
      expect(await poll({ ack: [last], returnImmediately: true })).toEqual({});
    }, 60_000);

    // Decided 2026-10-31: a resource server relates to the users who hold a
    // live token for it, beside the users of its own client.
    it('lets a resource server add a user holding a live token for it, and refuses one who does not (#540)', async () => {
      const { app, realmId } = await boot();
      const API = `https://api-${randomUUID()}.example.com`;
      // The resource server: it manages its stream under the issuer, and serves
      // the API.
      const server = await newReceiver(app, realmId, {
        audience: [ISSUER, API],
      });
      const streamId = await createStream(app, server);
      // The client users sign in through, a client of its own.
      const signIn = await newReceiver(app, realmId);
      const tokenFor = (userId: string, resource: string[]) =>
        app.repositories.refreshTokens.create({
          userId,
          oauthClientId: signIn.id,
          tokenHash: app.jwtUtils.hashRefreshToken(`rt-${randomUUID()}`),
          familyCreatedAt: Date.now(),
          familySessionExpiresAt: null,
          consentBasis: 'user' as const,
          authTime: null,
          amr: null,
          upstream: null,
          treeId: null,
          grantedAud: null,
          authorizationDetails: null,
          agentId: null,
          expiresAt: Date.now() + 3_600_000,
          resource,
        });

      const holder = await newUser(app, realmId);
      await tokenFor(holder.userId, [API]);
      const elsewhere = await newUser(app, realmId);
      await tokenFor(elsewhere.userId, ['https://api.other.example.com']);
      // The sign-in client's default audience is the issuer: QAuth itself, which
      // makes no receiver its resource server.
      const issuerOnly = await newUser(app, realmId);
      await tokenFor(issuerOnly.userId, []);

      for (const userId of [elsewhere.userId, issuerOnly.userId]) {
        const refused = await addSubject(
          app,
          server,
          streamId,
          userSubject(userId)
        );
        expect(refused.statusCode, refused.body).toBe(403);
      }
      const added = await addSubject(
        app,
        server,
        streamId,
        userSubject(holder.userId)
      );
      expect(added.statusCode, added.body).toBe(200);
      expect(await subjectsOf(streamId)).toEqual([holder.userId]);
    });
  }
);
