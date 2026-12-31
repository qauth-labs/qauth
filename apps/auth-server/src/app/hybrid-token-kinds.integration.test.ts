import { randomUUID } from 'node:crypto';

import {
  extractJwsSigningInput,
  getSignatureBackend,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
} from '@qauth-labs/core-crypto';
import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  truncateDomainTables,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  type JSONWebKeySet,
  type JWK,
  SignJWT,
} from 'jose';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import type { CookieJar } from '../testing/e2e-harness';
import {
  allowConsentStep,
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  leadsToCeremonyPage,
  type PemKeyPair,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { sessionIdOfCookie } from '../testing/session-cookie-value';
import { REDIS_KEYS } from './constants/redis-keys';

/**
 * EVERY TOKEN THE REALM SIGNS IS HYBRID, AND QAUTH REQUIRES THE POST-QUANTUM
 * HALF OF THE TOKENS IT VERIFIES (ADR-022 §4 and §5, issue #1235), against a
 * real Postgres and Redis.
 *
 * With hybrid signing on, on a fresh deployment, an ID token (RS256 by the
 * realm's rule, ES384 for a client that registered it), a back-channel logout
 * token, a Security Event Token (the verification SET) and a minted ID-JAG
 * each carry `pqc_ver`, `pqc_alg` and `pqc_kid`, and the signatures the
 * reference endpoint serves for it verify with the partners those members
 * name: in the realm JWKS for the token keys, in the SSF JWKS for the event
 * keys. At `/oauth/end-session`, a hint whose post-quantum half verifies ends
 * the session at once, and so does one signed by a key outside any set, as
 * before hybrid signing was on, and an expired one whose `sid` is the
 * browser's session (ADR-022 §5, amended 2026-12-11). One whose signature the
 * realm does not keep (as a forged one), and an expired one whose `sid` is
 * another browser's, only name their client, and the person confirms. An ID-JAG from an
 * issuer whose JWKS publishes an ML-DSA key is refused without a valid
 * post-quantum signature.
 *
 * Receivers and the ID-JAG issuer are local HTTPS servers behind the egress
 * client's network edges (the SSF suites' fixture network), so the egress
 * client's address checks run as in production.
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
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** The Interaction API's step that asks whether to sign out. */
const LOGOUT_CONFIRM = stepUrn('logout_confirm');
const SESSION_COOKIE = '__Host-qauth_session';

/** Public addresses the fixture DNS hands out; each is served by a local server. */
const LOGOUT_RECEIVER_ADDRESS = '93.184.215.14';
const SET_RECEIVER_ADDRESS = '151.101.1.140';
const IDP_ADDRESS = '104.16.132.229';

const IDP = 'https://idp.egress.test';
const OTHER_AS = 'https://as.partner.example.com';
const MCP_RESOURCE = 'https://mcp.partner.example.com/';
const PUSH = 'urn:ietf:rfc:8935';
const VERIFICATION =
  'https://schemas.openid.net/secevent/ssf/event-type/verification';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const ID_JAG_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:id-jag';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_JAG_TYP = 'oauth-id-jag+jwt';
const TOKEN_REQUEST_FAILED = 'urn:qauth:event:token.request_failed:v1-rc.0';

const USER_SCOPES = ['openid', 'email', 'notes:read'];
const RETURN_URI = 'https://rp.example.com/signed-out';

const ML_DSA_87 = getSignatureBackend(PQC_ALG_ML_DSA_87, [PQC_ALG_ML_DSA_87]);
const SLH_DSA = getSignatureBackend(PQC_HBS_ALG_SLH_DSA_SHA2_128F, [
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
]);
const ML_DSA_65 = getSignatureBackend(PQC_ALG_ML_DSA_65, [PQC_ALG_ML_DSA_65]);

/** The deployment-wide settings of every boot here; the default PQC mode is left as it is. */
const SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  SSF_TRANSMITTER_ENABLED: 'true',
  ID_JAG_ENABLED: 'true',
  ID_JAG_TRUSTED_ISSUERS: IDP,
  EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1',
  EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
  AUTHORIZE_RATE_LIMIT: '10000',
});

interface TestClient {
  readonly id: string;
  readonly secret: string;
  readonly redirectUri: string;
}

const RP: TestClient = {
  id: 'hybrid-kinds-rp',
  secret: 'hybrid-kinds-rp-secret-of-sufficient-length-42',
  redirectUri: 'https://rp.example.com/callback',
};
/** An RP that registered `id_token_signed_response_alg: ES384` (#1241). */
const RP_ES384: TestClient = {
  id: 'hybrid-kinds-rp-es384',
  secret: 'hybrid-kinds-rp-es384-secret-of-sufficient-length',
  redirectUri: 'https://rp-es384.example.com/callback',
};
const AGENT: TestClient = {
  id: 'hybrid-kinds-agent',
  secret: 'hybrid-kinds-agent-secret-of-sufficient-length-42',
  redirectUri: 'https://agent.example.com/callback',
};
/** A client of the jwt-bearer grant, with no ID-JAG target granted. */
const ID_JAG_CLIENT: TestClient = {
  id: 'hybrid-kinds-id-jag-client',
  secret: 'hybrid-kinds-id-jag-client-secret-of-sufficient-length',
  redirectUri: '',
};

/** The fake ID-JAG issuer: an EdDSA key with an ML-DSA-65 partner, and its reference endpoint. */
interface FakeIssuer {
  readonly server: FixtureServer;
  /** Keep the ML-DSA signature over `signed`'s signing input under `token`'s digest. */
  keep(token: string, signed?: string): void;
  /** An ID-JAG for this realm, for {@link ID_JAG_CLIENT}, hybrid. */
  assertion(subject?: string): Promise<string>;
}

describe('hybrid tokens of every kind, and their post-quantum half required (#1235, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let net: FixtureNetwork | undefined;
  let logoutReceiver: FixtureServer;
  let setReceiver: FixtureServer;
  let issuer: FakeIssuer;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    net = await createFixtureNetwork();
    logoutReceiver = await net.serve(
      LOGOUT_RECEIVER_ADDRESS,
      (_req, _body, res) => {
        res.writeHead(200);
        res.end();
      }
    );
    setReceiver = await net.serve(SET_RECEIVER_ADDRESS, (_req, _body, res) => {
      res.writeHead(202);
      res.end();
    });
    issuer = await fakeIssuer(net);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
    for (const name of Object.keys(SETTINGS)) delete process.env[name];
  });

  beforeEach((ctx) => {
    if (!dockerUp || !net) {
      ctx.skip();
      return;
    }
    net.dns.clear();
    net.dns.set('rp.egress.test', [LOGOUT_RECEIVER_ADDRESS]);
    net.dns.set('receiver.egress.test', [SET_RECEIVER_ADDRESS]);
    net.dns.set('idp.egress.test', [IDP_ADDRESS]);
    for (const server of [logoutReceiver, setReceiver, issuer.server]) {
      server.requests.length = 0;
    }
    network.current = net.transport;
  });

  /**
   * Boot on an empty database with no key variable, so the key boot step
   * generates the realm's keys: with hybrid signing on, an ES384 set, an
   * RS256 set and an event key set, each with ML-DSA-87 and SLH-DSA-SHA2-128f
   * partners (the default mode).
   */
  async function bootFresh(hybrid: boolean): Promise<void> {
    await booted?.close();
    booted = undefined;
    // The throwaway boot that empties the databases has no key variable
    // either, and hybrid signing on: the realm may hold whatever keys the
    // last boot left, a published-ahead ES384 set beside an active EdDSA
    // key included, and an EdDSA key variable would be refused beside that
    // next key. Hybrid signing on accepts every state a boot here leaves.
    const throwaway = await bootAuthServer(keylessEnvironment(true));
    // The throwaway server's own background work may be reading the tables
    // while they are emptied: a bare TRUNCATE could end in a deadlock
    // (40P01); the helper gives way on a lock conflict and tries again.
    await truncateDomainTables(throwaway.app.dbPool);
    await throwaway.app.redis.flushdb();
    await throwaway.close();
    await bootAgain(hybrid);
  }

  /** Boot again on the same databases, with no key variable. */
  async function bootAgain(hybrid: boolean): Promise<void> {
    await booted?.close();
    booted = undefined;
    booted = await bootAuthServer(keylessEnvironment(hybrid));
  }

  /** The suite's settings, with no key variable, and hybrid signing on or off. */
  function keylessEnvironment(hybrid: boolean): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const environment: Record<string, string> = {
      ...baseEnvironment(infra, jwt),
      ...SETTINGS,
      HYBRID_SIGNING_ENABLED: hybrid ? 'true' : 'false',
    };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    return environment;
  }

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realmId(): Promise<string> {
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return found.id;
  }

  /** The clients, each with the user's consent so no consent screen shows but the agent's. */
  async function seedClients(userId: string): Promise<void> {
    const realm = await realmId();
    const hash = (secret: string) => app().passwordHasher.hashPassword(secret);
    for (const client of [RP, RP_ES384]) {
      const created = await app().repositories.oauthClients.create({
        realmId: realm,
        clientId: client.id,
        clientSecretHash: await hash(client.secret),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: `Hybrid kinds ${client.id}`,
        redirectUris: [client.redirectUri],
        postLogoutRedirectUris: [RETURN_URI],
        scopes: USER_SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
        ...(client === RP_ES384
          ? { idTokenSignedResponseAlg: 'ES384' as const }
          : {}),
      });
      await app().repositories.oauthConsents.upsertGrant(
        realm,
        userId,
        created.id,
        USER_SCOPES
      );
    }
    const agent = await app().repositories.oauthClients.create({
      realmId: realm,
      clientId: AGENT.id,
      clientSecretHash: await hash(AGENT.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Hybrid kinds agent',
      redirectUris: [AGENT.redirectUri],
      scopes: USER_SCOPES,
      grantTypes: ['authorization_code', TOKEN_EXCHANGE],
      isAgent: true,
      idJagTargets: [OTHER_AS, MCP_RESOURCE],
      enabled: true,
      requirePkce: true,
    });
    await app().repositories.oauthConsents.upsertGrant(
      realm,
      userId,
      agent.id,
      USER_SCOPES
    );
    await app().repositories.oauthClients.create({
      realmId: realm,
      clientId: ID_JAG_CLIENT.id,
      clientSecretHash: await hash(ID_JAG_CLIENT.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Hybrid kinds ID-JAG client',
      redirectUris: [],
      scopes: ['notes:read'],
      grantTypes: [JWT_BEARER],
      enabled: true,
      requirePkce: false,
    });
  }

  function tokenRequest(
    form: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** The code flow of `client` for the browser holding `jar`, to its token response body. */
  async function codeFlow(
    client: TestClient,
    jar: CookieJar
  ): Promise<Record<string, unknown>> {
    const pkce = pkcePair();
    const cookie = jar.header() ?? '';
    const authorize = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.id,
        redirect_uri: client.redirectUri,
        scope: USER_SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'hybrid-kinds-state',
        nonce: 'hybrid-kinds-nonce',
      }).toString()}`,
      headers: { cookie },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    let location = String(authorize.headers['location']);
    // An agent always gets the consent screen (ADR-015 Decision 11).
    if (leadsToCeremonyPage(authorize)) {
      location = await allowConsentStep(app(), cookie, authorize);
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null)
      throw new Error(`authorize returned no code: ${location}`);
    const response = await tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: client.redirectUri,
      client_id: client.id,
      client_secret: client.secret,
      code_verifier: pkce.verifier,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  async function jwksAt(path: string): Promise<JWK[]> {
    const response = await app().inject({ method: 'GET', url: path });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<JSONWebKeySet>().keys;
  }

  /** The reference endpoint's answer for `token`, asked with no credentials. */
  async function referenceOf(token: string): Promise<Record<string, unknown>> {
    const response = await app().inject({
      method: 'GET',
      url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /**
   * Check that `token` is hybrid under the default mode: its signed header
   * names the ML-DSA-87 and SLH-DSA-SHA2-128f partners, `keys` publishes them
   * beside the classical key, whose `pqc_algs` names both, and the signatures
   * the reference endpoint serves verify over the token's signing input with
   * them. Returns the header and the served signatures.
   */
  async function expectHybrid(
    token: string,
    keys: readonly JWK[],
    classicalAlgorithm: string
  ): Promise<{
    header: Record<string, unknown>;
    reference: Record<string, unknown>;
  }> {
    const header = decodeProtectedHeader(token) as Record<string, unknown>;
    expect(header).toMatchObject({
      alg: classicalAlgorithm,
      pqc_ver: PQC_PARALLEL_HYBRID_ID,
      pqc_alg: PQC_ALG_ML_DSA_87,
      pqc_kid: expect.any(String),
      pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
      pqc_hbs_kid: expect.any(String),
    });
    const byKid = (kid: unknown) => keys.find((key) => key.kid === kid);
    expect(byKid(header['kid'])).toMatchObject({
      alg: classicalAlgorithm,
      pqc_algs: [PQC_ALG_ML_DSA_87, PQC_HBS_ALG_SLH_DSA_SHA2_128F],
    });
    const mlDsaKey = byKid(header['pqc_kid']) as
      | Record<string, unknown>
      | undefined;
    const slhDsaKey = byKid(header['pqc_hbs_kid']) as
      | Record<string, unknown>
      | undefined;
    expect(mlDsaKey).toMatchObject({ kty: 'AKP', alg: PQC_ALG_ML_DSA_87 });
    expect(slhDsaKey).toMatchObject({
      kty: 'AKP',
      alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    });

    const reference = await referenceOf(token);
    expect(reference).toMatchObject({
      pqc_alg: PQC_ALG_ML_DSA_87,
      pqc_hbs_alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    });
    const signingInput = extractJwsSigningInput(token);
    const bytes = (value: unknown) =>
      new Uint8Array(Buffer.from(String(value), 'base64url'));
    expect(() =>
      ML_DSA_87.verify(
        ML_DSA_87.importKey(String(mlDsaKey?.['pub']), 'public'),
        signingInput,
        bytes(reference['pqc_signature'])
      )
    ).not.toThrow();
    expect(() =>
      SLH_DSA.verify(
        SLH_DSA.importKey(String(slhDsaKey?.['pub']), 'public'),
        signingInput,
        bytes(reference['pqc_hbs_signature'])
      )
    ).not.toThrow();
    return { header, reference };
  }

  describe('with hybrid signing on, each token kind carries its post-quantum half (ADR-022 §5)', () => {
    let userId = '';
    const email = 'hybrid-kinds@example.test';

    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(true);
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(true);
      userId = await registerPasswordAccount(app(), email);
      await seedClients(userId);
    }, 180_000);

    it.each([
      ['RS256, the realm’s ID-token algorithm', RP, 'RS256'],
      ['ES384, which the client registered', RP_ES384, 'ES384'],
    ] as const)(
      'an ID token, %s',
      async (_name, client, algorithm) => {
        const jar = await signInWithPassword(app(), email);
        const body = await codeFlow(client, jar);
        const idToken = String(body['id_token']);
        expect(decodeJwtClaims(idToken)['jti']).toEqual(expect.any(String));

        const { reference } = await expectHybrid(
          idToken,
          await jwksAt('/.well-known/jwks.json'),
          algorithm
        );
        // The relying party verifies the ID token, so the token response hands
        // out both signatures beside it, the ones the endpoint serves.
        expect(body['id_token_pqc_signature']).toBe(reference['pqc_signature']);
        expect(body['id_token_pqc_hbs_signature']).toBe(
          reference['pqc_hbs_signature']
        );
      },
      60_000
    );

    it('a back-channel logout token, with its signatures in the request body', async () => {
      const realm = await realmId();
      const clientId = `bcl-${randomUUID()}`;
      const { rows } = await app().dbPool.query<{ id: string }>(
        `INSERT INTO oauth_clients
           (realm_id, client_id, client_secret_hash, name, redirect_uris,
            backchannel_logout_uri, backchannel_logout_uri_source,
            backchannel_logout_session_required)
         VALUES ($1, $2, 'h', 'Back-channel RP', '["https://rp.example/cb"]',
                 'https://rp.egress.test/backchannel', 'client', true)
         RETURNING id::text AS id`,
        [realm, clientId]
      );
      // The first fan-out that sees a destination of a kind starts at the
      // horizon: end the session only once the position exists.
      await vi.waitFor(
        async () => {
          const positions = await app().dbPool.query(
            `SELECT 1 FROM event_delivery_positions
              WHERE realm_id = $1 AND destination_kind = 'backchannel_logout'`,
            [realm]
          );
          expect(positions.rows).toHaveLength(1);
        },
        { timeout: 15_000, interval: 100 }
      );
      const { sid } = await app().sessionService.create({
        realmId: realm,
        userId,
        authTime: Date.now(),
        amr: ['pwd'],
        ipAddress: '192.0.2.10',
        userAgent: 'Browser/1',
      });
      await app().dbPool.query(
        'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
        [sid, defined(rows[0]).id]
      );
      const revoked = await app().sessionService.revoke({
        realmId: realm,
        sid,
        userId,
        reason: 'sign_out',
        actor: { type: 'user', id: userId },
      });
      expect(revoked.outcome).toBe('ended');

      await vi.waitFor(() => expect(logoutReceiver.requests).toHaveLength(1), {
        timeout: 20_000,
        interval: 200,
      });
      const form = new URLSearchParams(
        defined(logoutReceiver.requests[0]).body.toString('utf8')
      );
      const logoutToken = String(form.get('logout_token'));
      expect(decodeJwtClaims(logoutToken)).toMatchObject({
        sid,
        aud: clientId,
      });
      // Signed with the key of the realm's ID tokens (§2.4): RS256.
      const { header, reference } = await expectHybrid(
        logoutToken,
        await jwksAt('/.well-known/jwks.json'),
        'RS256'
      );
      expect(header['typ']).toBe('logout+jwt');
      expect(form.get('logout_token_pqc_signature')).toBe(
        reference['pqc_signature']
      );
      expect(form.get('logout_token_pqc_hbs_signature')).toBe(
        reference['pqc_hbs_signature']
      );
    }, 60_000);

    it('a Security Event Token: the verification SET, verified with the SSF JWKS alone', async () => {
      const realm = await realmId();
      await app().dbPool.query(
        'UPDATE realms SET ssf_transmitter_enabled = true WHERE id = $1',
        [realm]
      );
      app().realmHostCache.clear();
      const receiverId = `receiver-${randomUUID()}`;
      const secret = `secret-${randomUUID()}`;
      await app().repositories.oauthClients.create({
        realmId: realm,
        clientId: receiverId,
        clientSecretHash: await app().passwordHasher.hashPassword(secret),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'SSF receiver',
        redirectUris: [],
        scopes: ['ssf:stream'],
        grantTypes: ['client_credentials'],
        audience: [ISSUER],
        enabled: true,
        requirePkce: false,
      });
      const granted = await tokenRequest({
        grant_type: 'client_credentials',
        client_id: receiverId,
        client_secret: secret,
        scope: 'ssf:stream',
      });
      expect(granted.statusCode, granted.body).toBe(200);
      const authorization = `Bearer ${granted.json<{ access_token: string }>().access_token}`;
      const created = await app().inject({
        method: 'POST',
        url: '/ssf/stream',
        headers: { authorization },
        payload: {
          events_requested: [VERIFICATION],
          delivery: {
            method: PUSH,
            endpoint_url: 'https://receiver.egress.test/events',
            authorization_header: 'Bearer push-me',
          },
        },
      });
      expect(created.statusCode, created.body).toBe(201);
      const streamId = created.json<{ stream_id: string }>().stream_id;
      const verify = await app().inject({
        method: 'POST',
        url: '/ssf/verify',
        headers: { authorization },
        payload: { stream_id: streamId, state: 'hybrid-state' },
      });
      expect(verify.statusCode, verify.body).toBe(204);

      await vi.waitFor(() => expect(setReceiver.requests).toHaveLength(1), {
        timeout: 15_000,
        interval: 100,
      });
      const set = defined(setReceiver.requests[0]).body.toString('utf8');
      expect(decodeJwtClaims(set)).toMatchObject({
        aud: receiverId,
        events: { [VERIFICATION]: { state: 'hybrid-state' } },
      });
      // The event key leads a set of its own (#1235), published in the SSF
      // JWKS; the realm JWKS of the token keys publishes none of its keys.
      const { header } = await expectHybrid(
        set,
        await jwksAt('/ssf/jwks.json'),
        'ES384'
      );
      expect(header['typ']).toBe('secevent+jwt');
      const tokenKids = (await jwksAt('/.well-known/jwks.json')).map(
        (key) => key.kid
      );
      for (const member of ['kid', 'pqc_kid', 'pqc_hbs_kid']) {
        expect(tokenKids, member).not.toContain(header[member]);
      }
    }, 60_000);

    it('a Security Event Token that waited two days for a poll (#1659)', async () => {
      const realm = await realmId();
      await app().dbPool.query(
        'UPDATE realms SET ssf_transmitter_enabled = true WHERE id = $1',
        [realm]
      );
      app().realmHostCache.clear();
      const receiverId = `poll-receiver-${randomUUID()}`;
      const secret = `secret-${randomUUID()}`;
      await app().repositories.oauthClients.create({
        realmId: realm,
        clientId: receiverId,
        clientSecretHash: await app().passwordHasher.hashPassword(secret),
        tokenEndpointAuthMethod: 'client_secret_post',
        name: 'SSF poll receiver',
        redirectUris: [],
        scopes: ['ssf:stream'],
        grantTypes: ['client_credentials'],
        audience: [ISSUER],
        enabled: true,
        requirePkce: false,
      });
      const granted = await tokenRequest({
        grant_type: 'client_credentials',
        client_id: receiverId,
        client_secret: secret,
        scope: 'ssf:stream',
      });
      expect(granted.statusCode, granted.body).toBe(200);
      const authorization = `Bearer ${granted.json<{ access_token: string }>().access_token}`;
      const ask = (url: string, payload: Record<string, unknown>) =>
        app().inject({
          method: 'POST',
          url,
          headers: { authorization },
          payload,
        });
      const created = await ask('/ssf/stream', {
        events_requested: [VERIFICATION],
      });
      expect(created.statusCode, created.body).toBe(201);
      const streamId = created.json<{ stream_id: string }>().stream_id;
      expect(
        (await ask('/ssf/verify', { stream_id: streamId })).statusCode
      ).toBe(204);
      const poll = async () => {
        const answer = await ask(`/ssf/poll/${streamId}`, {});
        expect(answer.statusCode, answer.body).toBe(200);
        return defined(
          Object.values(answer.json<{ sets: Record<string, string> }>().sets)[0]
        );
      };
      const set = await poll();

      // Two days later the signature store has dropped the signatures, which
      // it keeps for one.
      const digest = jwsSigningInputDigest(set);
      expect(await app().redis.del(`pqc-signature:${digest}`)).toBe(1);
      const gone = await app().inject({
        method: 'GET',
        url: `/pqc/signature?digest=${digest}`,
      });
      expect(gone.statusCode).toBe(404);

      // The poll that hands the SET out again brings them back.
      expect(await poll()).toBe(set);
      const { header } = await expectHybrid(
        set,
        await jwksAt('/ssf/jwks.json'),
        'ES384'
      );
      expect(header['typ']).toBe('secevent+jwt');
      expect(await app().redis.ttl(`pqc-signature:${digest}`)).toBeGreaterThan(
        86_000
      );
    }, 60_000);

    it('an ID-JAG the realm mints, with its ML-DSA signature beside it', async () => {
      const jar = await signInWithPassword(app(), email);
      const subject = String((await codeFlow(AGENT, jar))['access_token']);
      const response = await tokenRequest({
        grant_type: TOKEN_EXCHANGE,
        requested_token_type: ID_JAG_TOKEN_TYPE,
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN_TYPE,
        audience: OTHER_AS,
        resource: MCP_RESOURCE,
        client_id: AGENT.id,
        client_secret: AGENT.secret,
        scope: 'notes:read',
      });
      expect(response.statusCode, response.body).toBe(200);
      const body = response.json<Record<string, unknown>>();
      expect(body['issued_token_type']).toBe(ID_JAG_TOKEN_TYPE);
      const assertion = String(body['access_token']);
      expect(decodeJwtClaims(assertion)).toMatchObject({
        aud: OTHER_AS,
        resource: MCP_RESOURCE,
      });

      // Signed by the set of the realm's own token key, as an access token.
      const { header, reference } = await expectHybrid(
        assertion,
        await jwksAt('/.well-known/jwks.json'),
        'ES384'
      );
      expect(header['typ']).toBe(ID_JAG_TYP);
      expect(body['access_token_pqc_signature']).toBe(
        reference['pqc_signature']
      );
    }, 60_000);
  });

  describe('an id_token_hint at /oauth/end-session needs the signatures of its key set (ADR-022 §5)', () => {
    let userId = '';
    const email = 'hybrid-hint@example.test';

    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(true);
      userId = await registerPasswordAccount(app(), email);
      await seedClients(userId);
    }, 180_000);

    /** A signed-in browser, its session, and an ID token of {@link RP} from the code exchange. */
    async function signedIn(): Promise<{
      jar: CookieJar;
      sid: string;
      idToken: string;
    }> {
      const jar = await signInWithPassword(app(), email);
      const cookie = jar.get(SESSION_COOKIE);
      if (cookie === undefined)
        throw new Error('the browser holds no session cookie');
      const body = await codeFlow(RP, jar);
      return {
        jar,
        sid: sessionIdOfCookie(cookie),
        idToken: String(body['id_token']),
      };
    }

    async function endSession(
      jar: CookieJar,
      params: Record<string, string>
    ): Promise<LightMyRequestResponse> {
      const response = await app().inject({
        method: 'GET',
        url: `/oauth/end-session?${new URLSearchParams(params).toString()}`,
        headers: { cookie: jar.header() ?? '' },
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    }

    async function revokedReason(sid: string): Promise<string | null> {
      const { rows } = await app().dbPool.query<{
        revoked_reason: string | null;
      }>('SELECT revoked_reason FROM sessions WHERE id = $1', [sid]);
      return rows[0]?.revoked_reason ?? null;
    }

    /**
     * A hint that does not verify in full: the confirm step, the session
     * still live; an unregistered return URI still refused; and once the
     * person answers, the session ends and the browser goes back with state.
     */
    async function expectClientOnly(
      jar: CookieJar,
      sid: string,
      hint: string
    ): Promise<void> {
      const unregistered = await endSession(jar, {
        id_token_hint: hint,
        post_logout_redirect_uri: 'https://rp.example.com/elsewhere',
      });
      expect(unregistered.statusCode).toBe(400);
      expect(unregistered.headers['location']).toBeUndefined();

      const response = await endSession(jar, {
        id_token_hint: hint,
        post_logout_redirect_uri: RETURN_URI,
        state: 'hint-state',
      });
      const interactionId = interactionIdOf(response, 'the logout');
      expect((await readInteractionStep(app(), interactionId)).step).toBe(
        LOGOUT_CONFIRM
      );
      expect(await revokedReason(sid)).toBeNull();

      const answered = await answerInteractionStep(
        app(),
        { jar, interactionId },
        { type: LOGOUT_CONFIRM, decision: 'logout' }
      );
      expect(answered.statusCode, answered.body).toBe(200);
      expect(answered.json<InteractionAnswerResult>()).toEqual({
        result: 'redirect',
        location: `${RETURN_URI}?state=hint-state`,
      });
      expect(await revokedReason(sid)).toBe('sign_out');
    }

    it('ends the session at once for a hint whose post-quantum half verifies, RS256 included', async () => {
      const { jar, sid, idToken } = await signedIn();
      expect(decodeProtectedHeader(idToken)).toMatchObject({
        alg: 'RS256',
        pqc_alg: 'ML-DSA-87',
      });

      const response = await endSession(jar, {
        id_token_hint: idToken,
        post_logout_redirect_uri: RETURN_URI,
        state: 'hint-state',
      });

      expect(response.statusCode, response.body).toBe(303);
      expect(response.headers['location']).toBe(
        `${RETURN_URI}?state=hint-state`
      );
      expect(await revokedReason(sid)).toBe('sign_out');
    }, 60_000);

    /**
     * The hint's lifetime. Its signatures are stored only while it lives, and
     * a post-quantum signature can take more than a second on a busy CI
     * runner: a one-second token could expire before it was stored.
     */
    const TOKEN_LIFETIME_SECONDS = 3;

    /** A hybrid ID token of {@link RP} for `sid`, once it has expired: its signatures are no longer kept. */
    async function expiredHint(sid: string): Promise<string> {
      // After the boot: the app's own instance of the module.
      const { issueIdTokenWithSignature } =
        await import('./helpers/hybrid-token');
      const { token: expired } = await issueIdTokenWithSignature(
        app(),
        { id: await realmId() },
        {
          sub: userId,
          audience: RP.id,
          sid,
          expiresInOverride: TOKEN_LIFETIME_SECONDS,
        }
      );
      expect(decodeProtectedHeader(expired)['pqc_alg']).toBe('ML-DSA-87');
      const exp = Number(decodeJwtClaims(expired)['exp']);
      await new Promise((resolve) =>
        setTimeout(resolve, Math.max(0, exp * 1000 - Date.now()) + 1_100)
      );
      return expired;
    }

    // OpenID Connect RP-Initiated Logout 1.0 §2: the OP SHOULD accept an ID
    // token whose exp has passed (ADR-022 §5, amended 2026-12-11).
    it('ends the session at once for an expired hint whose sid is the browser’s session', async () => {
      const { jar, sid } = await signedIn();
      const expired = await expiredHint(sid);

      const response = await endSession(jar, {
        id_token_hint: expired,
        post_logout_redirect_uri: RETURN_URI,
        state: 'hint-state',
      });

      expect(response.statusCode, response.body).toBe(303);
      expect(response.headers['location']).toBe(
        `${RETURN_URI}?state=hint-state`
      );
      expect(await revokedReason(sid)).toBe('sign_out');
    }, 60_000);

    it('asks the person to confirm for an expired hint whose sid is another browser’s session', async () => {
      const { sid: elsewhere } = await signedIn();
      const expired = await expiredHint(elsewhere);
      const { jar, sid } = await signedIn();

      await expectClientOnly(jar, sid, expired);
      expect(await revokedReason(elsewhere)).toBeNull();
    }, 60_000);

    it('asks the person to confirm for a hint whose post-quantum signature the realm does not keep, as for a forged one', async () => {
      const { jar, sid, idToken } = await signedIn();
      // The classical signature still verifies; the post-quantum half has
      // nothing to verify against, as for a token forged on the classical key.
      expect(
        await app().redis.del(
          REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(idToken))
        )
      ).toBe(1);

      await expectClientOnly(jar, sid, idToken);
    }, 60_000);

    it('ends the session at once for a hint signed before hybrid signing was on, by a key outside any set', async () => {
      await bootFresh(false);
      const userIdBefore = await registerPasswordAccount(
        app(),
        'pre-hybrid@example.test'
      );
      await seedClients(userIdBefore);
      const jar = await signInWithPassword(app(), 'pre-hybrid@example.test');
      const cookie = jar.get(SESSION_COOKIE);
      if (cookie === undefined)
        throw new Error('the browser holds no session cookie');
      const sid = sessionIdOfCookie(cookie);
      const idToken = String((await codeFlow(RP, jar))['id_token']);
      expect(decodeProtectedHeader(idToken)).not.toHaveProperty('pqc_alg');

      // The upgrade: hybrid signing on. The realm's keys move to hybrid sets
      // through a published-ahead switch, so the key that signed the hint
      // still has no set: it makes no signature beside its own (`pqc_algs:
      // []`), and its hint needs none, as its access tokens do (#1195).
      await bootAgain(true);
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(true);

      const response = await endSession(jar, {
        id_token_hint: idToken,
        post_logout_redirect_uri: RETURN_URI,
        state: 'hint-state',
      });

      expect(response.statusCode, response.body).toBe(303);
      expect(response.headers['location']).toBe(
        `${RETURN_URI}?state=hint-state`
      );
      expect(await revokedReason(sid)).toBe('sign_out');
    }, 120_000);
  });

  describe('a consumed ID-JAG from an issuer whose JWKS publishes an ML-DSA key (ADR-011, ADR-022 §4)', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(true);
      await seedClients(
        await registerPasswordAccount(app(), 'id-jag-consumer@example.test')
      );
    }, 180_000);

    /** Present `assertion` at the token endpoint as {@link ID_JAG_CLIENT}. */
    function present(assertion: string): Promise<LightMyRequestResponse> {
      return tokenRequest({
        grant_type: JWT_BEARER,
        assertion,
        client_id: ID_JAG_CLIENT.id,
        client_secret: ID_JAG_CLIENT.secret,
      });
    }

    /** The reasons the realm recorded for its refused jwt-bearer requests, oldest first. */
    async function refusalReasons(): Promise<string[]> {
      const { rows } = await app().dbPool.query<{ reason: string }>(
        `SELECT data->>'reason' AS reason FROM events WHERE type = $1 ORDER BY seq`,
        [TOKEN_REQUEST_FAILED]
      );
      return rows.map((row) => row.reason);
    }

    it('refuses an assertion whose post-quantum signature the issuer does not serve, and does not spend it', async () => {
      const assertion = await issuer.assertion();

      const refused = await present(assertion);
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
      expect((await refusalReasons()).at(-1)).toBe('pqc_signature_missing');
      // The issuer's reference endpoint was asked, through the egress client.
      expect(
        issuer.server.requests.some(({ url }) =>
          url.startsWith('/pqc/signature?digest=')
        )
      ).toBe(true);

      // The refusal came before the jti was burned: once the signature is
      // served, the same assertion passes every check of its own, and is
      // refused only by the client's policy (no ID-JAG target is granted).
      issuer.keep(assertion);
      const passed = await present(assertion);
      expect(passed.statusCode, passed.body).toBe(400);
      expect(passed.json()).toMatchObject({ error: 'invalid_target' });
    }, 60_000);

    it('refuses an assertion whose post-quantum signature is over another token', async () => {
      const assertion = await issuer.assertion();
      issuer.keep(assertion, await issuer.assertion('someone-else'));

      const refused = await present(assertion);
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
      expect((await refusalReasons()).at(-1)).toBe('pqc_signature_invalid');
    }, 60_000);
  });
});

/**
 * A fake ID-JAG issuer on the fixture network: discovery naming its JWKS and
 * reference endpoint, an EdDSA key whose `pqc_algs` names ML-DSA-65, the
 * ML-DSA-65 key, and the signatures it keeps by digest.
 */
async function fakeIssuer(net: FixtureNetwork): Promise<FakeIssuer> {
  const classical = await generateKeyPair('EdDSA', { extractable: true });
  const pqc = ML_DSA_65.generateKeyPair({ extractable: true });
  const keys = [
    {
      ...(await exportJWK(classical.publicKey)),
      kid: 'idp-ed-1',
      alg: 'EdDSA',
      use: 'sig',
      pqc_algs: [PQC_ALG_ML_DSA_65],
    },
    {
      kty: 'AKP',
      kid: 'idp-ml-1',
      alg: PQC_ALG_ML_DSA_65,
      use: 'sig',
      pub: ML_DSA_65.exportKey(pqc.publicKey),
    },
  ];
  const kept = new Map<string, Record<string, string>>();
  const json = (
    res: Parameters<Parameters<FixtureNetwork['serve']>[1]>[2],
    status: number,
    value: unknown
  ) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(value));
  };
  const server = await net.serve(IDP_ADDRESS, (req, _body, res) => {
    const url = new URL(req.url ?? '/', IDP);
    if (url.pathname === '/.well-known/openid-configuration') {
      json(res, 200, {
        issuer: IDP,
        jwks_uri: `${IDP}/jwks.json`,
        pqc_signature_endpoint: `${IDP}/pqc/signature`,
      });
    } else if (url.pathname === '/jwks.json') {
      json(res, 200, { keys });
    } else if (url.pathname === '/pqc/signature') {
      const found = kept.get(url.searchParams.get('digest') ?? '');
      if (found === undefined) json(res, 404, { title: 'Not Found' });
      else json(res, 200, found);
    } else {
      json(res, 404, { title: 'Not Found' });
    }
  });
  let counter = 0;
  return {
    server,
    keep(token, signed = token) {
      kept.set(jwsSigningInputDigest(token), {
        pqc_signature: Buffer.from(
          ML_DSA_65.sign(pqc.privateKey, extractJwsSigningInput(signed))
        ).toString('base64url'),
        pqc_alg: PQC_ALG_ML_DSA_65,
      });
    },
    async assertion(subject = 'idp-user-1') {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        jti: `hybrid-kinds-${++counter}-${randomUUID()}`,
        iss: IDP,
        sub: subject,
        aud: ISSUER,
        client_id: ID_JAG_CLIENT.id,
        resource: MCP_RESOURCE,
        scope: 'notes:read',
        iat: now,
        exp: now + 120,
      })
        .setProtectedHeader({
          alg: 'EdDSA',
          typ: ID_JAG_TYP,
          kid: 'idp-ed-1',
          // A pair's version, as QAuth's own pairs sign.
          pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
          pqc_alg: PQC_ALG_ML_DSA_65,
          pqc_kid: 'idp-ml-1',
        })
        .sign(classical.privateKey);
    },
  };
}
