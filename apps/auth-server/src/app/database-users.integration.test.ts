import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  startPostgresContainer,
  startRedisContainer,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  fixturePluginMethod,
  fixturePluginPackages,
} from '../testing/auth-method-plugins';
import {
  createDatabaseUsers,
  databaseUrlAs,
  grantDatabaseUsers,
  PERMISSION_ERROR,
} from '../testing/database-users';
import {
  allowConsentStep,
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootAuthServerOptions,
  type BootedAuthServer,
  CookieJar,
  developerPortalToken,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  leadsToCeremonyPage,
  type PemKeyPair,
  pkcePair,
  probeBrowserSession,
  registerPasswordAccount,
  signedInSession,
  signInWithPassword,
} from '../testing/e2e-harness';
import { SIGNER_LISTENER, SIGNER_SERVICE } from '../testing/service-role-env';
import {
  API_FAMILY_AUDIENCES,
  API_FAMILY_SCOPES,
} from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';
import { serverJobs } from './jobs';
import { SERVICE_ROLE_NAMES, type ServiceRole } from './service-roles';

/**
 * EACH SERVICE ROLE ON A DATABASE USER OF ITS OWN (ADR-019 Decisions 8 and 9,
 * issue #498).
 *
 * The operator's `db:grants` command, run as an operator runs it, gives each
 * role's database user exactly the grants of the map
 * (`libs/infra/db/src/lib/database-users/grants-map.ts`). Then each role
 * boots on its own user, its boot steps included, answers `/ready`, runs
 * each of its jobs once and serves its routes: `web` the sign-in, the
 * authorization and the consents; `api` the token, introspection, userinfo,
 * revocation and registration endpoints, the discovery documents and the
 * developer and account APIs; `admin` its admin API on the admin listener.
 * A permission error anywhere fails the suite, which is how the map was
 * filled. An account that an AuthMethod plugin created may own an agent on
 * `api`, which loads no plugin, exactly when it may on a process with every
 * role (#1656). The SSF transmitter's streams on `api` and its deliveries on
 * `delivery` run under their own users in `ssf-security-events.integration.test.ts`.
 *
 * A process without the signer cannot sign or set a signed cookie until the
 * signer service is reachable (#497), so the routes that need one run on a
 * process holding the role and the signer, on a user `db:grants` gives both
 * roles' grants and nothing else: the signer adds only the realm tables, so
 * those runs still fail on any other table the role lacks. The same role
 * alone, on its own user, serves what needs no signature.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** Each role's own user. */
const USERS: Readonly<Record<ServiceRole, string>> = {
  web: 'qauth_web',
  api: 'qauth_api',
  admin: 'qauth_admin',
  signer: 'qauth_signer',
  delivery: 'qauth_delivery',
};

/** A user `db:grants` gives the grants of web and signer. */
const WEB_SIGNER = 'qauth_web_signer';
/** A user `db:grants` gives the grants of api and signer. */
const API_SIGNER = 'qauth_api_signer';

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const EMAIL = 'roles@example.test';
const CLIENT_ID = 'roles-app';
const CLIENT_SECRET = 'roles-app-secret-of-sufficient-length-42';
const REDIRECT_URI = 'https://app.example.com/callback';
const SCOPES = ['openid', 'email'];
const MACHINE_CLIENT_ID = 'roles-machine';
/** A generic upstream provider of the realm, for the account API's linked accounts. */
const UPSTREAM_TYPE = 'oidc_work';
const DEVELOPER = '/developer/v1-rc.1';
const ACCOUNT = '/account/v1-rc.1';

/** The one AuthMethod plugin of `web` and `admin`, for the plugin operations (#600) and the owner check (#1656). */
const PLUGIN_PACKAGE = '@example/qauth-plugin-corp-sso';
const PLUGIN_ID = 'corp';
const PLUGIN_TYPE = 'corp_sso';

/**
 * The deployment's own settings, on every process: the admin API on (#511)
 * with one plugin to administer (#600). Every process runs beside the
 * others, and a node whose deployment-wide settings differ from a running
 * node's refuses to boot (the configuration digest, #499): DPoP on where the
 * token endpoint runs, and the plugins wherever they load.
 */
const DEPLOYMENT_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  ...ADMIN_LISTENER_ENVIRONMENT,
  AUTH_METHOD_PLUGINS: PLUGIN_PACKAGE,
  PLUGIN_API_ENABLED: 'true',
  // The account API's agents (#1664).
  AUTHORITY_TREE_ENABLED: 'true',
});

/** The plugin package's stand-in, for every process that loads plugins. */
function authMethodPlugins(): NonNullable<
  BootAuthServerOptions['authMethodPlugins']
> {
  return {
    ...fixturePluginPackages({
      [PLUGIN_PACKAGE]: {
        authMethod: fixturePluginMethod({ type: PLUGIN_TYPE, id: PLUGIN_ID }),
      },
    }),
  };
}

interface RoleProcess {
  readonly server: BootedAuthServer;
  readonly roles: readonly ServiceRole[];
  /** The lines it logged, `warn` and up. */
  readonly log: string[];
}

describe('each service role on a database user of its own (#498)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  let fixture: BootedAuthServer | undefined;
  const processes = new Map<string, RoleProcess>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    // A Postgres server of the suite's own: the users are cluster-wide.
    const [postgres, redis] = await Promise.all([
      startPostgresContainer({ schema: 'migrated', privateContainer: true }),
      startRedisContainer(),
    ]);
    infra = {
      postgres,
      redis,
      async teardown() {
        await redis.stop();
        await postgres.stop();
      },
    };
    jwt = await generateJwtPem();

    // The owner's deployment: it creates the default realm and its keys, and
    // the fixtures below. Its pool connects as the owner of the tables.
    fixture = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...DEPLOYMENT_SETTINGS },
      { authMethodPlugins: authMethodPlugins() }
    );
    await createDatabaseUsers(fixture.app.dbPool, [
      ...Object.values(USERS),
      WEB_SIGNER,
      API_SIGNER,
    ]);
    // Each run names the five roles; a user it does not name keeps its
    // grants. The last two give a role's user and the signer's one user.
    const owner = infra.postgres.connectionString;
    await grantDatabaseUsers(owner, USERS);
    await grantDatabaseUsers(owner, {
      ...USERS,
      web: WEB_SIGNER,
      signer: WEB_SIGNER,
    });
    await grantDatabaseUsers(owner, {
      ...USERS,
      api: API_SIGNER,
      signer: API_SIGNER,
    });

    // The signer first, as a deployment starts it. One at a time: each boot
    // sets the process environment its app reads.
    await boot('signer', ['signer'], USERS.signer);
    await boot('web', ['web'], USERS.web);
    await boot('api', ['api'], USERS.api);
    // With its admin API's listener (#511).
    await boot(
      'admin',
      ['admin'],
      USERS.admin,
      {},
      { adminListener: async () => ({}) }
    );
    await boot('delivery', ['delivery'], USERS.delivery);
    await boot('web+signer', ['web', 'signer'], WEB_SIGNER);
    await boot('api+signer', ['api', 'signer'], API_SIGNER);
  }, 300_000);

  afterAll(async () => {
    await Promise.all(
      [...processes.values()].map(async ({ server }) => server.close())
    );
    await fixture?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  /**
   * Boot `roles` on `user`, with `extra` in its environment: a process with
   * the signer keeps the key variables and serves the signer; one without it
   * gets the signer service's settings instead, as a split deployment has
   * them.
   */
  async function boot(
    name: string,
    roles: readonly ServiceRole[],
    user: string,
    extra: Record<string, string> = {},
    options: Omit<BootAuthServerOptions, 'logStream'> = {}
  ): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const base: Record<string, string> = {
      ...baseEnvironment(infra, jwt),
      ...DEPLOYMENT_SETTINGS,
      ...extra,
      DATABASE_URL: databaseUrlAs(infra.postgres.connectionString, user),
      SERVICE_ROLES: roles.join(','),
    };
    const withoutKeys = Object.fromEntries(
      Object.entries(base).filter(
        ([key]) => key !== 'KEK' && key !== 'JWT_PRIVATE_KEY'
      )
    );
    const environment = roles.includes('signer')
      ? { ...base, ...SIGNER_LISTENER }
      : { ...withoutKeys, ...SIGNER_SERVICE };
    const log: string[] = [];
    const server = await bootAuthServer(environment, {
      authMethodPlugins: authMethodPlugins(),
      ...options,
      logStream: { write: (line) => void log.push(line) },
    });
    processes.set(name, { server, roles, log });
  }

  function role(name: string): FastifyInstance {
    const found = processes.get(name);
    if (found === undefined) throw new Error(`no process ${name}`);
    return found.server.app;
  }

  /** The default realm, as the owner's fixture process reads it. */
  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    if (!fixture) throw new Error('no fixture');
    const realm =
      await fixture.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('the default realm was not booted');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** The suite's acceptance criterion: no process logged a permission error. */
  function expectNoPermissionError(): void {
    for (const [name, { log }] of processes) {
      expect(
        log.filter((line) => PERMISSION_ERROR.test(line)),
        name
      ).toEqual([]);
    }
  }

  function form(values: Record<string, string>): string {
    return new URLSearchParams(values).toString();
  }

  function json<T>(response: LightMyRequestResponse): T {
    return response.json<T>();
  }

  it('boots each role on its own user, its boot steps included, and answers /ready', async () => {
    for (const [name, { server, roles }] of processes) {
      const ready = await server.app.inject({ method: 'GET', url: '/ready' });
      expect(ready.statusCode, `${name}: ${ready.body}`).toBe(200);
      expect(ready.json(), name).toMatchObject({ status: 'ok', roles });
    }
    expectNoPermissionError();
  });

  it.each(SERVICE_ROLE_NAMES)(
    'runs each job of %s once on its own user',
    async (name) => {
      const app = role(name);
      const jobs = serverJobs(app, {}, [name]);
      for (const job of jobs) {
        await expect(
          job.run({
            signal: new AbortController().signal,
            now: () => Date.now(),
            log: app.log.child({ job: job.name }),
          }),
          job.name
        ).resolves.toBeUndefined();
      }
      expectNoPermissionError();
    }
  );

  it('signs a person in, runs the code flow and uses its tokens, each step on the users of its roles', async () => {
    if (!fixture) throw new Error('no fixture');
    const realm =
      await fixture.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('the default realm was not booted');
    await fixture.app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash:
        await fixture.app.passwordHasher.hashPassword(CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Roles app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    const clientCredentials = {
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
    };

    // web writes the account, with the rows a hosted registration writes.
    const web = role('web+signer');
    await registerPasswordAccount(web, EMAIL);

    // web signs the person in, asks for consent and issues the code.
    const jar = await signInWithPassword(web, EMAIL, E2E_PASSWORD);
    const pkce = pkcePair();
    const authorize = await web.inject({
      method: 'GET',
      url: `/oauth/authorize?${form({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'roles-state',
      })}`,
      headers: { cookie: jar.header() as string },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    let location = authorize.headers['location'];
    if (typeof location !== 'string')
      throw new Error('authorize did not redirect');
    if (leadsToCeremonyPage(authorize)) {
      location = await allowConsentStep(web, jar.header() as string, authorize);
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null)
      throw new Error(`authorize returned no code: ${location}`);

    // api redeems the code and refreshes the tokens.
    const api = role('api+signer');
    const redeemed = await api.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: form({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: pkce.verifier,
        ...clientCredentials,
      }),
    });
    expect(redeemed.statusCode, redeemed.body).toBe(200);
    const first = json<{ access_token: string; refresh_token: string }>(
      redeemed
    );
    const refreshed = await api.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: form({
        grant_type: 'refresh_token',
        refresh_token: first.refresh_token,
        ...clientCredentials,
      }),
    });
    expect(refreshed.statusCode, refreshed.body).toBe(200);
    const tokens = json<{ access_token: string; refresh_token: string }>(
      refreshed
    );

    // api alone, on its own user: introspection, userinfo and revocation.
    const apiAlone = role('api');
    const introspection = await apiAlone.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: form({ token: tokens.access_token, ...clientCredentials }),
    });
    expect(introspection.statusCode, introspection.body).toBe(200);
    expect(introspection.json()).toMatchObject({ active: true });
    const userinfo = await apiAlone.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.statusCode, userinfo.body).toBe(200);
    expect(userinfo.json()).toHaveProperty('sub');
    const revoked = await apiAlone.inject({
      method: 'POST',
      url: '/oauth/revoke',
      headers: FORM,
      payload: form({ token: tokens.refresh_token, ...clientCredentials }),
    });
    expect(revoked.statusCode, revoked.body).toBe(200);
    const afterRevocation = await apiAlone.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: form({ token: tokens.refresh_token, ...clientCredentials }),
    });
    expect(afterRevocation.json()).toMatchObject({ active: false });

    // web knows the browser again at a page of its own, from the session it
    // made. The person's consents are the account API's (#691), which api
    // serves alone below.
    expect((await probeBrowserSession(web, jar)).signedIn).toBe(true);

    expectNoPermissionError();
  });

  it("reads a realm's mail secret on web and on api, each on its own user (#711)", async () => {
    // Both send mail: web the codes of the hosted sign-up, sign-in and reset.
    const { id } = await defaultRealm();
    // A user without the grant refuses the query, which fails the test.
    for (const name of ['web', 'api']) {
      await role(name).repositories.realmSecrets.find(id, 'mail.smtp.password');
    }
    expectNoPermissionError();
  });

  it('refuses a wrong password, and registers a client on api alone, on its own user', async () => {
    // The failure ladder keys its counts with the realm's cookie key, which
    // a process without the signer cannot read yet (#497): web + signer.
    const web = role('web+signer');
    const jar = new CookieJar();
    const opened = await web.inject({ method: 'GET', url: '/device' });
    jar.absorb(opened.headers['set-cookie']);
    const refused = await answerPasswordSignIn(
      web,
      { jar, interactionId: interactionIdOf(opened, 'the device page') },
      EMAIL,
      'not-the-password-of-this-account'
    );
    expect(refused.json()).toMatchObject({
      result: 'step',
      interaction: { error: 'invalid_credentials' },
    });

    const api = role('api');

    const registered = await api.inject({
      method: 'POST',
      url: '/oauth/register',
      payload: {
        client_name: 'Roles DCR',
        redirect_uris: ['https://dcr.example.com/callback'],
      },
    });
    expect(registered.statusCode, registered.body).toBe(201);

    for (const url of [
      '/.well-known/openid-configuration',
      '/.well-known/jwks.json',
    ]) {
      const response = await api.inject({ method: 'GET', url });
      expect(response.statusCode, `${url}: ${response.body}`).toBe(200);
    }
    expectNoPermissionError();
  });

  describe('the owner of an agent whose account a plugin created (#1656)', () => {
    let accounts = 0;

    afterEach(async () => {
      await fixture?.app.dbPool.query('DELETE FROM realm_auth_method_plugins');
    });

    /** An account that a sign-in through the AuthMethod plugin of `type` created. */
    async function pluginAccount(type: string): Promise<string> {
      if (!fixture) throw new Error('no fixture');
      const user = await fixture.app.repositories.users.create(
        { realmId: (await defaultRealm()).id },
        {
          providerType: type,
          externalSub: `roles-plugin-${++accounts}`,
          credentialData: {
            kind: 'upstream',
            iss: 'https://idp.example.com',
            verified: true,
          },
        }
      );
      return user.id;
    }

    /** The realm's state of the plugin, as the admin API writes it. */
    async function savePluginState(switches: {
      readonly enabled: boolean;
      readonly marksVerified: boolean;
    }): Promise<void> {
      if (!fixture) throw new Error('no fixture');
      const { id } = await defaultRealm();
      const plugins = fixture.app.repositories.realmAuthMethodPlugins;
      const saved = await plugins.save(
        id,
        PLUGIN_ID,
        {
          enabled: switches.enabled,
          config: {},
          secrets: {},
          binding: { package: PLUGIN_PACKAGE, type: PLUGIN_TYPE },
        },
        null
      );
      await plugins.updateDisplay(
        id,
        PLUGIN_ID,
        { marksVerified: switches.marksVerified },
        defined(saved).version
      );
    }

    /**
     * What the registration of an agent client owned by `userId` answers on
     * the process with every role, which loaded the plugin, and on api alone,
     * which loaded none.
     */
    async function registerAgentOnBoth(userId: string) {
      if (!fixture) throw new Error('no fixture');
      const token = await developerPortalToken(fixture.app, userId);
      const answers: { status: number; error?: string }[] = [];
      for (const app of [fixture.app, role('api')]) {
        const response = await app.inject({
          method: 'POST',
          url: '/oauth/register',
          headers: { authorization: `Bearer ${token}` },
          payload: {
            client_name: 'Roles agent',
            redirect_uris: ['https://agent.example.com/callback'],
            is_agent: true,
          },
        });
        const { error } = json<{ error?: string }>(response);
        answers.push({
          status: response.statusCode,
          ...(error === undefined ? {} : { error }),
        });
      }
      return answers;
    }

    /** Expect both processes to refuse `userId` an agent, for the same recorded reason. */
    async function expectRefusedOnBoth(userId: string): Promise<void> {
      const refused = { status: 403, error: 'access_denied' };
      expect(await registerAgentOnBoth(userId)).toEqual([refused, refused]);
      const { rows } = await defined(fixture).app.dbPool.query<{
        data: unknown;
      }>(
        `SELECT data FROM events
          WHERE type = 'urn:qauth:event:user.agent_ownership_refused:v1-rc.0' AND subject_id = $1`,
        [userId]
      );
      const recorded = {
        action: 'client_registration',
        reason: 'account_not_verified',
        primaryIdentity: 'upstream',
      };
      expect(rows.map(({ data }) => data)).toEqual([recorded, recorded]);
      expectNoPermissionError();
    }

    /**
     * What the creation of an agent through the account API (#1664) answers
     * `userId` on the two processes. The account holds a passkey beside its
     * upstream identity: the creation asks for a fresh sign-in with a factor.
     */
    async function createAgentOnBoth(userId: string) {
      const { app } = defined(fixture);
      const { id: realmId } = await defaultRealm();
      await app.repositories.userCredentials.create({
        userId,
        realmId,
        providerType: 'webauthn',
        externalSub: `cm9sZXMtcGFzc2tleS0${accounts}`,
        credentialData: {
          public_key: 'pQECAyYgASFYIK_voW-Xypst',
          algorithm: -7,
          sign_count: 0,
          transports: ['internal'],
          backup_eligible: true,
          backed_up: true,
          aaguid: '00000000-0000-0000-0000-000000000000',
          rp_id: 'auth.example.com',
          user_handle: 'dXNlci1oYW5kbGU',
          nickname: null,
          created_at: Date.now(),
          last_used_at: null,
          sign_counter_regressed_at: null,
        },
      });
      const signIn = {
        authTime: (Math.floor(Date.now() / 1000) - 5) * 1000,
        amr: ['pop'],
      };
      const session = {
        sid: await signedInSession(app, realmId, userId, signIn),
      };
      const token = await signTestAccessToken(
        app,
        { id: realmId },
        {
          sub: userId,
          clientId: 'account-console',
          aud: API_FAMILY_AUDIENCES.account,
          scope: `${API_FAMILY_SCOPES.account.read} ${API_FAMILY_SCOPES.account.write}`,
          ...signIn,
          ...session,
        }
      );
      const statuses: number[] = [];
      for (const [index, server] of [app, role('api')].entries()) {
        const response = await server.inject({
          method: 'POST',
          url: `${ACCOUNT}/agents`,
          headers: { authorization: `Bearer ${token}` },
          payload: {
            handle: `roles-agent-${accounts}-${index}`,
            displayName: 'Roles agent',
          },
        });
        statuses.push(response.statusCode);
        if (response.statusCode !== 201) continue;
        // Each statement of the other routes, on the same process.
        const path = `${ACCOUNT}/agents/${json<{ id: string }>(response).id}`;
        for (const [method, url, extra] of [
          ['GET', `${ACCOUNT}/agents`, {}],
          ['GET', path, {}],
          [
            'PATCH',
            path,
            {
              payload: '{"displayName":"Renamed"}',
              headers: {
                'content-type': 'application/merge-patch+json',
                'if-match': '*',
              },
            },
          ],
          ['POST', `${path}/deactivate`, {}],
          // And the end of every session of it (#1704).
          ['POST', `${path}/revoke`, {}],
          // The person's agent sessions (#1713), of which there is none.
          ['GET', `${ACCOUNT}/agent-sessions`, {}],
          ['POST', `${ACCOUNT}/agent-sessions/${realmId}/revoke`, {}],
          ['POST', `${ACCOUNT}/agent-tokens/${realmId}/revoke`, {}],
          ['POST', `${ACCOUNT}/agent-sessions/revoke-all`, {}],
        ] as const) {
          const answer = await server.inject({
            method,
            url,
            ...extra,
            headers: {
              ...('headers' in extra ? extra.headers : {}),
              authorization: `Bearer ${token}`,
            },
          });
          expect(answer.statusCode, `${method} ${url}: ${answer.body}`).toBe(
            200
          );
        }
      }
      return statuses;
    }

    it('creates one through the account API on both processes, or on neither (#1664)', async () => {
      await savePluginState({ enabled: true, marksVerified: true });
      expect(await createAgentOnBoth(await pluginAccount(PLUGIN_TYPE))).toEqual(
        [201, 201]
      );

      const unvouched = await pluginAccount('other_sso');
      expect(await createAgentOnBoth(unvouched)).toEqual([403, 403]);
      const { rows } = await defined(fixture).app.dbPool.query<{
        data: unknown;
      }>(
        `SELECT data FROM events
          WHERE type = 'urn:qauth:event:user.agent_ownership_refused:v1-rc.0' AND subject_id = $1`,
        [unvouched]
      );
      const recorded = {
        action: 'agent_creation',
        reason: 'account_not_verified',
        primaryIdentity: 'upstream',
      };
      expect(rows.map(({ data }) => data)).toEqual([recorded, recorded]);
      expectNoPermissionError();
    });

    it('may own one on both processes while the realm has the plugin on with its verified switch on', async () => {
      await savePluginState({ enabled: true, marksVerified: true });
      expect(
        await registerAgentOnBoth(await pluginAccount(PLUGIN_TYPE))
      ).toEqual([{ status: 201 }, { status: 201 }]);
      expectNoPermissionError();
    });

    it.each([
      ['is off in the realm', { enabled: false, marksVerified: true }],
      ['has its verified switch off', { enabled: true, marksVerified: false }],
    ])(
      'may own none on either while the plugin %s',
      async (_case, switches) => {
        await savePluginState(switches);
        await expectRefusedOnBoth(await pluginAccount(PLUGIN_TYPE));
      }
    );

    it('may own none on either when the realm has no row for its type', async () => {
      // Another plugin of the realm vouches for its own accounts alone.
      await savePluginState({ enabled: true, marksVerified: true });
      await expectRefusedOnBoth(await pluginAccount('other_sso'));
    });
  });

  it('serves the developer and account APIs on api alone, on its own user', async () => {
    if (!fixture) throw new Error('no fixture');
    const realm = await defaultRealm();
    const email = 'developer@example.test';
    const userId = await registerPasswordAccount(role('web+signer'), email);
    // The developer portal's token, signed on api + signer.
    const portal = await developerPortalToken(role('api+signer'), userId);

    const api = role('api');
    const call = (
      method: 'GET' | 'POST' | 'DELETE',
      url: string,
      token: string,
      payload?: object
    ) =>
      api.inject({
        method,
        url,
        headers: { authorization: `Bearer ${token}` },
        ...(payload === undefined ? {} : { payload }),
      });

    const created = await call('POST', '/api/clients', portal, {
      name: 'Roles developer app',
      redirectUris: ['https://developer.example.com/callback'],
      scopes: ['openid'],
      tokenEndpointAuthMethod: 'client_secret_post',
    });
    expect(created.statusCode, created.body).toBe(201);
    const clientRowId = json<{ id: string }>(created).id;
    expect((await call('GET', `${DEVELOPER}/clients`, portal)).statusCode).toBe(
      200
    );

    // Static API keys are for a development client in a development realm.
    await fixture.app.dbPool.query(
      `UPDATE oauth_clients SET environment = 'development' WHERE id = $1`,
      [clientRowId]
    );
    await fixture.app.dbPool.query(
      `UPDATE realms SET max_environment_laxity = 'development' WHERE id = $1`,
      [realm.id]
    );
    api.realmHostCache.clear();
    const keys = `${DEVELOPER}/clients/${clientRowId}/api-keys`;
    const minted = await call('POST', keys, portal, { name: 'roles key' });
    expect(minted.statusCode, minted.body).toBe(201);
    expect((await call('GET', keys, portal)).statusCode).toBe(200);
    const revoked = await call(
      'DELETE',
      `${keys}/${json<{ id: string }>(minted).id}`,
      portal
    );
    expect(revoked.statusCode, revoked.body).toBe(200);

    // The account API, with a token the account console's backend holds.
    await fixture.app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      clientRowId,
      ['openid']
    );
    const account = await signTestAccessToken(
      fixture.app,
      { id: realm.id },
      {
        sub: userId,
        clientId: 'account-console',
        aud: API_FAMILY_AUDIENCES.account,
        // Both account scopes (#933): the list reads, the withdrawal writes.
        scope: `${API_FAMILY_SCOPES.account.read} ${API_FAMILY_SCOPES.account.write}`,
      }
    );
    const consents = await call('GET', `${ACCOUNT}/consents`, account);
    expect(consents.statusCode, consents.body).toBe(200);
    const [consent] = json<{ items: { id: string }[] }>(consents).items;
    if (consent === undefined)
      throw new Error('the account API listed no consent');
    const withdrawn = await call(
      'DELETE',
      `${ACCOUNT}/consents/${consent.id}`,
      account
    );
    expect(withdrawn.statusCode, withdrawn.body).toBe(204);

    // The sign-in methods, and the password change (#1107): its current
    // password counts on the failure ladder, whose keys need the signer
    // (#497), so the change runs on api + signer.
    // The providers a person can link (#1507) are read without their configs,
    // which the api role's user may not read.
    await fixture.app.repositories.realmUpstreamProviders.create({
      realmId: realm.id,
      type: UPSTREAM_TYPE,
      displayName: 'Example Work',
      config: {},
    });
    const methods = await call('GET', `${ACCOUNT}/sign-in-methods`, account);
    expect(methods.statusCode, methods.body).toBe(200);
    expect(json(methods)).toMatchObject({
      password: { set: true },
      linkedAccounts: {
        count: 0,
        providers: [{ provider: UPSTREAM_TYPE, providerName: 'Example Work' }],
      },
    });
    const signedInAt = (Math.floor(Date.now() / 1000) - 5) * 1000;
    const session = {
      sid: await signedInSession(fixture.app, realm.id, userId, {
        authTime: signedInAt,
      }),
    };
    const freshlySignedIn = await signTestAccessToken(
      fixture.app,
      { id: realm.id },
      {
        sub: userId,
        clientId: 'account-console',
        aud: API_FAMILY_AUDIENCES.account,
        scope: `${API_FAMILY_SCOPES.account.read} ${API_FAMILY_SCOPES.account.write}`,
        authTime: signedInAt,
        amr: ['pwd'],
        ...session,
      }
    );
    const changed = await role('api+signer').inject({
      method: 'POST',
      url: `${ACCOUNT}/password/change`,
      headers: { authorization: `Bearer ${freshlySignedIn}` },
      payload: {
        currentPassword: E2E_PASSWORD,
        newPassword: 'Copper-Heron-Lattice-Orchard-81',
      },
    });
    expect(changed.statusCode, changed.body).toBe(204);

    // The passkeys (#1108): the list, the rename under If-Match, and the
    // removal of one still new (#1064), which the password alone allows and
    // which deletes the account's recovery codes. None needs a signature, so
    // all run on api alone.
    const passkey = await fixture.app.repositories.userCredentials.create({
      userId,
      realmId: realm.id,
      providerType: 'webauthn',
      externalSub: 'cm9sZXMtcGFzc2tleQ',
      credentialData: {
        public_key: 'pQECAyYgASFYIK_voW-Xypst',
        algorithm: -7,
        sign_count: 0,
        transports: ['internal'],
        backup_eligible: true,
        backed_up: true,
        aaguid: '00000000-0000-0000-0000-000000000000',
        rp_id: 'auth.example.com',
        user_handle: 'cm9sZXMtdXNlcg',
        nickname: 'Phone',
        created_at: Date.now(),
        last_used_at: null,
        sign_counter_regressed_at: null,
      },
    });
    await fixture.app.dbPool.query(
      'UPDATE user_credentials SET new_until = $2 WHERE id = $1',
      [passkey.id, Date.now() + 86_400_000]
    );
    const passkeys = await call('GET', `${ACCOUNT}/passkeys`, account);
    expect(passkeys.statusCode, passkeys.body).toBe(200);
    expect(
      json<{ items: { id: string }[] }>(passkeys).items.map((item) => item.id)
    ).toEqual([passkey.id]);
    const one = await call('GET', `${ACCOUNT}/passkeys/${passkey.id}`, account);
    expect(one.statusCode, one.body).toBe(200);
    const renamed = await api.inject({
      method: 'PATCH',
      url: `${ACCOUNT}/passkeys/${passkey.id}`,
      headers: {
        authorization: `Bearer ${account}`,
        'content-type': 'application/merge-patch+json',
        'if-match': String(one.headers['etag']),
      },
      payload: JSON.stringify({ nickname: 'Pixel' }),
    });
    expect(renamed.statusCode, renamed.body).toBe(200);
    const removed = await call(
      'DELETE',
      `${ACCOUNT}/passkeys/${passkey.id}`,
      freshlySignedIn
    );
    expect(removed.statusCode, removed.body).toBe(204);

    // The linked accounts (#670): the list, which names the provider, and the
    // removal of one, on api alone.
    const upstream = await fixture.app.repositories.userCredentials.create({
      userId,
      realmId: realm.id,
      providerType: UPSTREAM_TYPE,
      externalSub: 'roles-upstream-subject',
      credentialData: {
        kind: 'upstream',
        iss: 'https://work.example',
        verified: true,
      },
    });
    const accounts = await call('GET', `${ACCOUNT}/linked-accounts`, account);
    expect(accounts.statusCode, accounts.body).toBe(200);
    expect(json(accounts)).toMatchObject({
      items: [
        {
          id: upstream.id,
          provider: UPSTREAM_TYPE,
          providerName: 'Example Work',
        },
      ],
    });
    const removedAccount = await call(
      'DELETE',
      `${ACCOUNT}/linked-accounts/${upstream.id}`,
      freshlySignedIn
    );
    expect(removedAccount.statusCode, removedAccount.body).toBe(204);
    await fixture.app.repositories.realmUpstreamProviders.delete(
      realm.id,
      UPSTREAM_TYPE
    );

    // The wallets (#1507): the list, and the removal of one, on api alone.
    const wallet = await fixture.app.repositories.userCredentials.create({
      userId,
      realmId: realm.id,
      providerType: 'wallet',
      externalSub: 'roles-wallet@example.com',
      credentialData: {
        credential_format: 'dc+sd-jwt',
        credential_type: 'urn:eudi:pid:1',
        issuer: 'https://issuer.example.com',
        wallet_binding: null,
        subject_resolution: 'asserted-lookup',
        enrolled_at: Date.now(),
        credential_expires_at: null,
      },
    });
    const wallets = await call('GET', `${ACCOUNT}/wallets`, account);
    expect(wallets.statusCode, wallets.body).toBe(200);
    expect(
      json<{ items: { id: string }[] }>(wallets).items.map((item) => item.id)
    ).toEqual([wallet.id]);
    const unlinked = await call(
      'DELETE',
      `${ACCOUNT}/wallets/${wallet.id}`,
      freshlySignedIn
    );
    expect(unlinked.statusCode, unlinked.body).toBe(204);

    // The deletion and its preview (#692), last: the api role's user may
    // delete an account only through the functions of migration 0120, which
    // take the client it owns with it, and its inactive agent (#1715).
    const ownAgent = await fixture.app.repositories.agents.create(realm.id, {
      handle: 'own-retired-bot',
      displayName: 'Retired bot',
      ownerUserId: userId,
    });
    if (typeof ownAgent === 'string') throw new Error(ownAgent);
    await fixture.app.repositories.agents.update(
      realm.id,
      ownAgent.id,
      { active: false },
      ownAgent.version
    );
    const preview = await call('GET', `${ACCOUNT}/deletion`, account);
    expect(preview.statusCode, preview.body).toBe(200);
    expect(json<{ allowed: boolean; clients: number }>(preview)).toMatchObject({
      allowed: true,
      clients: 1,
      activeAgents: 0,
    });
    // The deletion reads the live session its token names.
    const authTime = (Math.floor(Date.now() / 1000) - 5) * 1000;
    const signedIn = await fixture.app.repositories.sessions.create({
      realmId: realm.id,
      userId,
      authTime,
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    const claims = {
      sub: userId,
      clientId: 'account-console',
      aud: API_FAMILY_AUDIENCES.account,
      scope: API_FAMILY_SCOPES.account.write,
      authTime,
      amr: ['pwd'],
      sid: signedIn.id,
    };
    const deleting = await signTestAccessToken(
      fixture.app,
      { id: realm.id },
      claims
    );
    const deleted = await call('POST', `${ACCOUNT}/deletion`, deleting, {
      confirmation: 'delete-account',
    });
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(
      await fixture.app.repositories.users.findById(realm.id, userId)
    ).toBeUndefined();
    expect(
      await fixture.app.repositories.agents.findById(realm.id, ownAgent.id)
    ).toBeUndefined();
    expectNoPermissionError();
  });

  it('serves the admin API on admin alone, on its own user, through the admin pipeline', async () => {
    if (!fixture) throw new Error('no fixture');
    const realm = await defaultRealm();
    const adminApi = processes.get('admin')?.server.admin;
    if (adminApi === undefined)
      throw new Error('the admin listener was not booted');
    // An administrator of the realm, and a DPoP-bound admin token the
    // signer minted for them (#520).
    const userId = (
      await fixture.app.repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await fixture.app.repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(fixture.app, realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
    });
    const send = async (
      method: 'GET' | 'POST',
      url: string,
      payload?: object,
      headers: Record<string, string> = {}
    ) =>
      adminApi.inject({
        method,
        url,
        headers: {
          ...(await adminCallHeaders(token, method, url)),
          ...headers,
        },
        ...(payload === undefined ? {} : { payload }),
      });

    const plugins = `/admin/v1-rc.0/realms/${realm.id}/plugins`;
    const listed = await send('GET', plugins);
    expect(listed.statusCode, listed.body).toBe(200);
    const one = await send('GET', `${plugins}/corp`);
    expect(one.statusCode, one.body).toBe(200);

    const approvals = `/admin/v1-rc.0/realms/${realm.id}/approvals`;
    const filed = await send('POST', approvals, {
      operation: 'plugins.enable',
      params: { plugin: 'corp' },
      body: { version: 0 },
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = json<{ id: string }>(filed).id;
    const read = await send('GET', `${approvals}/${approvalId}`);
    expect(read.statusCode, read.body).toBe(200);
    const cancelled = await send(
      'POST',
      `${approvals}/${approvalId}/cancel`,
      undefined,
      {
        'if-match': '"pending.0"',
      }
    );
    expect(cancelled.statusCode, cancelled.body).toBe(200);
    expect(cancelled.json()).toMatchObject({ status: 'cancelled' });

    // users.verify (#1052), approved and run as the admin user: it reads the
    // account, what its credentials prove through user_credential_proofs,
    // records the verification through users_record_operator_verification
    // (it holds no SELECT on user_credentials and no UPDATE on users), and
    // records user.verified in the event store. The call names the account's
    // ETag (#1835), so it also locks the account through
    // users_lock_for_change.
    const account = (
      await fixture.app.repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    const verifyFiled = await send('POST', approvals, {
      operation: 'users.verify',
      params: { userId: account },
      body: {},
    });
    expect(verifyFiled.statusCode, verifyFiled.body).toBe(201);
    const verifyApproval = json<{ id: string }>(verifyFiled).id;
    // Imported once the boots reset the modules.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    const engine = await import('./admin/approvals/engine');
    const test = createTestApprovalFactor();
    const approver = { realmId: realm.id, accountId: userId };
    const decision = {
      realmId: realm.id,
      approvalId: verifyApproval,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    // Approved as the approval page approves (#617): on the web process, on
    // its own user, which reads and decides the approval and appends its
    // audit row through the functions of migration 0093 alone.
    const { challenge } = await engine.startApproval(
      role('web'),
      test.factor,
      decision
    );
    await engine.completeApproval(role('web'), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
    const accountUrl = `/admin/v1-rc.0/realms/${realm.id}/users/${account}`;
    const whole = await send('GET', accountUrl);
    expect(whole.statusCode, whole.body).toBe(200);
    const verified = await send(
      'POST',
      `${accountUrl}/verification`,
      {},
      {
        'if-match': String(whole.headers.etag),
        'qauth-approval': verifyApproval,
      }
    );
    expect(verified.statusCode, verified.body).toBe(200);
    const recorded = await fixture.app.dbPool.query<{ count: number }>(
      `SELECT count(*)::int AS count FROM events
        WHERE realm_id = $1 AND type = 'urn:qauth:event:user.verified:v1-rc.0'`,
      [realm.id]
    );
    expect(recorded.rows[0]?.count).toBe(1);

    // users.delete (#681), approved and run as the admin user: it locks and
    // deletes the account through the functions of migration 0080 (it holds
    // no UPDATE and no DELETE on users), and ends its session as the sessions
    // repository's revokeForUser does: the session locked and revoked, its
    // unredeemed code spent, its registry row deleted and a back-channel
    // logout notice written for the client with a logout URI. Its active agent
    // goes with it (#1715): what that may do ends as agents.revoke ends it.
    const doomed = (
      await fixture.app.repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    const { rows: rp } = await fixture.app.dbPool.query<{ id: string }>(
      `INSERT INTO oauth_clients
         (realm_id, client_id, client_secret_hash, name, redirect_uris,
          backchannel_logout_uri, backchannel_logout_uri_source)
       VALUES ($1, 'roles-rp', 'h', 'Roles RP', '["https://rp.example/cb"]',
               'https://rp.example/logout', 'client')
       RETURNING id::text AS id`,
      [realm.id]
    );
    const { rows: session } = await fixture.app.dbPool.query<{ id: string }>(
      `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at)
       VALUES ($1, $2, $3, $4) RETURNING id::text AS id`,
      [realm.id, doomed, Date.now(), Date.now() + 3_600_000]
    );
    await fixture.app.dbPool.query(
      'INSERT INTO session_clients (session_id, oauth_client_id) VALUES ($1, $2)',
      [defined(session[0]).id, defined(rp[0]).id]
    );
    await fixture.app.dbPool.query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at, session_id)
       VALUES (md5(random()::text), $1, $2, 'https://rp.example/cb', 'c', $3, $4)`,
      [defined(rp[0]).id, doomed, Date.now() + 60_000, defined(session[0]).id]
    );
    const doomedAgent = await fixture.app.repositories.agents.create(realm.id, {
      handle: 'admin-deleted-bot',
      displayName: 'Deleted bot',
      ownerUserId: doomed,
    });
    if (typeof doomedAgent === 'string') throw new Error(doomedAgent);
    const doomedTree = randomUUID();
    await fixture.app.repositories.agentTokenLedger.insert({
      jti: randomUUID(),
      treeId: doomedTree,
      nodeId: randomUUID(),
      realmId: realm.id,
      userId: doomed,
      agentId: doomedAgent.id,
      clientId: 'release-lead',
      kind: 'root',
      scope: [],
      aud: [],
      depth: 0,
      issuedAt: Date.now(),
      expiresAt: Date.now() + 600_000,
    });
    const deleteFiled = await send('POST', approvals, {
      operation: 'users.delete',
      params: { userId: doomed },
    });
    expect(deleteFiled.statusCode, deleteFiled.body).toBe(201);
    const deleteApproval = json<{ id: string }>(deleteFiled).id;
    const deleteDecision = { ...decision, approvalId: deleteApproval };
    const deleteChallenge = await engine.startApproval(
      role('web'),
      test.factor,
      deleteDecision
    );
    await engine.completeApproval(role('web'), test.factor, {
      ...deleteDecision,
      response: test.answer(deleteChallenge.challenge, approver),
    });
    const deleted = await adminApi.inject({
      method: 'DELETE',
      url: `/admin/v1-rc.0/realms/${realm.id}/users/${doomed}`,
      headers: {
        ...(await adminCallHeaders(
          token,
          'DELETE',
          `/admin/v1-rc.0/realms/${realm.id}/users/${doomed}`
        )),
        'if-match': '*',
        'qauth-approval': deleteApproval,
      },
    });
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(
      await fixture.app.repositories.users.findById(realm.id, doomed)
    ).toBeUndefined();
    expect(
      await fixture.app.repositories.agents.findById(realm.id, doomedAgent.id)
    ).toBeUndefined();
    const { rows: doomedEnds } = await fixture.app.dbPool.query(
      'SELECT ended_by, reason FROM agent_tree_ends WHERE tree_id = $1',
      [doomedTree]
    );
    expect(doomedEnds).toEqual([
      { ended_by: `admin:${userId}`, reason: 'account_deleted' },
    ]);
    const notices = await fixture.app.dbPool.query<{
      client_id: string;
      data: { sid: string };
    }>(
      `SELECT client_id, data FROM events
        WHERE realm_id = $1 AND subject_id = $2
          AND type = 'urn:qauth:event:user.client_session_ended:v1-rc.0'`,
      [realm.id, doomed]
    );
    expect(notices.rows).toEqual([
      {
        client_id: 'roles-rp',
        data: expect.objectContaining({ sid: defined(session[0]).id }),
      },
    ]);

    // The realm's keys (#1510): the admin user reads what they are, from
    // realm_key_metadata, and holds no right on the table that keeps their
    // private halves. Its process runs no signer, so a rotation or a
    // retirement answers 503, and its approval stays unused.
    const { rows: rights } = await fixture.app.dbPool.query<{ held: boolean }>(
      `SELECT has_table_privilege($1, 'realm_keys', right_name) AS held
         FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) AS right_name`,
      [USERS.admin]
    );
    expect(rights.map(({ held }) => held)).toEqual([
      false,
      false,
      false,
      false,
    ]);
    expect(role('admin').keyRotation).toBeNull();
    const keys = await send('GET', `/admin/v1-rc.0/realms/${realm.id}/keys`);
    expect(keys.statusCode, keys.body).toBe(200);
    const signing = json<{
      purposes: { purpose: string; keys: { kid: string; status: string }[] }[];
    }>(keys)
      .purposes.find(({ purpose }) => purpose === 'token_signing')
      ?.keys.find(({ status }) => status === 'active');
    if (signing === undefined)
      throw new Error('the realm has no active token key');
    const keyUrl = `/admin/v1-rc.0/realms/${realm.id}/keys/${signing.kid}`;
    /** File `operation` as the admin, approved by them alone on the web process. */
    const approved = async (
      operation: string,
      params?: Record<string, string>
    ) => {
      const request = await send('POST', approvals, {
        operation,
        params,
        body: {},
      });
      expect(request.statusCode, request.body).toBe(201);
      const { id } = json<{ id: string }>(request);
      const asked = { ...decision, approvalId: id };
      const started = await engine.startApproval(
        role('web'),
        test.factor,
        asked
      );
      await engine.completeApproval(role('web'), test.factor, {
        ...asked,
        response: test.answer(started.challenge, approver),
      });
      return id;
    };
    for (const verb of ['rotate', 'retire']) {
      const shown = await send('GET', keyUrl);
      expect(shown.statusCode, shown.body).toBe(200);
      const id = await approved(`keys.${verb}`, { kid: signing.kid });
      const refused = await send(
        'POST',
        `${keyUrl}/${verb}`,
        {},
        { 'if-match': String(shown.headers['etag']), 'qauth-approval': id }
      );
      expect(refused.statusCode, refused.body).toBe(503);
      const unused = await send('GET', `${approvals}/${id}`);
      expect(unused.json()).toMatchObject({ status: 'approved' });
    }

    // The realm-wide sign-out (#1510), run to its end as the admin user: the
    // tokens and codes in the call, the sessions after it.
    const signedIn = (
      await fixture.app.repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await fixture.app.dbPool.query(
      `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at) VALUES ($1, $2, $3, $4)`,
      [realm.id, signedIn, Date.now(), Date.now() + 3_600_000]
    );
    const sessions = `/admin/v1-rc.0/realms/${realm.id}/sessions`;
    const signOut = await send(
      'POST',
      `${sessions}/revoke-all`,
      {},
      { 'qauth-approval': await approved('realms.sessions.revokeAll') }
    );
    expect(signOut.statusCode, signOut.body).toBe(202);
    await vi.waitFor(
      async () => {
        const progress = await send('GET', String(signOut.headers['location']));
        expect(progress.json()).toMatchObject({ state: 'completed' });
      },
      { timeout: 20_000, interval: 200 }
    );
    for (const [state, count] of [
      ['live', 0],
      ['ended', 1],
    ] as const) {
      const listedSessions = await adminApi.inject({
        method: 'GET',
        url: `${sessions}?state=${state}`,
        headers: await adminCallHeaders(token, 'GET', sessions),
      });
      expect(listedSessions.statusCode, listedSessions.body).toBe(200);
      const own = json<{ items: { user: { id: string } }[] }>(
        listedSessions
      ).items.filter(({ user }) => user.id === signedIn);
      expect(own, state).toHaveLength(count);
    }

    // The agents of a user, and the end of every live tree of one (#1704): the
    // admin user holds nothing on the ledger, and does both through functions.
    const agent = await fixture.app.repositories.agents.create(realm.id, {
      handle: 'admin-stopped-bot',
      displayName: 'Stopped bot',
      ownerUserId: signedIn,
    });
    if (typeof agent === 'string') throw new Error(agent);
    const jti = randomUUID();
    await fixture.app.repositories.agentTokenLedger.insert({
      jti,
      treeId: randomUUID(),
      nodeId: randomUUID(),
      realmId: realm.id,
      userId: signedIn,
      agentId: agent.id,
      clientId: 'release-lead',
      kind: 'root',
      scope: [],
      aud: [],
      depth: 0,
      issuedAt: Date.now(),
      expiresAt: Date.now() + 600_000,
    });
    const agentsOf = `/admin/v1-rc.0/realms/${realm.id}/users/${signedIn}/agents`;
    const owned = await send('GET', agentsOf);
    expect(owned.statusCode, owned.body).toBe(200);
    expect(owned.json()).toMatchObject({
      items: [{ id: agent.id, liveSessions: 1 }],
    });
    const stopped = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/agents/${agent.id}/revoke`,
      {},
      {
        'if-match': '*',
        'qauth-approval': await approved('agents.revoke', {
          agentId: agent.id,
        }),
      }
    );
    expect(stopped.statusCode, stopped.body).toBe(200);
    expect(stopped.json()).toMatchObject({ endedSessions: 1, endedNodes: 1 });
    await vi.waitFor(async () => {
      expect(
        await fixture?.app.redis.exists(`revoked-access-token:${jti}`)
      ).toBe(1);
    });

    // The pipeline audited every call, in the admin user's transactions.
    const { rows } = await fixture.app.dbPool.query<{ count: number }>(
      'SELECT count(*)::int AS count FROM admin_audit_log WHERE realm_id = $1',
      [realm.id]
    );
    expect(rows[0]?.count).toBeGreaterThan(0);
    expectNoPermissionError();
  });

  it('answers a CORS preflight on a process with no routes of its own as a path no route serves', async () => {
    for (const name of ['admin', 'signer', 'delivery']) {
      const preflight = await role(name).inject({
        method: 'OPTIONS',
        url: '/oauth/token',
        headers: {
          origin: 'https://app.example.com',
          'access-control-request-method': 'POST',
        },
      });
      expect(preflight.statusCode, `${name}: ${preflight.body}`).toBe(404);
    }
    expectNoPermissionError();
  });

  it('answers what needs the signer on a process without it with 503, not a database error', async () => {
    if (!fixture) throw new Error('no fixture');
    const realm =
      await fixture.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('the default realm was not booted');
    await fixture.app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: MACHINE_CLIENT_ID,
      clientSecretHash:
        await fixture.app.passwordHasher.hashPassword(CLIENT_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Roles machine client',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    const token = await role('api').inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: form({
        grant_type: 'client_credentials',
        scope: 'reports:read',
        client_id: MACHINE_CLIENT_ID,
        client_secret: CLIENT_SECRET,
      }),
    });
    expect(token.statusCode, token.body).toBe(503);
    // The failure ladder, which the password change counts on, needs a key
    // derived from the realm's cookie key.
    const userId = await registerPasswordAccount(
      role('web+signer'),
      'no-signer@example.test'
    );
    const signedInAt = (Math.floor(Date.now() / 1000) - 5) * 1000;
    const session = {
      sid: await signedInSession(fixture.app, realm.id, userId, {
        authTime: signedInAt,
      }),
    };
    const freshlySignedIn = await signTestAccessToken(
      fixture.app,
      { id: realm.id },
      {
        sub: userId,
        clientId: 'account-console',
        aud: API_FAMILY_AUDIENCES.account,
        scope: `${API_FAMILY_SCOPES.account.read} ${API_FAMILY_SCOPES.account.write}`,
        authTime: signedInAt,
        amr: ['pwd'],
        ...session,
      }
    );
    const changed = await role('api').inject({
      method: 'POST',
      url: `${ACCOUNT}/password/change`,
      headers: { authorization: `Bearer ${freshlySignedIn}` },
      payload: {
        currentPassword: E2E_PASSWORD,
        newPassword: 'Copper-Heron-Lattice-Orchard-81',
      },
    });
    expect(changed.statusCode, changed.body).toBe(503);

    const web = role('web');
    // A session cookie is checked with the realm's cookie key too: one that
    // cannot be checked is not answered as an invalid one.
    const jar = await signInWithPassword(
      role('web+signer'),
      'no-signer@example.test'
    );
    const unchecked = await web.inject({
      method: 'GET',
      url: '/device',
      headers: { cookie: jar.header() as string },
    });
    expect(unchecked.statusCode, unchecked.body).toBe(503);
    expect((await probeBrowserSession(web, new CookieJar())).signedIn).toBe(
      false
    );
    expectNoPermissionError();
  });
});
