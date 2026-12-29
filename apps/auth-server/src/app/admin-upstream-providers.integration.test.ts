import { createHash } from 'node:crypto';

import {
  type LocalHttpsFixture,
  startLocalHttpsFixture,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  createFakeProvider,
  type FakeProvider,
  type FakeSignIn,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { PNG } from 'pngjs';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootAuthServerOptions,
  type BootedAuthServer,
  CookieJar,
  decodeHtmlEntities,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { destinationChecksOf } from '../testing/idle-pool';
import { formAnswerTarget } from '../testing/leave-page';
import { SESSION_COOKIE } from '../testing/session-cookie-value';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE UPSTREAM PROVIDER OPERATIONS OF THE ADMIN API (#714, ADR-020 §3,
 * ADR-019 Decisions 7, 8 and 12), end to end against a real Postgres and
 * Redis: an admin sets a provider up through the admin listener, and a person
 * signs in through it on the public one.
 *
 * The providers are the fake OpenID Provider of the upstream OIDC library, at
 * three issuers of one local HTTPS fixture that only the test-only egress
 * client reaches.
 *
 * Covers the acceptance criteria of #714:
 *
 * - `qauth:admin:write` creates, changes, deletes and disables no provider;
 * - no response, event or audit diff carries the client secret, and the
 *   secret an admin set is the one the provider gets;
 * - with linked credentials, a change of the issuer, of the key set or token
 *   endpoint set by hand, or from discovery to endpoints set by hand is
 *   refused unless it unlinks them, and an alias deleted and created again
 *   with another issuer signs none of the old credentials in;
 * - a new issuer or token endpoint without the secret again is refused;
 * - a hidden provider leaves the login step data and stays reachable by
 *   `qauth_upstream`;
 * - a test tells a bad issuer, an unreachable host and a private address
 *   apart;
 * - the order of the login step data is the order an admin sets;
 * - an uploaded icon of the wrong type is refused.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const MERGE_PATCH = 'application/merge-patch+json';
const PERMISSIONS = ['upstreamProviders.read', 'upstreamProviders.security'];

const ORIGIN = 'https://auth.example.com';
/** An operator-flagged first-party client: its codes need no consent screen. */
const CLIENT_ID = 'portal';
const REDIRECT_URI = 'https://portal.example.com/auth/callback';
const CLIENT_JWKS = {
  keys: [
    {
      kty: 'OKP',
      crv: 'Ed25519',
      x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    },
  ],
};

const TYPE = 'oidc_corp';
const UPSTREAM_CLIENT_ID = 'qauth-corp';
const SECRET = 'an-upstream-client-secret-of-some-length-0714';
const SECOND_SECRET = 'the-other-providers-client-secret-of-0714';
const PERSON: FakeSignIn = {
  sub: 'corp-user-1',
  claims: {
    email: 'ada@example.com',
    email_verified: true,
    name: 'Ada Lovelace',
  },
};

const UPSTREAM = stepUrn('upstream');
const UPSTREAM_LINK = stepUrn('upstream_link');
const UNLINKED = 'urn:qauth:event:user.upstream_unlinked:v1-rc.0';

const callbackUrlOf = (type: string): string =>
  `${ORIGIN}/upstream/${type}/callback`;

/** The operations of a provider, by the last part of their id. */
type ProviderOperation =
  | 'create'
  | 'update'
  | 'delete'
  | 'enable'
  | 'disable'
  | 'reorder';

interface ProviderBody {
  provider: string;
  displayName: string;
  icon: { kind: string; sha256: string | null; url: string | null } | null;
  order: number;
  hidden: boolean;
  enabled: boolean;
  oidc: { issuer: string; clientSecretSet: boolean; endpoints: unknown } | null;
  redirectUri: string | null;
  linkedCredentials: number;
  version: number;
}

/** A PNG of one colour, `size` pixels a side. */
function pngOf(size: number): Buffer {
  const image = new PNG({ width: size, height: size });
  image.data.fill(0x7f);
  return PNG.sync.write(image);
}

describe('upstream providers through the admin API (#714, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let fixture: LocalHttpsFixture | undefined;
  /** The provider at the fixture's origin, and another at `/second` under it. */
  let first: FakeProvider;
  let second: FakeProvider;
  let dockerUp = false;
  let test: TestApprovalFactor;
  let realm: { id: string; issuer: string };
  /** Every answer of the admin API in the current test. */
  let answers: string[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    fixture = await startLocalHttpsFixture();
    const { origin } = fixture;
    first = await createFakeProvider({ issuer: origin });
    second = await createFakeProvider({ issuer: `${origin}/second` });
    // Its discovery document names an issuer that is not its own.
    const mismatched = await createFakeProvider({
      issuer: `${origin}/mismatched`,
      documentIssuer: 'https://someone-else.example',
    });
    const register = (provider: FakeProvider, clientSecret: string) =>
      provider.register({
        clientId: UPSTREAM_CLIENT_ID,
        method: 'client_secret_basic',
        clientSecret,
        redirectUris: [callbackUrlOf(TYPE), callbackUrlOf('oidc_partner')],
      });
    register(first, SECRET);
    register(second, SECOND_SECRET);
    fixture.handler = (req, body, res) => {
      const path = req.url ?? '/';
      const provider = path.startsWith('/second/')
        ? second
        : path.startsWith('/mismatched/')
          ? mismatched
          : first;
      const headers = Object.fromEntries(
        Object.entries(req.headers).flatMap(([name, value]) =>
          typeof value === 'string' ? [[name, value]] : []
        )
      );
      provider
        .answer({
          method: req.method ?? 'GET',
          url: `${origin}${path}`,
          headers,
          body: body.toString('utf8'),
        })
        .then(
          (answer) => {
            res.writeHead(answer.status, answer.headers);
            res.end(Buffer.from(answer.body));
          },
          () => {
            res.writeHead(500);
            res.end();
          }
        );
    };
    // The boot resets the module registry, and the app tells a refused address by
    // the class of the error: the client comes from the module the app loaded.
    let createClient: BootAuthServerOptions['egressClientFactory'];
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ALLOW_SIGN_UP: 'true',
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => {
          ({ createTestEgressClient: createClient } =
            await import('../testing/test-egress-client'));
          return {};
        },
        egressClientFactory: (options) => {
          if (createClient === undefined)
            throw new Error('the admin listener was not built');
          return createClient(options);
        },
      }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await fixture?.close();
    await infra?.teardown();
    for (const name of [
      'ALLOW_SIGN_UP',
      'AUTHORIZE_RATE_LIMIT',
      'AUTHORIZE_RATE_LIMIT_LENIENT',
      ...Object.keys(ADMIN_LISTENER_ENVIRONMENT),
    ]) {
      delete process.env[name];
    }
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    await withoutProfileFields(booted.app);
    answers = [];
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
    const row = await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!row?.issuer) throw new Error('default realm missing');
    realm = { id: row.id, issuer: row.issuer };
    await booted.app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: CLIENT_JWKS,
      name: 'Developer Portal',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await booted.app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'web_redirect', first_party_reason = 'The developer portal.'
        WHERE client_id = $1`,
      [CLIENT_ID]
    );
  }, 120_000);

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  // --- The admin --------------------------------------------------------------

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'security-admin' | { roleId: string },
    scope = ALL_ADMIN_SCOPES
  ) {
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role:
        typeof role === 'string'
          ? { kind: 'built-in', name: role }
          : { kind: 'custom', ...role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return { token, approver: { realmId: realm.id, accountId: userId } };
  }

  const realmPath = () => `/admin/v1-rc.0/realms/${realm.id}`;
  const providersPath = () => `${realmPath()}/upstream-providers`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const response = await admin().inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(token, method, defined(url.split('?')[0]))),
        ...headers,
      },
      ...(payload === undefined
        ? {}
        : {
            payload:
              method === 'PATCH'
                ? JSON.stringify(payload)
                : (payload as object),
          }),
    });
    answers.push(response.body);
    return response;
  }

  /** The request of a provider operation, as the console sends it. */
  function requestOf(
    operation: ProviderOperation,
    provider: string | undefined,
    body: unknown,
    etag: string | undefined
  ) {
    const path =
      provider === undefined
        ? providersPath()
        : `${providersPath()}/${provider}`;
    const headers: Record<string, string> =
      etag === undefined ? {} : { 'if-match': etag };
    switch (operation) {
      case 'create':
        return { method: 'POST' as const, path, headers, body };
      case 'reorder':
        return { method: 'PUT' as const, path: `${path}/order`, headers, body };
      case 'update':
        return {
          method: 'PATCH' as const,
          path,
          headers: { ...headers, 'content-type': MERGE_PATCH },
          body,
        };
      case 'delete':
        return { method: 'DELETE' as const, path, headers, body };
      default:
        return {
          method: 'POST' as const,
          path: `${path}/${operation}`,
          headers,
          body,
        };
    }
  }

  function call(
    by: Admin,
    operation: ProviderOperation,
    options: {
      provider?: string;
      body?: unknown;
      etag?: string;
      approval?: string;
    }
  ): Promise<LightMyRequestResponse> {
    const { method, path, headers, body } = requestOf(
      operation,
      options.provider,
      options.body,
      options.etag
    );
    return send(method, path, by.token, body, {
      ...headers,
      ...(options.approval === undefined
        ? {}
        : { 'qauth-approval': options.approval }),
    });
  }

  function fileApproval(
    by: Admin,
    operation: ProviderOperation,
    provider: string | undefined,
    body: unknown
  ): Promise<LightMyRequestResponse> {
    return send('POST', `${realmPath()}/approvals`, by.token, {
      operation: `upstreamProviders.${operation}`,
      params: provider === undefined ? {} : { provider },
      ...(body === undefined ? {} : { body }),
      reason: 'The operator asked for it in ticket OPS-714.',
    });
  }

  /** File an approval for the operation and approve it with the test factor. */
  async function approved(
    by: Admin,
    operation: ProviderOperation,
    provider: string | undefined,
    body?: unknown
  ): Promise<string> {
    const filed = await fileApproval(by, operation, provider, body);
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: by.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, by.approver),
    });
    return approvalId;
  }

  async function readProvider(by: Admin, provider = TYPE) {
    const response = await send(
      'GET',
      `${providersPath()}/${provider}`,
      by.token
    );
    expect(response.statusCode, response.body).toBe(200);
    return {
      body: response.json<ProviderBody>(),
      etag: String(response.headers['etag']),
    };
  }

  /** Make an approved change of a provider at the version it stands at, and expect `status`. */
  async function change(
    by: Admin,
    operation: Exclude<ProviderOperation, 'create' | 'reorder'>,
    body?: unknown,
    provider = TYPE,
    status = operation === 'delete' ? 204 : 200
  ): Promise<LightMyRequestResponse> {
    const { etag } = await readProvider(by, provider);
    const response = await call(by, operation, {
      provider,
      body,
      etag,
      approval: await approved(by, operation, provider, body),
    });
    expect(response.statusCode, response.body).toBe(status);
    return response;
  }

  /** Seal `value` for the client secret of a create or an update (`secrets.seal`, #984). */
  async function sealed(
    by: Admin,
    operation: 'create' | 'update',
    value: string,
    provider = TYPE
  ): Promise<{ sealed: string }> {
    const response = await send(
      'POST',
      `${realmPath()}/secrets/seal`,
      by.token,
      {
        operation: `upstreamProviders.${operation}`,
        member: '/clientSecret',
        params: operation === 'create' ? {} : { provider },
        value,
      }
    );
    expect(response.statusCode, response.body).toBe(200);
    return { sealed: response.json<{ sealed: string }>().sealed };
  }

  /** The body that adds a provider at `issuer`. */
  async function createBody(
    by: Admin,
    {
      alias = 'corp',
      issuer = first.issuer,
      secret = SECRET,
      ...rest
    } = {} as {
      alias?: string;
      issuer?: string;
      secret?: string;
      [member: string]: unknown;
    }
  ) {
    return {
      alias,
      displayName: alias === 'corp' ? 'Corp' : 'Partner',
      oidc: {
        issuer,
        client_id: UPSTREAM_CLIENT_ID,
        token_endpoint_auth_method: 'client_secret_basic',
      },
      clientSecret: await sealed(by, 'create', secret),
      ...rest,
    };
  }

  /** Add a provider with an approval. */
  async function addProvider(
    by: Admin,
    options: Parameters<typeof createBody>[1] = {}
  ): Promise<LightMyRequestResponse> {
    const body = await createBody(by, options);
    const response = await call(by, 'create', {
      body,
      approval: await approved(by, 'create', undefined, body),
    });
    expect(response.statusCode, response.body).toBe(201);
    return response;
  }

  // --- The person who signs in ------------------------------------------------

  async function get(
    jar: CookieJar,
    url: string
  ): Promise<LightMyRequestResponse> {
    const cookie = jar.header();
    const response = await app().inject({
      method: 'GET',
      url,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  const authorizeUrl = (extra: Record<string, string> = {}): string =>
    `/oauth/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      scope: 'openid email',
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
      state: 'provider-admin',
      ...extra,
    }).toString()}`;

  function ceremonyIdOf(location: unknown): string {
    const { pathname } = new URL(String(location), ORIGIN);
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
    return pathname.slice(CEREMONY_PAGE_PREFIX.length);
  }

  async function stepOf(id: string) {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{
      step: string;
      csrf: string;
      params: Record<string, unknown>;
    }>();
  }

  /** The providers the first page of a sign-in lists, in its order. */
  async function listedProviders(): Promise<
    { provider: string; name: string; icon?: string }[]
  > {
    const start = await get(new CookieJar(), authorizeUrl());
    expect(start.statusCode, start.body).toBe(302);
    const { params } = await stepOf(ceremonyIdOf(start.headers['location']));
    return (
      (params[UPSTREAM] as { providers?: [] } | undefined)?.providers ?? []
    );
  }

  /** Sign `PERSON` in at `at` through the provider `type`, up to the answer of the callback. */
  async function callbackOf(
    jar: CookieJar,
    at: FakeProvider,
    type = TYPE
  ): Promise<LightMyRequestResponse> {
    const routed = await get(jar, authorizeUrl({ qauth_upstream: type }));
    expect(routed.statusCode, routed.body).toBe(302);
    const start = new URL(String(routed.headers['location']), ORIGIN);
    expect(start.pathname).toBe(
      `${INTERACTION_API_PREFIX}/upstream/${type}/start`
    );
    const page = await get(jar, `${start.pathname}${start.search}`);
    expect(page.statusCode, page.body).toBe(200);
    const link = /<a class="alt-action" href="([^"]+)"/.exec(page.body)?.[1];
    if (link === undefined)
      throw new Error('no provider link on the waiting page');
    const answer = at.authorize(new URL(decodeHtmlEntities(link)), PERSON);
    expect(answer['error']).toBeUndefined();
    return get(
      jar,
      `/upstream/${type}/callback?${new URLSearchParams(answer).toString()}`
    );
  }

  /** Whether the callback asks what an identity no account is linked to starts. */
  async function asksForAnAccount(
    callback: LightMyRequestResponse
  ): Promise<string | undefined> {
    expect(callback.statusCode, callback.body).toBe(303);
    const location = new URL(String(callback.headers['location']), ORIGIN);
    if (location.origin !== ORIGIN) return undefined;
    const id = ceremonyIdOf(callback.headers['location']);
    return (await stepOf(id)).step === UPSTREAM_LINK ? id : undefined;
  }

  /** Sign the person in for the first time: a new account, linked to the provider. */
  async function firstSignIn(at = first, type = TYPE): Promise<string> {
    const jar = new CookieJar();
    const id = await asksForAnAccount(await callbackOf(jar, at, type));
    if (id === undefined) throw new Error('the person already has an account');
    const { csrf } = await stepOf(id);
    const response = await app().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        origin: ORIGIN,
        'sec-fetch-site': 'same-origin',
        cookie: jar.header() ?? '',
      },
      payload: new URLSearchParams({
        csrf,
        type: UPSTREAM_LINK,
        decision: 'create',
      }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    expect(formAnswerTarget(response)).toContain(REDIRECT_URI);
    const credential =
      await app().repositories.userCredentials.findByRealmProviderSub(
        realm.id,
        type,
        PERSON.sub
      );
    if (credential === undefined) throw new Error('no linked credential');
    return credential.userId;
  }

  const linked = async (type = TYPE): Promise<number> => {
    const { rows } = await app().dbPool.query<{ count: string }>(
      'SELECT count(*) AS count FROM user_credentials WHERE realm_id = $1 AND provider_type = $2',
      [realm.id, type]
    );
    return Number(rows[0]?.count);
  };

  /** The whole text of the realm's events and audit rows. */
  async function recordsText(): Promise<string> {
    const { rows: events } = await app().dbPool.query(
      'SELECT type, subject_id, data FROM events WHERE realm_id = $1',
      [realm.id]
    );
    const { rows: audit } = await app().dbPool.query(
      'SELECT operation_id, masked_diff FROM admin_audit_log WHERE realm_id = $1',
      [realm.id]
    );
    return JSON.stringify({ events, audit });
  }

  /** Expect a change to be refused (422) at `pointer`, when it is filed and when it is sent. */
  async function expectRefused(
    by: Admin,
    body: unknown,
    pointer: string
  ): Promise<void> {
    const { etag } = await readProvider(by);
    for (const response of [
      await fileApproval(by, 'update', TYPE, body),
      await call(by, 'update', { provider: TYPE, body, etag }),
    ]) {
      expect(response.statusCode, response.body).toBe(422);
      expect(response.body).toContain(`"${pointer}"`);
    }
  }

  // ----------------------------------------------------------------------------

  // Acceptance criterion: qauth:admin:write cannot create, change, delete or disable a provider.
  it('refuses qauth:admin:write every change, through a custom role that lists the security permission too', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    const custom = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'provider-manager',
      permissionIds: PERMISSIONS,
    });
    const before = await app().repositories.realmUpstreamProviders.listByRealm(
      realm.id
    );
    const body = await createBody(securityAdmin, { alias: 'partner' });
    for (const writer of [
      // A security admin's role holds every permission; its token's scopes stop at write.
      await adminWith('security-admin', WRITE_SCOPES),
      await adminWith({ roleId: custom.id }, WRITE_SCOPES),
    ]) {
      const { etag } = await readProvider(writer);
      const at = { provider: TYPE, etag };
      for (const response of [
        await call(writer, 'create', { body }),
        await call(writer, 'update', { ...at, body: { displayName: 'Mine' } }),
        await call(writer, 'disable', at),
        await call(writer, 'enable', at),
        await call(writer, 'delete', at),
        await call(writer, 'reorder', { etag, body: { providers: [TYPE] } }),
        await fileApproval(writer, 'create', undefined, body),
        await fileApproval(writer, 'disable', TYPE, undefined),
      ]) {
        expect(response.statusCode, response.body).toBe(403);
        expect(response.headers['www-authenticate']).toContain(
          'error="insufficient_scope"'
        );
        expect(response.headers['www-authenticate']).toContain(
          'qauth:admin:security'
        );
      }
    }
    expect(
      await app().repositories.realmUpstreamProviders.listByRealm(realm.id)
    ).toEqual(before);
  });

  // Acceptance criterion: no response, event or diff carries the client secret.
  it('adds a provider with an approval, signs a person in through it, and shows its secret nowhere', async () => {
    const securityAdmin = await adminWith('security-admin');
    const body = await createBody(securityAdmin);
    const unapproved = await call(securityAdmin, 'create', { body });
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const created = await addProvider(securityAdmin);
    expect(created.headers['location']).toBe(`${providersPath()}/${TYPE}`);
    expect(created.json()).toMatchObject({
      provider: TYPE,
      kind: 'oidc',
      enabled: true,
      marksVerified: true,
      hidden: false,
      redirectUri: callbackUrlOf(TYPE),
      linkedCredentials: 0,
      oidc: {
        issuer: first.issuer,
        client_id: UPSTREAM_CLIENT_ID,
        clientSecretSet: true,
      },
    });

    // The secret reached the provider: the sign-in's code exchange authenticated with it.
    await firstSignIn();
    const jar = new CookieJar();
    expect(
      await asksForAnAccount(await callbackOf(jar, first))
    ).toBeUndefined();
    expect(jar.get(SESSION_COOKIE)).toBeDefined();

    const tested = await send(
      'POST',
      `${providersPath()}/${TYPE}/test`,
      securityAdmin.token,
      {}
    );
    expect(tested.statusCode, tested.body).toBe(200);
    expect(tested.json()).toMatchObject({
      ok: true,
      finding: null,
      endpoints: { source: 'discovery', token: first.tokenEndpoint },
    });

    await change(securityAdmin, 'update', {
      clientSecret: await sealed(securityAdmin, 'update', SECOND_SECRET),
    });
    await change(securityAdmin, 'delete');

    const stored = await app().dbPool.query(
      'SELECT config FROM realm_upstream_providers WHERE realm_id = $1',
      [realm.id]
    );
    expect(stored.rows).toEqual([]);
    const records = await recordsText();
    for (const text of [...answers, records]) {
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain(SECOND_SECRET);
      expect(text).not.toContain('clientSecretSealed');
    }
    // The change itself is recorded: that the secret changed, and nothing of it.
    expect(records).toContain('"clientSecretChanged":true');
    for (const operation of ['create', 'update', 'delete']) {
      expect(records).toContain(`"upstreamProviders.${operation}"`);
    }
  });

  // Acceptance criterion: with linked credentials, a change of what the provider trusts.
  it('refuses to change what a provider with linked accounts trusts, unless the change unlinks them', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    const userId = await firstSignIn();
    const byHand = {
      authorization: first.authorizationEndpoint,
      token: first.tokenEndpoint,
      jwks: first.jwksUri,
      issParameterSupported: true,
    };
    const secret = await sealed(securityAdmin, 'update', SECRET);

    // Discovery to manual endpoints, and another issuer.
    await expectRefused(
      securityAdmin,
      { oidc: { endpoints: byHand }, clientSecret: secret },
      '/unlinkCredentials'
    );
    await expectRefused(
      securityAdmin,
      { oidc: { issuer: second.issuer }, clientSecret: secret },
      '/unlinkCredentials'
    );
    expect(await linked()).toBe(1);

    // The same change, with the links ended by it.
    const moved = await change(securityAdmin, 'update', {
      oidc: { endpoints: byHand },
      clientSecret: secret,
      unlinkCredentials: true,
    });
    expect(moved.json()).toMatchObject({
      linkedCredentials: 0,
      oidc: { endpoints: byHand },
    });
    expect(await linked()).toBe(0);
    const { rows } = await app().dbPool.query<{
      subject_id: string;
      data: object;
    }>('SELECT subject_id, data FROM events WHERE type = $1', [UNLINKED]);
    expect(rows).toEqual([
      { subject_id: userId, data: expect.objectContaining({ provider: TYPE }) },
    ]);

    // Linked again under the endpoints set by hand: each of the two that decide is held.
    await firstSignIn();
    await expectRefused(
      securityAdmin,
      { oidc: { endpoints: { jwks: second.jwksUri } } },
      '/unlinkCredentials'
    );
    await expectRefused(
      securityAdmin,
      {
        oidc: { endpoints: { token: second.tokenEndpoint } },
        clientSecret: secret,
      },
      '/unlinkCredentials'
    );
    // Anything else changes with the links kept.
    await change(securityAdmin, 'update', {
      displayName: 'Corp SSO',
      oidc: { scopes: ['openid'] },
    });
    expect(await linked()).toBe(1);
  });

  // Acceptance criterion: a deleted alias created again with another issuer.
  it('signs none of the old accounts in through a deleted alias created again with another issuer', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    const userId = await firstSignIn();
    const renamed = { displayName: 'Renamed' };
    const { etag, body: before } = await readProvider(securityAdmin);
    await change(securityAdmin, 'delete');
    expect(await linked()).toBe(0);

    await addProvider(securityAdmin, {
      issuer: second.issuer,
      secret: SECOND_SECRET,
    });
    // The new provider stands at the same version, and is another one all the same.
    const again = await readProvider(securityAdmin);
    expect(again.body.version).toBe(before.version);
    expect(again.etag).not.toBe(etag);
    const stale = await call(securityAdmin, 'update', {
      provider: TYPE,
      body: renamed,
      etag,
      approval: await approved(securityAdmin, 'update', TYPE, renamed),
    });
    expect(stale.statusCode, stale.body).toBe(412);
    const jar = new CookieJar();
    // The same `sub` at another provider is an identity no account is linked to.
    expect(await asksForAnAccount(await callbackOf(jar, second))).toBeDefined();
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(await firstSignIn(second)).not.toBe(userId);
  });

  // Acceptance criterion: a new issuer or manual token endpoint needs the secret again.
  it('refuses another issuer and another token endpoint set by hand without the client secret again', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    await expectRefused(
      securityAdmin,
      { oidc: { issuer: second.issuer } },
      '/clientSecret'
    );

    const moved = await change(securityAdmin, 'update', {
      oidc: { issuer: second.issuer },
      clientSecret: await sealed(securityAdmin, 'update', SECOND_SECRET),
    });
    expect(moved.json()).toMatchObject({
      oidc: { issuer: second.issuer, clientSecretSet: true },
    });
    await firstSignIn(second);

    await change(securityAdmin, 'update', {
      oidc: {
        endpoints: {
          authorization: second.authorizationEndpoint,
          token: second.tokenEndpoint,
          jwks: second.jwksUri,
        },
      },
      clientSecret: await sealed(securityAdmin, 'update', SECOND_SECRET),
      unlinkCredentials: true,
    });
    await expectRefused(
      securityAdmin,
      { oidc: { endpoints: { token: first.tokenEndpoint } } },
      '/clientSecret'
    );
  });

  // Acceptance criteria: hiding a provider, and the order of the login step data.
  it('lists the providers in the order an admin sets, and leaves a hidden one to qauth_upstream', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    await addProvider(securityAdmin, {
      alias: 'partner',
      issuer: second.issuer,
      secret: SECOND_SECRET,
    });
    const types = async () =>
      (await listedProviders()).map(({ provider }) => provider);
    expect(await types()).toEqual([TYPE, 'oidc_partner']);

    const listed = await send('GET', providersPath(), securityAdmin.token);
    const order = { providers: ['oidc_partner', TYPE] };
    const reordered = await call(securityAdmin, 'reorder', {
      body: order,
      etag: String(listed.headers['etag']),
      approval: await approved(securityAdmin, 'reorder', undefined, order),
    });
    expect(reordered.statusCode, reordered.body).toBe(200);
    expect(await types()).toEqual(['oidc_partner', TYPE]);

    await change(securityAdmin, 'update', { hidden: true }, 'oidc_partner');
    expect(await types()).toEqual([TYPE]);
    // Reachable all the same.
    await firstSignIn(second, 'oidc_partner');

    // Turned off, it is not.
    await change(securityAdmin, 'disable', undefined, 'oidc_partner');
    const routed = await get(
      new CookieJar(),
      authorizeUrl({ qauth_upstream: 'oidc_partner' })
    );
    expect(String(routed.headers['location'])).not.toContain(
      '/upstream/oidc_partner/start'
    );
    expect(await linked('oidc_partner')).toBe(1);
  });

  // Acceptance criterion: a test tells a bad issuer, an unreachable host and a private address apart.
  it('reports another issuer, an unreachable host and a private address with a finding each', async () => {
    const securityAdmin = await adminWith('security-admin');
    const origin = first.issuer;
    const store = (type: string, issuer: string) =>
      app().repositories.realmUpstreamProviders.create({
        realmId: realm.id,
        type,
        displayName: type,
        config: {
          issuer,
          clientId: UPSTREAM_CLIENT_ID,
          clientAuthentication: { method: 'client_secret_basic' },
          scopes: ['openid'],
          responseMode: 'query',
          idTokenSigningAlgorithms: ['ES256'],
          fetchUserinfo: false,
        },
      });
    // As a name that turned to such an address since it was stored.
    await store('oidc_private', 'https://10.0.0.1');
    await store('oidc_unreachable', 'https://localhost:1');
    await store('oidc_mismatched', `${origin}/mismatched`);
    await store('oidc_nothing', `${origin}/nothing-here`);

    const findings: Record<string, unknown> = {};
    for (const type of [
      'oidc_private',
      'oidc_unreachable',
      'oidc_mismatched',
      'oidc_nothing',
    ]) {
      const tested = await send(
        'POST',
        `${providersPath()}/${type}/test`,
        securityAdmin.token,
        {}
      );
      expect(tested.statusCode, tested.body).toBe(200);
      const { ok, finding, target } = tested.json<Record<string, unknown>>();
      expect(ok).toBe(false);
      expect(target).toBe('issuer');
      findings[type] = finding;
    }
    expect(findings).toEqual({
      oidc_private: 'address_refused',
      oidc_unreachable: 'host_unreachable',
      oidc_mismatched: 'issuer_mismatch',
      oidc_nothing: 'discovery_failed',
    });

    // And a private address is refused when it is set.
    const body = await createBody(securityAdmin, {
      issuer: 'https://10.0.0.1',
    });
    const refused = await call(securityAdmin, 'create', {
      body,
      approval: await approved(securityAdmin, 'create', undefined, body),
    });
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.body).toContain('/oidc/issuer');
  });

  it('holds no database connection while it looks up a host an admin names', async () => {
    const by = await adminWith('security-admin');
    const checks = await destinationChecksOf(app(), async () => {
      // One check at the creation, whose filing reads no state; then one at
      // the filing of the change and one at the change.
      await addProvider(by);
      await change(by, 'update', {
        oidc: { issuer: second.issuer },
        clientSecret: await sealed(by, 'update', SECRET),
      });
    });
    expect(checks).toEqual([true, true, true]);
  }, 120_000);

  it('decodes an uploaded icon on a thread of its own, never on the one that serves requests', async () => {
    const by = await adminWith('security-admin');
    const decoded = vi.spyOn(PNG.sync, 'read');
    try {
      await addProvider(by, { icon: { image: pngOf(48).toString('base64') } });
      await change(by, 'update', {
        icon: { image: pngOf(47).toString('base64') },
      });
      expect(decoded).not.toHaveBeenCalled();
    } finally {
      decoded.mockRestore();
    }
  });

  // Acceptance criterion: an uploaded icon of the wrong type is refused.
  it('refuses an icon that is no PNG, and serves an uploaded one re-encoded from the realm origin', async () => {
    const securityAdmin = await adminWith('security-admin');
    await addProvider(securityAdmin);
    const { etag } = await readProvider(securityAdmin);
    const svg = Buffer.from(
      '<svg xmlns="http://www.w3.org/2000/svg"/>'
    ).toString('base64');
    for (const response of [
      await fileApproval(securityAdmin, 'update', TYPE, {
        icon: { image: svg },
      }),
      await call(securityAdmin, 'update', {
        provider: TYPE,
        etag,
        body: { icon: { image: svg } },
      }),
      await call(securityAdmin, 'create', {
        body: await createBody(securityAdmin, {
          alias: 'partner',
          icon: { image: svg },
        }),
      }),
    ]) {
      expect(response.statusCode, response.body).toBe(400);
    }

    const uploaded = Buffer.concat([
      pngOf(24),
      Buffer.from('bytes after the end'),
    ]);
    await change(securityAdmin, 'update', {
      icon: { image: uploaded.toString('base64') },
    });
    const { icon } = defined((await listedProviders())[0]);
    if (icon === undefined) throw new Error('the login step lists no icon');
    expect(icon.startsWith(`${ORIGIN}/`)).toBe(true);
    const served = await app().inject({
      method: 'GET',
      url: new URL(icon).pathname,
    });
    expect(served.statusCode).toBe(200);
    expect(served.headers['content-type']).toBe('image/png');
    expect(served.rawPayload.includes('bytes after the end')).toBe(false);
    expect(PNG.sync.read(served.rawPayload)).toMatchObject({
      width: 24,
      height: 24,
    });
    expect(new URL(icon).pathname).toContain(
      createHash('sha256').update(served.rawPayload).digest('hex')
    );

    // A built-in one replaces it, and the uploaded one is served no more.
    await change(securityAdmin, 'update', { icon: { builtin: 'building' } });
    const { icon: builtin } = defined((await listedProviders())[0]);
    expect(builtin).toBeDefined();
    expect(builtin).not.toBe(icon);
    expect(
      (await app().inject({ method: 'GET', url: new URL(icon).pathname }))
        .statusCode
    ).toBe(404);
  });

  it('answers 404 for a provider of another realm', async () => {
    const securityAdmin = await adminWith('security-admin');
    const { realm: elsewhere } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: 'elsewhere',
          issuer: 'https://elsewhere.example.com',
          enabled: true,
        },
        'elsewhere.example.com'
      );
    await app().repositories.realmUpstreamProviders.create({
      realmId: elsewhere.id,
      type: TYPE,
      displayName: 'Corp',
      config: {},
    });
    const at = { provider: TYPE, etag: '"1"' };
    for (const response of [
      await send('GET', `${providersPath()}/${TYPE}`, securityAdmin.token),
      await send(
        'POST',
        `${providersPath()}/${TYPE}/test`,
        securityAdmin.token,
        {}
      ),
      await call(securityAdmin, 'update', {
        ...at,
        body: { displayName: 'Mine' },
      }),
      await call(securityAdmin, 'delete', at),
      await fileApproval(securityAdmin, 'delete', TYPE, undefined),
    ]) {
      expect(response.statusCode, response.body).toBe(404);
    }
  });
});
