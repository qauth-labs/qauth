import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { SYSTEM_SCOPES } from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  type InteractionStepView,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A REALM'S SCOPE CATALOG (#702, ADR-020 §3), end to end against a real
 * Postgres and Redis.
 *
 * - A realm's catalog is seeded with the system scopes, and discovery
 *   advertises the `scopes_supported` a realm advertised before it had one.
 * - A system scope is never deleted and keeps its meaning, through the admin
 *   API and the repository alike.
 * - A client gets a scope of the catalog only when the catalog opens it to
 *   the client: an authorization request drops it, and a token request
 *   (`client_credentials`, `refresh_token`) is refused.
 * - `qauth:admin:write` changes neither the catalog nor whom a scope is open
 *   to: every write needs `qauth:admin:security` and an approval.
 * - The consent step shows a scope's text in the user's locale, and the
 *   English one when the catalog holds none for it.
 * - An admin adds a scope, opens it to one client, and that client's consent
 *   step shows it.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';

/** Keys this suite sets that the harness does not clear between boots. */
const SUITE_KEYS = [
  'AUTHORIZE_RATE_LIMIT',
  'AUTHORIZE_RATE_LIMIT_LENIENT',
] as const;

const EMAIL = 'scope-catalog@example.test';
const REDIRECT_URI = 'https://app.example.com/callback';
const CONSENT = stepUrn('consent');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

const NOTES_TEXT = { en: 'Read your notes', tr: 'Notlarınızı okusun' };

interface AdminScopeBody {
  id: string;
  scope: string;
  text: Record<string, string>;
  sensitive: boolean;
  clients: 'any_client' | string[];
  system: boolean;
  version: number;
}

interface TokenResponse {
  readonly access_token: string;
  readonly refresh_token?: string;
  readonly scope?: string;
}

/** A token's scopes, as a list, unverified: the token endpoint signed it in this process. */
function scopesOf(token: string): string[] {
  const claims = JSON.parse(
    Buffer.from(defined(token.split('.')[1]), 'base64url').toString('utf8')
  ) as {
    scope?: string;
  };
  return (claims.scope ?? '').split(' ').filter((scope) => scope.length > 0);
}

describe("a realm's scope catalog (#702, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;
  let realm: { id: string; issuer: string };
  let cookie = '';

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        // Sized for humans; a test sends a burst from one address.
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const key of SUITE_KEYS) delete process.env[key];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
    const row = await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!row?.issuer) throw new Error('default realm missing');
    realm = { id: row.id, issuer: row.issuer };
    await registerPasswordAccount(booted.app, EMAIL);
    cookie = (await signInWithPassword(booted.app, EMAIL)).header() as string;
  }, 120_000);

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  // -------------------------------------------------------------------------
  // The admin API
  // -------------------------------------------------------------------------

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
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
      role: { kind: 'built-in', name: role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  const scopesPath = () => `/admin/v1-rc.0/realms/${realm.id}/scopes`;
  const scopePath = (id: string) => `${scopesPath()}/${id}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const path = defined(url.split('?')[0]);
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, path)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** A merge patch of the scope, naming `etag` in If-Match. */
  const patchScope = (
    id: string,
    by: Admin,
    body: Record<string, unknown>,
    etag: string,
    headers: Record<string, string> = {}
  ) =>
    send('PATCH', scopePath(id), by.token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      ...headers,
    });

  /** The scope `scope` of the catalog, as scopes.list answers it, and its ETag. */
  async function listedScope(
    scope: string,
    by: Admin
  ): Promise<AdminScopeBody & { etag: string }> {
    const listed = await send('GET', `${scopesPath()}?limit=100`, by.token);
    expect(listed.statusCode, listed.body).toBe(200);
    const entry = listed
      .json<{ items: AdminScopeBody[] }>()
      .items.find((s) => s.scope === scope);
    if (entry === undefined) throw new Error(`${scope} is not in the catalog`);
    const read = await send('GET', scopePath(entry.id), by.token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = read.headers['etag'];
    if (typeof etag !== 'string')
      throw new Error('scopes.get answered no ETag');
    return { ...read.json<AdminScopeBody>(), etag };
  }

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-702.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;

    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: requester.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return approvalId;
  }

  /** A scope stored in the catalog, as the admin API stores one. */
  async function storedScope(
    scope: string,
    clients: 'any_client' | string[],
    text: Record<string, string> = NOTES_TEXT
  ) {
    const row = await app().repositories.realmScopes.create(realm.id, scope, {
      text,
      sensitive: false,
      anyClient: clients === 'any_client',
      clientIds: clients === 'any_client' ? [] : clients,
    });
    if (row === undefined) throw new Error('the scope was not stored');
    return row;
  }

  // -------------------------------------------------------------------------
  // The browser and the token endpoint
  // -------------------------------------------------------------------------

  /** An operator-provisioned public client with its own scope list. */
  async function createClient(
    clientId: string,
    scopes: string[]
  ): Promise<void> {
    await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: `Client ${clientId}`,
      redirectUris: [REDIRECT_URI],
      scopes,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
  }

  /** The scopes of a consent step: each scope with the words it is shown with. */
  function shownScopes(view: InteractionStepView): Record<string, string> {
    const { scopes } = view.params[CONSENT] as {
      scopes: { scope: string; text?: string }[];
    };
    return Object.fromEntries(
      scopes.map(({ scope, text }) => [scope, text ?? scope])
    );
  }

  /**
   * Run an authorization request of `clientId` from the signed-in browser:
   * the consent step is shown, read and allowed. Returns its scopes and the
   * code. `prompt=consent` shows the step even where an earlier consent
   * covers the request. `remember` ticks "Remember this decision", which a
   * refresh token needs.
   */
  async function authorize(
    clientId: string,
    params: {
      scope: string;
      ui_locales?: string;
      resource?: string;
      remember?: boolean;
    }
  ): Promise<{
    shown: Record<string, string>;
    code: string;
    verifier: string;
  }> {
    const pkce = pkcePair();
    const query = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT_URI,
      scope: params.scope,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state: 'scope-catalog-state',
      prompt: 'consent',
    });
    if (params.ui_locales !== undefined)
      query.set('ui_locales', params.ui_locales);
    if (params.resource !== undefined) query.set('resource', params.resource);
    const response = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${query.toString()}`,
      headers: { cookie },
    });
    expect(response.statusCode, response.body).toBe(302);
    const jar = new CookieJar();
    jar.absorb(cookie.split('; '));
    jar.absorb(response.headers['set-cookie']);
    const interactionId = interactionIdOf(
      response,
      'the authorization request'
    );
    const view = await readInteractionStep(app(), interactionId);
    expect(view.step).toBe(CONSENT);

    const decision = await answerInteractionStep(
      app(),
      { jar, interactionId },
      {
        type: CONSENT,
        decision: 'allow',
        ...(params.remember === true ? { remember: true } : {}),
      }
    );
    expect(decision.statusCode, decision.body).toBe(200);
    const callback = new URL(decision.json<{ location: string }>().location);
    const code = callback.searchParams.get('code');
    if (code === null) throw new Error(`no code in ${callback.toString()}`);
    return { shown: shownScopes(view), code, verifier: pkce.verifier };
  }

  /** `POST /oauth/token` with a form. */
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

  /** Redeem a code as the public client `clientId`. */
  async function exchange(
    clientId: string,
    code: string,
    verifier: string
  ): Promise<TokenResponse> {
    const response = await tokenRequest({
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<TokenResponse>();
  }

  // -------------------------------------------------------------------------

  it('seeds every realm with the system scopes, and discovery advertises the scopes_supported it did before the catalog', async () => {
    const byScope = (a: { scope: string }, b: { scope: string }) =>
      a.scope < b.scope ? -1 : 1;
    const rows = await app().repositories.realmScopes.listByRealm(realm.id);
    expect(
      rows
        .map(({ scope, text, sensitive, anyClient, system }) => ({
          scope,
          text,
          sensitive,
          anyClient,
          system,
        }))
        .sort(byScope)
    ).toEqual(
      SYSTEM_SCOPES.map((entry) => ({
        scope: entry.scope,
        text: entry.text,
        sensitive: false,
        anyClient: true,
        system: true,
      })).sort(byScope)
    );

    for (const url of [
      '/.well-known/openid-configuration',
      '/.well-known/oauth-authorization-server',
    ]) {
      const discovery = await app().inject({ method: 'GET', url });
      expect(discovery.statusCode, discovery.body).toBe(200);
      expect(
        discovery.json<{ scopes_supported: string[] }>().scopes_supported
      ).toEqual(['openid', 'profile', 'email', 'offline_access']);
    }

    // A scope of the catalog open to any client is advertised; one open only
    // to listed clients is not, so its name is not published.
    await storedScope('notes:read', 'any_client');
    await storedScope('payroll:export', ['payroll-app']);
    const discovery = await app().inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
    });
    expect(
      discovery.json<{ scopes_supported: string[] }>().scopes_supported
    ).toEqual(['openid', 'profile', 'email', 'offline_access', 'notes:read']);
  });

  it('never deletes a system scope, and keeps its meaning: only its text changes', async () => {
    const securityAdmin = await adminWith('security-admin');
    const openid = await listedScope('openid', securityAdmin);
    expect(openid).toMatchObject({
      system: true,
      sensitive: false,
      clients: 'any_client',
    });

    const deleted = await send(
      'DELETE',
      scopePath(openid.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': openid.etag,
      }
    );
    expect(deleted.statusCode, deleted.body).toBe(422);
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      securityAdmin.token,
      {
        operation: 'scopes.delete',
        params: { scopeId: openid.id },
        reason: 'The operator asked for it in ticket OPS-702.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(422);
    for (const body of [{ sensitive: true }, { clients: ['notes-app'] }]) {
      const refused = await patchScope(
        openid.id,
        securityAdmin,
        body,
        openid.etag
      );
      expect(refused.statusCode, refused.body).toBe(422);
    }
    // The repository refuses it too, whoever calls it.
    expect(
      await app().repositories.realmScopes.delete(
        realm.id,
        openid.id,
        openid.version
      )
    ).toBe(false);

    const text = {
      text: { en: 'Prove who you are', de: 'Bestätigen, wer Sie sind' },
    };
    const approvalId = await fileAndApprove(
      securityAdmin,
      'scopes.update',
      { scopeId: openid.id },
      text
    );
    const changed = await patchScope(
      openid.id,
      securityAdmin,
      text,
      openid.etag,
      {
        'qauth-approval': approvalId,
      }
    );
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json<AdminScopeBody>()).toMatchObject({
      ...text,
      system: true,
      sensitive: false,
      clients: 'any_client',
    });
  });

  it('refuses qauth:admin:write every change of the catalog and of whom a scope is open to', async () => {
    const stored = await storedScope('notes:read', ['notes-app']);
    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith(
      'security-admin',
      'qauth:admin:read qauth:admin:write'
    );
    const { etag } = await listedScope('notes:read', writer);

    const refused = [
      await send('POST', scopesPath(), writer.token, {
        scope: 'notes:write',
        text: { en: 'Change your notes' },
        clients: 'any_client',
      }),
      await patchScope(
        stored.id,
        writer,
        { clients: ['notes-app', 'other-app'] },
        etag
      ),
      await patchScope(stored.id, writer, { clients: 'any_client' }, etag),
      await patchScope(
        stored.id,
        writer,
        { text: { en: 'Read every note' } },
        etag
      ),
      await send('DELETE', scopePath(stored.id), writer.token, undefined, {
        'if-match': etag,
      }),
    ];
    for (const response of refused) {
      expect(response.statusCode, response.body).toBe(403);
      expect(response.headers['www-authenticate']).toContain(
        'error="insufficient_scope"'
      );
      expect(response.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
    }
    expect(
      (await app().repositories.realmScopes.findById(realm.id, stored.id))
        ?.version
    ).toBe(1);
    expect(
      (await app().repositories.realmScopes.listByRealm(realm.id)).map(
        (row) => row.scope
      )
    ).not.toContain('notes:write');
  });

  it('drops a scope of the catalog from an authorization request of a client it is not open to, though the client lists it', async () => {
    await storedScope('notes:read', ['notes-app']);
    await createClient('notes-app', ['openid', 'notes:read']);
    await createClient('other-app', ['openid', 'notes:read']);

    const other = await authorize('other-app', { scope: 'openid notes:read' });
    expect(Object.keys(other.shown)).toEqual(['openid']);
    const otherTokens = await exchange('other-app', other.code, other.verifier);
    expect(scopesOf(otherTokens.access_token)).toEqual(['openid']);

    const opened = await authorize('notes-app', { scope: 'openid notes:read' });
    expect(opened.shown['notes:read']).toBe(NOTES_TEXT.en);
    const openedTokens = await exchange(
      'notes-app',
      opened.code,
      opened.verifier
    );
    expect(scopesOf(openedTokens.access_token).sort()).toEqual([
      'notes:read',
      'openid',
    ]);
  });

  it('narrows a scope a registered resource defines too, when the catalog holds it', async () => {
    const resource = 'https://docs.example.com/mcp';
    await app().repositories.protectedResources.create(realm.id, resource, {
      scopes: [
        {
          scope: 'docs:read',
          text: { en: 'Read your documents' },
          sensitive: false,
        },
      ],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
    });
    await storedScope('docs:read', ['other-app']);
    await createClient('notes-app', ['openid']);
    await createClient('other-app', ['openid']);

    // The resource is open to every client; the catalog only to other-app.
    const closed = await authorize('notes-app', {
      scope: 'openid docs:read',
      resource,
    });
    expect(Object.keys(closed.shown)).toEqual(['openid']);
    const closedTokens = await exchange(
      'notes-app',
      closed.code,
      closed.verifier
    );
    expect(scopesOf(closedTokens.access_token)).toEqual(['openid']);

    const open = await authorize('other-app', {
      scope: 'openid docs:read',
      resource,
    });
    // The resource's own text, which a scope it defines keeps.
    expect(open.shown['docs:read']).toBe('Read your documents');
    const openTokens = await exchange('other-app', open.code, open.verifier);
    expect(scopesOf(openTokens.access_token).sort()).toEqual([
      'docs:read',
      'openid',
    ]);
  });

  it('refuses a token request for a scope of the catalog that is not open to the client', async () => {
    const stored = await storedScope('reports:run', ['someone-else']);
    await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: 'reporter',
      clientSecretHash:
        await app().passwordHasher.hashPassword('reporter-secret'),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Reporter',
      redirectUris: [],
      // Its own list holds the scope; the catalog does not open it to it.
      scopes: ['reports:run'],
      grantTypes: ['client_credentials'],
      audience: ['https://reports.example.com/api'],
      enabled: true,
    });
    const machineToken = () =>
      tokenRequest({
        grant_type: 'client_credentials',
        client_id: 'reporter',
        client_secret: 'reporter-secret',
        scope: 'reports:run',
        resource: 'https://reports.example.com/api',
      });

    const refused = await machineToken();
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_scope' });

    await app().repositories.realmScopes.update(
      realm.id,
      stored.id,
      {
        text: NOTES_TEXT,
        sensitive: false,
        anyClient: false,
        clientIds: ['reporter'],
      },
      stored.version
    );
    const granted = await machineToken();
    expect(granted.statusCode, granted.body).toBe(200);
    expect(scopesOf(granted.json<TokenResponse>().access_token)).toEqual([
      'reports:run',
    ]);
  });

  it('refuses a refresh that would carry a scope the catalog no longer opens to the client', async () => {
    const stored = await storedScope('notes:read', ['notes-app']);
    await createClient('notes-app', ['openid', 'offline_access', 'notes:read']);
    const { code, verifier } = await authorize('notes-app', {
      scope: 'openid offline_access notes:read',
      remember: true,
    });
    const tokens = await exchange('notes-app', code, verifier);
    expect(tokens.refresh_token).toEqual(expect.any(String));

    await app().repositories.realmScopes.update(
      realm.id,
      stored.id,
      {
        text: NOTES_TEXT,
        sensitive: false,
        anyClient: false,
        clientIds: ['someone-else'],
      },
      stored.version
    );
    const refreshed = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: tokens.refresh_token as string,
      client_id: 'notes-app',
    });
    expect(refreshed.statusCode, refreshed.body).toBe(400);
    expect(refreshed.json()).toMatchObject({ error: 'invalid_scope' });
  });

  it("shows a scope's consent text in the user's locale, and the English one when the catalog holds none for it", async () => {
    await storedScope('notes:read', 'any_client');
    await createClient('notes-app', ['openid', 'notes:read']);

    const turkish = await authorize('notes-app', {
      scope: 'openid notes:read',
      ui_locales: 'tr',
    });
    expect(turkish.shown['notes:read']).toBe(NOTES_TEXT.tr);
    const german = await authorize('notes-app', {
      scope: 'openid notes:read',
      ui_locales: 'de',
    });
    expect(german.shown['notes:read']).toBe(NOTES_TEXT.en);
    const none = await authorize('notes-app', { scope: 'openid notes:read' });
    expect(none.shown['notes:read']).toBe(NOTES_TEXT.en);
  });

  it("adds a scope through the admin API, opens it to one client, and that client's consent step shows it", async () => {
    await createClient('notes-app', ['openid', 'notes:read']);
    await createClient('other-app', ['openid', 'notes:read']);
    const securityAdmin = await adminWith('security-admin');
    const body = {
      scope: 'notes:read',
      text: { en: 'Read your notes' },
      sensitive: false,
      clients: ['other-app'],
    };

    const unapproved = await send(
      'POST',
      scopesPath(),
      securityAdmin.token,
      body
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const created = await send(
      'POST',
      scopesPath(),
      securityAdmin.token,
      body,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'scopes.create',
          {},
          body
        ),
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    const scope = created.json<AdminScopeBody>();
    expect(scope).toMatchObject({ ...body, system: false, version: 1 });

    // Opened to other-app only: notes-app, which lists it, no longer gets it.
    expect(
      Object.keys(
        (await authorize('notes-app', { scope: 'openid notes:read' })).shown
      )
    ).toEqual(['openid']);

    const patch = { clients: ['notes-app'] };
    const changed = await patchScope(
      scope.id,
      securityAdmin,
      patch,
      `"${scope.version}"`,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'scopes.update',
          { scopeId: scope.id },
          patch
        ),
      }
    );
    expect(changed.statusCode, changed.body).toBe(200);
    const { shown } = await authorize('notes-app', {
      scope: 'openid notes:read',
    });
    expect(shown['notes:read']).toBe('Read your notes');

    // Each write is in the realm's admin audit log as a security operation.
    const { rows } = await app().dbPool.query<{
      operation_id: string;
      operation_class: string;
    }>(
      `SELECT operation_id, operation_class FROM admin_audit_log
        WHERE realm_id = $1 AND operation_id LIKE 'scopes.%' AND outcome = 'succeeded'
        ORDER BY seq`,
      [realm.id]
    );
    expect(rows).toEqual([
      { operation_id: 'scopes.create', operation_class: 'security' },
      { operation_id: 'scopes.update', operation_class: 'security' },
    ]);
  });
});
