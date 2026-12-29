import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A DEVELOPER'S RESOURCE SERVER, END TO END (#605, ADR-020 §3, ADR-012,
 * ADR-019 Decision 7).
 *
 * The real app boots with Postgres and Redis, and its admin listener with the
 * server's own operation registry. Covers the acceptance criteria of #605 that
 * need a server:
 *
 * 1. A developer sees only their own resource servers: another developer's
 *    is 404 on every route, as one that does not exist is.
 * 2. While the realm asks for approval, a new resource server is pending, and
 *    a token request naming it is answered as if no one had registered it.
 * 3. Once an admin approves it through the admin API, its developer is told
 *    by mail. One that is changed after waits again, and a request naming it
 *    is refused with `invalid_target` until an admin approves it.
 * 4. An indicator with a fragment, one the realm already registered and one
 *    that is not `https` in a production realm are refused, and so are an
 *    indicator a client of the realm already names as its audience and a
 *    scope another party's client or resource server already holds.
 * 5. With the realm's approval policy off, a new resource server is approved
 *    at once.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const RESOURCE_SERVERS = '/developer/v1-rc.1/resource-servers';
const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

const NOTES = 'https://notes.example.com/mcp';
const NOTES_READ = { scope: 'notes:read', text: { en: 'Read your notes' } };

/** The machine client that asks for a token naming the resource server. */
const MACHINE = {
  clientId: 'notes-agent',
  secret: 'notes-agent-secret',
  scope: 'reports:run',
};

interface ResourceServerBody {
  id: string;
  resource: string;
  name: string;
  scopes: { scope: string; text: Record<string, string>; sensitive: boolean }[];
  status: 'pending' | 'approved' | 'rejected' | 'disabled';
}

/** One engine mail the server sent, as the transport was handed it. */
interface SentMail {
  realmId: string;
  to: string;
  mail: EngineMail;
}

describe("a developer's resource server (#605, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;
  let accounts = 0;
  const sent: SentMail[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
    // The admin listener holds the same mail sender as the app.
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realmId,
      to,
      mail: EngineMail,
      context
    ) => {
      sent.push({ realmId, to, mail });
      return original(realmId, to, mail, context);
    };
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    sent.length = 0;
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function defaultRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A verified account, with the token the developer portal holds for it. */
  async function developer(): Promise<{
    email: string;
    userId: string;
    token: string;
  }> {
    const email = `resource-dev-${++accounts}-${Date.now()}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    return { email, userId, token: await developerPortalToken(app(), userId) };
  }

  function call(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    options: { payload?: unknown; headers?: Record<string, string> } = {}
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: { authorization: `Bearer ${token}`, ...options.headers },
      ...(options.payload === undefined
        ? {}
        : { payload: options.payload as object }),
    });
  }

  function register(
    token: string,
    body: { resource: string; name?: string; scopes?: unknown[] }
  ): Promise<LightMyRequestResponse> {
    return call('POST', RESOURCE_SERVERS, token, {
      payload: { name: 'Notes MCP server', scopes: [NOTES_READ], ...body },
    });
  }

  /** A machine client of the default realm whose tokens may name `resource`. */
  async function machineClient(resource: string): Promise<void> {
    const realm = await defaultRealm();
    await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: MACHINE.clientId,
      clientSecretHash: await app().passwordHasher.hashPassword(MACHINE.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Notes agent',
      redirectUris: [],
      // A machine token needs a scope (RFC 9700): one of its own.
      scopes: [MACHINE.scope],
      grantTypes: ['client_credentials'],
      audience: [resource],
      enabled: true,
    });
  }

  /** The machine client's token request naming `resource`. */
  function tokenRequest(resource: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE.clientId,
        client_secret: MACHINE.secret,
        scope: MACHINE.scope,
        resource,
      }).toString(),
    });
  }

  /** A security admin of the default realm: its token and its account as an approver. */
  async function securityAdmin() {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    return { token, approver: { realmId: realm.id, accountId: userId } };
  }

  /** A call to the admin listener with `token` under the `DPoP` scheme (#520). */
  async function adminSend(
    method: 'GET' | 'POST' | 'PATCH',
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

  /**
   * Set the resource server's status through the admin API, as an admin does:
   * the change filed, approved with the test factor and applied against the
   * version read.
   */
  async function reviewAsAdmin(
    id: string,
    status: 'approved' | 'rejected'
  ): Promise<LightMyRequestResponse> {
    const realm = await defaultRealm();
    const by = await securityAdmin();
    const path = `/admin/v1-rc.0/realms/${realm.id}/resource-servers/${id}`;
    const read = await adminSend('GET', path, by.token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = String(read.headers['etag']);
    const body = { status };
    const filed = await adminSend(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      by.token,
      {
        operation: 'resourceServers.update',
        params: { resourceServerId: id },
        body,
        reason: 'The developer asked for a review in ticket OPS-605.',
      }
    );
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
    return adminSend('PATCH', path, by.token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      'qauth-approval': approvalId,
    });
  }

  /** Wait until the server has handed the transport a mail `match` accepts, and answer it. */
  async function mailMatching(
    match: (mail: SentMail) => boolean
  ): Promise<SentMail> {
    const deadline = Date.now() + 5_000;
    for (;;) {
      const found = sent.find(match);
      if (found !== undefined) return found;
      if (Date.now() > deadline) {
        throw new Error(
          `no such mail; sent: ${JSON.stringify(sent.map(({ to, mail }) => ({ to, template: mail.template })))}`
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }

  it("shows a developer only their own resource servers: another developer's is 404 on every route", async () => {
    const owner = await developer();
    const other = await developer();
    const created = await register(owner.token, { resource: NOTES });
    expect(created.statusCode, created.body).toBe(201);
    const server = created.json<ResourceServerBody>();
    const path = `${RESOURCE_SERVERS}/${server.id}`;

    const own = await call('GET', path, owner.token);
    expect(own.statusCode, own.body).toBe(200);
    expect(own.json<ResourceServerBody>()).toMatchObject({
      resource: NOTES,
      status: 'pending',
    });
    const ownList = await call('GET', RESOURCE_SERVERS, owner.token);
    expect(
      ownList.json<{ items: ResourceServerBody[] }>().items.map(({ id }) => id)
    ).toEqual([server.id]);

    const missingId = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81';
    const missing = await call(
      'GET',
      `${RESOURCE_SERVERS}/${missingId}`,
      other.token
    );
    expect(missing.statusCode).toBe(404);
    // The same answer as for an id that does not exist: only the id the
    // request named and the request's own trace id differ.
    const asMissing = (body: Record<string, unknown>) => ({
      ...(JSON.parse(
        JSON.stringify(body).replaceAll(server.id, missingId)
      ) as Record<string, unknown>),
      trace_id: 'trace',
    });
    const answers = [
      await call('GET', path, other.token),
      await call('PATCH', path, other.token, {
        payload: JSON.stringify({ name: 'Taken over' }),
        headers: {
          'content-type': MERGE_PATCH,
          'if-match': String(own.headers['etag']),
        },
      }),
      await call('DELETE', path, other.token),
    ];
    for (const answer of answers) {
      expect(answer.statusCode, answer.body).toBe(404);
      expect(asMissing(answer.json())).toEqual(asMissing(missing.json()));
    }
    const otherList = await call('GET', RESOURCE_SERVERS, other.token);
    expect(otherList.statusCode, otherList.body).toBe(200);
    expect(otherList.json<{ items: unknown[] }>().items).toEqual([]);

    // The other developer's calls changed nothing.
    const after = await call('GET', path, owner.token);
    expect(after.json()).toEqual(own.json());
  });

  it('changes nothing for the tokens of its URL until an admin approves it, and tells its developer', async () => {
    const owner = await developer();
    const created = await register(owner.token, { resource: NOTES });
    expect(created.statusCode, created.body).toBe(201);
    const server = created.json<ResourceServerBody>();
    expect(server.status).toBe('pending');
    // An operator's client for it, made once it is registered.
    await machineClient(NOTES);

    const before = await tokenRequest(NOTES);
    expect(before.statusCode, before.body).toBe(200);

    const approved = await reviewAsAdmin(server.id, 'approved');
    expect(approved.statusCode, approved.body).toBe(200);
    expect(approved.json()).toMatchObject({
      status: 'approved',
      owner: owner.userId,
    });

    const answered = await tokenRequest(NOTES);
    expect(answered.statusCode, answered.body).toBe(200);
    const read = await call(
      'GET',
      `${RESOURCE_SERVERS}/${server.id}`,
      owner.token
    );
    expect(read.json<ResourceServerBody>().status).toBe('approved');

    const notice = await mailMatching(
      ({ mail }) => mail.template === 'resource_server_reviewed'
    );
    expect(notice).toMatchObject({
      to: owner.email,
      mail: { template: 'resource_server_reviewed', outcome: 'approved' },
    });
  });

  it('changes nothing for the tokens of its URL once rejected, tells its developer (#705), and stops them once disabled', async () => {
    const owner = await developer();
    const created = await register(owner.token, { resource: NOTES });
    expect(created.statusCode, created.body).toBe(201);
    const server = created.json<ResourceServerBody>();
    expect(server.status).toBe('pending');
    await machineClient(NOTES);

    const rejected = await reviewAsAdmin(server.id, 'rejected');
    expect(rejected.statusCode, rejected.body).toBe(200);
    expect(rejected.json()).toMatchObject({
      status: 'rejected',
      owner: owner.userId,
    });

    const answered = await tokenRequest(NOTES);
    expect(answered.statusCode, answered.body).toBe(200);
    const read = await call(
      'GET',
      `${RESOURCE_SERVERS}/${server.id}`,
      owner.token
    );
    expect(read.json<ResourceServerBody>().status).toBe('rejected');

    const notice = await mailMatching(
      ({ mail }) => mail.template === 'resource_server_reviewed'
    );
    expect(notice).toMatchObject({
      to: owner.email,
      mail: { template: 'resource_server_reviewed', outcome: 'rejected' },
    });

    // An admin who wants no token issued for the URL disables it.
    await app().dbPool.query(
      "UPDATE protected_resources SET status = 'disabled' WHERE id = $1",
      [server.id]
    );
    const refused = await tokenRequest(NOTES);
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_target' });
  });

  it('refuses an indicator with a fragment, one the realm already registered, and one that is not https in a production realm', async () => {
    const owner = await developer();
    const other = await developer();
    expect((await register(owner.token, { resource: NOTES })).statusCode).toBe(
      201
    );

    for (const resource of [
      'https://notes.example.com/mcp#tools',
      // resource-guard accepts only the audience without the slash.
      'https://notes.example.com/mcp/',
      'http://notes.example.com/mcp',
      // Loopback http is for a development realm; the default realm is production.
      'http://localhost:8088/mcp',
    ]) {
      const answer = await register(owner.token, { resource });
      expect(answer.statusCode, `${resource}: ${answer.body}`).toBe(422);
      expect(answer.json()).toMatchObject({
        code: 'unprocessable_content',
        errors: [expect.objectContaining({ pointer: '/resource' })],
      });
    }

    for (const token of [owner.token, other.token]) {
      const duplicate = await register(token, { resource: NOTES });
      expect(duplicate.statusCode, duplicate.body).toBe(409);
    }
    const realm = await defaultRealm();
    const rows = await app().repositories.protectedResources.listByRealm(
      realm.id
    );
    expect(rows.map((row) => row.resource)).toEqual([NOTES]);
  });

  it("refuses an indicator a client already names as its audience, and a scope another party's client or resource server holds", async () => {
    const owner = await developer();
    const other = await developer();
    const REPORTS = 'https://reports.example.com/mcp';
    // An operator's client whose tokens name REPORTS today, and list reports:run.
    await machineClient(REPORTS);

    const inUse = await register(owner.token, { resource: REPORTS });
    expect(inUse.statusCode, inUse.body).toBe(409);
    const response = await tokenRequest(REPORTS);
    expect(response.statusCode, response.body).toBe(200);

    const listed = await register(owner.token, {
      resource: NOTES,
      scopes: [
        NOTES_READ,
        { scope: MACHINE.scope, text: { en: 'Run your reports' } },
      ],
    });
    expect(listed.statusCode, listed.body).toBe(422);
    expect(listed.json()).toMatchObject({
      code: 'unprocessable_content',
      errors: [expect.objectContaining({ pointer: '/scopes/1/scope' })],
    });

    expect((await register(owner.token, { resource: NOTES })).statusCode).toBe(
      201
    );
    // The same developer's second server may define the same scope; another's may not.
    const own = await register(owner.token, {
      resource: 'https://notes-2.example.com/mcp',
    });
    expect(own.statusCode, own.body).toBe(201);
    const taken = await register(other.token, {
      resource: 'https://memo.example.com/mcp',
    });
    expect(taken.statusCode, taken.body).toBe(422);
    expect(taken.json()).toMatchObject({
      errors: [expect.objectContaining({ pointer: '/scopes/0/scope' })],
    });

    // A change may not add one either.
    const server = own.json<ResourceServerBody>();
    const read = await call(
      'GET',
      `${RESOURCE_SERVERS}/${server.id}`,
      owner.token
    );
    const added = await call(
      'PATCH',
      `${RESOURCE_SERVERS}/${server.id}`,
      owner.token,
      {
        payload: JSON.stringify({
          scopes: [
            NOTES_READ,
            { scope: MACHINE.scope, text: { en: 'Run your reports' } },
          ],
        }),
        headers: {
          'content-type': MERGE_PATCH,
          'if-match': String(read.headers['etag']),
        },
      }
    );
    expect(added.statusCode, added.body).toBe(422);
  });

  it('keeps the tokens of a URL in use when someone registers it, and withholds one approved before and pending again', async () => {
    const owner = await developer();
    const realm = await defaultRealm();
    // The client asks for the URL in each request: nothing stored names it.
    await machineClient(NOTES);
    await app().dbPool.query(
      'UPDATE oauth_clients SET audience = NULL WHERE client_id = $1',
      [MACHINE.clientId]
    );
    const created = await register(owner.token, { resource: NOTES });
    expect(created.statusCode, created.body).toBe(201);
    const rows = await app().repositories.protectedResources.listByRealm(
      realm.id
    );
    expect(rows[0]).toMatchObject({ status: 'pending', vouched: false });

    const { id } = created.json<ResourceServerBody>();
    expect((await reviewAsAdmin(id, 'approved')).statusCode).toBe(200);
    await app().dbPool.query(
      'UPDATE oauth_clients SET audience = $1::jsonb WHERE client_id = $2',
      [JSON.stringify([NOTES]), MACHINE.clientId]
    );
    // A developer's change of an approved one waits for an admin again.
    const read = await call('GET', `${RESOURCE_SERVERS}/${id}`, owner.token);
    const changed = await call(
      'PATCH',
      `${RESOURCE_SERVERS}/${id}`,
      owner.token,
      {
        payload: JSON.stringify({
          scopes: [NOTES_READ, { scope: 'notes:write', text: { en: 'Write' } }],
        }),
        headers: {
          'content-type': MERGE_PATCH,
          'if-match': String(read.headers['etag']),
        },
      }
    );
    expect(changed.json()).toMatchObject({ status: 'pending' });
    const refused = await tokenRequest(NOTES);
    expect(refused.json()).toMatchObject({ error: 'invalid_target' });
  });

  it("refuses the realm's issuer and what the auth server answers under it", async () => {
    const owner = await developer();
    const { issuer } = await defaultRealm();
    for (const resource of [issuer, `${issuer}/oauth/userinfo`]) {
      const answer = await register(owner.token, { resource });
      expect(answer.statusCode, `${resource}: ${answer.body}`).toBe(422);
      expect(answer.json()).toMatchObject({
        errors: [expect.objectContaining({ pointer: '/resource' })],
      });
    }
  });

  it("starts a resource server approved when the realm's approval policy is off", async () => {
    const realm = await defaultRealm();
    const current = await app().policyStore.get(realm.id);
    if (current === undefined)
      throw new Error('no policies for the default realm');
    await app().policyStore.update(
      realm.id,
      { resourceServers: { approvalRequired: false } },
      { expectedVersion: current.version }
    );
    app().realmHostCache.clear();

    const owner = await developer();
    const created = await register(owner.token, { resource: NOTES });
    expect(created.statusCode, created.body).toBe(201);
    expect(created.json<ResourceServerBody>().status).toBe('approved');
    await machineClient(NOTES);
    expect((await tokenRequest(NOTES)).statusCode).toBe(200);

    // No admin vouched for it: a client whose metadata document is at that
    // URL is still one the realm resolves. Once disabled, it is not.
    const { id } = created.json<ResourceServerBody>();
    // Imported here: the module reads the environment the harness sets.
    const { isReservedCimdClientId } =
      await import('./helpers/client-resolution');
    const realmRow = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realmRow) throw new Error('default realm missing');
    const reserved = () => isReservedCimdClientId(app(), realmRow, NOTES);
    expect(await reserved()).toBe(false);
    await app().dbPool.query(
      "UPDATE protected_resources SET status = 'disabled' WHERE id = $1",
      [id]
    );
    expect(await reserved()).toBe(true);
  });
});
