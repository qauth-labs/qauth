import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { plantTree } from '../testing/planted-trees';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE CLIENT OPERATIONS OF THE ADMIN API (#632, ADR-020 §3, ADR-019 Decision
 * 7, ADR-012), against a real Postgres and Redis: every client of a realm
 * listed and read, whoever owns it, while the developer API still lists a
 * developer's own; the write scope refused every security field; a client
 * lifetime longer than the realm's refused; a CIMD client read-only, its
 * refusal naming the document; no answer carrying a secret hash; a client
 * of another realm not found; a registration, a security change, a
 * suspension and a deletion filed, approved and run; and what an agent type may
 * start and hold given only once approved (#1741).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

/** The hash the stored clients carry: it must never come back, in any form. */
const SECRET_HASH = `$argon2id$v=19$m=19456,t=2,p=1$${'c2FsdC1vZi10aGUtdGVzdA'}$never-returned-${randomUUID()}`;

/** The access token lifetime of the default realm (`ACCESS_TOKEN_LIFESPAN`'s default). */
const REALM_ACCESS_LIFETIME = 900;
/** Its refresh token lifetime (`REFRESH_TOKEN_LIFESPAN`'s default). */
const REALM_REFRESH_LIFETIME = 604_800;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

interface EventRow {
  type: string;
  actor_type: string;
  actor_id: string | null;
  subject_id: string;
  data: Record<string, unknown>;
}

interface ClientBody {
  id: string;
  client_id: string;
  name: string;
  developerId: string | null;
  metadataDocument: string | null;
  redirectUris: string[];
  tokenEndpointAuthMethod: string;
  suspended: boolean;
  enabled: boolean;
  firstPartyProfile: string | null;
  accessTokenLifespanSeconds: number | null;
  clientSecret?: string;
}

describe('the admin client operations (#632, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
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

  /** A second realm, which the admins of the default realm hold nothing on. */
  async function otherRealm(): Promise<string> {
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      {
        name: `other-${randomUUID()}`,
        issuer: `https://${host}`,
        enabled: true,
      },
      host
    );
    return realm.id;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
    scope = ALL_ADMIN_SCOPES
  ) {
    const realm = await defaultRealm();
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

  /** An admin of the default realm with a custom role that holds `permissionIds`. */
  async function adminWithPermissions(
    permissionIds: readonly string[]
  ): Promise<Admin> {
    const realm = await defaultRealm();
    const role = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: `role-${randomUUID().slice(0, 8)}`,
      permissionIds: [...permissionIds],
    });
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'custom', roleId: role.id },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  /** A client stored as another path stores it: a developer's, an operator's, a CIMD one. */
  async function storedClient(
    realmId: string,
    overrides: Record<string, unknown> = {}
  ) {
    const row = await app().repositories.oauthClients.create({
      realmId,
      clientId: `client-${randomUUID()}`,
      clientSecretHash: SECRET_HASH,
      name: 'Stored client',
      redirectUris: ['https://stored.example.com/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      scopes: ['openid'],
      tokenEndpointAuthMethod: 'client_secret_basic',
      ...overrides,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
    return row;
  }

  const clientsPath = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/clients`;
  const clientPath = (realmId: string, id: string) =>
    `${clientsPath(realmId)}/${id}`;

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

  /** A merge patch of the client, naming `etag` in If-Match. */
  const patchClient = (
    realmId: string,
    id: string,
    by: Admin,
    body: Record<string, unknown>,
    etag: string,
    headers: Record<string, string> = {}
  ) =>
    send('PATCH', clientPath(realmId, id), by.token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      ...headers,
    });

  /** The client's ETag, as clients.get answers it. */
  async function etagOf(
    realmId: string,
    id: string,
    by: Admin
  ): Promise<string> {
    const read = await send('GET', clientPath(realmId, id), by.token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = read.headers['etag'];
    if (typeof etag !== 'string')
      throw new Error('clients.get answered no ETag');
    return etag;
  }

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    realmId: string,
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-632.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;

    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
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

  async function clientEvents(
    realmId: string,
    subject: string
  ): Promise<EventRow[]> {
    const { rows } = await app().dbPool.query<EventRow>(
      `SELECT type, actor_type, actor_id, subject_id, data
         FROM events WHERE realm_id = $1 AND subject_id = $2 ORDER BY seq`,
      [realmId, subject]
    );
    return rows;
  }

  async function storedRow(id: string) {
    const { rows } = await app().dbPool.query<{
      name: string;
      redirect_uris: string[];
      client_secret_hash: string;
      suspended: boolean;
      access_token_lifespan_seconds: number | null;
      not_valid_before: string | null;
    }>(
      `SELECT name, redirect_uris, client_secret_hash, suspended, access_token_lifespan_seconds,
              not_valid_before
         FROM oauth_clients WHERE id = $1`,
      [id]
    );
    return rows[0];
  }

  /** Whether `response` carries a secret hash, the stored one or any member named so. */
  const carriesSecretHash = (response: LightMyRequestResponse): boolean =>
    response.body.includes(SECRET_HASH) ||
    /secret_?hash/i.test(response.body) ||
    response.body.includes('$argon2');

  it("lists every client of the realm, with and without a developer, and the developer's own list is unchanged", async () => {
    const realm = await defaultRealm();
    const developerId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    const owned = await storedClient(realm.id, {
      name: 'Owned by a developer',
      developerId,
    });
    const operated = await storedClient(realm.id, {
      name: 'Run by the operator',
      provisionedByOperator: true,
    });
    const elsewhere = await storedClient(await otherRealm(), {
      name: 'Of another realm',
    });
    const viewer = await adminWith('viewer', 'qauth:admin:read');

    const listed = await send(
      'GET',
      `${clientsPath(realm.id)}?limit=100`,
      viewer.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(listed.headers['cache-control']).toBe('no-store');
    const items = listed.json<{
      items: ClientBody[];
      nextCursor: string | null;
    }>().items;
    const ids = items.map((item) => item.id);
    expect(ids).toEqual(expect.arrayContaining([owned.id, operated.id]));
    expect(ids).not.toContain(elsewhere.id);
    expect(items.find((item) => item.id === owned.id)).toMatchObject({
      developerId,
    });
    expect(items.find((item) => item.id === operated.id)).toMatchObject({
      developerId: null,
    });
    expect(carriesSecretHash(listed)).toBe(false);

    // The search keeps the clients whose name or client_id holds the text.
    const searched = await send(
      'GET',
      `${clientsPath(realm.id)}?q=${encodeURIComponent('by the operator')}`,
      viewer.token
    );
    expect(searched.statusCode, searched.body).toBe(200);
    expect(
      searched.json<{ items: ClientBody[] }>().items.map((item) => item.id)
    ).toEqual([operated.id]);

    // The agent types alone, or every other client (#1741).
    const agentType = await storedClient(realm.id, {
      isAgent: true,
      maxAgentMode: 'readonly',
    });
    const withoutMode = await storedClient(realm.id, { isAgent: true });
    const ofType = async (is: boolean) =>
      (
        await send(
          'GET',
          `${clientsPath(realm.id)}?agentType=${String(is)}&limit=100`,
          viewer.token
        )
      )
        .json<{ items: ClientBody[] }>()
        .items.map((item) => item.id);
    expect(await ofType(true)).toEqual([agentType.id]);
    expect(await ofType(false)).toEqual(
      expect.arrayContaining([owned.id, operated.id, withoutMode.id])
    );
    expect(await ofType(false)).not.toContain(agentType.id);

    // The developer API lists the developer's own client, and only it.
    const developerToken = await signTestAccessToken(
      app(),
      { id: realm.id },
      {
        sub: developerId,
        clientId: 'developer-portal',
        aud: DEVELOPER_AUDIENCE,
        scope: 'qauth:developer:read',
      }
    );
    const own = await app().inject({
      method: 'GET',
      url: '/developer/v1-rc.1/clients',
      headers: { authorization: `Bearer ${developerToken}` },
    });
    expect(own.statusCode, own.body).toBe(200);
    expect(
      own.json<{ items: { id: string }[] }>().items.map((item) => item.id)
    ).toEqual([owned.id]);
  });

  it('refuses qauth:admin:write a change of the redirect URIs, the authentication method or first-party trust', async () => {
    const realm = await defaultRealm();
    const client = await storedClient(realm.id, {
      provisionedByOperator: true,
    });
    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith(
      'security-admin',
      'qauth:admin:read qauth:admin:write'
    );
    const etag = await etagOf(realm.id, client.id, writer);

    for (const body of [
      { redirectUris: ['https://attacker.example/callback'] },
      { tokenEndpointAuthMethod: 'none' },
      {
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://stored.example.com/jwks.json',
        firstPartyProfile: 'web_redirect',
        firstPartyReason: 'The operator runs it.',
      },
      // Mixed with a general field, the patch needs both scopes.
      { name: 'Renamed', redirectUris: ['https://attacker.example/callback'] },
    ]) {
      const refused = await patchClient(
        realm.id,
        client.id,
        writer,
        body,
        etag
      );
      expect(refused.statusCode, JSON.stringify(body)).toBe(403);
      expect(refused.headers['www-authenticate']).toContain(
        'error="insufficient_scope"'
      );
      expect(refused.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
    }
    expect(await storedRow(client.id)).toMatchObject({
      name: 'Stored client',
      redirect_uris: ['https://stored.example.com/callback'],
    });

    // A general field is the write scope's.
    const renamed = await patchClient(
      realm.id,
      client.id,
      writer,
      { name: 'Renamed' },
      etag
    );
    expect(renamed.statusCode, renamed.body).toBe(200);
    expect(renamed.json<ClientBody>().name).toBe('Renamed');
    expect(renamed.headers['etag']).not.toBe(etag);
    expect(carriesSecretHash(renamed)).toBe(false);
    expect(await clientEvents(realm.id, client.clientId)).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:client.updated:v1-rc.0',
        actor_type: 'user',
        actor_id: writer.userId,
        data: { fields: ['name'] },
      }),
    ]);
  });

  it('changes the redirect URIs once a security admin’s change is approved, and only then', async () => {
    const realm = await defaultRealm();
    const client = await storedClient(realm.id, {
      provisionedByOperator: true,
    });
    const securityAdmin = await adminWith('security-admin');
    const etag = await etagOf(realm.id, client.id, securityAdmin);
    const body = { redirectUris: ['https://stored.example.com/new-callback'] };

    const unapproved = await patchClient(
      realm.id,
      client.id,
      securityAdmin,
      body,
      etag
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    // The preview says what the save would need, and writes nothing.
    const preview = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/preview`,
      securityAdmin.token,
      JSON.stringify(body),
      { 'content-type': MERGE_PATCH }
    );
    expect(preview.statusCode, preview.body).toBe(200);
    expect(preview.json()).toMatchObject({
      etag,
      class: 'security',
      approvalRequired: true,
      changes: [{ path: 'redirectUris', direction: 'loosening' }],
    });

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.update',
      { clientId: client.id },
      body
    );
    const done = await patchClient(
      realm.id,
      client.id,
      securityAdmin,
      body,
      etag,
      {
        'qauth-approval': approvalId,
      }
    );
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json<ClientBody>().redirectUris).toEqual([
      'https://stored.example.com/new-callback',
    ]);
    expect(await storedRow(client.id)).toMatchObject({
      redirect_uris: ['https://stored.example.com/new-callback'],
    });
  });

  it("refuses a client token lifetime longer than the realm's, and takes a shorter one as a write", async () => {
    const realm = await defaultRealm();
    const client = await storedClient(realm.id);
    const writer = await adminWith(
      'editor',
      'qauth:admin:read qauth:admin:write'
    );
    const etag = await etagOf(realm.id, client.id, writer);

    const longer = await patchClient(
      realm.id,
      client.id,
      writer,
      { accessTokenLifespanSeconds: REALM_ACCESS_LIFETIME + 1 },
      etag
    );
    expect(longer.statusCode, longer.body).toBe(422);
    expect(longer.json()).toMatchObject({
      code: 'unprocessable_content',
      errors: [
        expect.objectContaining({ pointer: '/accessTokenLifespanSeconds' }),
      ],
    });
    const longerRefresh = await patchClient(
      realm.id,
      client.id,
      writer,
      { refreshTokenLifespanSeconds: REALM_REFRESH_LIFETIME + 1 },
      etag
    );
    expect(longerRefresh.statusCode, longerRefresh.body).toBe(422);
    expect(await storedRow(client.id)).toMatchObject({
      access_token_lifespan_seconds: null,
    });

    const shorter = await patchClient(
      realm.id,
      client.id,
      writer,
      { accessTokenLifespanSeconds: 300 },
      etag
    );
    expect(shorter.statusCode, shorter.body).toBe(200);
    expect(shorter.json<ClientBody>().accessTokenLifespanSeconds).toBe(300);
    expect(await storedRow(client.id)).toMatchObject({
      access_token_lifespan_seconds: 300,
    });
  });

  it('keeps a CIMD client read-only, and names its document in the refusal', async () => {
    const realm = await defaultRealm();
    const document = `https://app-${randomUUID().slice(0, 8)}.example.com/oauth/client.json`;
    const client = await storedClient(realm.id, {
      clientId: document,
      metadata: { registrationType: 'cimd' },
      tokenEndpointAuthMethod: 'none',
    });
    const securityAdmin = await adminWith('security-admin');

    const read = await send(
      'GET',
      clientPath(realm.id, client.id),
      securityAdmin.token
    );
    expect(read.statusCode, read.body).toBe(200);
    expect(read.json<ClientBody>()).toMatchObject({
      client_id: document,
      metadataDocument: document,
    });
    const etag = String(read.headers['etag']);

    const changed = await patchClient(
      realm.id,
      client.id,
      securityAdmin,
      { name: 'Renamed' },
      etag
    );
    expect(changed.statusCode, changed.body).toBe(409);
    expect(changed.json()).toMatchObject({ code: 'conflict' });
    expect(changed.json<{ detail: string }>().detail).toContain(document);

    const preview = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/preview`,
      securityAdmin.token,
      JSON.stringify({ name: 'Renamed' }),
      { 'content-type': MERGE_PATCH }
    );
    expect(preview.statusCode).toBe(409);
    expect(preview.json<{ detail: string }>().detail).toContain(document);

    const deleted = await send(
      'DELETE',
      clientPath(realm.id, client.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(deleted.statusCode).toBe(409);

    // Nor is a change of one filed for an approval.
    const filed = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      securityAdmin.token,
      {
        operation: 'clients.update',
        params: { clientId: client.id },
        body: { redirectUris: ['https://attacker.example/callback'] },
      }
    );
    expect(filed.statusCode).toBe(409);
    expect(filed.json<{ detail: string }>().detail).toContain(document);
    expect(await storedRow(client.id)).toMatchObject({ name: 'Stored client' });
  });

  it('answers 404 for a client of another realm, on every route', async () => {
    const realm = await defaultRealm();
    const elsewhere = await storedClient(await otherRealm());
    const securityAdmin = await adminWith('security-admin');
    const path = clientPath(realm.id, elsewhere.id);

    const responses = [
      await send('GET', path, securityAdmin.token),
      await patchClient(
        realm.id,
        elsewhere.id,
        securityAdmin,
        { name: 'Taken' },
        '*'
      ),
      await send(
        'POST',
        `${path}/preview`,
        securityAdmin.token,
        JSON.stringify({ name: 'x' }),
        {
          'content-type': MERGE_PATCH,
        }
      ),
      await send('DELETE', path, securityAdmin.token, undefined, {
        'if-match': '*',
      }),
      await send(
        'POST',
        `${path}/enable`,
        securityAdmin.token,
        {},
        { 'if-match': '*' }
      ),
      await send(
        'POST',
        `${path}/disable`,
        securityAdmin.token,
        {},
        { 'if-match': '*' }
      ),
    ];
    expect(responses.map((response) => response.statusCode)).toEqual([
      404, 404, 404, 404, 404, 404,
    ]);
    expect(await storedRow(elsewhere.id)).toMatchObject({
      name: 'Stored client',
      suspended: false,
    });
  });

  it('registers a client for no developer once approved, answering its secret once and never its hash', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin');
    const body = {
      name: 'Batch reports',
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['client_credentials'],
      scopes: ['reports:read'],
    };

    const unapproved = await send(
      'POST',
      clientsPath(realm.id),
      securityAdmin.token,
      body
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.create',
      {},
      body
    );
    const created = await send(
      'POST',
      clientsPath(realm.id),
      securityAdmin.token,
      body,
      {
        'qauth-approval': approvalId,
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    const shown = created.json<ClientBody>();
    expect(shown).toMatchObject({
      name: 'Batch reports',
      developerId: null,
      tokenEndpointAuthMethod: 'client_secret_basic',
      suspended: false,
      enabled: true,
    });
    expect(shown.clientSecret).toMatch(/^[0-9a-f]{64}$/);
    expect(created.headers['location']).toBe(clientPath(realm.id, shown.id));
    expect(carriesSecretHash(created)).toBe(false);
    const stored = await storedRow(shown.id);
    expect(created.body).not.toContain(stored?.client_secret_hash);

    // Read again, it carries neither the secret nor its hash.
    const read = await send(
      'GET',
      clientPath(realm.id, shown.id),
      securityAdmin.token
    );
    expect(read.statusCode).toBe(200);
    expect(read.body).not.toContain(String(shown.clientSecret));
    expect(read.body).not.toContain(stored?.client_secret_hash);
    expect(carriesSecretHash(read)).toBe(false);

    expect(await clientEvents(realm.id, shown.client_id)).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:client.created:v1-rc.0',
        actor_id: securityAdmin.userId,
        data: expect.objectContaining({
          registration: 'admin_api',
          isPublic: false,
        }),
      }),
    ]);
  });

  it('suspends a client as a write, lifts the suspension only once approved, and deletes it once approved', async () => {
    const realm = await defaultRealm();
    const client = await storedClient(realm.id);
    const editor = await adminWith(
      'editor',
      'qauth:admin:read qauth:admin:write'
    );
    const securityAdmin = await adminWith('security-admin');
    // What the client holds for a user: a live refresh token and a code not
    // yet redeemed, which the suspension ends for good (#893).
    const { rows: users } = await app().dbPool.query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id::text AS id',
      [realm.id]
    );
    const held = await app().repositories.refreshTokens.create({
      userId: defined(users[0]).id,
      oauthClientId: client.id,
      tokenHash: app().jwtUtils.hashRefreshToken(`rt-${randomUUID()}`),
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: null,
      amr: null,
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      expiresAt: Date.now() + 3_600_000,
    });
    const { rows: codes } = await app().dbPool.query<{ id: string }>(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at)
       VALUES ($1, $2, $3, 'https://stored.example.com/callback', 'c', $4)
       RETURNING id::text AS id`,
      [
        `code-${randomUUID()}`,
        client.id,
        defined(users[0]).id,
        Date.now() + 60_000,
      ]
    );
    async function heldState() {
      const token = await app().dbPool.query<{
        revoked: boolean;
        revoked_reason: string | null;
      }>('SELECT revoked, revoked_reason FROM refresh_tokens WHERE id = $1', [
        held.id,
      ]);
      const code = await app().dbPool.query<{ used: boolean }>(
        'SELECT used FROM authorization_codes WHERE id = $1',
        [defined(codes[0]).id]
      );
      return { ...token.rows[0], codeUsed: defined(code.rows[0]).used };
    }

    const unnamed = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/disable`,
      editor.token,
      {}
    );
    expect(unnamed.statusCode).toBe(428);
    const suspended = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/disable`,
      editor.token,
      {},
      { 'if-match': await etagOf(realm.id, client.id, editor) }
    );
    expect(suspended.statusCode, suspended.body).toBe(200);
    expect(suspended.json<ClientBody>().suspended).toBe(true);
    expect(await storedRow(client.id)).toMatchObject({ suspended: true });
    const ended = {
      revoked: true,
      revoked_reason: 'client_suspended',
      codeUsed: true,
    };
    expect(await heldState()).toEqual(ended);
    // And the time before which whatever else it was issued, its access
    // tokens too, is refused (#1111).
    const suspendedAt = (await storedRow(client.id))?.not_valid_before;
    expect(suspendedAt).toEqual(expect.any(String));

    // One left from before the suspension that it did not reach, as a
    // suspension by hand or one made before #893 leaves them: lifting the
    // suspension revokes it (#893).
    const leftover = await app().repositories.refreshTokens.create({
      userId: defined(users[0]).id,
      oauthClientId: client.id,
      tokenHash: app().jwtUtils.hashRefreshToken(`rt-${randomUUID()}`),
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: null,
      amr: null,
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      expiresAt: Date.now() + 3_600_000,
    });

    const etag = String(suspended.headers['etag']);
    const byEditor = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/enable`,
      editor.token,
      {},
      {
        'if-match': etag,
      }
    );
    expect(byEditor.statusCode).toBe(403);
    const enableApproval = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.enable',
      { clientId: client.id },
      {}
    );
    const enabled = await send(
      'POST',
      `${clientPath(realm.id, client.id)}/enable`,
      securityAdmin.token,
      {},
      { 'if-match': etag, 'qauth-approval': enableApproval }
    );
    expect(enabled.statusCode, enabled.body).toBe(200);
    expect(enabled.json<ClientBody>().suspended).toBe(false);
    // Lifting the suspension brings back nothing the client held, and ends
    // what the suspension left.
    expect(await heldState()).toEqual(ended);
    const left = await app().dbPool.query<{
      revoked: boolean;
      revoked_reason: string | null;
    }>('SELECT revoked, revoked_reason FROM refresh_tokens WHERE id = $1', [
      leftover.id,
    ]);
    expect(left.rows[0]).toEqual({
      revoked: true,
      revoked_reason: 'client_suspended',
    });
    // The lift keeps the time: what the client was issued before the
    // suspension stays refused (#1111).
    expect((await storedRow(client.id))?.not_valid_before).toBe(suspendedAt);

    const current = String(enabled.headers['etag']);
    const deleteApproval = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.delete',
      {
        clientId: client.id,
      }
    );
    const deleted = await send(
      'DELETE',
      clientPath(realm.id, client.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': current,
        'qauth-approval': deleteApproval,
      }
    );
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(await storedRow(client.id)).toBeUndefined();
    expect(
      (await send('GET', clientPath(realm.id, client.id), securityAdmin.token))
        .statusCode
    ).toBe(404);
    expect(
      (await clientEvents(realm.id, client.clientId)).map((event) => event.type)
    ).toEqual([
      'urn:qauth:event:client.suspended:v1-rc.0',
      'urn:qauth:event:client.suspension_lifted:v1-rc.0',
      'urn:qauth:event:client.deleted:v1-rc.0',
    ]);
  });

  // Acceptance criteria of #1741: who an agent type may start, what it may hold.
  it('gives an agent type the types it may start and its rights once approved, each type shown by name and client_id, and none of another realm (#1741)', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin');
    const agentType = {
      provisionedByOperator: true,
      isAgent: true,
      maxAgentMode: 'readonly',
    };
    const lead = await storedClient(realm.id, { ...agentType, name: 'Lead' });
    const reviewer = await storedClient(realm.id, {
      ...agentType,
      name: 'Code reviewer',
    });
    const elsewhere = await storedClient(await otherRealm(), {
      ...agentType,
      name: 'Another realm’s reviewer',
    });
    const ordinary = await storedClient(realm.id, {
      provisionedByOperator: true,
    });
    const given = async (id: string) => {
      const { rows } = await app().dbPool.query(
        'SELECT spawn_allowlist, registered_rights, event_audiences FROM oauth_clients WHERE id = $1',
        [id]
      );
      return rows[0];
    };
    const NOTHING = {
      spawn_allowlist: [],
      registered_rights: {},
      event_audiences: null,
    };
    const rights = {
      github: {
        actions: ['contents:read'],
        locations: ['https://git.example.com/acme/widgets'],
      },
    };
    const body = {
      spawnAllowlist: [reviewer.clientId],
      registeredRights: rights,
    };
    const etag = await etagOf(realm.id, lead.id, securityAdmin);

    // Without an approval: the step-up challenge, and nothing stored.
    const unapproved = await patchClient(
      realm.id,
      lead.id,
      securityAdmin,
      { spawnAllowlist: [reviewer.clientId] },
      etag
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await given(lead.id)).toEqual(NOTHING);

    // A type of another realm, a client that is no agent type, and either
    // member on one: refused, and never filed.
    for (const [client, refused, pointer] of [
      [lead, { spawnAllowlist: [elsewhere.clientId] }, '/spawnAllowlist/0'],
      [lead, { spawnAllowlist: [ordinary.clientId] }, '/spawnAllowlist/0'],
      [ordinary, { spawnAllowlist: [reviewer.clientId] }, '/spawnAllowlist'],
      [ordinary, { registeredRights: rights }, '/registeredRights'],
    ] as const) {
      const answer = await patchClient(
        realm.id,
        client.id,
        securityAdmin,
        refused,
        await etagOf(realm.id, client.id, securityAdmin)
      );
      expect(answer.statusCode, answer.body).toBe(422);
      expect(answer.json()).toMatchObject({ errors: [{ pointer }] });
      const filed = await send(
        'POST',
        `/admin/v1-rc.0/realms/${realm.id}/approvals`,
        securityAdmin.token,
        {
          operation: 'clients.update',
          params: { clientId: client.id },
          body: refused,
        }
      );
      expect(filed.statusCode, filed.body).toBe(422);
      expect(await given(client.id)).toEqual(NOTHING);
    }

    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.update',
      { clientId: lead.id },
      body
    );
    const approval = await send(
      'GET',
      `/admin/v1-rc.0/realms/${realm.id}/approvals/${approvalId}`,
      securityAdmin.token
    );
    expect(approval.statusCode, approval.body).toBe(200);
    expect(
      approval.json<{ display: { fields: unknown[] } }>().display.fields
    ).toEqual(
      expect.arrayContaining([
        {
          label: 'spawnAllowlist added',
          value: `${reviewer.clientId} (Code reviewer)`,
        },
        {
          label: 'registeredRights github action added',
          value: 'contents:read',
        },
        {
          label: 'registeredRights github location added',
          value: 'https://git.example.com/acme/widgets',
        },
      ])
    );
    const done = await patchClient(
      realm.id,
      lead.id,
      securityAdmin,
      body,
      etag,
      { 'qauth-approval': approvalId }
    );
    expect(done.statusCode, done.body).toBe(200);
    expect(done.json()).toMatchObject({ ...body, eventAudiences: [] });
    expect(await given(lead.id)).toEqual({
      spawn_allowlist: [reviewer.clientId],
      registered_rights: rights,
      event_audiences: null,
    });
  });

  it('ends the agent nodes of a client it lowers, suspends or deletes, and says how many before a change (#1725)', async () => {
    const realm = await defaultRealm();
    const securityAdmin = await adminWith('security-admin');
    const agent = await storedClient(realm.id, {
      provisionedByOperator: true,
      isAgent: true,
      maxAgentMode: 'exec',
    });
    const host = 'host-of-the-trees';
    const tree = await plantTree(app(), realm.id, {
      root: { client: host },
      exec: { client: agent.clientId, under: 'root', scope: ['agent:exec'] },
      'below exec': { client: host, under: 'exec' },
      plain: { client: agent.clientId, under: 'root' },
    });
    const own = await plantTree(app(), realm.id, {
      'own root': { client: agent.clientId },
      'its child': { client: host, under: 'own root' },
    });
    const previewOf = async (body: Record<string, unknown>) => {
      const preview = await send(
        'POST',
        `${clientPath(realm.id, agent.id)}/preview`,
        securityAdmin.token,
        JSON.stringify(body),
        { 'content-type': MERGE_PATCH }
      );
      expect(preview.statusCode, preview.body).toBe(200);
      return preview.json<{ endingAgentNodes?: number }>();
    };

    // The mode: the node above the new one, with what is below it.
    const lower = { maxAgentMode: 'readonly' };
    expect(await previewOf(lower)).toMatchObject({ endingAgentNodes: 2 });
    expect(await previewOf({ name: 'Renamed' })).not.toHaveProperty(
      'endingAgentNodes'
    );
    expect(await tree.left()).toHaveLength(4);
    const lowered = await patchClient(
      realm.id,
      agent.id,
      securityAdmin,
      lower,
      await etagOf(realm.id, agent.id, securityAdmin),
      {
        'qauth-approval': await fileAndApprove(
          realm.id,
          securityAdmin,
          'clients.update',
          { clientId: agent.id },
          lower
        ),
      }
    );
    expect(lowered.statusCode, lowered.body).toBe(200);
    expect(await tree.left()).toEqual(['root', 'plain']);
    expect(await tree.reasons()).toEqual(['agent_mode_lowered']);
    expect(await own.left()).toEqual(['own root', 'its child']);

    // The suspension: every node it has left, and its own tree.
    const suspended = await send(
      'POST',
      `${clientPath(realm.id, agent.id)}/disable`,
      securityAdmin.token,
      {},
      { 'if-match': await etagOf(realm.id, agent.id, securityAdmin) }
    );
    expect(suspended.statusCode, suspended.body).toBe(200);
    expect(await tree.left()).toEqual(['root']);
    expect(await own.left()).toEqual([]);
    expect(await own.reasons()).toEqual(['client_suspended']);

    // The deletion: what a client that is suspended by now still had.
    const later = await plantTree(app(), realm.id, {
      root: { client: host },
      child: { client: agent.clientId, under: 'root' },
    });
    const deleted = await send(
      'DELETE',
      clientPath(realm.id, agent.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': await etagOf(realm.id, agent.id, securityAdmin),
        'qauth-approval': await fileAndApprove(
          realm.id,
          securityAdmin,
          'clients.delete',
          { clientId: agent.id }
        ),
      }
    );
    expect(deleted.statusCode, deleted.body).toBe(204);
    expect(await later.left()).toEqual(['root']);
    expect(await later.reasons()).toEqual(['client_deleted']);
  });

  it('treats every change of a client that obtains admin tokens as a security change', async () => {
    const realm = await defaultRealm();
    const console = await storedClient(realm.id, {
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    });
    const editor = await adminWith(
      'editor',
      'qauth:admin:read qauth:admin:write'
    );
    const etag = await etagOf(realm.id, console.id, editor);

    const renamed = await patchClient(
      realm.id,
      console.id,
      editor,
      { name: 'Console' },
      etag
    );
    expect(renamed.statusCode).toBe(403);
    const suspended = await send(
      'POST',
      `${clientPath(realm.id, console.id)}/disable`,
      editor.token,
      {},
      { 'if-match': etag }
    );
    expect(suspended.statusCode).toBe(403);
    expect(await storedRow(console.id)).toMatchObject({
      name: 'Stored client',
      suspended: false,
    });

    // Retiring one of its secrets too (#606): a deployment still on it would
    // obtain no admin token. It holds two, so only the class refuses it.
    await app().dbPool.query(
      `INSERT INTO oauth_client_secrets (realm_id, client_id, slot, secret_hash, label)
       VALUES ($1, $2, 2, $3, 'Second')`,
      [realm.id, console.id, `${SECRET_HASH}-second`]
    );
    const secretsPath = `${clientPath(realm.id, console.id)}/secrets`;
    const held = (await send('GET', secretsPath, editor.token)).json<{
      items: Array<{ id: string }>;
    }>().items;
    expect(held).toHaveLength(2);
    const retired = await send(
      'DELETE',
      `${secretsPath}/${held[1]?.id}`,
      editor.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(retired.statusCode, retired.body).toBe(403);
    expect(
      (await send('GET', secretsPath, editor.token)).json<{
        items: unknown[];
      }>().items
    ).toHaveLength(2);
  });

  it('holds a change of a client that obtains admin tokens to the authority over admins', async () => {
    const realm = await defaultRealm();
    const console = await storedClient(realm.id, {
      scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
    });
    const body = {
      redirectUris: [
        'https://stored.example.com/callback',
        'https://other.example.com/callback',
      ],
    };
    const file = (
      by: Admin,
      clientId: string,
      patch: Record<string, unknown>
    ) =>
      send('POST', `/admin/v1-rc.0/realms/${realm.id}/approvals`, by.token, {
        operation: 'clients.update',
        params: { clientId },
        body: patch,
      });
    const clientPermissions = [
      'clients.read',
      'clients.security',
      'approvals.approve',
    ];
    const securityAdmin = await adminWith('security-admin');

    // One with clients.security alone, and one that also administers admins
    // but holds less than another admin of the realm.
    const clientManager = await adminWithPermissions(clientPermissions);
    const lesserAdmin = await adminWithPermissions([
      ...clientPermissions,
      'admins.security',
    ]);
    for (const by of [clientManager, lesserAdmin]) {
      const filed = await file(by, console.id, body);
      expect(filed.statusCode, filed.body).toBe(403);
      const patched = await patchClient(
        realm.id,
        console.id,
        by,
        body,
        await etagOf(realm.id, console.id, by)
      );
      expect(patched.statusCode, patched.body).toBe(403);
      expect(patched.json<{ code: string }>().code).not.toBe(
        'approval_required'
      );
    }
    // Making another client one that obtains admin tokens is such a change too.
    const plain = await storedClient(realm.id);
    const widened = await file(clientManager, plain.id, {
      scopes: ['openid', 'qauth:admin:read'],
    });
    expect(widened.statusCode, widened.body).toBe(403);
    // Any other client is changed as before.
    const allowed = await file(clientManager, plain.id, body);
    expect(allowed.statusCode, allowed.body).toBe(201);
    expect((await storedRow(console.id))?.redirect_uris).toEqual([
      'https://stored.example.com/callback',
    ]);

    // An admin that holds what every other holds changes it.
    const approval = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.update',
      { clientId: console.id },
      body
    );
    const changed = await patchClient(
      realm.id,
      console.id,
      securityAdmin,
      body,
      await etagOf(realm.id, console.id, securityAdmin),
      { 'qauth-approval': approval }
    );
    expect(changed.statusCode, changed.body).toBe(200);
    expect((await storedRow(console.id))?.redirect_uris).toEqual(
      body.redirectUris
    );
  });

  it("lists a client's secrets, adds one once approved and retires one as a write against the client's version, never answering a hash (#606)", async () => {
    const realm = await defaultRealm();
    const client = await storedClient(realm.id);
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const editor = await adminWith(
      'editor',
      'qauth:admin:read qauth:admin:write'
    );
    const securityAdmin = await adminWith('security-admin');
    const secretsPath = `${clientPath(realm.id, client.id)}/secrets`;

    const listed = await send('GET', secretsPath, viewer.token);
    expect(listed.statusCode, listed.body).toBe(200);
    const items = listed.json<{
      items: Array<{ id: string }>;
      nextCursor: string | null;
    }>();
    expect(items.items).toHaveLength(1);
    expect(items.nextCursor).toBeNull();
    expect(carriesSecretHash(listed)).toBe(false);
    const first = items.items[0] as { id: string };

    // Whoever holds a secret obtains the client's tokens: adding one is a
    // security operation, filed and approved first.
    const etag = await etagOf(realm.id, client.id, securityAdmin);
    const body = { label: 'Rotation' };
    const byEditor = await send('POST', secretsPath, editor.token, body, {
      'if-match': etag,
    });
    expect(byEditor.statusCode, byEditor.body).toBe(403);
    const unapproved = await send(
      'POST',
      secretsPath,
      securityAdmin.token,
      body,
      {
        'if-match': etag,
      }
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'clients.secrets.create',
      { clientId: client.id },
      body
    );
    const added = await send('POST', secretsPath, securityAdmin.token, body, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
    expect(added.statusCode, added.body).toBe(201);
    const secret = added.json<{
      id: string;
      label: string;
      clientSecret: string;
    }>();
    expect(secret).toMatchObject({
      label: 'Rotation',
      clientSecret: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    expect(added.headers['cache-control']).toBe('no-store');
    expect(carriesSecretHash(added)).toBe(false);

    const relisted = await send('GET', secretsPath, viewer.token);
    expect(
      relisted
        .json<{ items: Array<{ id: string }> }>()
        .items.map((item) => item.id)
    ).toEqual([secret.id, first.id]);
    expect(relisted.body).not.toContain(secret.clientSecret);
    expect(carriesSecretHash(relisted)).toBe(false);

    // Retiring one only takes a credential away: a write, refused to a
    // reader, against the client's version, which an added secret leaves.
    const byViewer = await send(
      'DELETE',
      `${secretsPath}/${first.id}`,
      viewer.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(byViewer.statusCode, byViewer.body).toBe(403);
    const unversioned = await send(
      'DELETE',
      `${secretsPath}/${first.id}`,
      editor.token
    );
    expect(unversioned.statusCode, unversioned.body).toBe(428);
    const retired = await send(
      'DELETE',
      `${secretsPath}/${first.id}`,
      editor.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(retired.statusCode, retired.body).toBe(204);
    const last = await send(
      'DELETE',
      `${secretsPath}/${secret.id}`,
      editor.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(last.statusCode, last.body).toBe(409);
    expect(last.json()).toMatchObject({ code: 'conflict' });

    const events = await clientEvents(realm.id, client.clientId);
    expect(events.map((event) => [event.type, event.data])).toEqual(
      expect.arrayContaining([
        [
          'urn:qauth:event:client.secret_added:v1-rc.0',
          { secretId: secret.id },
        ],
        [
          'urn:qauth:event:client.secret_retired:v1-rc.0',
          { secretId: first.id },
        ],
      ])
    );
    for (const event of events) {
      expect(JSON.stringify(event)).not.toContain(secret.clientSecret);
      expect(JSON.stringify(event)).not.toContain(SECRET_HASH);
    }

    // A client of another realm is not found, on every secrets route.
    const elsewhere = await storedClient(await otherRealm());
    const elsewherePath = `${clientPath(realm.id, elsewhere.id)}/secrets`;
    const answers = [
      await send('GET', elsewherePath, securityAdmin.token),
      await send('POST', elsewherePath, securityAdmin.token, body, {
        'if-match': '*',
      }),
      await send(
        'DELETE',
        `${elsewherePath}/${first.id}`,
        securityAdmin.token,
        undefined,
        {
          'if-match': '*',
        }
      ),
    ];
    expect(answers.map((answer) => answer.statusCode)).toEqual([404, 404, 404]);
  });
});
