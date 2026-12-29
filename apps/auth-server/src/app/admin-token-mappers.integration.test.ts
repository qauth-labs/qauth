import { randomUUID } from 'node:crypto';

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
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { convertKeycloakExport, peopleOf } from '../testing/keycloak-export';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE TOKEN MAPPER OPERATIONS OF THE ADMIN API (#704, ADR-020 §2 E, ADR-019
 * Decision 7), end to end against a real Postgres and Redis.
 *
 * - `qauth:admin:write` adds, changes and removes no mapper, whatever role
 *   its holder has, a custom role that lists `mappers.security` included:
 *   every write needs `qauth:admin:security` and an approval.
 * - A mapper that writes a reserved claim is refused by the server itself,
 *   whoever calls it: before an approval is filed, at the write, and by the
 *   repository.
 * - The dry run answers the claims a mapper gives an account of the realm,
 *   and never a token, to a caller that may read the account, its roles and
 *   its groups.
 * - A mapper, a client, a scope or an account of another realm answers 404.
 * - A group mapper added with an approval reaches the account's tokens, and
 *   each write leaves its audit row and its `admin.change_applied` event.
 * - A realm file with a `mappers` section imports, exports and diffs: each
 *   mapper a security change approved against the plan's digest, the export
 *   of the result planning no change, and a reserved claim or an audience
 *   the realm does not register refused before anything is applied.
 * - The mappers `qauth migrate keycloak` makes of a Keycloak export (#1340)
 *   give a person of it, in the dry run, the claims Keycloak put in their
 *   token, less those its report names.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const MERGE_PATCH = 'application/merge-patch+json';
const REDIRECT_URI = 'https://app.example.com/callback';
const CLIENT_ID = 'orders-app';

const GROUPS = {
  type: 'group',
  claim: ['groups'],
  tokens: ['access_token', 'id_token'],
};

/** A dry run's plan, as far as the suite reads it. */
interface PlanBody {
  digest: string;
  class: string;
  permissions: string[];
  changes: { section: string; key: string | null; path: string; op: string }[];
}

/** `claims` with the members of each object under one name each, `limits/approval`. */
function flat(
  claims: Record<string, unknown>,
  parent = ''
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(claims).flatMap(([name, value]) =>
      typeof value === 'object' && value !== null && !Array.isArray(value)
        ? Object.entries(
            flat(value as Record<string, unknown>, `${parent}${name}/`)
          )
        : [[`${parent}${name}`, value]]
    )
  );
}

interface AdminMapperBody {
  id: string;
  client_id: string | null;
  scope: string | null;
  name: string;
  definition: Record<string, unknown>;
  version: number;
}

describe("a realm's token mappers through the admin API (#704, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let test: TestApprovalFactor;
  let realm: { id: string; issuer: string };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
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
  }, 120_000);

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin' | { roleId: string },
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
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  /** A second realm, which the admins of the default realm hold nothing on. */
  async function otherRealm(): Promise<string> {
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm: created } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: `other-${randomUUID()}`,
          issuer: `https://${host}`,
          enabled: true,
        },
        host
      );
    return created.id;
  }

  /** An operator-provisioned client of `realmId`, its row id. */
  async function createClient(
    realmId: string,
    clientId = CLIENT_ID
  ): Promise<string> {
    const created = await app().repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: `Client ${clientId}`,
      redirectUris: [REDIRECT_URI],
      scopes: ['openid'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    return created.id;
  }

  /** An account of `realmId` in the groups named, its id. */
  async function accountInGroups(
    realmId: string,
    groups: readonly string[]
  ): Promise<string> {
    const userId = (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    for (const name of groups) {
      const group = await app().repositories.groups.create(realmId, {
        name,
        description: null,
        attributes: {},
        isDefault: false,
      });
      if (group === undefined) throw new Error(`group ${name} not created`);
      expect(
        await app().repositories.groups.addMember(realmId, group.id, userId)
      ).toBe(true);
    }
    return userId;
  }

  const mappersPath = (realmId = realm.id) =>
    `/admin/v1-rc.0/realms/${realmId}/mappers`;
  const mapperPath = (id: string, realmId = realm.id) =>
    `${mappersPath(realmId)}/${id}`;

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

  /** A merge patch of the mapper, naming `etag` in If-Match. */
  const patchMapper = (
    id: string,
    by: Admin,
    body: Record<string, unknown>,
    etag: string,
    headers: Record<string, string> = {}
  ) =>
    send('PATCH', mapperPath(id), by.token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      ...headers,
    });

  /** File an approval for `operation` and approve it with the test factor. */
  async function fileAndApprove(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await fileApproval(requester, operation, params, body);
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

  function fileApproval(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<LightMyRequestResponse> {
    return send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-704.',
      }
    );
  }

  /** A mapper stored as the admin API stores one, its row. */
  async function storedMapper(
    realmId: string,
    clientRowId: string,
    name = 'Groups'
  ) {
    const created = await app().repositories.tokenMappers.create(
      realmId,
      { oauthClientId: clientRowId },
      { name, definition: GROUPS }
    );
    if (!created.ok) throw new Error(JSON.stringify(created));
    return created.mapper;
  }

  /** The realm's mapper rows, by name. */
  async function mapperNames(realmId = realm.id): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ name: string }>(
      'SELECT name FROM token_mappers WHERE realm_id = $1 ORDER BY name',
      [realmId]
    );
    return rows.map((row) => row.name);
  }

  // -------------------------------------------------------------------------

  it('refuses qauth:admin:write every mapper change, through a custom role that lists mappers.security too', async () => {
    const clientRowId = await createClient(realm.id);
    const stored = await storedMapper(realm.id, clientRowId);
    const custom = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'mapper-manager',
      permissionIds: ['mappers.read', 'mappers.security'],
    });
    const writers = [
      // A security admin's role holds every permission; its token's scopes stop at write.
      await adminWith('security-admin', WRITE_SCOPES),
      await adminWith({ roleId: custom.id }, WRITE_SCOPES),
    ];
    for (const writer of writers) {
      const listed = await send(
        'GET',
        `${mappersPath()}?client_id=${CLIENT_ID}`,
        writer.token
      );
      expect(listed.statusCode, listed.body).toBe(200);
      const refused = [
        await send('POST', mappersPath(), writer.token, {
          client_id: CLIENT_ID,
          name: 'Teams',
          definition: GROUPS,
        }),
        await patchMapper(
          stored.id,
          writer,
          { name: 'Teams' },
          `"${stored.version}"`
        ),
        await send('DELETE', mapperPath(stored.id), writer.token, undefined, {
          'if-match': `"${stored.version}"`,
        }),
        await fileApproval(
          writer,
          'mappers.create',
          {},
          {
            client_id: CLIENT_ID,
            name: 'Teams',
            definition: GROUPS,
          }
        ),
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
    }
    expect(await mapperNames()).toEqual(['Groups']);
    expect(
      (await app().repositories.tokenMappers.findById(realm.id, stored.id))
        ?.version
    ).toBe(1);
  });

  it('refuses a reserved claim itself, before an approval is filed and at the write, whoever calls', async () => {
    const clientRowId = await createClient(realm.id);
    const stored = await storedMapper(realm.id, clientRowId);
    const securityAdmin = await adminWith('security-admin');

    for (const claim of ['sub', 'Email', 'client-id', 'qauth_tier']) {
      const body = {
        client_id: CLIENT_ID,
        name: `Claim ${claim}`,
        definition: { type: 'group', claim: [claim], tokens: ['id_token'] },
      };
      // No screen in between: the body itself is refused, with or without an approval.
      const sent = await send('POST', mappersPath(), securityAdmin.token, body);
      expect(sent.statusCode, sent.body).toBe(400);
      expect(sent.body).toContain('reserved_claim');
      const filed = await fileApproval(
        securityAdmin,
        'mappers.create',
        {},
        body
      );
      expect(filed.statusCode, filed.body).toBe(400);

      const change = {
        definition: { type: 'role', claim: [claim], tokens: ['access_token'] },
      };
      const patched = await patchMapper(
        stored.id,
        securityAdmin,
        change,
        `"${stored.version}"`
      );
      expect(patched.statusCode, patched.body).toBe(400);
    }
    // A merge patch the body schema reads only with the stored mapper: refused
    // before it is filed, with 422.
    const moved = await fileApproval(
      securityAdmin,
      'mappers.update',
      { mapperId: stored.id },
      { client_id: 'another-app' }
    );
    expect(moved.statusCode, moved.body).toBe(422);
    // And the repository refuses it too, whoever calls it.
    const direct = await app().repositories.tokenMappers.create(
      realm.id,
      { oauthClientId: clientRowId },
      {
        name: 'Direct',
        definition: { type: 'group', claim: ['iss'], tokens: ['id_token'] },
      }
    );
    expect(direct).toMatchObject({ ok: false, reason: 'invalid' });
    expect(await mapperNames()).toEqual(['Groups']);
  });

  it('dry-runs a mapper for an account of the realm: its claims, never a token', async () => {
    const reader = await adminWith('viewer');
    const account = await accountInGroups(realm.id, ['staff', 'berlin']);

    const ran = await send('POST', `${mappersPath()}/dry-run`, reader.token, {
      userId: account,
      definition: GROUPS,
    });
    expect(ran.statusCode, ran.body).toBe(200);
    expect(ran.headers['cache-control']).toBe('no-store');
    expect(ran.json()).toEqual({
      accessToken: { groups: ['berlin', 'staff'] },
      idToken: { groups: ['berlin', 'staff'] },
      userinfo: {},
      audiences: [],
    });
    // No member is a token, and nothing in the answer is a JWS.
    expect(Object.keys(ran.json<Record<string, unknown>>()).sort()).toEqual([
      'accessToken',
      'audiences',
      'idToken',
      'userinfo',
    ]);
    expect(ran.body).not.toMatch(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);
    expect(await mapperNames()).toEqual([]);

    // The document is checked as a save checks it.
    const reserved = await send(
      'POST',
      `${mappersPath()}/dry-run`,
      reader.token,
      {
        userId: account,
        definition: { type: 'group', claim: ['sub'], tokens: ['id_token'] },
      }
    );
    expect(reserved.statusCode, reserved.body).toBe(400);
    const unregistered = await send(
      'POST',
      `${mappersPath()}/dry-run`,
      reader.token,
      {
        userId: account,
        definition: {
          type: 'audience',
          resource: 'https://api.example.com/orders',
        },
      }
    );
    expect(unregistered.statusCode, unregistered.body).toBe(422);

    // It shows the account's roles and groups: a role that may not read them
    // runs no dry run, of any type.
    const narrow = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'mapper-reader',
      permissionIds: ['mappers.read', 'users.read'],
    });
    const narrowReader = await adminWith(
      { roleId: narrow.id },
      'qauth:admin:read'
    );
    for (const definition of [
      GROUPS,
      { type: 'role', claim: ['roles'], tokens: ['id_token'] },
    ]) {
      const refused = await send(
        'POST',
        `${mappersPath()}/dry-run`,
        narrowReader.token,
        {
          userId: account,
          definition,
        }
      );
      expect(refused.statusCode, refused.body).toBe(403);
    }
  });

  // Acceptance criterion of #1340.
  it('gives a person of a converted Keycloak realm the claims Keycloak did, less the reported ones', async () => {
    const source = 'keycloak-26.json';
    const { file, report, assignmentsOf } = await convertKeycloakExport(source);
    const [, person] = peopleOf(source).find(([name]) => name === 'jane') ?? [];
    if (person === undefined) throw new Error('the export holds no jane');

    // Jane of the export: in the group /staff/admins, which carries the
    // composite role `manager`, with the realm role `auditor` and two
    // attributes. The test gives an account what the converter says she gets,
    // as an administrator would.
    const current = await app().policyStore.get(realm.id);
    await app().policyStore.update(
      realm.id,
      { userProfile: file.policies.userProfile },
      { expectedVersion: current?.version ?? 0 }
    );
    const assigned = assignmentsOf(person, { federated: false });
    const jane = await accountInGroups(realm.id, assigned.groups);
    await app().repositories.userAttributes.upsertMany(jane, [
      {
        source: 'admin_reported',
        attrKey: 'department',
        attrValue: 'logistics',
        verified: false,
      },
      {
        source: 'admin_reported',
        attrKey: 'costCenter',
        attrValue: '4711',
        verified: false,
      },
    ]);
    const orders = await createClient(realm.id, 'orders');
    const held = [
      ...assigned.roles,
      ...(file.groups ?? []).flatMap(({ group, roles }) =>
        assigned.groups.includes(group) ? (roles ?? []) : []
      ),
    ];
    for (const key of new Set(
      held.map(({ role, client_id }) => `${client_id ?? ''}/${role}`)
    )) {
      const [client_id, name = ''] = key.split('/');
      expect(['', 'orders']).toContain(client_id);
      const role = await app().repositories.roles.create(realm.id, {
        name,
        description: null,
        oauthClientId: client_id === 'orders' ? orders : null,
      });
      if (role === undefined) throw new Error(`role ${key} not created`);
      expect(
        await app().repositories.roles.assignToUser(realm.id, jane, role.id)
      ).toBe(true);
    }

    // The dry run of each mapper that applies when `orders` asks for the
    // scopes it had by default.
    const reader = await adminWith('viewer');
    const requested = ['openid', 'profile', 'email', 'orders:read'];
    const given: Record<'accessToken' | 'idToken', Record<string, unknown>> = {
      accessToken: {},
      idToken: {},
    };
    const applying = (file.mappers ?? []).filter(
      ({ client_id, scope }) =>
        client_id === 'orders' ||
        (scope !== undefined && requested.includes(scope))
    );
    expect(applying.length).toBeGreaterThan(0);
    for (const { definition } of applying) {
      const ran = await send('POST', `${mappersPath()}/dry-run`, reader.token, {
        userId: jane,
        definition,
      });
      expect(ran.statusCode, ran.body).toBe(200);
      const claims = ran.json<typeof given>();
      Object.assign(given.accessToken, flat(claims.accessToken));
      Object.assign(given.idToken, flat(claims.idToken));
    }

    // What Keycloak 26 put in Jane's tokens for `orders` through its mappers,
    // written from the settings of the mappers in the export.
    const roles = ['auditor', 'customer', 'manager', 'staff'];
    const keycloakRoles = [
      ...roles,
      'default-roles-acme',
      'offline_access',
      'uma_authorization',
    ];
    const both = {
      sub: 'user-1',
      acr: '1',
      name: 'Jane Doe',
      given_name: 'Jane',
      family_name: 'Doe',
      preferred_username: 'jane',
      email: 'jane.doe@acme.example',
      email_verified: true,
      department: 'logistics',
      cost_center: '4711',
      groups: ['/staff/admins'],
      roles: keycloakRoles,
      'https://acme.example/tenant': 'acme',
      badge: 'made by a script',
    };
    const keycloak = {
      idToken: both,
      accessToken: {
        ...both,
        aud: ['stock-api', 'account'],
        'allowed-origins': ['https://orders.acme.example'],
        'realm_access/roles': keycloakRoles,
        'resource_access/account/roles': ['manage-account'],
        'resource_access/orders/roles': ['approve'],
        'limits/approval': 500,
      },
    };
    // The claims that differ: the line of the report that says so, and what
    // the mappers give instead, if they give the claim.
    const realmLines = report.realm;
    const orderLines =
      report.clients.find((client) => client.client_id === 'orders')?.lines ??
      [];
    const ofScope = (scope: string, mapper?: string) => ({
      lines: realmLines,
      element: `clientScopes["${scope}"]${mapper === undefined ? '' : `.protocolMappers["${mapper}"]`}`,
    });
    const ofOrders = (mapper: string) => ({
      lines: orderLines,
      element: `protocolMappers["${mapper}"]`,
    });
    const groups = ['default-roles', 'staff', 'staff:admins'];
    const reported: Record<
      string,
      {
        lines: typeof realmLines;
        element: string;
        status: string;
        given?: unknown;
      }
    > = {
      sub: { ...ofScope('basic'), status: 'dropped' },
      acr: { ...ofScope('acr'), status: 'dropped' },
      name: { ...ofScope('profile', 'full name'), status: 'dropped' },
      given_name: {
        ...ofScope('profile', 'given name'),
        status: 'needs-operator',
      },
      family_name: {
        ...ofScope('profile', 'family name'),
        status: 'needs-operator',
      },
      preferred_username: {
        ...ofScope('profile', 'username'),
        status: 'needs-operator',
      },
      email: { ...ofScope('email', 'email'), status: 'dropped' },
      email_verified: {
        ...ofScope('email', 'email verified'),
        status: 'dropped',
      },
      groups: {
        ...ofScope('orders:read', 'groups'),
        status: 'needs-operator',
        given: groups,
      },
      roles: { ...ofOrders('realm roles'), status: 'changed', given: roles },
      badge: { ...ofOrders('badge'), status: 'unsupported' },
      aud: { ...ofOrders('orders-audience'), status: 'needs-operator' },
      'allowed-origins': { ...ofScope('web-origins'), status: 'dropped' },
      'realm_access/roles': { ...ofScope('roles'), status: 'dropped' },
      'resource_access/account/roles': {
        ...ofScope('roles'),
        status: 'dropped',
      },
    };
    for (const [claim, { lines, element, status }] of Object.entries(
      reported
    )) {
      expect(
        lines.find((line) => line.element === element),
        claim
      ).toMatchObject({ status });
    }
    for (const token of ['accessToken', 'idToken'] as const) {
      const expected = Object.entries(keycloak[token]).flatMap(
        ([claim, value]) => {
          const difference = reported[claim];
          if (difference === undefined) return [[claim, value]];
          return difference.given === undefined
            ? []
            : [[claim, difference.given]];
        }
      );
      expect(given[token], token).toEqual(Object.fromEntries(expected));
    }
  });

  it('answers 404 for a mapper, a client, a scope and an account of another realm', async () => {
    const elsewhere = await otherRealm();
    const foreignClient = await createClient(elsewhere, 'foreign-app');
    const foreign = await storedMapper(elsewhere, foreignClient, 'Foreign');
    const foreignAccount = await accountInGroups(elsewhere, ['staff']);
    await createClient(realm.id);
    const securityAdmin = await adminWith('security-admin');

    const etag = { 'if-match': `"${foreign.version}"` };
    const answers = [
      await send('GET', mapperPath(foreign.id), securityAdmin.token),
      await patchMapper(
        foreign.id,
        securityAdmin,
        { name: 'Taken over' },
        `"${foreign.version}"`
      ),
      await send(
        'DELETE',
        mapperPath(foreign.id),
        securityAdmin.token,
        undefined,
        etag
      ),
      await fileApproval(
        securityAdmin,
        'mappers.update',
        { mapperId: foreign.id },
        { name: 'X' }
      ),
      await fileApproval(securityAdmin, 'mappers.delete', {
        mapperId: foreign.id,
      }),
      await send(
        'GET',
        `${mappersPath()}?client_id=foreign-app`,
        securityAdmin.token
      ),
      await send(
        'GET',
        `${mappersPath()}?scope=foreign:read`,
        securityAdmin.token
      ),
      await send('POST', `${mappersPath()}/dry-run`, securityAdmin.token, {
        userId: foreignAccount,
        definition: GROUPS,
      }),
    ];
    for (const response of answers) {
      expect(
        response.statusCode,
        `${response.statusCode} ${response.body}`
      ).toBe(404);
    }
    // A mapper of the other realm's client, by its client_id: that realm's client is not this one's.
    const body = {
      client_id: 'foreign-app',
      name: 'Foreign',
      definition: GROUPS,
    };
    const created = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      body,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'mappers.create',
          {},
          body
        ),
      }
    );
    expect(created.statusCode, created.body).toBe(404);
    expect(await mapperNames(elsewhere)).toEqual(['Foreign']);
    expect(
      (await app().repositories.tokenMappers.findById(elsewhere, foreign.id))
        ?.version
    ).toBe(1);
  });

  it('adds, changes and removes a group mapper with an approval each, and lists them in the order they apply', async () => {
    await createClient(realm.id);
    const securityAdmin = await adminWith('security-admin');
    const body = { client_id: CLIENT_ID, name: 'Groups', definition: GROUPS };

    const unapproved = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      body
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    const created = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      body,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'mappers.create',
          {},
          body
        ),
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    const mapper = created.json<AdminMapperBody>();
    expect(mapper).toMatchObject({ ...body, scope: null, version: 1 });
    expect(created.headers['etag']).toBe('"1"');

    const second = { client_id: CLIENT_ID, name: 'Groups', definition: GROUPS };
    const taken = await send(
      'POST',
      mappersPath(),
      securityAdmin.token,
      second,
      {
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'mappers.create',
          {},
          second
        ),
      }
    );
    expect(taken.statusCode, taken.body).toBe(409);

    const listed = await send(
      'GET',
      `${mappersPath()}?client_id=${CLIENT_ID}`,
      securityAdmin.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(
      listed.json<{ items: AdminMapperBody[] }>().items.map((item) => item.name)
    ).toEqual(['Groups']);

    const patch = {
      name: 'Teams',
      definition: { ...GROUPS, claim: ['teams'] },
    };
    const stale = await patchMapper(mapper.id, securityAdmin, patch, '"7"');
    expect(stale.statusCode, stale.body).toBe(412);
    const changed = await patchMapper(mapper.id, securityAdmin, patch, '"1"', {
      'qauth-approval': await fileAndApprove(
        securityAdmin,
        'mappers.update',
        { mapperId: mapper.id },
        patch
      ),
    });
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json<AdminMapperBody>()).toMatchObject({
      ...patch,
      version: 2,
    });

    const removed = await send(
      'DELETE',
      mapperPath(mapper.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': '"2"',
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'mappers.delete',
          {
            mapperId: mapper.id,
          }
        ),
      }
    );
    expect(removed.statusCode, removed.body).toBe(204);
    expect(await mapperNames()).toEqual([]);

    // Each write is in the realm's admin audit log as a security operation,
    // and in its event chain as an admin change.
    const { rows } = await app().dbPool.query<{ operation_id: string }>(
      `SELECT operation_id FROM admin_audit_log
        WHERE realm_id = $1 AND operation_class = 'security' AND outcome = 'succeeded'
          AND operation_id LIKE 'mappers.%'
        ORDER BY seq`,
      [realm.id]
    );
    expect(rows.map((row) => row.operation_id)).toEqual([
      'mappers.create',
      'mappers.update',
      'mappers.delete',
    ]);
    const events = await app().dbPool.query<{
      data: { operation: string; target: unknown };
    }>(
      `SELECT data FROM events WHERE realm_id = $1 AND type = $2 ORDER BY seq`,
      [realm.id, 'urn:qauth:event:admin.change_applied:v1-rc.0']
    );
    const mapperEvents = events.rows
      .map((row) => row.data)
      .filter((data) => data.operation.startsWith('mappers.'));
    expect(mapperEvents.map((data) => data.operation)).toEqual([
      'mappers.create',
      'mappers.update',
      'mappers.delete',
    ]);
    expect(mapperEvents[0]?.target).toEqual({
      type: 'token_mapper',
      id: mapper.id,
    });
  });

  // Acceptance criterion (#704): a mappers section of the realm file, with
  // its natural key and diff rules.
  it('imports, exports and diffs a realm file with token mappers, each change approved', async () => {
    await createClient(realm.id);
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    const securityAdmin = await adminWith('security-admin');
    const exported = async () => {
      const response = await send(
        'GET',
        `/admin/v1-rc.0/realms/${realm.id}/realm-file`,
        viewer.token
      );
      expect(response.statusCode, response.body).toBe(200);
      return response.json<Record<string, unknown>>();
    };
    const dryRun = (file: Record<string, unknown>) =>
      send('POST', `/admin/v1-rc.0/realms/${realm.id}/imports`, viewer.token, {
        mode: 'dry-run',
        prune: false,
        file,
      });
    const plan = async (file: Record<string, unknown>) => {
      const response = await dryRun(file);
      expect(response.statusCode, response.body).toBe(200);
      return response.json<PlanBody>();
    };

    const base = await exported();
    expect(base['mappers']).toEqual([]);
    const tier = {
      type: 'constant',
      claim: ['tier'],
      tokens: ['id_token'],
      value: 'gold',
    };
    const file = {
      ...base,
      mappers: [
        { client_id: CLIENT_ID, name: 'Groups', definition: GROUPS },
        { scope: 'openid', name: 'Tier', definition: tier },
      ],
    };

    // The diff: each mapper by its attachment and name, a security change.
    const planned = await plan(file);
    expect(planned.class).toBe('security');
    expect(planned.permissions).toContain('mappers.security');
    expect(
      planned.changes.map(({ section, key, op }) => [section, key, op])
    ).toEqual([
      ['mappers', `client:${CLIENT_ID}/Groups`, 'create'],
      ['mappers', 'scope:openid/Tier', 'create'],
    ]);

    // The import, approved against the plan's digest.
    const body = {
      mode: 'apply',
      prune: false,
      file,
      planDigest: planned.digest,
    };
    const applied = await send(
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/imports/apply`,
      securityAdmin.token,
      body,
      {
        'if-match': `"${planned.digest}"`,
        'qauth-approval': await fileAndApprove(
          securityAdmin,
          'realms.imports.apply',
          {},
          body
        ),
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    expect(await mapperNames()).toEqual(['Groups', 'Tier']);

    // The export names them as the file did, and plans no change; a change
    // of one definition diffs as that change alone.
    const after = await exported();
    expect(after['mappers']).toEqual(file.mappers);
    expect((await plan(after)).changes).toEqual([]);
    const changed = await plan({
      ...after,
      mappers: [
        file.mappers[0],
        { ...file.mappers[1], definition: { ...tier, value: 'silver' } },
      ],
    });
    expect(
      changed.changes.map(({ section, key, path, op }) => [
        section,
        key,
        path,
        op,
      ])
    ).toEqual([['mappers', 'scope:openid/Tier', 'definition', 'update']]);

    // A reserved claim, and an audience the realm does not register, are
    // refused before anything is planned.
    const reserved = await dryRun({
      ...after,
      mappers: [
        {
          client_id: CLIENT_ID,
          name: 'Subject',
          definition: { ...GROUPS, claim: ['sub'] },
        },
      ],
    });
    expect(reserved.statusCode, reserved.body).toBe(422);
    const audience = await dryRun({
      ...after,
      mappers: [
        {
          client_id: CLIENT_ID,
          name: 'API',
          definition: {
            type: 'audience',
            resource: 'https://unregistered.example.com/api',
          },
        },
      ],
    });
    expect(audience.statusCode, audience.body).toBe(422);
    expect(await mapperNames()).toEqual(['Groups', 'Tier']);
  });
});
