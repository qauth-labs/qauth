import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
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
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * A REALM'S ROLES AND FLAT GROUPS IN THE ADMIN API AND THE REALM FILE
 * (#1324), against a real Postgres and Redis, on the admin listener, one
 * test per acceptance criterion:
 *
 * 1. Assigning a role or a group needs `qauth:admin:security`; creating a
 *    role needs `qauth:admin:write`.
 * 2. A client role cannot be assigned across realms.
 * 3. Deleting a role removes its assignments and writes an admin event.
 * 4. A new user gets the default groups.
 * 5. No operation or column nests groups or roles.
 * 6. A realm file with roles and groups imports, exports and diffs, and
 *    carries no assignment to a user.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const READ_SCOPES = 'qauth:admin:read';
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const SECURITY_SCOPES = 'qauth:admin:read qauth:admin:security';
const EVERY_SCOPE = 'qauth:admin:read qauth:admin:write qauth:admin:security';
const MERGE_PATCH = 'application/merge-patch+json';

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

interface RoleBody {
  id: string;
  name: string;
  client_id: string | null;
  version: number;
}

interface GroupBody {
  id: string;
  name: string;
  default: boolean;
  roles: { id: string; name: string; client_id: string | null }[];
}

interface AccessBody {
  groups: { id: string; name: string }[];
  roles: { id: string; name: string; direct: boolean; groups: string[] }[];
}

interface PlanBody {
  digest: string;
  class: string;
  changes: { section: string; key: string | null; path: string; op: string }[];
}

describe('roles and groups in the admin API and the realm file (#1324, real containers)', () => {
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
    scope: string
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

  /** An account of `realmId`, created as any account is. */
  async function account(realmId: string): Promise<string> {
    return (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const proofUrl = url.split('?')[0] as string;
    return admin().inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(token, method, proofUrl)),
        ...headers,
      },
      ...(payload === undefined
        ? {}
        : typeof payload === 'string'
          ? { payload }
          : { payload: payload as Record<string, unknown> }),
    });
  }

  /** File `operation` as `requester`, approve it alone with the test factor, and return its id. */
  async function approvedAlone(
    realmId: string,
    requester: Admin,
    operation: string,
    body: unknown,
    params?: Record<string, string>
  ): Promise<string> {
    const filed = await send(
      'POST',
      `${realmPath(realmId)}/approvals`,
      requester.token,
      {
        operation,
        ...(params === undefined ? {} : { params }),
        body,
        reason: 'The access review of ticket OPS-1324 asked for it.',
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

  /** Create a realm role as `editor`, a write that needs no approval. */
  async function createRole(
    realmId: string,
    editor: Admin,
    name: string
  ): Promise<RoleBody> {
    const created = await send(
      'POST',
      `${realmPath(realmId)}/roles`,
      editor.token,
      { name }
    );
    expect(created.statusCode, created.body).toBe(201);
    return created.json<RoleBody>();
  }

  /** Create a group as `securityAdmin`, with its approval. */
  async function createGroup(
    realmId: string,
    securityAdmin: Admin,
    body: Record<string, unknown>
  ): Promise<GroupBody> {
    const approvalId = await approvedAlone(
      realmId,
      securityAdmin,
      'groups.create',
      body
    );
    const created = await send(
      'POST',
      `${realmPath(realmId)}/groups`,
      securityAdmin.token,
      body,
      {
        'qauth-approval': approvalId,
      }
    );
    expect(created.statusCode, created.body).toBe(201);
    return created.json<GroupBody>();
  }

  async function auditRows(realmId: string, operationId: string) {
    const { rows } = await app().dbPool.query<{
      outcome: string;
      operation_class: string;
      actor_id: string | null;
      masked_diff: { before: unknown; after: unknown } | null;
    }>(
      `SELECT outcome, operation_class, actor_id, masked_diff FROM admin_audit_log
        WHERE realm_id = $1 AND operation_id = $2 ORDER BY seq`,
      [realmId, operationId]
    );
    return rows;
  }

  // Acceptance criterion: assigning a role or a group needs
  // qauth:admin:security; creating a role needs qauth:admin:write.
  it('creates a role with qauth:admin:write, and assigns a role or a group only with qauth:admin:security and an approval', async () => {
    const realm = await defaultRealm();
    const viewer = await adminWith('viewer', READ_SCOPES);
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const target = await account(realm.id);

    // qauth:admin:read alone creates no role; qauth:admin:write does, with no approval.
    const byViewer = await send(
      'POST',
      `${realmPath(realm.id)}/roles`,
      viewer.token,
      {
        name: 'auditor',
      }
    );
    expect(byViewer.statusCode).toBe(403);
    const role = await createRole(realm.id, editor, 'auditor');
    expect(role).toMatchObject({
      name: 'auditor',
      client_id: null,
      version: 1,
    });
    // The viewer's refusal is audited as denied, the editor's creation as a write.
    expect(
      (await auditRows(realm.id, 'roles.create')).map((row) => [
        row.outcome,
        row.operation_class,
      ])
    ).toEqual([
      ['denied', 'write'],
      ['succeeded', 'write'],
    ]);

    // qauth:admin:write assigns neither a role nor a group.
    const rolePath = `${realmPath(realm.id)}/users/${target}/roles/${role.id}`;
    const assignedByEditor = await send(
      'PUT',
      rolePath,
      editor.token,
      undefined,
      {
        'if-match': '*',
      }
    );
    expect(assignedByEditor.statusCode).toBe(403);
    const group = await createGroup(realm.id, securityAdmin, {
      name: 'Auditors',
    });
    const memberPath = `${realmPath(realm.id)}/groups/${group.id}/members/${target}`;
    const addedByEditor = await send(
      'PUT',
      memberPath,
      editor.token,
      undefined,
      {
        'if-match': '*',
      }
    );
    expect(addedByEditor.statusCode).toBe(403);
    const groupByEditor = await send(
      'POST',
      `${realmPath(realm.id)}/groups`,
      editor.token,
      {
        name: 'Writers',
      }
    );
    expect(groupByEditor.statusCode).toBe(403);

    // qauth:admin:security without an approval is refused, and changes nothing.
    const unapproved = await send(
      'PUT',
      rolePath,
      securityAdmin.token,
      undefined,
      {
        'if-match': '*',
      }
    );
    expect(unapproved.statusCode).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(
      await app().repositories.roles.userHolds(realm.id, target, role.id)
    ).toBe(false);

    // With its approval it assigns the role, and adds the account to the group.
    const roleApproval = await approvedAlone(
      realm.id,
      securityAdmin,
      'users.roles.assign',
      null,
      {
        userId: target,
        roleId: role.id,
      }
    );
    const assigned = await send(
      'PUT',
      rolePath,
      securityAdmin.token,
      undefined,
      {
        'if-match': '*',
        'qauth-approval': roleApproval,
      }
    );
    expect(assigned.statusCode, assigned.body).toBe(200);
    expect(assigned.json()).toMatchObject({ held: true, changed: true });
    const memberApproval = await approvedAlone(
      realm.id,
      securityAdmin,
      'groups.members.add',
      null,
      { groupId: group.id, userId: target }
    );
    const added = await send(
      'PUT',
      memberPath,
      securityAdmin.token,
      undefined,
      {
        'if-match': '*',
        'qauth-approval': memberApproval,
      }
    );
    expect(added.statusCode, added.body).toBe(200);

    // What the account holds, the read the mapper engine (#703) builds on:
    // its role directly, and through its group the roles the group carries.
    const throughGroup = await createRole(realm.id, editor, 'viewer');
    expect(
      await app().repositories.groups.addRole(
        realm.id,
        group.id,
        throughGroup.id
      )
    ).toBe(true);
    expect(
      await app().repositories.groups.addRole(realm.id, group.id, role.id)
    ).toBe(true);
    const access = await send(
      'GET',
      `${realmPath(realm.id)}/users/${target}/roles`,
      viewer.token
    );
    expect(access.statusCode, access.body).toBe(200);
    expect(access.json<AccessBody>()).toMatchObject({
      groups: [{ id: group.id, name: 'Auditors' }],
      roles: [
        { id: role.id, name: 'auditor', direct: true, groups: [group.id] },
        {
          id: throughGroup.id,
          name: 'viewer',
          direct: false,
          groups: [group.id],
        },
      ],
    });
    // The group's version covers the roles it carries: two of them added, two raises.
    const read = await send(
      'GET',
      `${realmPath(realm.id)}/groups/${group.id}`,
      viewer.token
    );
    expect(read.json<{ version: number }>().version).toBe(3);
    // Each refusal is audited as denied, and the applied call as succeeded.
    for (const operationId of ['users.roles.assign', 'groups.members.add']) {
      const outcomes = (await auditRows(realm.id, operationId)).map(
        (row) => row.outcome
      );
      expect(outcomes.at(-1), operationId).toBe('succeeded');
      expect(
        outcomes.filter((outcome) => outcome === 'succeeded'),
        operationId
      ).toHaveLength(1);
    }
  });

  // Acceptance criterion: a client role cannot be assigned across realms.
  it('never assigns a client role of another realm, through the API or in the database', async () => {
    const realm = await defaultRealm();
    const elsewhere = await otherRealm();
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const target = await account(realm.id);
    const client = await app().repositories.oauthClients.create({
      realmId: elsewhere,
      clientId: `elsewhere-${randomUUID().slice(0, 8)}`,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'none',
      name: 'Another realm’s app',
      redirectUris: ['https://elsewhere.example.com/callback'],
      scopes: ['openid'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
    });
    const foreign = await app().repositories.roles.create(elsewhere, {
      name: 'editor',
      description: null,
      oauthClientId: client.id,
    });
    if (foreign === undefined)
      throw new Error('the client role was not created');

    // Named under the account's realm, the role is not found: not even an
    // approval is filed for it.
    const filed = await send(
      'POST',
      `${realmPath(realm.id)}/approvals`,
      securityAdmin.token,
      {
        operation: 'users.roles.assign',
        params: { userId: target, roleId: foreign.id },
        body: null,
        reason: 'Cross-realm attempt.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(404);
    // Under its own realm, the admin of the default realm holds nothing.
    const crossed = await send(
      'PUT',
      `${realmPath(elsewhere)}/users/${target}/roles/${foreign.id}`,
      securityAdmin.token,
      undefined,
      { 'if-match': '*' }
    );
    expect([403, 404]).toContain(crossed.statusCode);
    // A role of the account's realm cannot reach the client's role either:
    // the repository refuses, and the database refuses a row written by hand.
    expect(
      await app().repositories.roles.assignToUser(realm.id, target, foreign.id)
    ).toBe(false);
    await expect(
      app().dbPool.query(
        'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
        [target, foreign.id]
      )
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'user_roles_same_realm',
    });
    const { rows } = await app().dbPool.query(
      'SELECT 1 FROM user_roles WHERE user_id = $1',
      [target]
    );
    expect(rows).toHaveLength(0);
  });

  // Acceptance criterion: deleting a role removes its assignments and writes
  // an admin event.
  it('deletes a role with every assignment of it, and records the deletion in the audit log', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const role = await createRole(realm.id, editor, 'reviewer');
    const kept = await createRole(realm.id, editor, 'reader');
    const holders = [await account(realm.id), await account(realm.id)];
    for (const userId of holders) {
      expect(
        await app().repositories.roles.assignToUser(realm.id, userId, role.id)
      ).toBe(true);
      expect(
        await app().repositories.roles.assignToUser(realm.id, userId, kept.id)
      ).toBe(true);
    }
    const group = await createGroup(realm.id, securityAdmin, {
      name: 'Reviewers',
    });
    expect(
      await app().repositories.groups.addRole(realm.id, group.id, role.id)
    ).toBe(true);

    const path = `${realmPath(realm.id)}/roles/${role.id}`;
    const read = await send('GET', path, editor.token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = read.headers['etag'] as string;
    // An editor cannot delete it: a security operation.
    const byEditor = await send('DELETE', path, editor.token, undefined, {
      'if-match': etag,
    });
    expect(byEditor.statusCode).toBe(403);
    const approvalId = await approvedAlone(
      realm.id,
      securityAdmin,
      'roles.delete',
      null,
      {
        roleId: role.id,
      }
    );
    const deleted = await send('DELETE', path, securityAdmin.token, undefined, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
    expect(deleted.statusCode, deleted.body).toBe(204);

    const { rows: assignments } = await app().dbPool.query<{ role_id: string }>(
      'SELECT role_id FROM user_roles WHERE user_id = ANY($1::uuid[])',
      [holders]
    );
    expect(assignments.map((row) => row.role_id)).toEqual([kept.id, kept.id]);
    const { rows: carried } = await app().dbPool.query(
      'SELECT 1 FROM group_roles WHERE role_id = $1',
      [role.id]
    );
    expect(carried).toHaveLength(0);
    expect((await send('GET', path, editor.token)).statusCode).toBe(404);

    const audit = (await auditRows(realm.id, 'roles.delete')).filter(
      (row) => row.outcome === 'succeeded'
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({
      operation_class: 'security',
      actor_id: securityAdmin.userId,
      masked_diff: {
        before: {
          role: { id: role.id, name: 'reviewer' },
          heldBy: { accounts: 2, groups: 1, clients: 0 },
        },
        after: null,
      },
    });
  });

  // Acceptance criterion: a new user gets the default groups.
  it('adds every account created in the realm to its default groups, and to no other', async () => {
    const realm = await defaultRealm();
    const elsewhere = await otherRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const everyone = await createGroup(realm.id, securityAdmin, {
      name: 'Everyone',
      default: true,
    });
    const staff = await createGroup(realm.id, securityAdmin, { name: 'Staff' });
    const existing = await app().repositories.groups.create(elsewhere, {
      name: 'Elsewhere',
      description: null,
      attributes: {},
      isDefault: true,
    });
    if (existing === undefined)
      throw new Error('the other realm’s group was not created');

    // By sign-up, by an admin's invitation, and by any other path.
    const signedUp = await registerPasswordAccount(
      app(),
      `default-groups-${randomUUID().slice(0, 8)}@example.com`
    );
    const invited = await send(
      'POST',
      `${realmPath(realm.id)}/users`,
      editor.token,
      {
        firstName: 'Invited',
      }
    );
    expect(invited.statusCode, invited.body).toBe(201);
    const created = await account(realm.id);
    for (const userId of [
      signedUp,
      invited.json<{ id: string }>().id,
      created,
    ]) {
      const { rows } = await app().dbPool.query<{ group_id: string }>(
        'SELECT group_id FROM group_members WHERE user_id = $1',
        [userId]
      );
      expect(rows.map((row) => row.group_id)).toEqual([everyone.id]);
    }
    expect(staff.default).toBe(false);
    // An account of another realm joins that realm's default groups alone.
    const other = await account(elsewhere);
    const { rows } = await app().dbPool.query<{ group_id: string }>(
      'SELECT group_id FROM group_members WHERE user_id = $1',
      [other]
    );
    expect(rows.map((row) => row.group_id)).toEqual([existing.id]);
  });

  // Acceptance criterion: no operation or column nests groups or roles.
  it('has no operation, member or column that nests a group or a role', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);

    // The admin document: no path puts a group under a group or a role under
    // a role, and no representation names a parent, a child or a composite.
    const document = await admin().inject({
      method: 'GET',
      url: '/admin/v1-rc.0/openapi.json',
    });
    expect(document.statusCode, document.body).toBe(200);
    const spec = document.json<{
      paths: Record<string, unknown>;
      components: {
        schemas: Record<string, { properties?: Record<string, unknown> }>;
      };
    }>();
    const paths = Object.keys(spec.paths);
    expect(
      paths.filter((path) =>
        /\/groups\/\{groupId\}\/(groups|children|parent)/.test(path)
      )
    ).toEqual([]);
    expect(
      paths.filter((path) =>
        /\/roles\/\{roleId\}\/(roles|composites)/.test(path)
      )
    ).toEqual([]);
    const nesting = /parent|child|composite|subgroup|nested/i;
    // A request body is published as its id with `Input`.
    for (const name of [
      'AdminRealmRole',
      'AdminGroup',
      'AdminRealmRoleCreateRequestInput',
      'AdminGroupCreateRequestInput',
    ]) {
      const properties = Object.keys(
        spec.components.schemas[name]?.properties ?? {}
      );
      expect(properties.length, name).toBeGreaterThan(0);
      expect(
        properties.filter((property) => nesting.test(property)),
        name
      ).toEqual([]);
    }
    // A body that tries is refused.
    const nestedRole = await send(
      'POST',
      `${realmPath(realm.id)}/roles`,
      editor.token,
      {
        name: 'composite',
        composites: ['reader'],
      }
    );
    expect(nestedRole.statusCode).toBe(400);
    const parent = await createGroup(realm.id, securityAdmin, {
      name: 'Parent',
    });
    const nestedGroup = await send(
      'POST',
      `${realmPath(realm.id)}/approvals`,
      securityAdmin.token,
      {
        operation: 'groups.create',
        body: { name: 'Child', parentId: parent.id },
        reason: 'Nesting attempt.',
      }
    );
    expect(nestedGroup.statusCode).toBe(400);

    // The database: no column of the tables names a parent, a child or a
    // composite, and no foreign key leads from a group to a group or from a
    // role to a role.
    const { rows: columns } = await app().dbPool.query<{
      table_name: string;
      column_name: string;
    }>(
      `SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name IN ('roles', 'user_roles', 'groups', 'group_members', 'group_roles')`
    );
    expect(columns.length).toBeGreaterThan(0);
    expect(
      columns.filter((column) => nesting.test(column.column_name))
    ).toEqual([]);
    const { rows: references } = await app().dbPool.query<{
      from_table: string;
      to_table: string;
    }>(
      `SELECT c.conrelid::regclass::text AS from_table, c.confrelid::regclass::text AS to_table
         FROM pg_constraint c
        WHERE c.contype = 'f'
          AND c.conrelid::regclass::text IN ('roles', 'groups', 'group_roles')`
    );
    expect(
      references.filter(
        (reference) => reference.from_table === reference.to_table
      )
    ).toEqual([]);
    expect(
      references
        .filter((reference) => reference.from_table === 'group_roles')
        .map((r) => r.to_table)
    ).toEqual(expect.arrayContaining(['groups', 'roles']));
  });

  // Acceptance criterion: a realm file with roles and groups imports,
  // exports and diffs, and carries no assignment to a user.
  it('imports, exports and diffs a realm file with roles and groups, naming no account', async () => {
    const realm = await defaultRealm();
    const viewer = await adminWith('viewer', READ_SCOPES);
    // Creating a role is a write and a group a security change: the import
    // needs both scopes.
    const securityAdmin = await adminWith('security-admin', EVERY_SCOPE);
    const exported = async () => {
      const response = await send(
        'GET',
        `${realmPath(realm.id)}/realm-file`,
        viewer.token
      );
      expect(response.statusCode, response.body).toBe(200);
      return response.json<Record<string, unknown>>();
    };
    const plan = async (file: Record<string, unknown>) => {
      const response = await send(
        'POST',
        `${realmPath(realm.id)}/imports`,
        viewer.token,
        {
          mode: 'dry-run',
          prune: false,
          file,
        }
      );
      expect(response.statusCode, response.body).toBe(200);
      return response.json<PlanBody>();
    };

    const base = await exported();
    expect(base['roles']).toEqual([]);
    expect(base['groups']).toEqual([]);
    const file = {
      ...base,
      roles: [
        { role: 'editor', description: 'Edits every page' },
        { role: 'reader' },
      ],
      groups: [
        {
          group: 'Editors',
          default: false,
          attributes: { department: 'content' },
          roles: [{ role: 'editor' }, { role: 'reader' }],
        },
        {
          group: 'Readers',
          default: true,
          attributes: {},
          roles: [{ role: 'reader' }],
        },
      ],
    };

    // The diff: each role and group, as the single operation it equals.
    const planned = await plan(file);
    expect(planned.class).toBe('security');
    expect(
      planned.changes.map(({ section, key, op }) => [section, key, op])
    ).toEqual([
      ['roles', 'editor', 'create'],
      ['roles', 'reader', 'create'],
      ['groups', 'Editors', 'create'],
      ['groups', 'Readers', 'create'],
    ]);

    // The import, approved against the plan's digest.
    const body = {
      mode: 'apply',
      prune: false,
      file,
      planDigest: planned.digest,
    };
    const approvalId = await approvedAlone(
      realm.id,
      securityAdmin,
      'realms.imports.apply',
      body
    );
    const applied = await send(
      'POST',
      `${realmPath(realm.id)}/imports/apply`,
      securityAdmin.token,
      body,
      { 'if-match': `"${planned.digest}"`, 'qauth-approval': approvalId }
    );
    expect(applied.statusCode, applied.body).toBe(200);
    const roles = await app().repositories.roles.listByRealm(realm.id);
    expect(roles.map((role) => role.name)).toEqual(['editor', 'reader']);
    const groups = await app().repositories.groups.listByRealm(realm.id);
    expect(groups.map((group) => [group.name, group.isDefault])).toEqual([
      ['Editors', false],
      ['Readers', true],
    ]);

    // Accounts hold them; the export names none of them.
    const holder = await account(realm.id);
    const editorRole = roles.find((role) => role.name === 'editor');
    if (editorRole === undefined) throw new Error('editor role missing');
    expect(
      await app().repositories.roles.assignToUser(
        realm.id,
        holder,
        editorRole.id
      )
    ).toBe(true);
    const editors = groups.find((group) => group.name === 'Editors');
    if (editors === undefined) throw new Error('Editors missing');
    expect(
      await app().repositories.groups.addMember(realm.id, editors.id, holder)
    ).toBe(true);
    const after = await exported();
    expect(after['roles']).toEqual([
      { role: 'editor', description: 'Edits every page' },
      { role: 'reader' },
    ]);
    expect(after['groups']).toEqual(file.groups);
    const text = JSON.stringify(after);
    expect(text).not.toContain(holder);
    expect(text).not.toMatch(/"(users|members|user_id|userId)"/);

    // The exported file plans no change, and a change of one group diffs
    // as that change alone.
    expect((await plan(after)).changes).toEqual([]);
    const changed = await plan({
      ...after,
      groups: [
        { ...file.groups[0], roles: [{ role: 'reader' }] },
        file.groups[1],
      ],
    });
    expect(
      changed.changes.map(({ section, key, path, op }) => [
        section,
        key,
        path,
        op,
      ])
    ).toEqual([['groups', 'Editors', 'roles', 'update']]);
    // A file that names an account is no realm file.
    const withMembers = await send(
      'POST',
      `${realmPath(realm.id)}/imports`,
      viewer.token,
      {
        mode: 'dry-run',
        prune: false,
        file: { ...after, groups: [{ group: 'Editors', members: [holder] }] },
      }
    );
    expect(withMembers.statusCode).toBe(422);
    // The members of the group are kept: a change of the file is no change of them.
    expect(
      await app().repositories.groups.isMember(realm.id, editors.id, holder)
    ).toBe(true);
  });

  it('renames a role with its approval and its ETag', async () => {
    const realm = await defaultRealm();
    const editor = await adminWith('editor', WRITE_SCOPES);
    const securityAdmin = await adminWith('security-admin', SECURITY_SCOPES);
    const role = await createRole(realm.id, editor, 'temp');
    const path = `${realmPath(realm.id)}/roles/${role.id}`;
    const body = { name: 'temporary' };
    const approvalId = await approvedAlone(
      realm.id,
      securityAdmin,
      'roles.update',
      body,
      {
        roleId: role.id,
      }
    );
    const renamed = await send(
      'PATCH',
      path,
      securityAdmin.token,
      JSON.stringify(body),
      {
        'content-type': MERGE_PATCH,
        'if-match': '"1"',
        'qauth-approval': approvalId,
      }
    );
    expect(renamed.statusCode, renamed.body).toBe(200);
    expect(renamed.json()).toMatchObject({ name: 'temporary', version: 2 });
    expect(renamed.headers['etag']).toBe('"2"');
    expect(await auditRows(realm.id, 'roles.update')).toEqual([
      expect.objectContaining({
        outcome: 'succeeded',
        operation_class: 'security',
      }),
    ]);
  });
});
