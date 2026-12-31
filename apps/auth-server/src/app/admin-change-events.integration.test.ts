import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE ADMIN EVENT OF EVERY CHANGE (#1841, ADR-020 §3), against a real Postgres
 * and Redis, on the admin listener with the server's own operations. One test
 * per acceptance criterion:
 *
 * - creating a scope, changing a role, changing a realm policy and disabling a
 *   resource server each write one `admin.change_applied`, with the operation,
 *   the actor, the target, the diff and the approvals;
 * - an operation that writes an admin event of its own writes no second one,
 *   unless its event tells only a part of the change;
 * - a call that is refused, or that changes nothing, writes none;
 * - a transaction that fails after the event stores neither;
 * - an import of more changes than one diff holds succeeds and writes one;
 * - each records the address of the client behind the proxy that
 *   `ADMIN_API_TRUST_PROXY` names, and any other caller's own (#1931);
 * - the realm's event chain verifies after each.
 *
 * That every other route writes one is held by the unit test over the
 * listener's route table (`admin/applied-change.test.ts`).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';
const CHANGE_APPLIED = 'urn:qauth:event:admin.change_applied:v1-rc.0';

/** The proxy in front of the admin listener; the other tests connect from loopback. */
const PROXY = '192.0.2.10';

interface DiffEntry {
  path: string;
  before?: unknown;
  after?: unknown;
}

/** An event of the category `admin`, as the store holds it. */
interface AdminEventRow {
  type: string;
  actor_type: string;
  actor_id: string;
  request_ip: string | null;
  data: {
    operation: string;
    target: { type: string; id: string };
    diff: DiffEntry[];
    omittedChanges?: number;
    approvals: { approverId: string; credentialId: string }[];
  };
}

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

describe('the admin event of a change (#1841, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  let realm: { id: string; issuer: string };
  let securityAdmin: Admin;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ADMIN_API_TRUST_PROXY: PROXY,
      },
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
    const stored = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!stored?.issuer) throw new Error('default realm missing');
    realm = { id: stored.id, issuer: stored.issuer };
    securityAdmin = await adminWith('security-admin');
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An account of the realm, created as any account is. */
  async function account(): Promise<string> {
    return (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
  }

  /** An admin of the realm with `role` on it: its token and its account as an approver. */
  async function adminWith(role: 'viewer' | 'editor' | 'security-admin') {
    const userId = await account();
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
      scope: ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  const path = (rest = '') => `/admin/v1-rc.0/realms/${realm.id}${rest}`;

  /** A call as `by` under the `DPoP` scheme with a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    by: Admin,
    payload?: unknown,
    headers: Record<string, string> = {},
    remoteAddress = '127.0.0.1'
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      remoteAddress,
      headers: {
        ...(await adminCallHeaders(by.token, method, url)),
        ...(payload === undefined
          ? {}
          : {
              'content-type':
                method === 'PATCH' ? MERGE_PATCH : 'application/json',
            }),
        ...headers,
      },
      ...(payload === undefined ? {} : { payload: JSON.stringify(payload) }),
    });
  }

  /** File `operation` as the security admin, and approve it alone with the test factor. */
  async function approval(
    operation: string,
    body: unknown,
    params: Record<string, string> = {}
  ): Promise<{ 'qauth-approval': string }> {
    const filed = await send('POST', path('/approvals'), securityAdmin, {
      operation,
      params,
      ...(body === undefined ? {} : { body }),
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: securityAdmin.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, securityAdmin.approver),
    });
    return { 'qauth-approval': approvalId };
  }

  /** The realm's events of the category `admin`, oldest first. */
  async function adminEvents(): Promise<AdminEventRow[]> {
    const { rows } = await app().dbPool.query<AdminEventRow>(
      `SELECT type, actor_type, actor_id, request_ip, data FROM events
        WHERE realm_id = $1 AND category = 'admin' ORDER BY seq`,
      [realm.id]
    );
    return rows;
  }

  /** What `call` added to the realm's admin events; the chain still verifies. */
  async function eventsOf(
    call: () => Promise<LightMyRequestResponse>,
    status: number
  ): Promise<AdminEventRow[]> {
    const before = (await adminEvents()).length;
    const response = await call();
    expect(response.statusCode, response.body).toBe(status);
    expect(await app().repositories.events.verifyChain(realm.id)).toMatchObject(
      { ok: true }
    );
    return (await adminEvents()).slice(before);
  }

  /** The one event of a change the security admin made on its own approval. */
  const changeApplied = (
    operation: string,
    target: { type: string; id: string }
  ) => ({
    type: CHANGE_APPLIED,
    actor_type: 'user',
    actor_id: securityAdmin.userId,
    request_ip: '127.0.0.1',
    data: expect.objectContaining({
      operation,
      target,
      approvals: [
        expect.objectContaining({ approverId: securityAdmin.userId }),
      ],
    }),
  });

  /** Create a role as an editor, a write that needs no approval. */
  async function createRole(name: string): Promise<{ id: string }> {
    const created = await send('POST', path('/roles'), securityAdmin, { name });
    expect(created.statusCode, created.body).toBe(201);
    return created.json<{ id: string }>();
  }

  it('writes one for a scope that is added, with who added it, what and on which approval', async () => {
    const body = {
      scope: 'notes:read',
      text: { en: 'Read your notes' },
      sensitive: false,
      clients: 'any_client',
    };
    const approved = await approval('scopes.create', body);
    let id = '';
    const written = await eventsOf(async () => {
      const created = await send(
        'POST',
        path('/scopes'),
        securityAdmin,
        body,
        approved
      );
      id = created.json<{ id: string }>().id;
      return created;
    }, 201);

    expect(written).toEqual([
      changeApplied('scopes.create', { type: 'scope', id }),
    ]);
    const { diff } = defined(written[0]).data;
    expect(diff).toContainEqual({ path: '/scope', after: 'notes:read' });
    expect(diff.every((change) => !('before' in change))).toBe(true);
  });

  it('writes one for a role that is renamed, with its name before and after', async () => {
    const role = await createRole('support');
    const body = { name: 'helpdesk' };
    const approved = await approval('roles.update', body, { roleId: role.id });
    const written = await eventsOf(
      () =>
        send('PATCH', path(`/roles/${role.id}`), securityAdmin, body, {
          'if-match': '"1"',
          ...approved,
        }),
      200
    );
    expect(written).toEqual([
      changeApplied('roles.update', { type: 'role', id: role.id }),
    ]);
    expect(defined(written[0]).data.diff).toContainEqual({
      path: '/name',
      before: 'support',
      after: 'helpdesk',
    });
  });

  it('writes one for a realm policy that changes, at the path of the policy', async () => {
    const read = await send('GET', path(), securityAdmin);
    const { minScore } = read.json<{
      policies: { password: { minScore: number } };
    }>().policies.password;
    const body = { password: { minScore: minScore - 1 } };
    const approved = await approval('realms.policies.update', body);
    const written = await eventsOf(
      () =>
        send('PATCH', path('/policies'), securityAdmin, body, {
          'if-match': String(read.headers['etag']),
          ...approved,
        }),
      200
    );
    expect(written).toEqual([
      changeApplied('realms.policies.update', { type: 'realm', id: realm.id }),
    ]);
    expect(defined(written[0]).data.diff).toContainEqual({
      path: '/policies/password.minScore',
      before: minScore,
      after: minScore - 1,
    });
  });

  it('writes one for a resource server that is disabled', async () => {
    const stored = await app().repositories.protectedResources.create(
      realm.id,
      `https://${randomUUID()}.example.com/mcp`,
      {
        scopes: [
          {
            scope: 'notes:read',
            text: { en: 'Read your notes' },
            sensitive: false,
          },
        ],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: null,
      }
    );
    const { id } = defined(stored);
    const body = { status: 'disabled' };
    const approved = await approval('resourceServers.update', body, {
      resourceServerId: id,
    });
    const written = await eventsOf(
      () =>
        send('PATCH', path(`/resource-servers/${id}`), securityAdmin, body, {
          'if-match': '"1"',
          ...approved,
        }),
      200
    );
    expect(written).toEqual([
      changeApplied('resourceServers.update', { type: 'resource_server', id }),
    ]);
    expect(defined(written[0]).data.diff).toContainEqual({
      path: '/status',
      before: 'approved',
      after: 'disabled',
    });
  });

  it('writes no second one beside an admin event of the operation, and none once nothing changes', async () => {
    const userId = await account();
    const disable = () =>
      send('POST', path(`/users/${userId}/disable`), securityAdmin, undefined, {
        'if-match': '*',
      });
    const written = await eventsOf(disable, 200);
    expect(written.map(({ type }) => type)).toEqual([
      'urn:qauth:event:user.disabled:v1-rc.0',
    ]);
    // Disabled already.
    expect(await eventsOf(disable, 200)).toEqual([]);
  });

  it('writes none for a call that is refused, fails validation, or changes nothing', async () => {
    const role = await createRole('support');
    const url = path(`/roles/${role.id}`);
    const viewer = await adminWith('viewer');

    // No permission; no approval; a name another role holds.
    expect(
      await eventsOf(
        () => send('POST', path('/roles'), viewer, { name: 'x' }),
        403
      )
    ).toEqual([]);
    expect(
      await eventsOf(
        () =>
          send(
            'PATCH',
            url,
            securityAdmin,
            { name: 'y' },
            {
              'if-match': '"1"',
            }
          ),
        403
      )
    ).toEqual([]);
    expect(
      await eventsOf(
        () => send('POST', path('/roles'), securityAdmin, { name: 'support' }),
        409
      )
    ).toEqual([]);

    // The patch names what the role already is.
    const body = { name: 'support' };
    const approved = await approval('roles.update', body, { roleId: role.id });
    expect(
      await eventsOf(
        () =>
          send('PATCH', url, securityAdmin, body, {
            'if-match': '"1"',
            ...approved,
          }),
        200
      )
    ).toEqual([]);

    // The approvals themselves are requests, and no change of the realm.
    const before = (await adminEvents()).length;
    await approval('roles.update', { name: 'z' }, { roleId: role.id });
    expect(await adminEvents()).toHaveLength(before);
  });

  it('stores neither the change nor its event when the transaction fails after the event', async () => {
    const log = app().repositories.adminAuditLog;
    const append = vi
      .spyOn(log, 'appendAdminAudit')
      .mockImplementationOnce(async () => {
        throw new Error('the audit row cannot be written');
      });
    const emitted = vi.spyOn(app().repositories.events, 'emitAdminEvent');
    try {
      expect(
        await eventsOf(
          () => send('POST', path('/roles'), securityAdmin, { name: 'never' }),
          500
        )
      ).toEqual([]);
      // The event was written, and went with the transaction.
      expect(emitted).toHaveBeenCalledTimes(1);
    } finally {
      append.mockRestore();
      emitted.mockRestore();
    }
    const { rows } = await app().dbPool.query(
      `SELECT 1 FROM roles WHERE realm_id = $1 AND name = 'never'`,
      [realm.id]
    );
    expect(rows).toEqual([]);
  });

  it('records the address of the client behind the proxy, and the own address of a caller that is not listed (#1931)', async () => {
    const addressOf = async (name: string, connects: string) => {
      const written = await eventsOf(
        () =>
          send(
            'POST',
            path('/roles'),
            securityAdmin,
            { name },
            // The first entry is one the client sent itself.
            { 'x-forwarded-for': '198.51.100.1, 203.0.113.7' },
            connects
          ),
        201
      );
      expect(written).toHaveLength(1);
      return defined(written[0]).request_ip;
    };
    expect(await addressOf('proxied', PROXY)).toBe('203.0.113.7');
    expect(await addressOf('direct', '198.51.100.7')).toBe('198.51.100.7');
  });

  it('writes one for an import of more changes than one diff holds, and says how many it leaves out', async () => {
    const exported = await send('GET', path('/realm-file'), securityAdmin);
    expect(exported.statusCode, exported.body).toBe(200);
    const file = {
      ...exported.json<Record<string, unknown>>(),
      roles: Array.from({ length: 1100 }, (_, index) => ({
        role: `role-${String(index).padStart(4, '0')}`,
      })),
    };
    const planned = await send('POST', path('/imports'), securityAdmin, {
      mode: 'dry-run',
      prune: false,
      file,
    });
    expect(planned.statusCode, planned.body).toBe(200);
    const plan = planned.json<{
      digest: string;
      class: string;
      changes: unknown[];
    }>();
    // Creating a role is a write, so the import needs no approval.
    expect(plan.class).toBe('write');
    expect(plan.changes).toHaveLength(1100);

    const written = await eventsOf(
      () =>
        send(
          'POST',
          path('/imports/apply'),
          securityAdmin,
          { mode: 'apply', prune: false, file, planDigest: plan.digest },
          { 'if-match': `"${plan.digest}"` }
        ),
      200
    );
    expect(written).toHaveLength(1);
    const { type, data } = defined(written[0]);
    expect(type).toBe(CHANGE_APPLIED);
    expect(data).toMatchObject({
      operation: 'realms.imports.apply',
      target: { type: 'realm', id: realm.id },
      // One more field than the plan has changes: what the import was.
      omittedChanges: 1100 + 1 - 1024,
      approvals: [],
    });
    expect(data.diff).toHaveLength(1024);
    expect(data.diff[0]).toMatchObject({
      path: '/import',
      after: { digest: plan.digest },
    });
    expect(data.diff[1]).toMatchObject({
      path: '/plan/0000',
      after: { section: 'roles', item: 'role-0000', op: 'create' },
    });
  }, 120_000);
});
