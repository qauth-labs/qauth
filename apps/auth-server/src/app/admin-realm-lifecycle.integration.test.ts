import { generateKeyPairSync, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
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
import { ADMIN_SCOPE_LIST, ADMIN_SCOPES } from './helpers/admin-scopes';

/**
 * THE REALM LIFECYCLE OPERATIONS OF THE ADMIN API (#694, ADR-019 Decisions 1,
 * 7 and 11, ADR-020 §4), against a real Postgres and Redis: a realm created
 * through the admin API on its permanent issuer host, its sandbox paired with
 * it and the pairing read, each resolved by its own host; a duplicate and a
 * wildcard host refused, a sandbox host equal to a live host among them; no
 * operation that changes an issuer host; a realm-local admin who creates and
 * deletes nothing; and a deletion that needs `qauth:admin:security` and an
 * approval, and never takes the operator realm, the default realm or a live
 * realm whose sandbox exists. Two deletions of one realm at once, and a deletion
 * beside another approved operation of the realm, end without a deadlock
 * (#1836). In simple mode the default realm is also the operator realm, and no
 * realm is added until the operator-realm split gives the operator realm a
 * realm of its own: each test that needs the operator realm splits it first,
 * through the admin API, and one follows the split itself.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const CHANGE_APPLIED = 'urn:qauth:event:admin.change_applied:v1-rc.0';
const OIDC_CONFIGURATION = '/.well-known/openid-configuration';
const JWKS = '/.well-known/jwks.json';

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

interface RealmHostBody {
  host: string;
  kind: 'primary' | 'endpoint';
}

interface RealmBody {
  id: string;
  name: string;
  enabled: boolean;
  operator: boolean;
  issuer: string | null;
  hosts: RealmHostBody[];
  sandboxOf: string | null;
  sandbox: string | null;
  notices?: string[];
}

interface SplitBody extends RealmBody {
  formerOperatorRealm: { id: string; name: string };
  enrolment: {
    accountId: string;
    grantId: string;
    role: string;
    url: string;
    expiresAt: string;
    approvesFrom: string;
  };
  revokedGrants: string[];
  stoppedServiceAccounts: { id: string; name: string }[];
  notices: string[];
}

interface PairedRealm {
  id: string;
  name: string;
  issuer: string | null;
  enabled: boolean;
}

interface AuditRow {
  operation_id: string;
  operation_class: string;
  outcome: string;
  masked_diff: unknown;
}

describe('the admin realm lifecycle operations (#694, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  /** What the server logged as a warning or an error. */
  const logged: string[] = [];

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      {
        // The server's own operation registry and admin routes.
        adminListener: async () => ({}),
        logStream: { write: (line) => void logged.push(line) },
      }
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
    logged.length = 0;
    await freshApprovalFactor();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Imported once a boot reset the modules, as the engine is. */
  async function freshApprovalFactor(): Promise<void> {
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  }

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  /** The default realm, which is the operator realm too in simple mode. */
  async function defaultRealm(): Promise<{
    id: string;
    issuer: string;
    name: string;
  }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer, name: realm.name };
  }

  /**
   * The operator realm, once it is a realm of its own: split from the default
   * realm through the admin API first, while it is not.
   */
  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    await ensureSplit();
    const realm = await app().repositories.realms.findOperator();
    if (!realm?.issuer) throw new Error('operator realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  interface Admin {
    userId: string;
    token: string;
    approver: { realmId: string; accountId: string };
  }

  /**
   * In simple mode, a security admin of the default realm, which is the
   * operator realm, on every realm: its token signed with the realm's keys.
   */
  async function simpleModeAdmin(): Promise<Admin & { grantId: string }> {
    const realm = await defaultRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    const grant = await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: null,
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
      grantId: grant.id,
    };
  }

  /** The body of an operator-realm split: a new realm on a host of its own. */
  function splitBody(): { name: string; issuer: string } {
    const suffix = randomUUID().slice(0, 8);
    return {
      name: `operator-${suffix}`,
      issuer: `https://ops-${suffix}.example.com`,
    };
  }

  /** The operator-realm split under `realmId`'s path, approved: the answer. */
  async function split(
    realmId: string,
    by: Admin,
    body: { name: string; issuer: string } = splitBody()
  ): Promise<LightMyRequestResponse> {
    const approvalId = await fileAndApprove(
      realmId,
      by,
      'realms.operator.split',
      {},
      body
    );
    return send('POST', `${realmPath(realmId)}/split`, by.token, body, {
      'qauth-approval': approvalId,
    });
  }

  /** Split the operator realm from the default realm, unless it is already. */
  async function ensureSplit(): Promise<void> {
    const operator = await app().repositories.realms.findOperator();
    if (operator !== undefined && operator.name !== E2E_REALM_NAME) return;
    const response = await split(
      (await defaultRealm()).id,
      await simpleModeAdmin()
    );
    expect(response.statusCode, response.body).toBe(201);
  }

  /**
   * An admin of the operator realm with `role` on every realm: its token,
   * and its account as an approver.
   */
  async function operatorAdmin(
    role: 'viewer' | 'editor' | 'security-admin' = 'security-admin',
    scope = ALL_ADMIN_SCOPES,
    targetRealmId: string | null = null
  ): Promise<Admin> {
    const realm = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId,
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

  /**
   * A realm-local admin of `realmId` with `role` on it, its token signed with
   * that realm's own keys.
   */
  async function realmLocalAdmin(
    realmId: string,
    role: 'editor' | 'security-admin'
  ): Promise<Admin> {
    const userId = (
      await app().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId: 'admin-console',
        aud: ADMIN,
        scope: ALL_ADMIN_SCOPES,
      }
    );
    return { userId, token, approver: { realmId, accountId: userId } };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;
  const realmsPath = (operatorRealmId: string) =>
    `${realmPath(operatorRealmId)}/realms`;
  const hostsPath = (realmId: string) => `${realmPath(realmId)}/hosts`;
  const sandboxPath = (realmId: string) => `${realmPath(realmId)}/sandbox`;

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
      `${realmPath(realmId)}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-694.',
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

  /** A realm the operator creates through the admin API, approved: the answer. */
  async function createRealm(
    by: Admin,
    host = `tenant-${randomUUID().slice(0, 8)}.example.com`,
    name = `tenant-${randomUUID().slice(0, 8)}`
  ): Promise<LightMyRequestResponse> {
    const operator = await operatorRealm();
    const body = { name, issuer: `https://${host}` };
    const approvalId = await fileAndApprove(
      operator.id,
      by,
      'realms.create',
      {},
      body
    );
    return send('POST', realmsPath(operator.id), by.token, body, {
      'qauth-approval': approvalId,
    });
  }

  async function createdRealm(by: Admin, host?: string): Promise<RealmBody> {
    const response = await createRealm(by, host);
    expect(response.statusCode, response.body).toBe(201);
    return response.json<RealmBody>();
  }

  /** The live realm's sandbox, created through the admin API, approved: the answer. */
  async function createSandbox(
    liveRealmId: string,
    by: Admin,
    host = `sandbox-${randomUUID().slice(0, 8)}.example.com`
  ): Promise<LightMyRequestResponse> {
    const body = {
      name: `sandbox-${randomUUID().slice(0, 8)}`,
      issuer: `https://${host}`,
    };
    const approvalId = await fileAndApprove(
      liveRealmId,
      by,
      'realms.sandbox.create',
      {},
      body
    );
    return send('POST', sandboxPath(liveRealmId), by.token, body, {
      'qauth-approval': approvalId,
    });
  }

  /** Delete `realmId` through the admin API, approved, at the ETag `realms.get` answers. */
  async function deleteRealm(
    realmId: string,
    by: Admin
  ): Promise<LightMyRequestResponse> {
    const etag = await etagOf(realmId, by);
    const approvalId = await fileAndApprove(realmId, by, 'realms.delete', {});
    return send('DELETE', realmPath(realmId), by.token, undefined, {
      'if-match': etag,
      'qauth-approval': approvalId,
    });
  }

  /** Patch `realmId`'s policies, approved, at the ETag `realms.get` answers. */
  async function patchPolicies(
    realmId: string,
    by: Admin,
    patch: Record<string, unknown>
  ): Promise<LightMyRequestResponse> {
    const etag = await etagOf(realmId, by);
    const approvalId = await fileAndApprove(
      realmId,
      by,
      'realms.policies.update',
      {},
      patch
    );
    const url = `${realmPath(realmId)}/policies`;
    return admin().inject({
      method: 'PATCH',
      url,
      headers: {
        ...(await adminCallHeaders(by.token, 'PATCH', url)),
        'content-type': 'application/merge-patch+json',
        'if-match': etag,
        'qauth-approval': approvalId,
      },
      payload: JSON.stringify(patch),
    });
  }

  /** A realm beside the others, with no keys: nobody signs in to it. */
  async function bareRealm(): Promise<{ id: string }> {
    const name = `bare-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    return realm;
  }

  /** Wait until `count` transactions of the server wait for a lock of another one. */
  async function untilWaiting(count: number): Promise<void> {
    await expect
      .poll(
        async () => {
          const { rows } = await app().dbPool.query<{ waiting: number }>(
            `SELECT count(*)::int AS waiting FROM pg_stat_activity
              WHERE datname = current_database() AND wait_event_type = 'Lock'`
          );
          return rows[0]?.waiting;
        },
        { timeout: 10_000, interval: 10 }
      )
      .toBe(count);
  }

  /**
   * Two approved deletions of `realmId`, each by its own admin, that overlap
   * for certain: another transaction holds the realm provisioning lock until
   * both wait. The answers, by status.
   */
  async function deleteTwice(
    realmId: string,
    admins: readonly [Admin, Admin]
  ): Promise<LightMyRequestResponse[]> {
    let release: () => void = () => undefined;
    const mayEnd = new Promise<void>((resolve) => {
      release = resolve;
    });
    let locked: () => void = () => undefined;
    const hasLock = new Promise<void>((resolve) => {
      locked = resolve;
    });
    const calls: (() => Promise<LightMyRequestResponse>)[] = [];
    for (const by of admins) {
      const approvalId = await fileAndApprove(realmId, by, 'realms.delete', {});
      calls.push(() =>
        send('DELETE', realmPath(realmId), by.token, undefined, {
          'if-match': '*',
          'qauth-approval': approvalId,
        })
      );
    }
    const holder = app().db.transaction(async (tx) => {
      await app().repositories.realms.lockProvisioning(tx);
      locked();
      await mayEnd;
    });
    await hasLock;
    const answers = Promise.all(calls.map((call) => call()));
    try {
      await untilWaiting(2);
    } finally {
      release();
    }
    await holder;
    return (await answers).sort((a, b) => a.statusCode - b.statusCode);
  }

  /** Start `then` once the next operation has consumed its approval, and let it go on once that waits for a lock. */
  function onceConsumed<T>(then: () => Promise<T>): { answer: Promise<T> } {
    const { adminApprovals } = app().repositories;
    const consume = adminApprovals.consume.bind(adminApprovals);
    let resolve: (answer: Promise<T>) => void = () => undefined;
    const answer = new Promise<T>((settle) => {
      resolve = settle;
    });
    vi.spyOn(adminApprovals, 'consume').mockImplementationOnce(
      async (...args) => {
        const consumed = await consume(...args);
        resolve(then());
        await untilWaiting(1);
        return consumed;
      }
    );
    return { answer };
  }

  async function approvalStatus(approvalId: string) {
    const { rows } = await app().dbPool.query<{ status: string }>(
      'SELECT status FROM admin_approvals WHERE id = $1',
      [approvalId]
    );
    return rows[0]?.status;
  }

  async function etagOf(realmId: string, by: Admin): Promise<string> {
    const read = await send('GET', realmPath(realmId), by.token);
    expect(read.statusCode, read.body).toBe(200);
    const etag = read.headers['etag'];
    if (typeof etag !== 'string')
      throw new Error('realms.get answered no ETag');
    return etag;
  }

  /** The discovery document the public listener answers on `host`. */
  async function discoveryAt(host: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: OIDC_CONFIGURATION,
      headers: { host },
    });
  }

  async function kidsAt(host: string): Promise<string[]> {
    const response = await app().inject({
      method: 'GET',
      url: JWKS,
      headers: { host },
    });
    expect(response.statusCode, response.body).toBe(200);
    return response
      .json<{ keys: { kid: string }[] }>()
      .keys.map((key) => key.kid);
  }

  async function auditRows(
    realmId: string,
    operationId: string
  ): Promise<AuditRow[]> {
    const { rows } = await app().dbPool.query<AuditRow>(
      `SELECT operation_id, operation_class, outcome, masked_diff
         FROM admin_audit_log WHERE realm_id = $1 AND operation_id = $2 ORDER BY seq`,
      [realmId, operationId]
    );
    return rows;
  }

  /** The `admin.change_applied` events of `realmId`'s chain for `operation`, their data. */
  async function changeEvents(realmId: string, operation: string) {
    const { rows } = await app().dbPool.query<{
      data: Record<string, unknown>;
    }>(
      `SELECT data FROM events WHERE realm_id = $1 AND type = $2 ORDER BY seq`,
      [realmId, CHANGE_APPLIED]
    );
    return rows
      .map((row) => row.data)
      .filter((data) => data['operation'] === operation);
  }

  it('refuses the split to an admin without security-admin on every realm', async () => {
    const simple = await defaultRealm();
    const owner = await simpleModeAdmin();
    const role = await app().repositories.adminRoles.create({
      realmId: simple.id,
      name: `realm-manager-${randomUUID().slice(0, 8)}`,
      permissionIds: ['realms.read', 'realms.security'],
    });
    const grants = [
      { role: { kind: 'custom', roleId: role.id }, targetRealmId: simple.id },
      { role: { kind: 'custom', roleId: role.id }, targetRealmId: null },
      {
        role: { kind: 'built-in', name: 'security-admin' },
        targetRealmId: simple.id,
      },
    ] as const;
    for (const grant of grants) {
      const limited = await simpleModeAdmin();
      await app().dbPool.query('DELETE FROM admin_grants WHERE id = $1', [
        limited.grantId,
      ]);
      await app().repositories.adminGrants.create({
        userId: limited.userId,
        ...grant,
        createdBy: null,
      });
      const body = splitBody();
      const response = await split(simple.id, limited, body);
      expect(response.statusCode, response.body).toBe(403);
      expect(response.body).not.toContain('#token=');
      // Nothing was made or taken away.
      expect(
        await app().repositories.realms.findByName(body.name)
      ).toBeUndefined();
    }
    expect(await app().repositories.realms.findOperator()).toMatchObject({
      id: simple.id,
    });
    expect(
      await app().repositories.adminGrants.listLive(simple.id, owner.userId)
    ).toHaveLength(1);
  });

  it('splits the operator realm from the default realm once, before any realm is added', async () => {
    const simple = await defaultRealm();
    const admin = await simpleModeAdmin();
    // A service account of the operator realm, which the split stops.
    const { publicKey } = generateKeyPairSync('ed25519');
    const service = await app().repositories.serviceAccounts.create({
      realmId: simple.id,
      name: 'ci-before-split',
      clientId: 'ci-before-split',
      jwks: {
        keys: [publicKey.export({ format: 'jwk' }) as Record<string, unknown>],
      },
      createdBy: null,
    });

    // Simple mode takes no second realm: the split comes first.
    const tenant = {
      name: `tenant-${randomUUID().slice(0, 8)}`,
      issuer: `https://tenant-${randomUUID().slice(0, 8)}.example.com`,
    };
    const createApproval = await fileAndApprove(
      simple.id,
      admin,
      'realms.create',
      {},
      tenant
    );
    const early = await send(
      'POST',
      realmsPath(simple.id),
      admin.token,
      tenant,
      {
        'qauth-approval': createApproval,
      }
    );
    expect(early.statusCode, early.body).toBe(409);
    expect(early.json()).toMatchObject({ code: 'conflict' });
    expect(
      await app().repositories.realms.findByName(tenant.name)
    ).toBeUndefined();

    const body = splitBody();
    const host = new URL(body.issuer).host;
    // A security operation: not without an approval.
    const unapproved = await send(
      'POST',
      `${realmPath(simple.id)}/split`,
      admin.token,
      body
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const response = await split(simple.id, admin, body);
    expect(response.statusCode, response.body).toBe(201);
    expect(response.headers['cache-control']).toBe('no-store');
    const result = response.json<SplitBody>();
    expect(response.headers['location']).toBe(realmPath(result.id));
    expect(result).toMatchObject({
      name: body.name,
      enabled: true,
      operator: true,
      issuer: body.issuer,
      hosts: [{ host, kind: 'primary' }],
      formerOperatorRealm: { id: simple.id, name: E2E_REALM_NAME },
      enrolment: { role: 'security-admin' },
      stoppedServiceAccounts: [
        { id: service.serviceAccount.id, name: 'ci-before-split' },
      ],
    });
    // The enrolment URL starts at the new operator realm's issuer; its token
    // travels in the fragment.
    expect(
      result.enrolment.url.startsWith(
        `https://${host}/ui/admin-enrolment#token=`
      )
    ).toBe(true);
    const token = result.enrolment.url.split('#token=')[1] ?? '';
    expect(token.length).toBeGreaterThan(20);
    // It expires in an hour by default; its admin approves seven days after its grant.
    expect(
      Date.parse(result.enrolment.approvesFrom) -
        Date.parse(result.enrolment.expiresAt)
    ).toBeGreaterThan(6 * 24 * 60 * 60 * 1000);
    const notices = result.notices.join(' ');
    expect(notices).toMatch(/permanent/);
    expect(notices).toMatch(/shown this once/);
    expect(notices).toMatch(/service-accounts create/);

    // The flag moved. The default realm keeps its host, its issuer and its keys.
    expect(await app().repositories.realms.findOperator()).toMatchObject({
      id: result.id,
    });
    expect(await app().repositories.realms.findById(simple.id)).toMatchObject({
      isOperator: false,
      issuer: simple.issuer,
    });
    const simpleHost = new URL(simple.issuer).host;
    const discovery = await discoveryAt(simpleHost);
    expect(discovery.statusCode, discovery.body).toBe(200);
    expect(discovery.json<{ issuer: string }>().issuer).toBe(simple.issuer);
    const newDiscovery = await discoveryAt(host);
    expect(newDiscovery.json<{ issuer: string }>().issuer).toBe(body.issuer);
    const kids = await kidsAt(host);
    expect(kids.length).toBeGreaterThan(0);
    const simpleKids = await kidsAt(simpleHost);
    expect(kids.filter((kid) => simpleKids.includes(kid))).toEqual([]);

    // The default realm's admin held a grant on every realm, which grants
    // nothing now: revoked.
    expect(
      await app().repositories.adminGrants.listLive(simple.id, admin.userId)
    ).toEqual([]);
    expect(result.revokedGrants).toContain(admin.grantId);

    // The first admin: an account of the new operator realm, with
    // security-admin on every realm, created by the admin who split.
    const { rows } = await app().dbPool.query(
      `SELECT g.id::text AS id, g.built_in_role, g.target_realm_id,
              g.created_by::text AS created_by, u.realm_id::text AS realm_id
         FROM admin_grants g JOIN users u ON u.id = g.user_id WHERE g.user_id = $1`,
      [result.enrolment.accountId]
    );
    expect(rows).toEqual([
      {
        id: result.enrolment.grantId,
        built_in_role: 'security-admin',
        target_realm_id: null,
        created_by: admin.userId,
        realm_id: result.id,
      },
    ]);

    // The audit row and the events join the default realm's chain, and none
    // holds the enrolment token.
    const audit = await auditRows(simple.id, 'realms.operator.split');
    expect(audit.filter((row) => row.outcome === 'succeeded')).toMatchObject([
      { operation_class: 'security' },
    ]);
    const events = await changeEvents(simple.id, 'realms.operator.split');
    expect(events).toMatchObject([
      {
        target: { type: 'realm', id: simple.id },
        approvals: [expect.any(Object)],
      },
      { target: { type: 'realm', id: result.id } },
    ]);
    expect(JSON.stringify([audit, events])).not.toContain(token);

    // The default realm's admin no longer reaches the operator realm.
    expect(
      (await send('GET', realmsPath(result.id), admin.token)).statusCode
    ).toBe(404);
    // The split runs once; realms are added from then on.
    const operatorSide = await operatorAdmin();
    const again = await split(result.id, operatorSide);
    expect(again.statusCode, again.body).toBe(409);
    expect(again.json()).toMatchObject({ code: 'conflict' });
    expect(await app().repositories.realms.findOperator()).toMatchObject({
      id: result.id,
    });
    expect((await createRealm(operatorSide)).statusCode).toBe(201);
  });

  it('creates a realm on its permanent issuer host, says so, and resolves it by that host', async () => {
    const operator = await operatorRealm();
    const securityAdmin = await operatorAdmin();
    const host = `acme-${randomUUID().slice(0, 8)}.example.com`;
    const body = {
      name: `acme-${randomUUID().slice(0, 8)}`,
      issuer: `https://${host}`,
    };

    // A security operation: not without an approval.
    const unapproved = await send(
      'POST',
      realmsPath(operator.id),
      securityAdmin.token,
      body
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const approvalId = await fileAndApprove(
      operator.id,
      securityAdmin,
      'realms.create',
      {},
      body
    );
    const response = await send(
      'POST',
      realmsPath(operator.id),
      securityAdmin.token,
      body,
      {
        'qauth-approval': approvalId,
      }
    );
    expect(response.statusCode, response.body).toBe(201);
    const created = response.json<RealmBody>();
    expect(created).toMatchObject({
      name: body.name,
      enabled: true,
      operator: false,
      issuer: body.issuer,
      hosts: [{ host, kind: 'primary' }],
      sandboxOf: null,
      sandbox: null,
    });
    expect(response.headers['location']).toBe(realmPath(created.id));
    // The answer says the host is permanent, and that DNS and TLS are the operator's.
    const notices = (created.notices ?? []).join(' ');
    expect(notices).toContain(host);
    expect(notices).toMatch(/permanent/);
    expect(notices).toMatch(/DNS/);
    expect(notices).toMatch(/TLS/);

    // The new realm answers on its own host, as its own issuer, with keys of its own.
    const discovery = await discoveryAt(host);
    expect(discovery.statusCode, discovery.body).toBe(200);
    expect(discovery.json<{ issuer: string }>().issuer).toBe(body.issuer);
    const kids = await kidsAt(host);
    const operatorKids = await kidsAt(new URL(operator.issuer).host);
    expect(kids.length).toBeGreaterThan(0);
    expect(kids.filter((kid) => operatorKids.includes(kid))).toEqual([]);

    // The list, under the operator realm's path, shows it; under another realm's it is 404.
    const listed = await send(
      'GET',
      realmsPath(operator.id),
      securityAdmin.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(
      listed.json<{ items: RealmBody[] }>().items.map((realm) => realm.id)
    ).toEqual(expect.arrayContaining([operator.id, created.id]));
    expect(
      (await send('GET', realmsPath(created.id), securityAdmin.token))
        .statusCode
    ).toBe(404);
    // An operator-realm admin whose grant names the operator realm alone sees
    // only it: the list confirms no realm the caller could not read.
    const scoped = await operatorAdmin('viewer', ALL_ADMIN_SCOPES, operator.id);
    const scopedList = await send('GET', realmsPath(operator.id), scoped.token);
    expect(scopedList.statusCode, scopedList.body).toBe(200);
    expect(
      scopedList.json<{ items: RealmBody[] }>().items.map((realm) => realm.id)
    ).toEqual([operator.id]);

    // Its audit row joins the operator realm's chain, and so does its event.
    expect(await auditRows(operator.id, 'realms.create')).toMatchObject([
      { operation_class: 'security', outcome: 'denied' },
      {
        operation_class: 'security',
        outcome: 'succeeded',
        masked_diff: {
          before: null,
          after: expect.objectContaining({ id: created.id }),
        },
      },
    ]);
    expect(await changeEvents(operator.id, 'realms.create')).toMatchObject([
      {
        target: { type: 'realm', id: created.id },
        approvals: [expect.any(Object)],
      },
    ]);
  });

  it('pairs a sandbox with a live realm, reads the pairing, and resolves each realm by its host', async () => {
    const securityAdmin = await operatorAdmin();
    const liveHost = `live-${randomUUID().slice(0, 8)}.example.com`;
    const live = await createdRealm(securityAdmin, liveHost);

    const sandboxHost = `sandbox.${liveHost}`;
    const response = await createSandbox(live.id, securityAdmin, sandboxHost);
    expect(response.statusCode, response.body).toBe(201);
    const sandbox = response.json<RealmBody>();
    expect(sandbox).toMatchObject({
      issuer: `https://${sandboxHost}`,
      hosts: [{ host: sandboxHost, kind: 'primary' }],
      sandboxOf: live.id,
      sandbox: null,
    });
    expect((sandbox.notices ?? []).join(' ')).toMatch(/permanent/);

    // The pairing, read from either side.
    const expected = {
      live: {
        id: live.id,
        name: live.name,
        issuer: live.issuer,
        enabled: true,
      },
      sandbox: {
        id: sandbox.id,
        name: sandbox.name,
        issuer: sandbox.issuer,
        enabled: true,
      },
    };
    for (const realmId of [live.id, sandbox.id]) {
      const pairing = await send(
        'GET',
        sandboxPath(realmId),
        securityAdmin.token
      );
      expect(pairing.statusCode, pairing.body).toBe(200);
      expect(
        pairing.json<{ live: PairedRealm; sandbox: PairedRealm | null }>()
      ).toEqual(expected);
    }
    const readLive = await send('GET', realmPath(live.id), securityAdmin.token);
    expect(readLive.json<RealmBody>()).toMatchObject({
      sandbox: sandbox.id,
      sandboxOf: null,
    });

    // Each realm answers on its own host, as its own issuer, with its own keys.
    for (const [host, issuer] of [
      [liveHost, live.issuer],
      [sandboxHost, sandbox.issuer],
    ] as const) {
      const discovery = await discoveryAt(host);
      expect(discovery.statusCode, discovery.body).toBe(200);
      expect(discovery.json<{ issuer: string }>().issuer).toBe(issuer);
    }
    const liveKids = await kidsAt(liveHost);
    const sandboxKids = await kidsAt(sandboxHost);
    expect(sandboxKids.length).toBeGreaterThan(0);
    expect(sandboxKids.filter((kid) => liveKids.includes(kid))).toEqual([]);

    // A live realm has one sandbox; a sandbox and the operator realm have none.
    expect((await createSandbox(live.id, securityAdmin)).statusCode).toBe(409);
    expect((await createSandbox(sandbox.id, securityAdmin)).statusCode).toBe(
      409
    );
    const operator = await operatorRealm();
    expect((await createSandbox(operator.id, securityAdmin)).statusCode).toBe(
      409
    );
    // A realm with no sandbox reads its pairing as none.
    const lone = await createdRealm(securityAdmin);
    const alone = await send('GET', sandboxPath(lone.id), securityAdmin.token);
    expect(alone.json()).toMatchObject({
      live: { id: lone.id },
      sandbox: null,
    });

    // The sandbox's event joins the live realm's chain.
    expect(await changeEvents(live.id, 'realms.sandbox.create')).toMatchObject([
      { target: { type: 'realm', id: sandbox.id } },
    ]);
  });

  it('refuses a duplicate host and a wildcard host', async () => {
    const securityAdmin = await operatorAdmin();
    const operator = await operatorRealm();
    const operatorHost = new URL(operator.issuer).host;
    const taken = await createdRealm(securityAdmin);
    const takenHost = taken.hosts[0]?.host ?? '';

    // A new realm on a host another realm has: its issuer host or the operator realm's.
    for (const host of [takenHost, operatorHost]) {
      const duplicate = await createRealm(securityAdmin, host);
      expect(duplicate.statusCode, duplicate.body).toBe(409);
      expect(duplicate.json()).toMatchObject({ code: 'already_exists' });
    }
    // A wildcard is never a host.
    const wildcard = await createRealm(securityAdmin, '*.example.com');
    expect(wildcard.statusCode, wildcard.body).toBe(422);
    expect(wildcard.json()).toMatchObject({
      code: 'unprocessable_content',
      errors: [expect.objectContaining({ pointer: '/issuer' })],
    });
    // Nor is an issuer with a path: a realm's issuer is an origin.
    const withPath = await createRealm(
      securityAdmin,
      `tenant-${randomUUID().slice(0, 8)}.example.com/auth`
    );
    expect(withPath.statusCode, withPath.body).toBe(422);
    expect(withPath.json()).toMatchObject({
      code: 'unprocessable_content',
      errors: [expect.objectContaining({ pointer: '/issuer' })],
    });

    // The same for an endpoint host.
    const endpoint = `api-${randomUUID().slice(0, 8)}.internal`;
    const added = await send('POST', hostsPath(taken.id), securityAdmin.token, {
      host: endpoint,
    });
    expect(added.statusCode, added.body).toBe(201);
    expect(added.json()).toMatchObject({ host: endpoint, kind: 'endpoint' });
    for (const host of [
      endpoint,
      endpoint.toUpperCase(),
      operatorHost,
      takenHost,
    ]) {
      const duplicate = await send(
        'POST',
        hostsPath(operator.id),
        securityAdmin.token,
        { host }
      );
      expect(duplicate.statusCode, `${host}: ${duplicate.body}`).toBe(409);
      expect(duplicate.json()).toMatchObject({ code: 'already_exists' });
    }
    for (const host of ['*.example.com', '*']) {
      const refused = await send(
        'POST',
        hostsPath(taken.id),
        securityAdmin.token,
        { host }
      );
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refused.json()).toMatchObject({
        errors: [expect.objectContaining({ pointer: '/host' })],
      });
    }
    // Nothing was stored for any refused host.
    const read = await send('GET', realmPath(taken.id), securityAdmin.token);
    expect(read.json<RealmBody>().hosts).toEqual([
      { host: takenHost, kind: 'primary' },
      { host: endpoint, kind: 'endpoint' },
    ]);
  });

  it('refuses a sandbox host equal to any live host', async () => {
    const securityAdmin = await operatorAdmin();
    const operator = await operatorRealm();
    const live = await createdRealm(securityAdmin);
    const liveHost = live.hosts[0]?.host ?? '';
    const other = await createdRealm(securityAdmin);
    const endpoint = `edge-${randomUUID().slice(0, 8)}.example.com`;
    expect(
      (
        await send('POST', hostsPath(other.id), securityAdmin.token, {
          host: endpoint,
        })
      ).statusCode
    ).toBe(201);

    // The live realm's own host, another realm's, the operator realm's, and an endpoint host.
    for (const host of [
      liveHost,
      other.hosts[0]?.host ?? '',
      new URL(operator.issuer).host,
      endpoint,
    ]) {
      const refused = await createSandbox(live.id, securityAdmin, host);
      expect(refused.statusCode, `${host}: ${refused.body}`).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'already_exists' });
    }
    expect(
      await app().repositories.realms.findSandboxOf(live.id)
    ).toBeUndefined();
    expect(
      (await createSandbox(live.id, securityAdmin, '*.example.com')).statusCode
    ).toBe(422);
  });

  it('changes no issuer host after creation: endpoint hosts come and go, the issuer host stays', async () => {
    const securityAdmin = await operatorAdmin();
    const realm = await createdRealm(securityAdmin);
    const issuerHost = realm.hosts[0]?.host ?? '';
    const endpoint = `svc-${randomUUID().slice(0, 8)}.internal`;

    expect(
      (
        await send('POST', hostsPath(realm.id), securityAdmin.token, {
          host: endpoint,
        })
      ).statusCode
    ).toBe(201);
    // The issuer host is never removed, in any case.
    for (const host of [issuerHost, issuerHost.toUpperCase()]) {
      const removed = await send(
        'DELETE',
        `${hostsPath(realm.id)}/${encodeURIComponent(host)}`,
        securityAdmin.token
      );
      expect(removed.statusCode, removed.body).toBe(409);
      expect(removed.json()).toMatchObject({ code: 'conflict' });
    }
    // Nor added again as an endpoint host, of this realm or another.
    expect(
      (
        await send('POST', hostsPath(realm.id), securityAdmin.token, {
          host: issuerHost,
        })
      ).statusCode
    ).toBe(409);
    // No realm operation takes an issuer: a policy patch that names one is malformed.
    const etag = await etagOf(realm.id, securityAdmin);
    const patched = await admin().inject({
      method: 'PATCH',
      url: `${realmPath(realm.id)}/policies`,
      headers: {
        ...(await adminCallHeaders(
          securityAdmin.token,
          'PATCH',
          `${realmPath(realm.id)}/policies`
        )),
        'content-type': 'application/merge-patch+json',
        'if-match': etag,
      },
      payload: JSON.stringify({ issuer: 'https://elsewhere.example.com' }),
    });
    expect(patched.statusCode, patched.body).toBe(400);

    // An endpoint host goes; one the realm does not have is 404.
    const gone = await send(
      'DELETE',
      `${hostsPath(realm.id)}/${encodeURIComponent(endpoint)}`,
      securityAdmin.token
    );
    expect(gone.statusCode, gone.body).toBe(204);
    expect(
      (
        await send(
          'DELETE',
          `${hostsPath(realm.id)}/${encodeURIComponent(endpoint)}`,
          securityAdmin.token
        )
      ).statusCode
    ).toBe(404);

    // The realm's issuer and its host are as they were created.
    const read = await send('GET', realmPath(realm.id), securityAdmin.token);
    expect(read.json<RealmBody>()).toMatchObject({
      issuer: realm.issuer,
      hosts: [{ host: issuerHost, kind: 'primary' }],
    });
    const stored = await app().repositories.realms.findByHost(issuerHost);
    expect(stored?.realm.id).toBe(realm.id);
    expect(stored?.realm.issuer).toBe(realm.issuer);
    expect(
      (await auditRows(realm.id, 'realms.hosts.add')).filter(
        (row) => row.outcome === 'succeeded'
      )
    ).toHaveLength(1);
  });

  it('lets a realm-local admin neither create nor delete a realm, nor change its hosts', async () => {
    const operator = await operatorRealm();
    const securityAdmin = await operatorAdmin();
    const realm = await createdRealm(securityAdmin);
    // The realm's own security admin, signed in with the realm's own keys.
    const local = await realmLocalAdmin(realm.id, 'security-admin');
    const body = {
      name: `local-${randomUUID().slice(0, 8)}`,
      issuer: 'https://local.example.com',
    };

    // The operator realm's path is out of its reach: 404, as any realm outside its grants.
    expect(
      (await send('POST', realmsPath(operator.id), local.token, body))
        .statusCode
    ).toBe(404);
    expect(
      (await send('GET', realmsPath(operator.id), local.token)).statusCode
    ).toBe(404);
    // On its own realm, its grant gives it none of the lifecycle permissions.
    const create = await send('POST', realmsPath(realm.id), local.token, body);
    expect(create.statusCode, create.body).toBe(403);
    const etag = await etagOf(realm.id, local);
    const deletion = await send(
      'DELETE',
      realmPath(realm.id),
      local.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(deletion.statusCode, deletion.body).toBe(403);
    const filed = await send(
      'POST',
      `${realmPath(realm.id)}/approvals`,
      local.token,
      {
        operation: 'realms.delete',
        params: {},
        reason: 'The realm is no longer needed.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(403);
    // Nor does it split the operator realm, from the operator realm's path or its own.
    expect(
      (await send('POST', `${realmPath(operator.id)}/split`, local.token, body))
        .statusCode
    ).toBe(404);
    for (const [method, url, payload] of [
      ['POST', `${realmPath(realm.id)}/disable`, undefined],
      ['POST', hostsPath(realm.id), { host: 'local-api.internal' }],
      ['POST', sandboxPath(realm.id), body],
      ['POST', `${realmPath(realm.id)}/split`, body],
    ] as const) {
      const refused = await send(method, url, local.token, payload);
      expect(refused.statusCode, `${url}: ${refused.body}`).toBe(403);
    }
    // It still reads its realm.
    expect(
      (await send('GET', realmPath(realm.id), local.token)).statusCode
    ).toBe(200);
    expect(await app().repositories.realms.findById(realm.id)).toMatchObject({
      enabled: true,
    });
  });

  it('deletes a realm only with qauth:admin:security and an approval, never the operator realm or a live realm with its sandbox', async () => {
    const operator = await operatorRealm();
    const securityAdmin = await operatorAdmin();
    const live = await createdRealm(securityAdmin);
    const liveHost = live.hosts[0]?.host ?? '';
    const sandboxResponse = await createSandbox(live.id, securityAdmin);
    expect(sandboxResponse.statusCode, sandboxResponse.body).toBe(201);
    const sandbox = sandboxResponse.json<RealmBody>();

    // Without qauth:admin:security the role's permission is withheld.
    const writer = await operatorAdmin(
      'security-admin',
      `${ADMIN_SCOPES.read} ${ADMIN_SCOPES.write}`
    );
    const etag = await etagOf(live.id, writer);
    const withoutScope = await send(
      'DELETE',
      realmPath(live.id),
      writer.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(withoutScope.statusCode, withoutScope.body).toBe(403);
    expect(withoutScope.headers['www-authenticate']).toContain(
      'error="insufficient_scope"'
    );
    expect(withoutScope.headers['www-authenticate']).toContain(
      ADMIN_SCOPES.security
    );

    // Without If-Match, 428; without an approval, 403.
    expect(
      (await send('DELETE', realmPath(live.id), securityAdmin.token)).statusCode
    ).toBe(428);

    // The operator realm is never deleted, and a live realm whose sandbox
    // exists is not either: both refused before an approval is filed.
    const operatorEtag = await etagOf(operator.id, securityAdmin);
    const operatorDeletion = await send(
      'DELETE',
      realmPath(operator.id),
      securityAdmin.token,
      undefined,
      { 'if-match': operatorEtag }
    );
    expect(operatorDeletion.statusCode, operatorDeletion.body).toBe(409);
    expect(operatorDeletion.json()).toMatchObject({ code: 'conflict' });
    const liveDeletion = await send(
      'DELETE',
      realmPath(live.id),
      securityAdmin.token,
      undefined,
      {
        'if-match': etag,
      }
    );
    expect(liveDeletion.statusCode, liveDeletion.body).toBe(409);
    expect(liveDeletion.json()).toMatchObject({ code: 'conflict' });
    for (const realmId of [operator.id, live.id]) {
      const filed = await send(
        'POST',
        `${realmPath(realmId)}/approvals`,
        securityAdmin.token,
        {
          operation: 'realms.delete',
          params: {},
          reason: 'Clean up.',
        }
      );
      expect(filed.statusCode, filed.body).toBe(409);
    }
    // Nor is the operator realm disabled.
    expect(
      (
        await send(
          'POST',
          `${realmPath(operator.id)}/disable`,
          securityAdmin.token
        )
      ).statusCode
    ).toBe(409);

    // The sandbox goes first, then the live realm.
    const sandboxGone = await deleteRealm(sandbox.id, securityAdmin);
    expect(sandboxGone.statusCode, sandboxGone.body).toBe(204);
    const liveGone = await deleteRealm(live.id, securityAdmin);
    expect(liveGone.statusCode, liveGone.body).toBe(204);
    expect(await app().repositories.realms.findById(live.id)).toBeUndefined();
    expect(
      (await send('GET', realmPath(live.id), securityAdmin.token)).statusCode
    ).toBe(404);
    // Its host is freed: nothing answers there, and a new realm may take it.
    expect((await discoveryAt(liveHost)).statusCode).toBe(421);
    expect((await createRealm(securityAdmin, liveHost)).statusCode).toBe(201);

    // Its audit rows stay in its own chain; its event joins the operator realm's.
    expect(
      (await auditRows(live.id, 'realms.delete')).filter(
        (row) => row.outcome === 'succeeded'
      )
    ).toMatchObject([
      {
        operation_class: 'security',
        masked_diff: {
          before: expect.objectContaining({ id: live.id }),
          after: null,
        },
      },
    ]);
    expect(await changeEvents(operator.id, 'realms.delete')).toMatchObject([
      { target: { type: 'realm', id: sandbox.id } },
      { target: { type: 'realm', id: live.id } },
    ]);
  });

  it('keeps the default realm, which the next start would create again, so the split is never undone', async () => {
    await operatorRealm();
    const securityAdmin = await operatorAdmin();
    const former = await defaultRealm();
    const refusesDeletion = async () => {
      const deletion = await send(
        'DELETE',
        realmPath(former.id),
        securityAdmin.token,
        undefined,
        { 'if-match': await etagOf(former.id, securityAdmin) }
      );
      const filed = await send(
        'POST',
        `${realmPath(former.id)}/approvals`,
        securityAdmin.token,
        {
          operation: 'realms.delete',
          params: {},
          reason: 'Clean up.',
        }
      );
      for (const refused of [deletion, filed]) {
        expect(refused.statusCode, refused.body).toBe(409);
        expect(refused.json()).toMatchObject({
          code: 'conflict',
          detail: expect.stringContaining('DEFAULT_REALM_NAME'),
        });
      }
    };
    // Alone beside the operator realm after the split, and with a third realm
    // present: neither deleted nor filed for deletion.
    await refusesDeletion();
    const third = await createdRealm(securityAdmin);
    await refusesDeletion();

    // The third realm goes, and the split still refuses to run again.
    const gone = await deleteRealm(third.id, securityAdmin);
    expect(gone.statusCode, gone.body).toBe(204);
    expect(await app().repositories.realms.findById(former.id)).toBeDefined();
    const again = await split((await operatorRealm()).id, securityAdmin);
    expect(again.statusCode, again.body).toBe(409);
    expect(again.json()).toMatchObject({ code: 'conflict' });
  });

  it('answers the second of two deletions at once with the refusal of a used approval', async () => {
    const admins = [await operatorAdmin(), await operatorAdmin()] as const;
    const realm = await bareRealm();

    const [deleted, refused] = await deleteTwice(realm.id, admins);

    expect(deleted?.statusCode, deleted?.body).toBe(204);
    expect(refused?.statusCode, refused?.body).toBe(403);
    expect(refused?.json()).toMatchObject({ code: 'approval_required' });
    expect(await app().repositories.realms.findById(realm.id)).toBeUndefined();
    expect(
      (await auditRows(realm.id, 'realms.delete')).map((row) => row.outcome)
    ).toEqual(['succeeded', 'denied']);
  });

  it('never ends one of two deletions at once in a deadlock', async () => {
    const admins = [await operatorAdmin(), await operatorAdmin()] as const;
    for (let run = 1; run <= 20; run++) {
      const realm = await bareRealm();
      const answers = await deleteTwice(realm.id, admins);
      expect(
        answers.map((answer) => answer.statusCode),
        `run ${run}`
      ).toEqual([204, 403]);
    }
    expect(logged.filter((line) => /deadlock|40P01/.test(line))).toEqual([]);
  });

  it('lets an approved operation in flight end before the deletion goes on', async () => {
    const securityAdmin = await operatorAdmin();
    const realm = await createdRealm(securityAdmin);
    const deleter = await operatorAdmin();
    const approvalId = await fileAndApprove(
      realm.id,
      deleter,
      'realms.delete',
      {}
    );
    // The policy change holds its approval and has not asked for the realm's
    // row yet when the deletion starts.
    const deletion = onceConsumed(() =>
      send('DELETE', realmPath(realm.id), deleter.token, undefined, {
        'if-match': '*',
        'qauth-approval': approvalId,
      })
    );
    const changed = await patchPolicies(realm.id, securityAdmin, {
      admin: { twoAdminMandatoryOperations: ['realms.policies.update'] },
    });
    expect(changed.statusCode, changed.body).toBe(200);

    // The deletion then meets another version than the one it was approved at.
    const answer = await deletion.answer;
    expect(answer.statusCode, answer.body).toBe(412);
    expect(await approvalStatus(approvalId)).toBe('approved');
    expect(await app().repositories.realms.findById(realm.id)).toBeDefined();
    expect(logged.filter((line) => /deadlock|40P01/.test(line))).toEqual([]);
  });

  it('is refused by the sandbox created while it waited, and keeps its approval', async () => {
    const securityAdmin = await operatorAdmin();
    const live = await createdRealm(securityAdmin);
    const deleter = await operatorAdmin();
    const approvalId = await fileAndApprove(
      live.id,
      deleter,
      'realms.delete',
      {}
    );
    const deletion = onceConsumed(() =>
      send('DELETE', realmPath(live.id), deleter.token, undefined, {
        'if-match': '*',
        'qauth-approval': approvalId,
      })
    );
    const sandbox = await createSandbox(live.id, securityAdmin);
    expect(sandbox.statusCode, sandbox.body).toBe(201);

    const answer = await deletion.answer;
    expect(answer.statusCode, answer.body).toBe(409);
    expect(answer.json()).toMatchObject({ code: 'conflict' });
    expect(await approvalStatus(approvalId)).toBe('approved');
    expect(await app().repositories.realms.findById(live.id)).toBeDefined();
  });

  it('moves the realm ETag when it is disabled or its hosts change, so an earlier approval no longer runs', async () => {
    const securityAdmin = await operatorAdmin();
    const editor = await operatorAdmin('editor');
    const realm = await createdRealm(securityAdmin);
    const etag = await etagOf(realm.id, securityAdmin);
    const approvalId = await fileAndApprove(
      realm.id,
      securityAdmin,
      'realms.delete',
      {}
    );

    // Disabled after its deletion was approved: the approval showed it enabled.
    const disabled = await send(
      'POST',
      `${realmPath(realm.id)}/disable`,
      editor.token
    );
    expect(disabled.statusCode, disabled.body).toBe(200);
    expect(disabled.headers['etag']).not.toBe(etag);
    for (const ifMatch of [etag, '*']) {
      const refused = await send(
        'DELETE',
        realmPath(realm.id),
        securityAdmin.token,
        undefined,
        {
          'if-match': ifMatch,
          'qauth-approval': approvalId,
        }
      );
      expect([403, 412], `${ifMatch}: ${refused.body}`).toContain(
        refused.statusCode
      );
    }
    expect(await app().repositories.realms.findById(realm.id)).toBeDefined();

    // An endpoint host moves it too, added and removed.
    const before = await etagOf(realm.id, securityAdmin);
    const endpoint = `api-${randomUUID().slice(0, 8)}.internal`;
    const added = await send('POST', hostsPath(realm.id), editor.token, {
      host: endpoint,
    });
    expect(added.statusCode, added.body).toBe(201);
    const withHost = await etagOf(realm.id, securityAdmin);
    expect(withHost).not.toBe(before);
    const removed = await send(
      'DELETE',
      `${hostsPath(realm.id)}/${encodeURIComponent(endpoint)}`,
      editor.token
    );
    expect(removed.statusCode, removed.body).toBe(204);
    expect(await etagOf(realm.id, securityAdmin)).not.toBe(withHost);
  });

  it('disables a realm, whose hosts then answer nothing, and enables it again', async () => {
    const securityAdmin = await operatorAdmin();
    const realm = await createdRealm(securityAdmin);
    const host = realm.hosts[0]?.host ?? '';
    // A write: an editor of every realm, with no approval.
    const editor = await operatorAdmin('editor');

    const disabled = await send(
      'POST',
      `${realmPath(realm.id)}/disable`,
      editor.token
    );
    expect(disabled.statusCode, disabled.body).toBe(200);
    expect(disabled.json()).toMatchObject({ id: realm.id, enabled: false });
    expect((await discoveryAt(host)).statusCode).toBe(421);
    // Again: it stays as it is.
    expect(
      (await send('POST', `${realmPath(realm.id)}/disable`, editor.token))
        .statusCode
    ).toBe(200);

    const enabled = await send(
      'POST',
      `${realmPath(realm.id)}/enable`,
      editor.token
    );
    expect(enabled.statusCode, enabled.body).toBe(200);
    expect(enabled.json()).toMatchObject({ enabled: true });
    expect((await discoveryAt(host)).statusCode).toBe(200);

    // A viewer does neither.
    const viewer = await operatorAdmin('viewer');
    expect(
      (await send('POST', `${realmPath(realm.id)}/disable`, viewer.token))
        .statusCode
    ).toBe(403);
    // Both disables are audited; only the first changed the realm, so only it
    // carries a diff, and only it has an event.
    const disables = (await auditRows(realm.id, 'realms.disable')).filter(
      (row) => row.outcome === 'succeeded'
    );
    expect(disables).toHaveLength(2);
    expect(disables[0]).toMatchObject({
      operation_class: 'write',
      masked_diff: { before: { enabled: true } },
    });
    expect(disables[1]?.masked_diff ?? null).toBeNull();
    expect(await changeEvents(realm.id, 'realms.disable')).toHaveLength(1);
  });

  // Last: it starts servers of its own, and each start resets the modules the
  // tests above import.
  it('deletes the former default realm once the server starts with another, and the next start does not create it again', async () => {
    const former = await defaultRealm();
    const next = await createdRealm(await operatorAdmin());
    // The other realm has keys of its own: no key variable is imported into it.
    const {
      JWT_PRIVATE_KEY: _privateKey,
      JWT_PUBLIC_KEY: _publicKey,
      SESSION_COOKIE_SECRET: _cookieSecret,
      ...environment
    } = baseEnvironment(defined(infra), defined(jwt));
    const start = () =>
      bootAuthServer(
        {
          ...environment,
          ...ADMIN_LISTENER_ENVIRONMENT,
          DEFAULT_REALM_NAME: next.name,
          JWT_ISSUER: defined(next.issuer ?? undefined),
          // Two nodes of one deployment differ only while a change is rolled out.
          CONFIG_DIGEST_ROLLOUT: 'true',
        },
        { adminListener: async () => ({}) }
      );

    const first = booted;
    const second = await start();
    try {
      booted = second;
      await freshApprovalFactor();
      const securityAdmin = await operatorAdmin();
      // The realm it is set up to create is the one it keeps.
      const kept = await send(
        'DELETE',
        realmPath(next.id),
        securityAdmin.token,
        undefined,
        { 'if-match': '*' }
      );
      expect(kept.statusCode, kept.body).toBe(409);
      expect(kept.json()).toMatchObject({
        detail: expect.stringContaining('DEFAULT_REALM_NAME'),
      });
      const gone = await deleteRealm(former.id, securityAdmin);
      expect(gone.statusCode, gone.body).toBe(204);
    } finally {
      booted = first;
      await second.close();
    }

    const third = await start();
    try {
      const { realms } = third.app.repositories;
      expect(await realms.findByName(E2E_REALM_NAME)).toBeUndefined();
      expect(third.app.defaultRealm.id).toBe(next.id);
    } finally {
      await third.close();
    }
  }, 240_000);
});
