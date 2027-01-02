import { createHash } from 'node:crypto';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { exportJWK, generateKeyPair, type JWK } from 'jose';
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
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE ADMINISTRATION OF ADMINS THROUGH THE ADMIN API (#1320, ADR-019
 * Decision 7), against a real Postgres and Redis, through the server's own
 * admin routes: admin accounts and their grants, custom admin roles and
 * service accounts, each written through migration 0096's functions as the
 * admin role.
 *
 * Approvals are given by calling the approval engine with the test factor,
 * as the approval page does. An admin that approves another's request is
 * aged past the two-admin rule's 7-day window first (`testing/two-admin.ts`).
 *
 * Each test acts on realms of its own where it can: the audit log refuses
 * `TRUNCATE`. Locally the suite skips when no Docker daemon is reachable; on
 * CI it fails (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
const MERGE_PATCH = 'application/merge-patch+json';
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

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

interface Filed {
  id: string;
  status: string;
  approvalsRequired: number;
  twoAdmin: 'recommended' | 'mandatory';
}

interface AdminAccountBody {
  id: string;
  realmId: string;
  kind: string;
  approvesFrom: string | null;
  grants: Array<{
    id: string;
    role: Record<string, unknown>;
    targetRealmId: string;
  }>;
}

describe('the administration of admins in the admin API (#1320, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  let publicKey: JWK;
  /** The server's error lines: an unexpected 500's assertion shows its cause. */
  const sent: { readonly to: string; readonly mail: EngineMail }[] = [];
  const errorLines: string[] = [];
  const serverErrors = () =>
    errorLines.filter((line) => /"level":50/.test(line)).join('\n');

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      {
        adminListener: async () => ({}),
        logStream: { write: (line: string) => errorLines.push(line) },
      }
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
      sent.push({ to, mail });
      return original(realmId, to, mail, context);
    };
    const pair = await generateKeyPair('ES256', { extractable: true });
    publicKey = { ...(await exportJWK(pair.publicKey)), kid: 'ci-1' };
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

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer || !realm.isOperator)
      throw new Error('operator realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own, with its keys, so its own tokens are signed. */
  async function tenant(name: string): Promise<{ id: string; issuer: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, issuer: `https://${host}` };
  }

  type Admin = Awaited<ReturnType<typeof adminOf>>;

  /**
   * An admin with `role` on `realmId`, its token carrying `scope`: an account
   * of the operator realm by default, or of `realmId` itself (a realm-local
   * admin), its token signed by its own realm.
   */
  async function adminOf(
    realmId: string,
    role: string | { roleId: string } = 'security-admin',
    options: { scope?: string; realmLocal?: boolean } = {}
  ) {
    const home = options.realmLocal ? { id: realmId } : await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: home.id },
        testPrimaryCredential()
      )
    ).id;
    const grant = await app().repositories.adminGrants.create({
      userId,
      role:
        typeof role === 'string'
          ? { kind: 'built-in', name: role }
          : { kind: 'custom', ...role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), home, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: options.scope ?? ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      grantId: grant.id,
      token,
      approver: { realmId: home.id, accountId: userId },
    };
  }

  /** An account of `realmId`, with nothing more. */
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
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  /** File an approval of `operation`, as `token`'s admin. */
  async function file(
    realmId: string,
    token: string,
    operation: string,
    body: unknown,
    params?: Record<string, string>
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, token, {
      operation,
      ...(params === undefined ? {} : { params }),
      body,
      reason: 'The test asked for it.',
    });
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page does. */
  async function approve(
    realmId: string,
    approvalId: string,
    approver: { realmId: string; accountId: string }
  ) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    return engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, approver),
    });
  }

  /** File `operation`, have its requester approve it alone, and return the approval's id. */
  async function approvedAlone(
    realmId: string,
    requester: Admin,
    operation: string,
    body: unknown,
    params?: Record<string, string>
  ): Promise<string> {
    const filed = await file(realmId, requester.token, operation, body, params);
    expect(filed.statusCode, filed.body).toBe(201);
    const { id } = filed.json<Filed>();
    expect((await approve(realmId, id, requester.approver)).status).toBe(
      'approved'
    );
    return id;
  }

  /** Make `operation` a mandatory two-admin operation of the realm, with `requester`'s approval. */
  async function makeMandatory(
    realmId: string,
    requester: Admin,
    operation: string
  ) {
    const read = await send('GET', realmPath(realmId), requester.token);
    expect(read.statusCode, read.body).toBe(200);
    const body = { admin: { twoAdminMandatoryOperations: [operation] } };
    const approvalId = await approvedAlone(
      realmId,
      requester,
      'realms.policies.update',
      body
    );
    const patched = await send(
      'PATCH',
      `${realmPath(realmId)}/policies`,
      requester.token,
      JSON.stringify(body),
      {
        'content-type': MERGE_PATCH,
        'if-match': read.headers['etag'] as string,
        'qauth-approval': approvalId,
      }
    );
    expect(patched.statusCode, patched.body).toBe(200);
  }

  async function liveGrants(realmId: string, userId: string) {
    return (
      await app().repositories.adminGrants.listByUser(realmId, userId)
    ).filter((grant) => grant.revokedAt === null);
  }

  // Acceptance criteria: a token with qauth:admin:write but not
  // qauth:admin:security cannot create an admin or grant a role, and a custom
  // role cannot hold a security permission under qauth:admin:write.
  it('gives qauth:admin:write no admin, no grant and no role, whatever the role lists', async () => {
    const realm = await tenant('alpha');
    const writer = await adminOf(realm.id, 'security-admin', {
      scope: WRITE_SCOPES,
    });
    const target = await account(realm.id);

    const created = await send(
      'POST',
      `${realmPath(realm.id)}/admins`,
      writer.token,
      { role: { builtIn: 'viewer' } },
      { 'if-match': '*' }
    );
    expect(created.statusCode, created.body).toBe(403);
    const granted = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${target}/grants`,
      writer.token,
      { role: { builtIn: 'security-admin' } },
      { 'if-match': '*' }
    );
    expect(granted.statusCode, granted.body).toBe(403);
    const role = await send(
      'POST',
      `${realmPath(realm.id)}/admin-roles`,
      writer.token,
      {
        name: 'grant-manager',
        permissions: ['admins.read', 'admins.security'],
      }
    );
    expect(role.statusCode, role.body).toBe(403);
    // Not even an approval is filed for it.
    expect(
      (
        await file(realm.id, writer.token, 'admins.create', {
          role: { builtIn: 'viewer' },
        })
      ).statusCode
    ).toBe(403);

    // A custom role that lists the security permission: under write, its
    // holder reads the realm's admins and creates none.
    const custom = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'grant-manager',
      permissionIds: [
        'admins.read',
        'admins.security',
        'users.security',
        'users.delete',
      ],
    });
    const holder = await adminOf(
      realm.id,
      { roleId: custom.id },
      { scope: WRITE_SCOPES }
    );
    const list = await send(
      'GET',
      `${realmPath(realm.id)}/admins`,
      holder.token
    );
    expect(list.statusCode, list.body).toBe(200);
    const asWriter = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${target}/grants`,
      holder.token,
      { role: { builtIn: 'viewer' } },
      { 'if-match': '*' }
    );
    expect(asWriter.statusCode, asWriter.body).toBe(403);
    expect(asWriter.json()).not.toMatchObject({ code: 'approval_required' });
    // The same role under qauth:admin:security reaches the operation, which
    // then needs its approval: for a role within what the caller holds, its
    // own. A role beyond it is refused outright (#1320).
    const security = await adminOf(
      realm.id,
      { roleId: custom.id },
      { scope: 'qauth:admin:read qauth:admin:security' }
    );
    const beyond = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${target}/grants`,
      security.token,
      { role: { builtIn: 'viewer' } },
      { 'if-match': '*' }
    );
    expect(beyond.statusCode, beyond.body).toBe(403);
    expect(beyond.json()).toMatchObject({ code: 'forbidden' });
    const unapproved = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${target}/grants`,
      security.token,
      { role: { customRoleId: custom.id } },
      { 'if-match': '*' }
    );
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    expect(await liveGrants(realm.id, target)).toEqual([]);
    expect(
      (await app().repositories.adminGrants.listHeldInRealm(realm.id)).map(
        ({ grant }) => grant.userId
      )
    ).toEqual([]);
  }, 120_000);

  // Acceptance criterion: a service-account key upload with a private JWK
  // member is refused.
  it('refuses a service account whose keys hold a private member, before anything is filed', async () => {
    const operator = await operatorRealm();
    const requester = await adminOf(operator.id);
    const privateJwk = { ...publicKey, d: 'cHJpdmF0ZS1rZXktbWF0ZXJpYWw' };
    const body = {
      name: 'ci-import',
      client_id: 'ci-import',
      jwks: { keys: [privateJwk] },
    };

    const filed = await file(
      operator.id,
      requester.token,
      'serviceAccounts.create',
      body
    );
    expect(filed.statusCode, filed.body).toBe(400);
    const direct = await send(
      'POST',
      `${realmPath(operator.id)}/service-accounts`,
      requester.token,
      body
    );
    expect(direct.statusCode, direct.body).toBe(400);
    expect(direct.body).toContain('private member');
    expect(
      await app().repositories.serviceAccounts.findByName(
        operator.id,
        'ci-import'
      )
    ).toBe(undefined);

    // The public half alone is taken, once an approval is given.
    const publicBody = { ...body, jwks: { keys: [publicKey] } };
    const approvalId = await approvedAlone(
      operator.id,
      requester,
      'serviceAccounts.create',
      publicBody
    );
    const created = await send(
      'POST',
      `${realmPath(operator.id)}/service-accounts`,
      requester.token,
      publicBody,
      { 'qauth-approval': approvalId }
    );
    expect(created.statusCode, created.body).toBe(201);
    expect(created.json()).toMatchObject({
      name: 'ci-import',
      client_id: 'ci-import',
      enabled: true,
    });
    const client = await app().repositories.oauthClients.findByClientId(
      operator.id,
      'ci-import'
    );
    expect(client?.tokenEndpointAuthMethod).toBe('private_key_jwt');
    expect(JSON.stringify(client?.jwks)).not.toContain('"d"');

    // A realm other than the operator realm holds no service accounts.
    const other = await tenant('alpha');
    const elsewhere = await adminOf(other.id);
    expect(
      (
        await send(
          'GET',
          `${realmPath(other.id)}/service-accounts`,
          elsewhere.token
        )
      ).statusCode
    ).toBe(404);
  }, 120_000);

  // Acceptance criterion: a service account's security operation stays
  // pending until a human approves it.
  it("keeps a service account's security operation pending until a human approves it", async () => {
    const operator = await operatorRealm();
    const robot = await app().repositories.serviceAccounts.create({
      realmId: operator.id,
      name: 'ci-roles',
      clientId: 'ci-roles',
      jwks: { keys: [publicKey as Record<string, unknown>] },
      createdBy: null,
    });
    await app().repositories.adminGrants.create({
      userId: robot.userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: operator.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), operator, {
      sub: robot.userId,
      clientId: 'ci-roles',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    const human = await adminOf(operator.id);
    await ageAdminAccount(app().dbPool, human.userId);
    const body = { name: 'auditor', permissions: ['events.read'] };
    const create = (headers: Record<string, string> = {}) =>
      send(
        'POST',
        `${realmPath(operator.id)}/admin-roles`,
        token,
        body,
        headers
      );

    const unapproved = await create();
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });

    const filed = await file(operator.id, token, 'adminRoles.create', body);
    expect(filed.statusCode, filed.body).toBe(201);
    const approval = filed.json<Filed>();
    expect(approval).toMatchObject({ status: 'pending', approvalsRequired: 1 });

    // Pending, the approval runs nothing, and the service account cannot
    // approve its own request.
    const early = await create({ 'qauth-approval': approval.id });
    expect(early.statusCode).toBe(403);
    expect(early.json()).toMatchObject({ code: 'approval_required' });
    const engine = await import('./admin/approvals/engine');
    await expect(
      engine.startApproval(app(), test.factor, {
        realmId: operator.id,
        approvalId: approval.id,
        approver: { realmId: operator.id, accountId: robot.userId },
        sessionIssuedAtMs: Date.now(),
      })
    ).rejects.toMatchObject({ statusCode: 404 });
    expect(
      (await app().repositories.adminRoles.listByRealm(operator.id)).map(
        ({ name }) => name
      )
    ).not.toContain('auditor');

    // A human's approval runs it.
    expect(
      (await approve(operator.id, approval.id, human.approver)).status
    ).toBe('approved');
    const done = await create({ 'qauth-approval': approval.id });
    expect(done.statusCode, done.body).toBe(201);
    expect(done.json()).toMatchObject({
      name: 'auditor',
      permissions: ['events.read'],
    });
  }, 120_000);

  // Acceptance criteria: a new admin cannot approve within 7 days, and the
  // answer says from when it can; with the mandatory rule on, granting
  // qauth:admin:security needs two admins.
  it('says from when a new admin approves, refuses its approval before then, and needs two admins for a grant once the rule is mandatory', async () => {
    const realm = await tenant('alpha');
    const requester = await adminOf(realm.id);
    const second = await adminOf(realm.id);
    await ageAdminAccount(app().dbPool, second.userId);

    // A new admin, with no mandatory operation yet: the requester's own
    // approval is enough.
    const createBody = { role: { builtIn: 'security-admin' } };
    const createApproval = await approvedAlone(
      realm.id,
      requester,
      'admins.create',
      createBody
    );
    const created = await send(
      'POST',
      `${realmPath(realm.id)}/admins`,
      requester.token,
      createBody,
      { 'if-match': '*', 'qauth-approval': createApproval }
    );
    expect(created.statusCode, `${created.body}\n${serverErrors()}`).toBe(201);
    const { admin: newAdmin, enrolment } = created.json<{
      admin: AdminAccountBody;
      enrolment: { url: string; expiresAt: string };
    }>();
    expect(newAdmin).toMatchObject({ realmId: realm.id, kind: 'person' });
    expect(newAdmin.grants).toMatchObject([
      { role: { builtIn: 'security-admin' }, targetRealmId: realm.id },
    ]);
    expect(newAdmin.approvesFrom).not.toBeNull();
    expect(
      Math.abs(Date.parse(newAdmin.approvesFrom ?? '') - (Date.now() + WEEK_MS))
    ).toBeLessThan(60_000);
    expect(
      enrolment.url.startsWith(`${realm.issuer}/ui/admin-enrolment#token=`)
    ).toBe(true);
    // The link is the answer's alone: the audit row does not keep it.
    const token = enrolment.url.slice(
      enrolment.url.indexOf('#token=') + '#token='.length
    );
    const { rows: audit } = await app().dbPool.query<{ diff: unknown }>(
      `SELECT masked_diff AS diff FROM admin_audit_log WHERE realm_id = $1 AND operation_id = 'admins.create'`,
      [realm.id]
    );
    expect(audit.length).toBeGreaterThan(0);
    expect(JSON.stringify(audit)).not.toContain(token);
    // The list says it too.
    const listed = await send(
      'GET',
      `${realmPath(realm.id)}/admins`,
      requester.token
    );
    expect(listed.statusCode, listed.body).toBe(200);
    expect(
      listed
        .json<{ items: AdminAccountBody[] }>()
        .items.find(({ id }) => id === newAdmin.id)
    ).toMatchObject({ approvesFrom: newAdmin.approvesFrom });

    // The rule made mandatory: granting a role needs two admins.
    await makeMandatory(realm.id, requester, 'keys.rotate');
    const target = await account(realm.id);
    const grantBody = { role: { builtIn: 'security-admin' } };
    const filed = await file(
      realm.id,
      requester.token,
      'adminGrants.create',
      grantBody,
      {
        accountId: target,
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approval = filed.json<Filed>();
    expect(approval).toMatchObject({
      status: 'pending',
      approvalsRequired: 2,
      twoAdmin: 'mandatory',
    });
    const grant = (approvalId: string) =>
      send(
        'POST',
        `${realmPath(realm.id)}/admins/${target}/grants`,
        requester.token,
        grantBody,
        {
          'if-match': '*',
          'qauth-approval': approvalId,
        }
      );

    // The requester's own approval is not enough.
    expect(
      (await approve(realm.id, approval.id, requester.approver)).status
    ).toBe('pending');
    const early = await grant(approval.id);
    expect(early.statusCode).toBe(403);
    expect(early.json()).toMatchObject({ code: 'approval_required' });

    // The new admin may not approve before its 7 days are out.
    const engine = await import('./admin/approvals/engine');
    await expect(
      engine.completeApproval(app(), test.factor, {
        realmId: realm.id,
        approvalId: approval.id,
        approver: { realmId: realm.id, accountId: newAdmin.id },
        sessionIssuedAtMs: Date.now(),
        response: {},
      })
    ).rejects.toMatchObject({
      statusCode: 403,
      message: expect.stringContaining('7 days'),
    });

    // A second admin, old enough, approves; the grant is made.
    expect((await approve(realm.id, approval.id, second.approver)).status).toBe(
      'approved'
    );
    const granted = await grant(approval.id);
    expect(granted.statusCode, granted.body).toBe(201);
    const holder = granted.json<AdminAccountBody>();
    expect(holder).toMatchObject({ id: target, kind: 'person' });
    expect(
      Math.abs(Date.parse(holder.approvesFrom ?? '') - (Date.now() + WEEK_MS))
    ).toBeLessThan(60_000);
    expect(await liveGrants(realm.id, target)).toHaveLength(1);
  }, 180_000);

  // Acceptance criterion: an admin of one realm cannot read or change
  // another realm's admins.
  it("keeps a realm's admins out of another realm's admin's reach", async () => {
    const alpha = await tenant('alpha');
    const beta = await tenant('beta');
    const alphaAdmin = await adminOf(alpha.id, 'security-admin', {
      realmLocal: true,
    });
    const betaAdmin = await adminOf(beta.id, 'security-admin', {
      realmLocal: true,
    });

    const read = await send(
      'GET',
      `${realmPath(beta.id)}/admins`,
      alphaAdmin.token
    );
    expect(read.statusCode, read.body).toBe(404);
    const grant = await send(
      'POST',
      `${realmPath(beta.id)}/admins/${betaAdmin.userId}/grants`,
      alphaAdmin.token,
      { role: { builtIn: 'viewer' } },
      { 'if-match': '*' }
    );
    expect(grant.statusCode, grant.body).toBe(404);
    const revoke = await send(
      'DELETE',
      `${realmPath(beta.id)}/admins/${betaAdmin.userId}/grants/${betaAdmin.grantId}`,
      alphaAdmin.token,
      undefined,
      { 'if-match': '*' }
    );
    expect(revoke.statusCode, revoke.body).toBe(404);
    // Filing for the other realm is refused the same way.
    expect(
      (
        await file(beta.id, alphaAdmin.token, 'adminGrants.delete', null, {
          accountId: betaAdmin.userId,
          grantId: betaAdmin.grantId,
        })
      ).statusCode
    ).toBe(404);

    // Its own realm's list names its own admins, never the other realm's.
    const own = await send(
      'GET',
      `${realmPath(alpha.id)}/admins`,
      alphaAdmin.token
    );
    expect(own.statusCode, own.body).toBe(200);
    const ids = own
      .json<{ items: AdminAccountBody[] }>()
      .items.map(({ id }) => id);
    expect(ids).toContain(alphaAdmin.userId);
    expect(ids).not.toContain(betaAdmin.userId);
    // Through its own realm's path, the other realm's admin names nothing.
    const crossed = await file(
      alpha.id,
      alphaAdmin.token,
      'adminGrants.create',
      grantOf('viewer'),
      {
        accountId: betaAdmin.userId,
      }
    );
    expect(crossed.statusCode, crossed.body).toBe(404);

    expect(await liveGrants(beta.id, betaAdmin.userId)).toHaveLength(1);
  }, 120_000);

  it('makes an admin of an account only for a caller with authority over accounts', async () => {
    const realm = await tenant('alpha');
    const custom = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'grant-manager',
      permissionIds: ['admins.read', 'admins.security'],
    });
    const empty = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'empty',
      permissionIds: [],
    });
    const manager = await adminOf(
      realm.id,
      { roleId: custom.id },
      { realmLocal: true }
    );
    const target = await account(realm.id);
    const grantTo = (
      accountId: string,
      roleId: string,
      token = manager.token
    ) =>
      file(
        realm.id,
        token,
        'adminGrants.create',
        { role: { customRoleId: roleId } },
        { accountId }
      );

    for (const roleId of [custom.id, empty.id]) {
      const refused = await grantTo(target, roleId);
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.body).toContain('users.delete');
    }
    // The route itself, not only the filing, for an approval an earlier
    // release or a role since narrowed left behind.
    const wide = await app().repositories.adminRoles.create({
      realmId: realm.id,
      name: 'wide',
      permissionIds: [
        'admins.read',
        'admins.security',
        'users.security',
        'users.delete',
      ],
    });
    const narrowed = await adminOf(
      realm.id,
      { roleId: wide.id },
      { realmLocal: true }
    );
    const body = { role: { customRoleId: empty.id } };
    const approvalId = await approvedAlone(
      realm.id,
      narrowed,
      'adminGrants.create',
      body,
      {
        accountId: target,
      }
    );
    await app().repositories.adminGrants.create({
      userId: narrowed.userId,
      role: { kind: 'custom', roleId: custom.id },
      targetRealmId: realm.id,
      createdBy: null,
    });
    await app().repositories.adminGrants.revoke(realm.id, narrowed.grantId);
    const run = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${target}/grants`,
      narrowed.token,
      body,
      { 'if-match': '*', 'qauth-approval': approvalId }
    );
    expect(run.statusCode, run.body).toBe(403);
    expect(await liveGrants(realm.id, target)).toHaveLength(0);

    // An account that is an admin already gets another role from it, and a
    // caller that holds the authority over accounts makes a new one.
    const other = await adminOf(
      realm.id,
      { roleId: custom.id },
      { realmLocal: true }
    );
    const again = await grantTo(other.userId, empty.id);
    expect(again.statusCode, again.body).toBe(201);
    const full = await adminOf(realm.id, 'security-admin', {
      realmLocal: true,
    });
    const first = await grantTo(target, empty.id, full.token);
    expect(first.statusCode, first.body).toBe(201);
  }, 120_000);

  it('tells an admin at their address of a passkey another admin removed (#693)', async () => {
    const realm = await operatorRealm();
    const requester = await adminOf(realm.id);
    const email = 'removed-factor@example.com';
    const accountId = await registerPasswordAccount(app(), email);
    await app().repositories.adminGrants.create({
      userId: accountId,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const passkey = await app().repositories.userCredentials.create({
      realmId: realm.id,
      userId: accountId,
      providerType: 'webauthn',
      externalSub: 'a-lost-security-key',
      credentialData: {
        public_key: 'cHVibGljLWtleQ',
        algorithm: -8,
        sign_count: 0,
        transports: [],
        backup_eligible: false,
        backed_up: false,
        aaguid: '00000000-0000-0000-0000-000000000000',
        rp_id: 'auth.example.com',
        user_handle: 'dXNlci1oYW5kbGU',
        nickname: null,
        created_at: Date.now(),
        last_used_at: null,
        sign_counter_regressed_at: null,
      },
    });

    const body = { remove: [passkey.id] };
    const approvalId = await approvedAlone(
      realm.id,
      requester,
      'admins.credentials.update',
      body,
      {
        accountId,
      }
    );
    const removed = await send(
      'POST',
      `${realmPath(realm.id)}/admins/${accountId}/credentials`,
      requester.token,
      body,
      { 'if-match': '*', 'qauth-approval': approvalId }
    );
    expect(removed.statusCode, removed.body).toBe(200);

    await expect
      .poll(() => sent, { timeout: 5_000 })
      .toEqual([
        { to: email, mail: { template: 'passkey_removed', by: 'admin' } },
      ]);
  }, 120_000);

  /**
   * An enrolled admin of the operator realm: a passkey, its recovery codes, an
   * enrolment link nobody opened, a live session the cache holds, a refresh
   * token and an unredeemed code.
   */
  async function enrolledAdmin(realmId: string) {
    const { repositories } = app();
    const { userId } = await adminOf(realmId, 'viewer');
    const passkey = await repositories.userCredentials.create({
      realmId,
      userId,
      providerType: 'webauthn',
      externalSub: `key-${userId}`,
      credentialData: {
        public_key: 'cHVibGljLWtleQ',
        algorithm: -8,
        sign_count: 0,
        transports: [],
        backup_eligible: false,
        backed_up: false,
        aaguid: '00000000-0000-0000-0000-000000000000',
        rp_id: 'auth.example.com',
        user_handle: 'dXNlci1oYW5kbGU',
        nickname: null,
        created_at: Date.now(),
        last_used_at: null,
        sign_counter_regressed_at: null,
      },
    });
    await repositories.userRecoveryCodes.replaceSet({
      realmId,
      userId,
      codeHashes: Array.from({ length: 10 }, (_, i) => `hash-${i}-${userId}`),
      createdAt: Date.now(),
    });
    const now = Date.now();
    const link = await repositories.adminEnrolments.reissue({
      realmId,
      userId,
      createdAt: now,
      expiresAt: now + 3_600_000,
    });
    const sid = await signedInSession(app(), realmId, userId);
    const client = await repositories.oauthClients.create({
      realmId,
      clientId: `console-${userId}`,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Admin client',
      redirectUris: ['https://client.example.com/callback'],
      scopes: ['openid'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await repositories.refreshTokens.create({
      tokenHash: createHash('sha256').update(userId).digest('hex'),
      userId,
      oauthClientId: client.id,
      familyCreatedAt: now,
      familySessionExpiresAt: null,
      consentBasis: 'user' as const,
      authTime: now - 1_000,
      amr: ['pop', 'mfa'],
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      scopes: ['openid'],
      expiresAt: now + 600_000,
    });
    return { userId, passkeyId: passkey.id, link: link.token, sid };
  }

  async function changeCredentials(
    realmId: string,
    requester: Admin,
    userId: string,
    body: object
  ) {
    const params = { accountId: userId };
    const operation = 'admins.credentials.update';
    const approvalId = await approvedAlone(
      realmId,
      requester,
      operation,
      body,
      params
    );
    const changed = await send(
      'POST',
      `${realmPath(realmId)}/admins/${userId}/credentials`,
      requester.token,
      body,
      { 'if-match': '*', 'qauth-approval': approvalId }
    );
    expect(changed.statusCode, changed.body).toBe(200);
  }

  async function rows<Row extends Record<string, unknown>>(
    sql: string,
    userId: string
  ) {
    return (await app().dbPool.query<Row>(sql, [userId])).rows;
  }

  it("ends an admin's refresh tokens, sign-ins in progress, cached session and unused link with a passkey", async () => {
    const realm = await operatorRealm();
    const requester = await adminOf(realm.id);
    const { userId, passkeyId, link, sid } = await enrolledAdmin(realm.id);
    const sessions = await import('./helpers/browser-session');
    expect(
      await sessions.liveBrowserSession(app(), realm.id, sid, userId)
    ).not.toBeNull();
    const before = Date.now();

    await changeCredentials(realm.id, requester, userId, {
      remove: [passkeyId],
    });

    expect(
      await rows(
        'SELECT revoked, revoked_reason FROM refresh_tokens WHERE user_id = $1',
        userId
      )
    ).toEqual([{ revoked: true, revoked_reason: 'credentials_removed' }]);
    expect(
      await app().repositories.adminEnrolments.findRedeemable(
        realm.id,
        link,
        Date.now()
      )
    ).toBeUndefined();
    const { signInOvertaken } = await import('./helpers/password-reset');
    await expect
      .poll(
        () => signInOvertaken(app(), realm.id, userId, { receivedAt: before }),
        {
          timeout: 5_000,
        }
      )
      .toBe(true);
    // The session cache holds a session up to a minute unless it is told.
    await expect
      .poll(() => sessions.liveBrowserSession(app(), realm.id, sid, userId), {
        timeout: 5_000,
      })
      .toBeNull();
  }, 120_000);

  it.each(['a removed passkey', 'a new enrolment link'] as const)(
    "deletes an admin's recovery codes with %s, and shows its approver so",
    async (change) => {
      const realm = await operatorRealm();
      const requester = await adminOf(realm.id);
      const { userId, passkeyId } = await enrolledAdmin(realm.id);
      const body =
        change === 'a removed passkey'
          ? { remove: [passkeyId] }
          : { enrolment: {} };

      await changeCredentials(realm.id, requester, userId, body);

      expect(
        await rows(
          'SELECT 1 FROM user_recovery_codes WHERE user_id = $1',
          userId
        )
      ).toEqual([]);
      expect(
        await rows(
          "SELECT actor_id FROM events WHERE subject_id = $1 AND type = 'urn:qauth:event:user.recovery_codes_removed:v1-rc.0'",
          userId
        )
      ).toEqual([{ actor_id: requester.userId }]);
      const [approval] = (
        await app().dbPool.query<{ display: unknown }>(
          'SELECT display FROM admin_approvals WHERE requester_id = $1',
          [requester.userId]
        )
      ).rows;
      expect(JSON.stringify(approval?.display)).toContain('recovery codes');
    },
    120_000
  );

  function grantOf(role: string) {
    return { role: { builtIn: role } };
  }
});
