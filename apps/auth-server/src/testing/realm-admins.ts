import { randomUUID } from 'node:crypto';

import { testPrimaryCredential } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect } from 'vitest';

import type { Approver } from '../app/admin/approvals/factor';
import { API_FAMILY_AUDIENCES } from '../app/api-conventions/families';
import { ADMIN_SCOPE_LIST } from '../app/helpers/admin-scopes';
import { adminCallHeaders, signBoundAccessToken } from './admin-dpop';
import { provisionRealmKeys } from './e2e-harness';

/**
 * TEST SUPPORT — what the walks of the admin API's realm flows share: realms, admins of them, their
 * calls of the admin listener, and approvals given with the test factor.
 */

/** Every admin scope but `qauth:admin:security`. */
export const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';
export const READ_SCOPE = 'qauth:admin:read';

export interface TestRealm {
  readonly id: string;
  readonly name: string;
  readonly host: string;
}

export interface TestAdmin {
  readonly userId: string;
  readonly token: string;
  readonly approver: Approver;
}

export interface NewAdmin {
  /** The realm the account is in; the operator realm unless named. */
  readonly home?: { readonly id: string };
  /** The realm the grant is on; every realm unless named. */
  readonly on?: { readonly id: string };
  /** A built-in role, or the permissions of a custom one. */
  readonly role?: 'viewer' | 'editor' | 'security-admin' | readonly string[];
  readonly scope?: string;
}

export interface AdminCall {
  readonly method: 'GET' | 'POST' | 'DELETE';
  /** The path below `/admin/v1-rc.0/realms/`. */
  readonly path: string;
  readonly body?: Record<string, unknown>;
  readonly headers?: Record<string, string>;
  /** Another process's admin listener. */
  readonly at?: FastifyInstance;
}

export type RealmAdmins = Awaited<ReturnType<typeof realmAdmins>>;

/** Call it once the server is booted: the boot resets the modules it imports. */
export async function realmAdmins(
  app: FastifyInstance,
  admin: FastifyInstance
) {
  const engine = await import('../app/admin/approvals/engine');
  const { createTestApprovalFactor } = await import('./approval-factor');
  const test = createTestApprovalFactor();
  const { realms, users, adminGrants, adminRoles } = app.repositories;

  const operator = async () => {
    const realm = defined(await realms.findOperator());
    return {
      id: realm.id,
      name: realm.name,
      issuer: defined(realm.issuer ?? undefined),
    };
  };

  /** A realm beside the operator realm, or the sandbox of one; with keys where an admin of its own signs in. */
  async function realm({
    sandboxOf,
    keys = false,
  }: { sandboxOf?: TestRealm; keys?: boolean } = {}): Promise<TestRealm> {
    const name = `walk-${randomUUID().slice(0, 8)}`;
    const host = `${name}.example.com`;
    const data = { name, issuer: `https://${host}`, enabled: true };
    const { realm: made } =
      sandboxOf === undefined
        ? await realms.createWithPrimaryHost(data, host)
        : await realms.createSandboxWithPrimaryHost(sandboxOf.id, data, host);
    if (keys) await provisionRealmKeys(app, name);
    return { id: made.id, name, host };
  }

  async function person({
    home,
    on,
    role = 'security-admin',
    scope = ADMIN_SCOPE_LIST.join(' '),
  }: NewAdmin = {}): Promise<TestAdmin> {
    const from = home ?? (await operator());
    const { id: userId } = await users.create(
      { realmId: from.id },
      testPrimaryCredential()
    );
    await adminGrants.create({
      userId,
      role:
        typeof role === 'string'
          ? { kind: 'built-in', name: role }
          : {
              kind: 'custom',
              roleId: (
                await adminRoles.create({
                  realmId: from.id,
                  name: `role-${randomUUID().slice(0, 8)}`,
                  permissionIds: [...role],
                })
              ).id,
            },
      targetRealmId: on?.id ?? null,
      createdBy: null,
    } as Parameters<typeof adminGrants.create>[0]);
    const token = await signBoundAccessToken(app, from, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope,
    });
    return { userId, token, approver: { realmId: from.id, accountId: userId } };
  }

  async function call(
    by: TestAdmin,
    { method, path, body, headers = {}, at = admin }: AdminCall
  ): Promise<LightMyRequestResponse> {
    const url = `/admin/v1-rc.0/realms/${path}`;
    return at.inject({
      method,
      url,
      headers: {
        ...(await adminCallHeaders(by.token, method, url)),
        ...headers,
      },
      ...(body === undefined ? {} : { payload: body }),
    });
  }

  /** Files an approval for exactly this request and gives it; the header that names it. */
  async function approved(
    by: TestAdmin,
    realmId: string,
    request: {
      readonly operation: string;
      readonly params?: Record<string, string>;
      readonly body?: Record<string, unknown>;
    }
  ): Promise<{ 'qauth-approval': string }> {
    const filed = await call(by, {
      method: 'POST',
      path: `${realmId}/approvals`,
      body: { params: {}, ...request, reason: 'The walk asked for it.' },
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const { id: approvalId } = filed.json<{ id: string }>();
    const decision = {
      realmId,
      approvalId,
      approver: by.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app,
      test.factor,
      decision
    );
    const { status } = await engine.completeApproval(app, test.factor, {
      ...decision,
      response: test.answer(challenge, by.approver),
    });
    expect(status).toBe('approved');
    return { 'qauth-approval': approvalId };
  }

  /** The status of an approval, as the store has it. */
  async function approvalStatus(header: { 'qauth-approval': string }) {
    const { rows } = await app.dbPool.query<{ status: string }>(
      'SELECT status FROM admin_approvals WHERE id = $1',
      [header['qauth-approval']]
    );
    return rows[0]?.status;
  }

  return { operator, realm, person, call, approved, approvalStatus };
}

/**
 * Tells the two 403 answers of a missing permission apart, which carry the same body: a token that withholds
 * one is told the scope to ask for, a role that lacks it is not.
 */
export function expectScopeNamed(
  response: LightMyRequestResponse,
  scope: string | undefined
): void {
  const challenge = String(response.headers['www-authenticate'] ?? '');
  if (scope === undefined) expect(challenge).not.toContain('scope=');
  else {
    expect(challenge).toContain('error="insufficient_scope"');
    expect(challenge).toContain(`scope="${scope}"`);
  }
}
