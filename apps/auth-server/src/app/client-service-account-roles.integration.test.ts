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
  decodeJwtClaims,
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
 * THE SERVICE-ACCOUNT ROLES OF A CLIENT (#1511, ADR-020 §2 D), against a real
 * Postgres and Redis: a role an admin gives a client through
 * `/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles`
 * reaches the token of its `client_credentials` grant through the realm's
 * role mappers, and leaves the next one once it is taken away. Assigning is a
 * security operation: it needs `qauth:admin:security` and an approval.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MACHINE_ID = 'reports-sync';
const MACHINE_SECRET = 'service-account-roles-secret-of-sufficient-length-42';
const MACHINE_SCOPE = 'reports:read';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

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

describe('the service-account roles of a client (#1511, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  let realm = { id: '', issuer: '' };
  /** The row ids of the machine client and of the realm role `auditor`. */
  let clientId = '';
  let roleId = '';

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
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found?.issuer) throw new Error('default realm missing');
    realm = { id: found.id, issuer: found.issuer };
    clientId = await storedClient({
      clientId: MACHINE_ID,
      scopes: [MACHINE_SCOPE],
    });
    const role = await app().repositories.roles.create(realm.id, {
      name: 'auditor',
      description: null,
      oauthClientId: null,
    });
    if (role === undefined) throw new Error('role not created');
    roleId = role.id;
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

  const realmPath = () => `/admin/v1-rc.0/realms/${realm.id}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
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

  /** File an approval for `operation` and approve it with the requester's passkey. */
  async function approved(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `${realmPath()}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-1511.',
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

  /** A confidential client that acts as itself, unless `overrides` say otherwise. */
  async function storedClient(
    overrides: { readonly clientId: string } & Record<string, unknown>
  ): Promise<string> {
    const row = await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientSecretHash: await app().passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Reports sync',
      redirectUris: [],
      grantTypes: ['client_credentials'],
      enabled: true,
      ...overrides,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
    return row.id;
  }

  const rolesPath = (client = clientId) =>
    `${realmPath()}/clients/${client}/service-account-roles`;
  const rolePath = (client = clientId, role = roleId) =>
    `${rolesPath(client)}/${role}`;

  /** Assign the role or take it away, with its approval. */
  async function change(
    by: Admin,
    method: 'PUT' | 'DELETE'
  ): Promise<LightMyRequestResponse> {
    const operation =
      method === 'PUT'
        ? 'clients.serviceAccountRoles.assign'
        : 'clients.serviceAccountRoles.remove';
    const approvalId = await approved(by, operation, { clientId, roleId });
    return send(method, rolePath(), by.token, undefined, {
      'if-match': '*',
      'qauth-approval': approvalId,
    });
  }

  /** The claims of the client's own token, from the `client_credentials` grant. */
  async function machineClaims(): Promise<Record<string, unknown>> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: MACHINE_SCOPE,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return decodeJwtClaims(
      response.json<{ access_token: string }>().access_token
    );
  }

  async function heldRoles(by: Admin): Promise<string[]> {
    const response = await send('GET', rolesPath(), by.token);
    expect(response.statusCode, response.body).toBe(200);
    return response
      .json<{ roles: { name: string }[] }>()
      .roles.map(({ name }) => name);
  }

  // Acceptance criterion of #1511: a service-account role reaches the token of
  // a client_credentials grant, through the realm's mappers.
  it('puts an assigned role in the client’s own token through a role mapper, and no other mapper’s claim', async () => {
    const securityAdmin = await adminWith('security-admin');
    const mapped = await Promise.all([
      app().repositories.tokenMappers.create(
        realm.id,
        { oauthClientId: clientId },
        {
          name: 'Realm roles',
          definition: {
            type: 'role',
            claim: ['roles'],
            tokens: ['access_token'],
          },
        }
      ),
      app().repositories.tokenMappers.create(
        realm.id,
        { oauthClientId: clientId },
        {
          name: 'Channel',
          definition: {
            type: 'constant',
            claim: ['channel'],
            tokens: ['access_token'],
            value: 'web',
          },
        }
      ),
    ]);
    expect(mapped.every(({ ok }) => ok)).toBe(true);
    const before = await machineClaims();
    expect(before).toMatchObject({ client_id: MACHINE_ID });
    expect(before).not.toHaveProperty('roles');

    const assigned = await change(securityAdmin, 'PUT');
    expect(assigned.statusCode, assigned.body).toBe(200);
    expect(assigned.json()).toEqual({
      clientId,
      roleId,
      held: true,
      changed: true,
    });
    expect(await heldRoles(securityAdmin)).toEqual(['auditor']);

    const claims = await machineClaims();
    expect(claims['roles']).toEqual(['auditor']);
    // A constant describes the tokens of the people who sign in to the client.
    expect(claims).not.toHaveProperty('channel');
    // The token is the client's as before, but for the claim.
    expect({
      sub: claims['sub'],
      aud: claims['aud'],
      scope: claims['scope'],
    }).toEqual({
      sub: before['sub'],
      aud: before['aud'],
      scope: before['scope'],
    });

    const removed = await change(securityAdmin, 'DELETE');
    expect(removed.statusCode, removed.body).toBe(200);
    expect(removed.json()).toEqual({
      clientId,
      roleId,
      held: false,
      changed: true,
    });
    expect(await machineClaims()).not.toHaveProperty('roles');
  });

  it('carries a role into no token while no role mapper asks for it', async () => {
    const securityAdmin = await adminWith('security-admin');
    const before = Object.keys(await machineClaims()).sort();
    expect((await change(securityAdmin, 'PUT')).statusCode).toBe(200);
    expect(Object.keys(await machineClaims()).sort()).toEqual(before);
  });

  it('assigns a role only with qauth:admin:security and an approval, and records who did', async () => {
    const viewer = await adminWith('viewer', 'qauth:admin:read');
    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith(
      'security-admin',
      'qauth:admin:read qauth:admin:write'
    );
    const securityAdmin = await adminWith('security-admin');

    for (const method of ['PUT', 'DELETE'] as const) {
      const attempt = async (caller: Admin) => {
        const refused = await send(
          method,
          rolePath(),
          caller.token,
          undefined,
          {
            'if-match': '*',
          }
        );
        expect(refused.statusCode, refused.body).toBe(403);
        return refused;
      };
      await attempt(viewer);
      const challenge = (await attempt(writer)).headers['www-authenticate'];
      expect(challenge).toContain('error="insufficient_scope"');
      expect(challenge).toContain('qauth:admin:security');
      expect((await attempt(securityAdmin)).json()).toMatchObject({
        code: 'approval_required',
      });
    }
    expect(await heldRoles(viewer)).toEqual([]);

    expect((await change(securityAdmin, 'PUT')).statusCode).toBe(200);
    const { rows } = await app().dbPool.query<{
      operation_class: string;
      actor_id: string;
      masked_diff: unknown;
    }>(
      `SELECT operation_class, actor_id, masked_diff FROM admin_audit_log
        WHERE realm_id = $1 AND operation_id = 'clients.serviceAccountRoles.assign'
          AND outcome = 'succeeded'`,
      [realm.id]
    );
    expect(rows).toEqual([
      {
        operation_class: 'security',
        actor_id: securityAdmin.userId,
        masked_diff: expect.objectContaining({
          before: expect.objectContaining({ held: false }),
          after: expect.objectContaining({ held: true }),
        }),
      },
    ]);
  });

  it('refuses the role past the hundred a realm file carries', async () => {
    const securityAdmin = await adminWith('security-admin');
    await app().dbPool.query(
      `WITH made AS (
         INSERT INTO roles (realm_id, name)
         SELECT $1::uuid, 'held-' || n FROM generate_series(1, 100) AS n
         RETURNING id
       )
       INSERT INTO oauth_client_roles (realm_id, oauth_client_id, role_id)
       SELECT $1::uuid, $2::uuid, id FROM made`,
      [realm.id, clientId]
    );

    const refused = await change(securityAdmin, 'PUT');
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
    const held = await heldRoles(securityAdmin);
    expect(held).toHaveLength(100);
    expect(held).not.toContain('auditor');
  });

  it('refuses a client that acts as nobody, a metadata document’s, and a role of another realm', async () => {
    const securityAdmin = await adminWith('security-admin');
    const signInOnly = await storedClient({
      clientId: 'sign-in-only',
      redirectUris: ['https://client.example.com/callback'],
      grantTypes: ['authorization_code'],
    });
    const cimd = await storedClient({
      clientId: 'https://app.example.com/oauth/client.json',
      metadata: { registrationType: 'cimd' },
    });
    for (const client of [signInOnly, cimd]) {
      const refused = await send(
        'PUT',
        rolePath(client),
        securityAdmin.token,
        undefined,
        {
          'if-match': '*',
        }
      );
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'conflict' });
    }

    const { realm: other } =
      await app().repositories.realms.createWithPrimaryHost(
        {
          name: 'elsewhere',
          issuer: 'https://elsewhere.example.com',
          enabled: true,
        },
        'elsewhere.example.com'
      );
    const foreign = await app().repositories.roles.create(other.id, {
      name: 'auditor',
      description: null,
      oauthClientId: null,
    });
    if (foreign === undefined) throw new Error('role not created');
    const missing = await send(
      'PUT',
      rolePath(clientId, foreign.id),
      securityAdmin.token,
      undefined,
      { 'if-match': '*' }
    );
    expect(missing.statusCode, missing.body).toBe(404);
    const { rows } = await app().dbPool.query(
      'SELECT 1 FROM oauth_client_roles'
    );
    expect(rows).toEqual([]);
  });
});
