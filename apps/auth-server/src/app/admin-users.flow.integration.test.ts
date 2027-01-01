import { AsyncResource } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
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
  type AdminCallOptions,
  dpopTestKey,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { ageAdminAccount } from '../testing/two-admin';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE ADMIN API'S SEARCH AND ITS DELETION OF AN ACCOUNT, WALKED (graphs/flows/admin/search and
 * graphs/flows/admin/account-delete), against a real Postgres and Redis, on the server's own operation
 * registry. What a search finds is search-token-inspector.integration.test.ts's; what a deletion takes with it and
 * whom it tells is admin-users-delete.integration.test.ts's.
 */

const ALL_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const SESSION_REVOKED = 'urn:qauth:event:user.session_revoked:v1-rc.0';
const USER_DELETED = 'urn:qauth:event:user.deleted:v1-rc.0';

let infra: E2eInfrastructure | undefined;
let booted: BootedAuthServer | undefined;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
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

beforeEach(async (context) => {
  if (booted === undefined) context.skip();
  else await resetE2eState(booted.app);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const app = (): FastifyInstance => (booted as BootedAuthServer).app;
const admin = (): FastifyInstance => {
  const listener = booted?.admin;
  if (listener === undefined) throw new Error('admin listener not booted');
  return listener;
};

async function homeRealm(): Promise<string> {
  const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
  if (realm === undefined) throw new Error('default realm missing');
  return realm.id;
}

/** An account of the realm that the test alone uses. */
const account = async (realmId: string, firstName?: string) =>
  (
    await app().repositories.users.create(
      { realmId, firstName },
      testPrimaryCredential()
    )
  ).id;

type Role = Parameters<
  FastifyInstance['repositories']['adminGrants']['create']
>[0]['role'];

const grant = (realmId: string, userId: string, role: Role) =>
  app().repositories.adminGrants.create({
    userId,
    role,
    targetRealmId: realmId,
    createdBy: null,
  });

/** An admin of the realm, by a built-in role or by a role that holds `permissions` alone. */
async function adminOf(
  realmId: string,
  role: 'viewer' | 'editor' | 'security-admin' | readonly string[],
  scope = ALL_SCOPES
) {
  const userId = await account(realmId);
  await grant(
    realmId,
    userId,
    typeof role === 'string'
      ? { kind: 'built-in', name: role }
      : {
          kind: 'custom',
          roleId: (
            await app().repositories.adminRoles.create({
              realmId,
              name: `role-${randomUUID().slice(0, 8)}`,
              permissionIds: [...role],
            })
          ).id,
        }
  );
  const token = await signBoundAccessToken(
    app(),
    { id: realmId },
    {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope,
    }
  );
  return { userId, token };
}

describe('GET /admin/v1-rc.0/realms/{realmId}/search', () => {
  const { walk } = flowWalks('admin/search');

  const url = async (query = '?q=hopper') =>
    `/admin/v1-rc.0/realms/${await homeRealm()}/search${query}`;

  /** A search with the token, whose proof names the address without its query (RFC 9449 §4.2). */
  async function search(
    token: string,
    { query, proof }: { query?: string; proof?: AdminCallOptions } = {}
  ) {
    const to = await url(query);
    const headers = await adminCallHeaders(
      token,
      'GET',
      to.split('?')[0] ?? '',
      proof
    );
    return httpAnswer(
      await admin().inject({ method: 'GET', url: to, headers })
    );
  }

  // outside replay: the binding replays the console's screens in a browser, which never sees this call
  it('answers every group to an admin who also reads clients', () =>
    walk({ events: ['CALL'], ends: 'search_answered.all_groups' }, async () => {
      const realmId = await homeRealm();
      const found = await account(realmId, 'Hopper');
      const { token } = await adminOf(realmId, 'viewer');
      const answer = await search(token);
      expect(answer.body).toMatchObject({
        users: [{ id: found, name: 'Hopper' }],
        clients: [],
        sessions: [],
        tokens: [],
      });
      return answer;
    }));

  it('leaves the clients and the tokens out for an admin who reads accounts alone', () =>
    walk(
      {
        given: { caller: 'usersReader' },
        events: ['CALL'],
        ends: 'search_answered.users_and_sessions',
      },
      async () => {
        const { token } = await adminOf(await homeRealm(), ['users.read']);
        const answer = await search(token);
        expect(Object.keys(answer.body as object).sort()).toEqual([
          'sessions',
          'users',
        ]);
        return answer;
      }
    ));

  it('answers 500 when a store the search reads fails', () =>
    walk(
      { events: ['CALL', 'FAIL.server'], ends: 'server_error.search' },
      async () => {
        const { token } = await adminOf(await homeRealm(), 'viewer');
        const { failed } = failOnce(admin().repositories.users, 'pageForAdmin');
        const answer = await search(token);
        expect(failed()).toBe(true);
        return answer;
      }
    ));

  type Answer = Awaited<ReturnType<typeof search>>;
  const viewer = async () => adminOf(await homeRealm(), 'viewer');

  it.each<{
    what: string;
    given: Record<string, string>;
    ends: string;
    call: () => Promise<Answer>;
    challenge?: RegExp;
    says?: string;
  }>([
    {
      what: 'a call with no token',
      given: { token: 'none' },
      ends: 'invalid_token.no_token',
      call: async () =>
        httpAnswer(await admin().inject({ method: 'GET', url: await url() })),
      challenge: /^DPoP algs="/,
    },
    {
      what: 'a token under the Bearer scheme',
      given: { token: 'refused' },
      ends: 'invalid_token.refused',
      call: async () =>
        httpAnswer(
          await admin().inject({
            method: 'GET',
            url: await url(),
            headers: { authorization: `Bearer ${(await viewer()).token}` },
          })
        ),
      challenge: /^DPoP error="invalid_token"/,
    },
    {
      what: 'a token bound to another key than its proof is under',
      given: { token: 'refused' },
      ends: 'invalid_token.refused',
      call: async () =>
        search((await viewer()).token, { proof: { key: await dpopTestKey() } }),
      challenge: /^DPoP error="invalid_token"/,
    },
    {
      what: 'an expired token',
      given: { token: 'expired' },
      ends: 'invalid_token.expired',
      call: async () => {
        const { token } = await viewer();
        vi.useFakeTimers({
          toFake: ['Date'],
          now: Date.now() + 60 * 60_000,
        });
        return search(token);
      },
      challenge: /^DPoP error="invalid_token"/,
    },
    {
      what: 'a proof for another request',
      given: { token: 'badProof' },
      ends: 'invalid_dpop_proof.refused',
      call: async () =>
        search((await viewer()).token, { proof: { claims: { htm: 'POST' } } }),
      challenge: /^DPoP error="invalid_dpop_proof"/,
    },
    {
      what: "another realm's admin",
      given: { caller: 'otherRealmAdmin' },
      ends: 'not_found.realm_outside_grants',
      call: async () => {
        const name = `tenant-${randomUUID().slice(0, 8)}`;
        const host = `${name}.example.com`;
        const { realm } = await app().repositories.realms.createWithPrimaryHost(
          { name, issuer: `https://${host}`, enabled: true },
          host
        );
        await provisionRealmKeys(app(), name);
        return search((await adminOf(realm.id, 'security-admin')).token);
      },
    },
    {
      what: 'a query that reads as a token',
      given: { query: 'token' },
      ends: 'validation_error.token_query',
      // The header of a token that signs nothing.
      call: async () =>
        search((await viewer()).token, { query: '?q=eyJhbGciOiJub25lIn0.' }),
      says: 'A token is inspected (tokens.inspect), never searched for',
    },
    {
      what: 'a limit past 20',
      given: { query: 'malformed' },
      ends: 'validation_error.query',
      call: async () =>
        search((await viewer()).token, { query: '?q=hopper&limit=21' }),
    },
    {
      what: 'a role without users.read',
      given: { caller: 'noPermission' },
      ends: 'forbidden.no_permission',
      challenge: /^DPoP algs="[^"]*"$/,
      call: async () =>
        search((await adminOf(await homeRealm(), ['clients.read'])).token),
    },
    {
      what: 'a token without qauth:admin:read',
      given: { caller: 'readScopeMissing' },
      ends: 'insufficient_scope.no_read_scope',
      call: async () =>
        search(
          (await adminOf(await homeRealm(), 'viewer', 'qauth:admin:write'))
            .token
        ),
      challenge: /^DPoP error="insufficient_scope",.* scope="qauth:admin:read"/,
    },
  ])(
    'refuses $what, and looks nothing up',
    ({ given, ends, call, challenge, says }) =>
      walk({ given, events: ['CALL'], ends }, async () => {
        const lookUp = vi.spyOn(admin().repositories.users, 'pageForAdmin');
        const answer = await call();
        expect(lookUp).not.toHaveBeenCalled();
        const challenged = answer.headers['WWW-Authenticate'];
        if (challenge === undefined) expect(challenged).toBeUndefined();
        else expect(challenged).toMatch(challenge);
        if (says !== undefined)
          expect(JSON.stringify(answer.body)).toContain(says);
        return answer;
      })
  );
});

describe('DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}', () => {
  const { walk } = flowWalks('admin/account-delete');

  type Caller = Awaited<ReturnType<typeof adminOf>>;

  const accountUrl = (realmId: string, userId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/users/${userId}`;

  const securityAdmin = async () =>
    adminOf(await homeRealm(), 'security-admin');

  /** A relying party's service account, which the operator gave `account-closer` on the realm. */
  async function accountCloser(): Promise<Caller> {
    const realmId = await homeRealm();
    const clientId = `rp-${randomUUID().slice(0, 8)}`;
    const { userId } = await app().repositories.serviceAccounts.create({
      realmId,
      name: clientId,
      clientId,
      jwks: { keys: [{ kty: 'EC', crv: 'P-256', x: 'x', y: 'y', kid: 'k1' }] },
      createdBy: null,
    });
    await grant(realmId, userId, { kind: 'built-in', name: 'account-closer' });
    const token = await signBoundAccessToken(
      app(),
      { id: realmId },
      {
        sub: userId,
        clientId,
        aud: API_FAMILY_AUDIENCES.admin,
        scope: 'qauth:admin:security',
      }
    );
    return { userId, token };
  }

  /** An account with a session, and what is left of both. */
  async function victim() {
    const realmId = await homeRealm();
    const userId = await account(realmId);
    const { id: sid } = await app().repositories.sessions.create({
      realmId,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      expiresAt: Date.now() + 3_600_000,
    });
    return { userId, sid };
  }

  const isHeld = async (userId: string) =>
    (await app().repositories.users.findById(await homeRealm(), userId)) !==
    undefined;

  /** What the call recorded of the account: the sessions it ended, then the account. */
  async function recorded(userId: string) {
    const { rows } = await app().dbPool.query<{ type: string }>(
      `SELECT type FROM events
        WHERE realm_id = $1 AND subject_id = $2 AND type = ANY($3) ORDER BY seq`,
      [await homeRealm(), userId, [SESSION_REVOKED, USER_DELETED]]
    );
    return rows.map(({ type }) => type);
  }

  async function remove(
    userId: string,
    by: Caller,
    headers: Record<string, string> = { 'if-match': '*' }
  ) {
    const url = accountUrl(await homeRealm(), userId);
    return httpAnswer(
      await admin().inject({
        method: 'DELETE',
        url,
        headers: {
          ...(await adminCallHeaders(by.token, 'DELETE', url)),
          ...headers,
        },
      })
    );
  }

  /** The account's ETag, as `users.get` answers it now. */
  async function etagOf(userId: string, by: Caller): Promise<string> {
    const url = accountUrl(await homeRealm(), userId);
    const read = await admin().inject({
      method: 'GET',
      url,
      headers: await adminCallHeaders(by.token, 'GET', url),
    });
    expect(read.statusCode, read.body).toBe(200);
    return String(read.headers.etag);
  }

  /** A change of the account that no approval binds, and that moves its ETag. */
  const rename = async (userId: string) =>
    app().repositories.users.update(await homeRealm(), userId, {
      firstName: 'Augusta',
    });

  /** Files an approval of the deletion and gives it, as the approval page does. */
  async function approved(userId: string, by: Caller) {
    const realmId = await homeRealm();
    const url = `/admin/v1-rc.0/realms/${realmId}/approvals`;
    const filed = await admin().inject({
      method: 'POST',
      url,
      headers: await adminCallHeaders(by.token, 'POST', url),
      payload: { operation: 'users.delete', params: { userId } },
    });
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    // Imported after the boot, which reset the modules, as the engine is.
    const engine = await import('./admin/approvals/engine');
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    const factor = createTestApprovalFactor();
    const approver = { realmId, accountId: by.userId };
    const decision = {
      realmId,
      approvalId,
      approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      factor.factor,
      decision
    );
    await engine.completeApproval(app(), factor.factor, {
      ...decision,
      response: factor.answer(challenge, approver),
    });
    return { 'if-match': '*', 'qauth-approval': approvalId };
  }

  const APPROVED = { approval: 'approved' } as const;

  // outside replay: the graph has no screen and no binding
  it('deletes the account an approval was given for, once its sessions ended', () =>
    walk({ given: APPROVED, events: ['DELETE'], ends: 'deleted' }, async () => {
      const by = await securityAdmin();
      const { userId, sid } = await victim();
      const answer = await remove(userId, by, await approved(userId, by));
      expect(await isHeld(userId)).toBe(false);
      expect(await recorded(userId)).toEqual([SESSION_REVOKED, USER_DELETED]);
      expect(
        await app().repositories.sessions.findById(await homeRealm(), sid)
      ).toBeUndefined();
      return answer;
    }));

  it('deletes the account the call names by the ETag users.get answers', () =>
    walk(
      {
        given: { ...APPROVED, ifMatch: 'current' },
        events: ['DELETE'],
        ends: 'deleted',
      },
      async () => {
        const by = await securityAdmin();
        const { userId } = await victim();
        const answer = await remove(userId, by, {
          ...(await approved(userId, by)),
          'if-match': await etagOf(userId, by),
        });
        expect(await isHeld(userId)).toBe(false);
        expect(await recorded(userId)).toEqual([SESSION_REVOKED, USER_DELETED]);
        return answer;
      }
    ));

  it('deletes with no approval for a relying party that holds account-closer', () =>
    walk(
      {
        given: { caller: 'accountCloser', approval: 'missing' },
        events: ['DELETE'],
        ends: 'deleted',
      },
      async () => {
        const { userId } = await victim();
        const answer = await remove(userId, await accountCloser());
        expect(await isHeld(userId)).toBe(false);
        expect(await recorded(userId)).toEqual([SESSION_REVOKED, USER_DELETED]);
        return answer;
      }
    ));

  it('answers an id the realm does not hold as a deletion, and changes nothing', () =>
    walk(
      {
        given: { account: 'absent' },
        events: ['DELETE'],
        ends: 'deleted.not_held',
      },
      async () => {
        const by = await securityAdmin();
        const userId = randomUUID();
        const answer = await remove(userId, by, await approved(userId, by));
        expect(await recorded(userId)).toEqual([]);
        return answer;
      }
    ));

  it('refuses the ETag of an account that is gone', () =>
    walk(
      {
        given: { account: 'absent', ifMatch: 'current' },
        events: ['DELETE'],
        ends: 'precondition_failed.state_moved',
      },
      async () => {
        const by = await securityAdmin();
        const { userId } = await victim();
        const etag = await etagOf(userId, by);
        await remove(userId, await accountCloser());
        const before = await recorded(userId);
        const answer = await remove(userId, by, {
          ...(await approved(userId, by)),
          'if-match': etag,
        });
        expect(await recorded(userId)).toEqual(before);
        return answer;
      }
    ));

  /** An agent the account owns (#1664), which keeps the account. */
  const createAgent = (realmId: string, ownerUserId: string) =>
    app().repositories.agents.create(realmId, {
      handle: `bot-${randomUUID().slice(0, 8)}`,
      displayName: 'Release bot',
      ownerUserId,
    });

  // Another request changes the account right before this one takes its lock.
  it.each<{
    what: string;
    /** Left out, the call sends `*`. */
    ifMatch?: 'current';
    underLock: string;
    ends: string;
    change: (userId: string) => Promise<unknown>;
    events?: string[];
  }>([
    {
      what: 'another call deleted the account',
      underLock: 'gone',
      ends: 'deleted.not_held',
      change: async (userId) => remove(userId, await accountCloser()),
      // The other call's: this one records nothing.
      events: [SESSION_REVOKED, USER_DELETED],
    },
    {
      what: 'the account was given an admin grant',
      underLock: 'grantedAdmin',
      ends: 'conflict.administrator',
      change: async (userId) =>
        grant(await homeRealm(), userId, { kind: 'built-in', name: 'viewer' }),
    },
    {
      what: 'its person created an agent',
      underLock: 'gotAgent',
      ends: 'conflict.agent_owner',
      change: async (userId) => createAgent(await homeRealm(), userId),
    },
    {
      what: 'a passkey was added',
      underLock: 'moved',
      ends: 'precondition_failed.state_moved',
      change: async (userId) =>
        app().repositories.userCredentials.create({
          userId,
          realmId: await homeRealm(),
          providerType: 'webauthn',
          externalSub: randomUUID(),
          credentialData: {},
        }),
    },
    {
      what: 'the account was renamed, and the call sent *',
      underLock: 'edited',
      ends: 'deleted',
      change: rename,
      events: [SESSION_REVOKED, USER_DELETED],
    },
    {
      what: 'the account was renamed, and the call named its ETag',
      ifMatch: 'current',
      underLock: 'edited',
      ends: 'precondition_failed.state_moved',
      change: rename,
    },
    {
      what: 'another call deleted the account, and this one named its ETag',
      ifMatch: 'current',
      underLock: 'gone',
      ends: 'precondition_failed.state_moved',
      change: async (userId) => remove(userId, await accountCloser()),
      // The other call's: this one records nothing.
      events: [SESSION_REVOKED, USER_DELETED],
    },
  ])(
    'reads the account again under its lock: $what',
    ({ ifMatch = 'star', underLock, ends, change, events = [] }) =>
      walk(
        { given: { ifMatch, underLock }, events: ['DELETE'], ends },
        async () => {
          const by = await securityAdmin();
          const { userId, sid } = await victim();
          const headers = {
            ...(await approved(userId, by)),
            ...(ifMatch === 'current'
              ? { 'if-match': await etagOf(userId, by) }
              : {}),
          };
          const held = ends !== 'deleted' && underLock !== 'gone';
          // Another request, so not in the async context of the call it interrupts (admin/handler-scope.ts).
          const changed = vi.fn(AsyncResource.bind(() => change(userId)));
          before(admin().repositories.users, 'lockForDeletion', changed);
          const answer = await remove(userId, by, headers);
          expect(changed).toHaveBeenCalledOnce();
          expect(await isHeld(userId)).toBe(held);
          expect(await recorded(userId)).toEqual(events);
          const session = await app().repositories.sessions.findById(
            await homeRealm(),
            sid
          );
          if (held) expect(session?.revokedAt).toBeNull();
          return answer;
        }
      )
  );

  /** Has the realm ask for a second admin before an account is deleted, whom it also has. */
  async function requireSecondAdmin() {
    const realmId = await homeRealm();
    const policies = await app().policyStore.get(realmId);
    if (policies === undefined) throw new Error('the realm has no policies');
    await app().policyStore.update(
      realmId,
      { admin: { twoAdminMandatoryOperations: ['users.delete'] } },
      { expectedVersion: policies.version }
    );
    app().realmHostCache.clear();
    for (const { userId } of [await securityAdmin(), await securityAdmin()])
      await ageAdminAccount(app().dbPool, userId);
  }

  it.each<{
    what: string;
    given: Record<string, string>;
    ends: string;
    by?: () => Promise<Caller>;
    of?: () => Promise<string>;
    headers?: (userId: string, by: Caller) => Promise<Record<string, string>>;
    scope?: string;
  }>([
    {
      what: 'a request that names no state',
      given: { ifMatch: 'missing' },
      ends: 'precondition_required.no_if_match',
      headers: async () => ({}),
    },
    {
      what: 'an admin whose role has no users.delete',
      given: { caller: 'noPermission' },
      ends: 'forbidden.no_permission',
      by: async () => adminOf(await homeRealm(), 'editor'),
    },
    {
      what: 'a token with qauth:admin:write alone',
      given: { caller: 'writeScopeOnly' },
      ends: 'insufficient_scope.no_security_scope',
      by: async () =>
        adminOf(await homeRealm(), 'security-admin', 'qauth:admin:write'),
      scope: 'qauth:admin:security',
    },
    {
      what: "a service account's account",
      given: { account: 'serviceAccount' },
      ends: 'conflict.service_account',
      of: async () => (await accountCloser()).userId,
    },
    {
      what: "an admin's account",
      given: { account: 'administrator' },
      ends: 'conflict.administrator',
      of: async () => (await adminOf(await homeRealm(), 'viewer')).userId,
    },
    {
      what: 'an account that owns an agent',
      given: { account: 'agentOwner' },
      ends: 'conflict.agent_owner',
      of: async () => {
        const { userId } = await victim();
        await createAgent(await homeRealm(), userId);
        return userId;
      },
    },
    {
      what: 'the ETag users.get answered before the account changed',
      given: { ifMatch: 'stale' },
      ends: 'precondition_failed.state_moved',
      headers: async (userId, by) => {
        const etag = await etagOf(userId, by);
        await rename(userId);
        return { ...(await approved(userId, by)), 'if-match': etag };
      },
    },
    {
      what: 'the right ETag from account-closer, which may not read the account',
      given: {
        caller: 'accountCloser',
        approval: 'missing',
        ifMatch: 'current',
      },
      ends: 'precondition_failed.state_moved',
      by: accountCloser,
      headers: async (userId) => ({
        'if-match': await etagOf(userId, await securityAdmin()),
      }),
    },
    {
      what: 'a person with no approval',
      given: { approval: 'missing' },
      ends: 'approval_required.no_approval',
    },
    {
      what: 'account-closer with no approval where a second admin is mandatory',
      given: {
        caller: 'accountCloser',
        approval: 'missing',
        twoAdmin: 'mandatory',
      },
      ends: 'approval_required.no_approval',
      by: async () => {
        await requireSecondAdmin();
        return accountCloser();
      },
    },
    {
      what: 'an approval given for another account',
      given: { approval: 'unusable' },
      ends: 'approval_required.no_approval',
      headers: async (_userId, by) => approved((await victim()).userId, by),
    },
    {
      what: 'account-closer with an approval that is not one',
      given: { caller: 'accountCloser', approval: 'unusable' },
      ends: 'approval_required.no_approval',
      by: accountCloser,
      headers: async () => ({
        'if-match': '*',
        'qauth-approval': randomUUID(),
      }),
    },
  ])(
    'refuses $what, and leaves the account',
    ({
      given,
      ends,
      by = securityAdmin,
      of = async () => (await victim()).userId,
      headers,
      scope,
    }) =>
      walk({ given, events: ['DELETE'], ends }, async () => {
        const caller = await by();
        const userId = await of();
        const sent = await headers?.(userId, caller);
        const lock = vi.spyOn(admin().repositories.users, 'lockForDeletion');
        const answer = await remove(userId, caller, sent);
        expect(lock).not.toHaveBeenCalled();
        expect(await isHeld(userId)).toBe(true);
        expect(await recorded(userId)).toEqual([]);
        const challenge = String(answer.headers['WWW-Authenticate'] ?? '');
        if (scope === undefined) expect(challenge).not.toContain('scope=');
        else expect(challenge).toContain(`scope="${scope}"`);
        return answer;
      })
  );
});
