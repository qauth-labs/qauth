import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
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
  provisionRealmKeys,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';
import type { ApprovalFactor } from './admin/approvals/factor';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE APPROVAL LIST AND THE SECURITY OPERATION LIST (#1321, ADR-019
 * Decision 7, ADR-020 §4), against a real Postgres and Redis, through the
 * server's own admin routes.
 *
 * The realm makes its policy patch (`realms.policies.update`) mandatory, so a
 * loosening patch needs a second admin: the request the list is read for.
 * Approvals are given by calling the approval engine with the test factor, as
 * the approval page does; the server is booted with a factor that hands each
 * call to the current test's, which the list judges rule 4 with. An admin
 * that may approve is aged past the rule's 7-day window first
 * (`testing/two-admin.ts`).
 *
 * Each test acts on a realm of its own: the audit log refuses `TRUNCATE`.
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';
const UPDATE = 'realms.policies.update';

/** A requester's note that spells markup: it must come back as the same text, quoted. */
const MARKUP_NOTE =
  '<script>alert(1)</script> <b>urgent</b> **now** [docs](javascript:alert(1)) &amp;';

/**
 * Wait past the second a grant was just stamped in. A grant's and an
 * account's times are stored to the second, rounded (`EPOCH_MS_NOW`), so one
 * made in the same second as a request may read as made before it or after
 * it; the two-admin rule's rule 2 compares them.
 */
const pastTheSecond = () => new Promise((resolve) => setTimeout(resolve, 1100));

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

interface ListedApproval {
  id: string;
  status: string;
  operation: string;
  reason: string | null;
  approvalsRequired: number;
  expiresAt: string;
  requester: { kind: string; realmId: string; accountId: string };
  approvalUrl: string;
  display: {
    operation: string;
    title: string;
    fields: Array<{ label: string; value: string; before?: string }>;
    reason: { type: 'quote'; source: 'requester'; text: string } | null;
  } | null;
  caller: { mayApprove: boolean; refusal: string | null };
}

interface Page<Item> {
  items: Item[];
  nextCursor: string | null;
}

describe('the approval list and the security operation list (#1321, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor | undefined;
  /** The accounts the factor holds no passkey of: `credentialsOf` names none. */
  const withoutPasskey = new Set<string>();

  /** The factor the app is booted with: each call goes to the current test factor. */
  const factorNow = (): ApprovalFactor => {
    if (!test) throw new Error('no test factor');
    return test.factor;
  };
  const delegate: ApprovalFactor = {
    name: 'test',
    createChallenge: (approval, approver) =>
      factorNow().createChallenge(approval, approver),
    verify: (assertion) => factorNow().verify(assertion),
    isRegisteredTo: (credentialId, account) =>
      factorNow().isRegisteredTo(credentialId, account),
    credentialsOf: async (account) =>
      withoutPasskey.has(account.accountId)
        ? []
        : factorNow().credentialsOf(account),
  };

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}), approvalFactor: delegate }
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
    withoutPasskey.clear();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  function factor(): TestApprovalFactor {
    if (!test) throw new Error('no test factor');
    return test;
  }

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own, with its keys. */
  async function tenant(name: string): Promise<string> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return realm.id;
  }

  type Admin = Awaited<ReturnType<typeof realmAdmin>>;

  /** An operator-realm admin of `realmId` with the built-in role `role`: its token, and its account as an approver. */
  async function realmAdmin(
    realmId: string,
    role: 'security-admin' | 'viewer' = 'security-admin'
  ) {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      token,
      approver: { realmId: operator.id, accountId: userId },
    };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
  async function send(
    method: 'GET' | 'POST' | 'PATCH',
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

  /** The realm's ETag and password policy, as `realms.get` answers them. */
  async function read(realmId: string, token: string) {
    const response = await send('GET', realmPath(realmId), token);
    expect(response.statusCode, response.body).toBe(200);
    const { policies } = response.json<{
      policies: { password: { minScore: number } };
    }>();
    return {
      etag: response.headers['etag'] as string,
      minScore: policies.password.minScore,
    };
  }

  /** File the approval of the policy patch `body`, as `requester`, with `reason`. */
  async function file(
    realmId: string,
    requester: Admin,
    body: unknown,
    reason?: string
  ) {
    return send('POST', `${realmPath(realmId)}/approvals`, requester.token, {
      operation: UPDATE,
      body,
      ...(reason === undefined ? {} : { reason }),
    });
  }

  /** Give `approvalId` `approver`'s approval with the test factor, as the approval page does. */
  async function approve(realmId: string, approvalId: string, approver: Admin) {
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: approver.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      factor().factor,
      decision
    );
    return engine.completeApproval(app(), factor().factor, {
      ...decision,
      response: factor().answer(challenge, approver.approver),
    });
  }

  /** `approvals.list` as `caller` sees it, with `query`. */
  async function list(realmId: string, caller: Admin, query = '') {
    const response = await send(
      'GET',
      `${realmPath(realmId)}/approvals${query === '' ? '' : `?${query}`}`,
      caller.token
    );
    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    return response.json<Page<ListedApproval>>();
  }

  /**
   * A realm whose policy patch needs a second admin, its requester, an admin
   * aged past the 7-day window who may give the second approval, and the
   * requester's loosening patch filed with a note that spells markup.
   */
  async function waitingRequest() {
    const realmId = await tenant('alpha');
    const requester = await realmAdmin(realmId);
    // Adding to the mandatory set needs the requester's own approval alone.
    const { etag } = await read(realmId, requester.token);
    const tighten = { admin: { twoAdminMandatoryOperations: [UPDATE] } };
    const first = await file(realmId, requester, tighten);
    expect(first.statusCode, first.body).toBe(201);
    const firstId = first.json<{ id: string }>().id;
    expect((await approve(realmId, firstId, requester)).status).toBe(
      'approved'
    );
    const applied = await send(
      'PATCH',
      `${realmPath(realmId)}/policies`,
      requester.token,
      JSON.stringify(tighten),
      {
        'content-type': MERGE_PATCH,
        'if-match': etag,
        'qauth-approval': firstId,
      }
    );
    expect(applied.statusCode, applied.body).toBe(200);

    const second = await realmAdmin(realmId);
    await ageAdminAccount(app().dbPool, second.userId);
    const { minScore } = await read(realmId, requester.token);
    const filed = await file(
      realmId,
      requester,
      { password: { minScore: minScore - 1 } },
      MARKUP_NOTE
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const request = filed.json<{ id: string; approvalsRequired: number }>();
    expect(request.approvalsRequired).toBe(2);
    return { realmId, requester, second, firstId, requestId: request.id };
  }

  // Acceptance criterion: "waiting for me" lists only requests the caller may approve.
  it('lists under view=waiting only the requests the caller may approve now', async () => {
    const { realmId, requester, second, requestId } = await waitingRequest();
    // An admin made just now: it holds approvals.approve, but the two-admin
    // rule does not let it approve a request made in its first 7 days.
    const fresh = await realmAdmin(realmId);

    const waiting = await list(realmId, second, 'view=waiting');
    expect(waiting.items.map((item) => item.id)).toEqual([requestId]);
    expect(waiting.items[0]).toMatchObject({
      status: 'pending',
      operation: UPDATE,
      approvalsRequired: 2,
      requester: { kind: 'human', accountId: requester.userId },
      caller: { mayApprove: true, refusal: null },
    });
    expect(waiting.nextCursor).toBeNull();

    // Neither the requester nor an admin the rule refuses has anything waiting.
    expect((await list(realmId, requester, 'view=waiting')).items).toEqual([]);
    expect((await list(realmId, fresh, 'view=waiting')).items).toEqual([]);

    // Once the second admin approved it, it waits for no one.
    expect((await approve(realmId, requestId, second)).status).toBe('pending');
    expect((await list(realmId, second, 'view=waiting')).items).toEqual([]);
    const approved = await list(realmId, second);
    expect(approved.items.map((item) => [item.id, item.caller])).toEqual([
      [requestId, { mayApprove: false, refusal: 'already_approved' }],
    ]);
  }, 120_000);

  // Acceptance criterion: a caller who is neither requester nor eligible
  // approver sees nothing of another admin's request.
  it("shows an admin that may not approve nothing of another admin's request", async () => {
    const { realmId, second, requestId } = await waitingRequest();
    // A viewer reads approvals but holds no approvals.approve.
    const viewer = await realmAdmin(realmId, 'viewer');
    for (const query of [
      '',
      'view=waiting',
      'view=mine',
      'status=pending',
      'status=consumed',
    ]) {
      expect((await list(realmId, viewer, query)).items, query).toEqual([]);
    }
    const read = await send(
      'GET',
      `${realmPath(realmId)}/approvals/${requestId}`,
      viewer.token
    );
    expect(read.statusCode).toBe(404);

    // An admin granted its role after the request was filed is no approver
    // of it: no grant made before the request let it approve.
    await pastTheSecond();
    const late = await realmAdmin(realmId);
    for (const query of ['', 'status=pending']) {
      expect((await list(realmId, late, query)).items, query).toEqual([]);
    }

    // An admin of another realm reaches no request of this one: a realm
    // outside its grants answers as one that does not exist.
    const beta = await tenant('beta');
    const outsider = await realmAdmin(beta);
    await ageAdminAccount(app().dbPool, outsider.userId);
    const elsewhere = await send(
      'GET',
      `${realmPath(realmId)}/approvals`,
      outsider.token
    );
    expect(elsewhere.statusCode).toBe(404);

    // Once the second approval is in, a third admin that could have given it
    // reads nothing of the request either.
    const third = await realmAdmin(realmId);
    await ageAdminAccount(app().dbPool, third.userId);
    expect((await list(realmId, third)).items.map((item) => item.id)).toEqual([
      requestId,
    ]);
    await approve(realmId, requestId, second);
    expect((await list(realmId, third)).items).toEqual([]);
  }, 120_000);

  // Acceptance criterion: an ineligible approver gets the reason in the item.
  it('gives an admin the rule refuses the reason in the item', async () => {
    const { realmId, requester, second, firstId, requestId } =
      await waitingRequest();

    // Made just now: created and granted a role in the 7 days before a
    // request filed now. Granted none before the one filed earlier, it is no
    // approver of that one and does not see it.
    await pastTheSecond();
    const fresh = await realmAdmin(realmId);
    await pastTheSecond();
    const freshFiled = await file(realmId, requester, {
      password: { minScore: 0 },
    });
    expect(freshFiled.statusCode, freshFiled.body).toBe(201);
    const listed = await list(realmId, fresh);
    expect(listed.items.map((item) => [item.id, item.caller])).toEqual([
      [
        freshFiled.json<{ id: string }>().id,
        { mayApprove: false, refusal: 'recent_change' },
      ],
    ]);

    // The requester's own requests, the used one included.
    const mine = await list(realmId, requester, 'view=mine');
    expect(new Set(mine.items.map((item) => item.id))).toEqual(
      new Set([firstId, requestId, freshFiled.json<{ id: string }>().id])
    );
    for (const item of mine.items) {
      expect(item.caller).toEqual({
        mayApprove: false,
        refusal: 'own_request',
      });
    }

    // An approver the deployment's factor holds no passkey of.
    withoutPasskey.add(second.userId);
    const unkeyed = await list(realmId, second, 'status=pending');
    expect(
      unkeyed.items.find((listed) => listed.id === requestId)?.caller
    ).toEqual({
      mayApprove: false,
      refusal: 'no_passkey',
    });
    expect((await list(realmId, second, 'view=waiting')).items).toEqual([]);
    withoutPasskey.delete(second.userId);

    // A passkey of the approver's that is registered to the requester too.
    factor().register(
      requester.approver,
      factor().credentialOf(second.approver)
    );
    const shared = await list(realmId, second, 'status=pending');
    const item = shared.items.find((listed) => listed.id === requestId);
    expect(item?.caller).toEqual({
      mayApprove: false,
      refusal: 'requester_passkey',
    });
    expect((await list(realmId, second, 'view=waiting')).items).toEqual([]);
  }, 120_000);

  // Acceptance criterion: a requester's note with markup comes back as plain
  // text, never as markup.
  it("shows the rendered operation and the requester's note as quoted text", async () => {
    const { realmId, second, requestId } = await waitingRequest();
    const listed = await list(realmId, second, 'view=waiting');
    const [item] = listed.items;
    assert.isDefined(item);
    expect(item.reason).toBe(MARKUP_NOTE);
    expect(item.display?.reason).toEqual({
      type: 'quote',
      source: 'requester',
      text: MARKUP_NOTE,
    });
    // Nothing of the note reaches the operation as it is rendered.
    expect(JSON.stringify(item.display?.fields)).not.toContain('<script>');
    expect(item.display?.title).not.toContain('<b>');

    // The same display data approvals.get answers, and the same approval page.
    const read = await send(
      'GET',
      `${realmPath(realmId)}/approvals/${requestId}`,
      second.token
    );
    expect(read.statusCode, read.body).toBe(200);
    const single = read.json<Omit<ListedApproval, 'caller'>>();
    expect(item.display).toEqual(single.display);
    expect(item.approvalUrl).toBe(single.approvalUrl);
    expect(item.expiresAt).toBe(single.expiresAt);
  }, 120_000);

  it('pages by cursor, filters by status, and refuses a cursor it did not issue', async () => {
    const { realmId, requester, firstId, requestId } = await waitingRequest();
    const first = await list(realmId, requester, 'view=mine&limit=1');
    expect(first.items.map((item) => item.id)).toEqual([requestId]);
    expect(first.nextCursor).not.toBeNull();
    const second = await list(
      realmId,
      requester,
      `view=mine&limit=1&cursor=${first.nextCursor ?? ''}`
    );
    expect(second.items.map((item) => item.id)).toEqual([firstId]);
    expect(second.nextCursor).toBeNull();

    expect(
      (await list(realmId, requester, 'status=consumed')).items.map((i) => i.id)
    ).toEqual([firstId]);
    const consumed = await list(realmId, requester, 'status=consumed');
    // A used approval shows no display any more, as approvals.get answers it.
    expect(consumed.items[0]?.display).toBeNull();
    expect(
      (await list(realmId, requester, 'status=pending')).items.map((i) => i.id)
    ).toEqual([requestId]);

    const forged = Buffer.from(
      JSON.stringify({ l: 'admin.clients', t: 1, i: requestId })
    ).toString('base64url');
    const refused = await send(
      'GET',
      `${realmPath(realmId)}/approvals?cursor=${forged}`,
      requester.token
    );
    expect(refused.statusCode).toBe(400);
    expect(refused.json()).toMatchObject({ code: 'invalid_cursor' });
  }, 120_000);

  // Acceptance criterion: securityOperations.list lists every registered
  // security operation, and nothing else.
  it('lists every registered security operation, and nothing else', async () => {
    const realmId = await tenant('alpha');
    const caller = await realmAdmin(realmId, 'viewer');
    const listed: Array<{
      operation: string;
      description: string;
      effects: string[];
    }> = [];
    let cursor: string | null = null;
    do {
      const url = `${realmPath(realmId)}/security-operations?limit=7${cursor === null ? '' : `&cursor=${cursor}`}`;
      const response = await send('GET', url, caller.token);
      expect(response.statusCode, response.body).toBe(200);
      const page =
        response.json<
          Page<{ operation: string; description: string; effects: string[] }>
        >();
      expect(page.items.length).toBeLessThanOrEqual(7);
      listed.push(...page.items);
      cursor = page.nextCursor;
    } while (cursor !== null);

    // Imported once the boot reset the modules, as the routes are.
    const { OPERATION_REGISTRY } = await import('./helpers/admin-operations');
    const expected = OPERATION_REGISTRY.all
      .filter(
        (operation) =>
          operation.class === 'security' &&
          operation.id !== 'approvals.create' &&
          operation.id !== 'approvals.cancel'
      )
      .map((operation) => ({
        operation: operation.id,
        description: operation.description,
        effects: [...operation.effects],
      }))
      .sort((a, b) => (a.operation < b.operation ? -1 : 1));
    expect(expected.length).toBeGreaterThan(0);
    expect(listed).toEqual(expected);
    expect(listed.map((listedOne) => listedOne.operation)).toContain(UPDATE);
    for (const id of [
      'realms.get',
      'approvals.list',
      'approvals.create',
      'approvals.cancel',
    ]) {
      expect(listed.map((listedOne) => listedOne.operation)).not.toContain(id);
    }

    const forged = Buffer.from(
      JSON.stringify({ l: 'admin.securityOperations', i: 'nope.no' })
    );
    const refused = await send(
      'GET',
      `${realmPath(realmId)}/security-operations?cursor=${forged.toString('base64url')}`,
      caller.token
    );
    expect(refused.statusCode).toBe(400);
    expect(refused.json()).toMatchObject({ code: 'invalid_cursor' });
  }, 120_000);
});
