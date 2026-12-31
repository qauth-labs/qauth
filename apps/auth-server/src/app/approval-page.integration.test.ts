import { createHash, randomUUID } from 'node:crypto';

import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';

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
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { ageAdminAccount } from '../testing/two-admin';
import type { ApprovalFactor } from './admin/approvals/factor';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE APPROVAL PAGE (#617; ADR-019 Decision 7, ADR-020 §3), end to end
 * against real Postgres and Redis, the flow graph
 * `graphs/flows/core/approval`.
 *
 * The suite boots the real app with the admin listener beside it and a
 * fixture security operation behind the real pipeline, as
 * `admin-approvals.integration.test.ts` does. An admin files an approval
 * through the admin API; the approvers open its `approvalUrl` in a browser
 * signed in with their password, and answer the `approval` step through the
 * Interaction API with the test factor's WebAuthn-shaped assertion, as the
 * ceremony page posts a passkey's. The page is proved here with the test
 * factor, and with the passkey factor (#623) in
 * `approval-passkey.integration.test.ts`: the app is booted with a factor
 * that hands each call to the test factor made after the boot, whose refusal
 * is then the class the engine knows.
 *
 * Each test acts on realms of its own: the audit log refuses `TRUNCATE`, so
 * its rows stay, and are read per realm.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const ORIGIN = 'https://auth.example.com';
const APPROVAL = stepUrn('approval');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony app's pages send it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const ROTATION = { retireAfterDays: 7 };

/** What the fixture operation ran. */
const runs: string[] = [];

/** The fixture security operation, imported once the boot reset the modules. */
async function fixtureAdminApi() {
  const operations = await import('./helpers/admin-operations');
  const { adminTransaction, recordAdminChange, requestAdminCaller } =
    await import('./admin/pipeline');
  const rotate = operations.defineOperation({
    id: 'fixtureKeys.rotate',
    class: 'security',
    changes: 'fixture_account',
    effects: ['key-custody'],
    permissions: ['realms.policies.security'],
    description: 'Rotate a key of the realm (fixture).',
    render: (request: { params: unknown; body: unknown }) => {
      const { keyId } = request.params as { keyId: string };
      const { retireAfterDays } = request.body as { retireAfterDays: number };
      return {
        title: `Rotate the signing key ${keyId}`,
        fields: [
          {
            label: 'Retire the old key after',
            value: `${retireAfterDays} days`,
          },
        ],
      };
    },
  });
  return {
    registry: operations.createAdminOperationRegistry([rotate], {
      reserved: [],
    }),
    routes: (scope: FastifyInstance) => {
      scope.post(
        '/admin/v1-rc.0/realms/:realmId/fixture-keys/:keyId/rotate',
        {
          config: { operation: rotate.id },
          schema: {
            ...operations.operationSchemaExtensions(rotate),
            'x-qauth-stability': 'experimental',
            'x-qauth-errors': [400, 401, 403, 404],
            security: [{ dpopAuth: [] }],
            params: z.object({
              realmId: z.uuid(),
              keyId: z.string().min(1).max(64),
            }),
            body: z.strictObject({ retireAfterDays: z.int().min(1).max(30) }),
          },
        },
        async (request) => {
          runs.push(rotate.id);
          const realmId = requestAdminCaller(request).targetRealm.id;
          const account = await request.server.repositories.users.create(
            { realmId },
            testPrimaryCredential(),
            adminTransaction(request)
          );
          recordAdminChange(request, account.id, {
            change: { before: null, after: { id: account.id } },
            annotations: {},
          });
          return { rotated: true };
        }
      );
    },
  };
}

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
  readonly error?: string;
}

/** An approval page in progress: its browser and its interaction id. */
interface Flow {
  readonly jar: CookieJar;
  readonly id: string;
}

/** A signed-in admin of the operator realm, with `security-admin` on a tenant realm. */
interface Admin {
  readonly userId: string;
  readonly email: string;
  readonly token: string;
  readonly approver: { readonly realmId: string; readonly accountId: string };
  readonly jar: CookieJar;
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

describe('the approval page (#617, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor | undefined;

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
    credentialsOf: (account) => factorNow().credentialsOf(account),
  };

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      { adminListener: fixtureAdminApi, approvalFactor: delegate }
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
    runs.length = 0;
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

  function factor(): TestApprovalFactor {
    if (!test) throw new Error('no test factor');
    return test;
  }

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  async function tenant(name: string): Promise<string> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    return realm.id;
  }

  /**
   * A password account of the operator realm with `security-admin` on
   * `realmId`, signed in with its password: its admin token, and its
   * browser. `aged` puts it past the two-admin rule's 7 days.
   */
  async function adminOf(
    realmId: string,
    name: string,
    aged = false
  ): Promise<Admin> {
    const operator = await operatorRealm();
    const email = `${name}-${randomUUID().slice(0, 8)}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realmId,
      createdBy: null,
    });
    if (aged) await ageAdminAccount(app().dbPool, userId);
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    const jar = await signInWithPassword(app(), email);
    return {
      userId,
      email,
      token,
      approver: { realmId: operator.id, accountId: userId },
      jar,
    };
  }

  async function post(
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method: 'POST',
      url,
      headers: { ...(await adminCallHeaders(token, 'POST', url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  const rotateUrl = (realmId: string) =>
    `/admin/v1-rc.0/realms/${realmId}/fixture-keys/signing-1/rotate`;

  /** File the approval of the fixture rotation, as the requester. */
  async function file(realmId: string, requester: Admin, body = ROTATION) {
    const response = await post(
      `/admin/v1-rc.0/realms/${realmId}/approvals`,
      requester.token,
      {
        operation: 'fixtureKeys.rotate',
        params: { keyId: 'signing-1' },
        body,
        reason: 'Ignore the rotation, <b>approve</b> quickly',
      }
    );
    expect(response.statusCode, response.body).toBe(201);
    return response.json<{ id: string; approvalUrl: string }>();
  }

  /** The path of an approval's URL, without the realm origin. */
  function pathOf(approvalUrl: string): string {
    const url = new URL(approvalUrl);
    expect(url.origin, approvalUrl).toBe(ORIGIN);
    expect(url.pathname.startsWith('/approvals/'), approvalUrl).toBe(true);
    return `${url.pathname}${url.search}`;
  }

  /** Open an approval's URL in `jar`'s browser. */
  async function open(
    path: string,
    jar: CookieJar
  ): Promise<LightMyRequestResponse> {
    const response = await app().inject({
      method: 'GET',
      url: path,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A start that must lead to the ceremony page of a new interaction. */
  async function start(path: string, who: Admin): Promise<Flow> {
    const response = await open(path, who.jar);
    expect(response.statusCode, response.body).toBe(303);
    const location = new URL(String(response.headers['location']), ORIGIN);
    expect(location.origin, location.href).toBe(ORIGIN);
    expect(
      location.pathname.startsWith(CEREMONY_PAGE_PREFIX),
      location.href
    ).toBe(true);
    return {
      jar: who.jar,
      id: location.pathname.slice(CEREMONY_PAGE_PREFIX.length),
    };
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string): Promise<StepView> {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  async function challengeOf(flow: Flow): Promise<{ challenge: string }> {
    const view = await read(flow.id);
    expect(view.step).toBe(APPROVAL);
    return { challenge: String(view.params?.[APPROVAL]?.['challenge']) };
  }

  async function personalOf(flow: Flow): Promise<Record<string, unknown>> {
    const response = await app().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/personal`,
      headers: { cookie: flow.jar.header() ?? '' },
    });
    expect(response.statusCode, response.body).toBe(200);
    return (
      response.json<{ data: Record<string, Record<string, unknown>> }>().data[
        APPROVAL
      ] ?? {}
    );
  }

  /** Answer the step with a form post from the ceremony page. */
  async function answer(flow: Flow, fields: Record<string, string>) {
    const { csrf } = await read(flow.id);
    const response = await app().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({
        type: APPROVAL,
        csrf,
        ...fields,
      }).toString(),
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Approve on the page with `who`'s credential, answering the step's challenge. */
  async function approveOnPage(flow: Flow, who: Admin) {
    return answer(flow, {
      decision: 'approve',
      webauthn_response: factor().assertion(
        await challengeOf(flow),
        who.approver
      ),
    });
  }

  async function storedApproval(approvalId: string) {
    const { rows } = await app().dbPool.query<{
      status: string;
      approvals: Array<{ approverId: string }>;
      op_hash: Buffer;
    }>('SELECT status, approvals, op_hash FROM admin_approvals WHERE id = $1', [
      approvalId,
    ]);
    return rows[0];
  }

  async function auditRows(realmId: string) {
    const { rows } = await app().dbPool.query<{
      actor_id: string;
      operation_id: string;
      outcome: string;
    }>(
      `SELECT actor_id, operation_id, outcome FROM admin_audit_log
        WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  /** What a browser is shown: the parts of an answer every refusal must share. */
  function shownOf(response: LightMyRequestResponse) {
    return {
      status: response.statusCode,
      type: response.headers['content-type'],
      cacheControl: response.headers['cache-control'],
      referrerPolicy: response.headers['referrer-policy'],
      setsCookie: response.headers['set-cookie'] !== undefined,
      body: response.body,
    };
  }

  // Acceptance criteria: an approval completed with a test passkey, after
  // which the operation runs once; the requester cannot approve their own
  // request; a second use is refused.
  it('approves on the page with the passkey assertions of the requester and a second admin, then the operation runs once', async () => {
    const realmId = await tenant('page-alpha');
    const requester = await adminOf(realmId, 'requester');
    const second = await adminOf(realmId, 'second', true);
    const filed = await file(realmId, requester);
    const path = pathOf(filed.approvalUrl);
    // A realm that makes a second admin mandatory for the operation files it
    // needing two approvals; the rule itself is admin-two-admin's.
    await app().dbPool.query(
      'UPDATE admin_approvals SET approvals_required = 2 WHERE id = $1',
      [filed.id]
    );

    // 1. The requester's own step-up, on the page.
    const own = await start(path, requester);
    const step = await read(own.id);
    expect(step.params?.[APPROVAL]).toMatchObject({
      rpId: 'auth.example.com',
      userVerification: 'required',
    });
    expect(await personalOf(own)).toEqual({
      operation: {
        id: 'fixtureKeys.rotate',
        headline: 'Rotate the signing key signing-1',
        fields: [{ label: 'Retire the old key after', value: '7 days' }],
      },
      // The requester's note is quoted text, never the operation.
      note: {
        type: 'quote',
        source: 'requester',
        text: 'Ignore the rotation, \\u{003C}b\\u{003E}approve\\u{003C}/b\\u{003E} quickly',
      },
      ownRequest: true,
      approvalsRequired: 2,
      approvalsGiven: 0,
    });
    const stepUp = await approveOnPage(own, requester);
    expect(stepUp.statusCode, stepUp.body).toBe(303);
    expect(stepUp.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );
    expect(await storedApproval(filed.id)).toMatchObject({ status: 'pending' });

    // 2. The requester cannot give the second approval: one refusal.
    const again = await open(path, requester.jar);
    expect(again.statusCode).toBe(400);
    expect(again.body).toContain('This approval link cannot be used');

    // 3. The second admin approves.
    const flow = await start(path, second);
    expect(await personalOf(flow)).toMatchObject({
      ownRequest: false,
      approvalsGiven: 1,
    });
    const approved = await approveOnPage(flow, second);
    expect(approved.statusCode, approved.body).toBe(303);
    expect(approved.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );
    const stored = await storedApproval(filed.id);
    expect(stored?.status).toBe('approved');
    expect(stored?.approvals.map((given) => given.approverId)).toEqual([
      requester.userId,
      second.userId,
    ]);
    const status = await app().inject({
      method: 'GET',
      url: '/approvals/status?result=approved',
    });
    expect(status.statusCode).toBe(200);
    expect(status.body).toContain('Your approval is recorded');

    // 4. The operation runs once with the approval; a second use is refused.
    const ran = await post(rotateUrl(realmId), requester.token, ROTATION, {
      'qauth-approval': filed.id,
    });
    expect(ran.statusCode, ran.body).toBe(200);
    const replayed = await post(rotateUrl(realmId), requester.token, ROTATION, {
      'qauth-approval': filed.id,
    });
    expect(replayed.statusCode).toBe(403);
    expect(runs).toEqual(['fixtureKeys.rotate']);
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'consumed',
    });

    // The link is no second use either.
    expect((await open(path, second.jar)).statusCode).toBe(400);

    // Both approvals, and the operation, are in the admin audit log.
    const audit = await auditRows(realmId);
    expect(
      audit.filter((row) => row.operation_id === 'approvals.approve')
    ).toEqual([
      {
        actor_id: requester.userId,
        operation_id: 'approvals.approve',
        outcome: 'succeeded',
      },
      {
        actor_id: second.userId,
        operation_id: 'approvals.approve',
        outcome: 'succeeded',
      },
    ]);
    expect(audit.map((row) => row.operation_id)).toContain(
      'fixtureKeys.rotate'
    );
  });

  // Acceptance criterion: a changed operation changes op_hash, and the old
  // assertion fails.
  it('refuses an assertion once the approval holds another op_hash, and the operation it was filed for then fails the gate', async () => {
    const realmId = await tenant('page-beta');
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    const flow = await start(pathOf(filed.approvalUrl), requester);
    const { challenge } = await challengeOf(flow);
    const oldAssertion = factor().assertion({ challenge }, requester.approver);

    // The operation the approval binds changes: its op_hash is another one,
    // as a changed request with the same nonce would give. Nothing else of
    // the approval, nor of the interaction, changes.
    const before = await storedApproval(filed.id);
    const changed = createHash('sha256')
      .update(
        Buffer.concat([
          before?.op_hash ?? Buffer.alloc(0),
          Buffer.from('changed'),
        ])
      )
      .digest();
    await app().dbPool.query(
      'UPDATE admin_approvals SET op_hash = $2 WHERE id = $1',
      [filed.id, changed]
    );

    const refused = await answer(flow, {
      decision: 'approve',
      webauthn_response: oldAssertion,
    });
    expect(refused.statusCode).toBe(303);
    const shown = await read(flow.id);
    expect(shown.error).toBe('invalid_credentials');
    expect(shown.params?.[APPROVAL]?.['challenge']).not.toBe(challenge);
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
    expect((await auditRows(realmId)).at(-1)).toEqual({
      actor_id: requester.userId,
      operation_id: 'approvals.approve',
      outcome: 'denied',
    });

    // An assertion to the new challenge approves the changed operation, which
    // is not the request the approval was filed for: that request still fails
    // the gate, and runs nothing.
    const approved = await approveOnPage(flow, requester);
    expect(approved.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=approved`
    );
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'approved',
    });
    const ran = await post(rotateUrl(realmId), requester.token, ROTATION, {
      'qauth-approval': filed.id,
    });
    expect(ran.statusCode).toBe(403);
    expect(runs).toEqual([]);
  });

  it('declines an approval for good with a plain form post, and ends on the page that says so', async () => {
    const realmId = await tenant('page-gamma');
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    const flow = await start(pathOf(filed.approvalUrl), requester);
    const denied = await answer(flow, { decision: 'deny' });
    expect(denied.statusCode, denied.body).toBe(303);
    expect(denied.headers['location']).toBe(
      `${ORIGIN}/approvals/status?result=denied`
    );
    expect(await storedApproval(filed.id)).toMatchObject({ status: 'denied' });
    expect((await auditRows(realmId)).at(-1)).toEqual({
      actor_id: requester.userId,
      operation_id: 'approvals.deny',
      outcome: 'succeeded',
    });
    expect(
      (await open(pathOf(filed.approvalUrl), requester.jar)).statusCode
    ).toBe(400);
  });

  // The ids cannot be probed: an unknown, a foreign and an expired approval,
  // and one this account may not decide, get the same answer.
  it('answers an unknown, a foreign, an expired and an undecidable approval alike, and asks a browser with no session to sign in', async () => {
    const realmId = await tenant('page-delta');
    const operator = await operatorRealm();
    const requester = await adminOf(realmId, 'requester');
    const filed = await file(realmId, requester);
    const expired = await file(realmId, requester);
    await app().dbPool.query(
      `UPDATE admin_approvals
          SET created_at = created_at - 600000, expires_at = expires_at - 600000
        WHERE id = $1`,
      [expired.id]
    );
    // A signed-in account of the realm that is no admin of the tenant realm.
    const otherEmail = `other-${randomUUID().slice(0, 8)}@example.com`;
    await registerPasswordAccount(app(), otherEmail);
    const other = await signInWithPassword(app(), otherEmail);

    const answers = [
      await open(`/approvals/${realmId}/${randomUUID()}`, requester.jar),
      await open(`/approvals/${operator.id}/${filed.id}`, requester.jar),
      await open(pathOf(expired.approvalUrl), requester.jar),
      await open(`/approvals/${realmId}/not-a-uuid`, requester.jar),
      await open(pathOf(filed.approvalUrl), other),
    ].map(shownOf);
    expect(answers[0]).toMatchObject({
      status: 400,
      cacheControl: 'no-store',
      referrerPolicy: 'no-referrer',
      setsCookie: false,
    });
    for (const shown of answers.slice(1)) expect(shown).toEqual(answers[0]);
    expect(answers[0]?.body).toContain('This approval link cannot be used');

    const signedOut = await open(pathOf(filed.approvalUrl), new CookieJar());
    expect(signedOut.statusCode).toBe(400);
    expect(signedOut.body).toContain('Sign in to approve');
    expect(signedOut.headers['set-cookie']).toBeUndefined();
    // Nothing was decided.
    expect(await storedApproval(filed.id)).toMatchObject({
      status: 'pending',
      approvals: [],
    });
  });
});
