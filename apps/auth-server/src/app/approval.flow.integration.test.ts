import { randomUUID } from 'node:crypto';

import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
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
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import { before, failOnce, failTransactionOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { ageAdminAccount } from '../testing/two-admin';
import type { ApprovalFactor } from './admin/approvals/factor';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * The walks of `core.approval` (graphs/flows/core/approval, #617) on the real server, with Postgres and
 * Redis: the approval URL an admin opens, the answer they give, and the page it ends on. The approvals are
 * filed through the admin API, for a fixture operation, and given with the test factor. What a request
 * cannot bring about is done at the store or the factor: one that fails, and a change another request makes
 * between two reads of one request. The pages are replayed in a browser (binding.yaml).
 * approval-page.integration.test.ts checks what is stored, and approval-passkey.integration.test.ts the
 * passkey factor.
 */

const { id: flowId, walk } = flowWalks('core/approval');

const ORIGIN = 'https://auth.example.com';
const APPROVAL = stepUrn('approval');

type Given = Readonly<Record<string, string>>;
type Fault = () => { readonly failed: () => boolean };

const TWO_NEEDED: Given = { more: 'yes' };
const SECOND: Given = { approver: 'eligible' };
const ERROR_PAGE_NAMED: Given = { errorPage: 'named' };

const AT_STEP: WalkEvent[] = ['START', 'READ'];
/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');
/** The effects of an event, in order, by the state each belongs to. */
const STARTS = ['session', 'approval', 'challenge', 'interaction'];
const APPROVES = [
  'turn',
  'session',
  'approver',
  'assertion',
  'credential',
  'write',
  'end',
];
const DENIES = ['turn', 'session', 'approver', 'write', 'end'];
const ASKS_AGAIN = [
  'turn',
  'session',
  'approver',
  'assertion',
  'reread',
  'challenge',
];
const failsAt = (
  effects: readonly string[],
  effect: string,
  event = 'FAIL.server'
) => {
  expect(effects).toContain(effect);
  return [...done(effects.indexOf(effect)), event];
};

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
    render: () => ({
      title: 'Rotate the signing key signing-1',
      fields: [{ label: 'Retire the old key after', value: '7 days' }],
    }),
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
          const account = await request.server.repositories.users.create(
            { realmId: requestAdminCaller(request).targetRealm.id },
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

/** An admin of the tenant realm: an account of the operator realm, signed in in a browser. */
interface Admin {
  readonly userId: string;
  readonly token: string;
  readonly approver: { readonly realmId: string; readonly accountId: string };
  readonly jar: CookieJar;
}

// outside replay: who the account is to the approval, and what a store or the factor answers; the stub of the pages has
// one approval
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let browser: FlowBrowser;
  let test: TestApprovalFactor;
  let operatorRealm: { readonly id: string; readonly issuer: string };
  let tenantId: string;
  let requester: Admin;
  let second: Admin;

  /** The factor the server is booted with: each call goes to the test factor, made after the boot. */
  const factor: ApprovalFactor = {
    name: 'test',
    createChallenge: (approval, approver) =>
      test.factor.createChallenge(approval, approver),
    verify: (assertion) => test.factor.verify(assertion),
    isRegisteredTo: (credentialId, account) =>
      test.factor.isRegisteredTo(credentialId, account),
    credentialsOf: (account) => test.factor.credentialsOf(account),
  };

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
        LOGIN_RATE_LIMIT: '10000',
      },
      { adminListener: fixtureAdminApi, approvalFactor: factor }
    );
    app = server.app;
    browser = flowBrowser(app, ORIGIN);
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
    const operator = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    );
    operatorRealm = {
      id: operator.id,
      issuer: defined(operator.issuer ?? undefined),
    };
    const { realm } = await app.repositories.realms.createWithPrimaryHost(
      {
        name: 'approval-walks',
        issuer: 'https://approval-walks.example.com',
        enabled: true,
      },
      'approval-walks.example.com'
    );
    tenantId = realm.id;
    requester = await newAdmin();
    second = await newAdmin({ aged: true });
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const sql = (text: string, values: unknown[] = []) =>
    app.dbPool.query(text, values);

  // --- The admins and their approvals --------------------------------------------------------------

  /** An admin who may approve; `aged` puts the account past the two-admin rule's 7 days. */
  async function newAdmin({ aged = false } = {}): Promise<Admin> {
    const email = `approval-walk-${randomUUID()}@example.test`;
    const userId = await registerPasswordAccount(app, email);
    await app.repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: tenantId,
      createdBy: null,
    });
    if (aged) await ageAdminAccount(app.dbPool, userId);
    const token = await signBoundAccessToken(app, operatorRealm, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
    });
    return {
      userId,
      token,
      approver: { realmId: operatorRealm.id, accountId: userId },
      jar: await signInWithPassword(app, email),
    };
  }

  interface Filed {
    readonly id: string;
    readonly path: string;
  }

  /** Files an approval through the admin API, which needs the requester's own approval, or two. */
  async function file({ needs = 1, by = requester } = {}): Promise<Filed> {
    const url = `/admin/v1-rc.0/realms/${tenantId}/approvals`;
    const response = await defined(server?.admin).inject({
      method: 'POST',
      url,
      headers: await adminCallHeaders(by.token, 'POST', url),
      payload: {
        operation: 'fixtureKeys.rotate',
        params: { keyId: 'signing-1' },
        body: { retireAfterDays: 7 },
        reason: 'The yearly rotation',
      },
    });
    expect(response.statusCode, response.body).toBe(201);
    const { id, approvalUrl } = response.json<{
      id: string;
      approvalUrl: string;
    }>();
    // A realm that makes a second admin mandatory files it needing two; the rule is admin-two-admin's.
    await sql(
      'UPDATE admin_approvals SET approvals_required = $2 WHERE id = $1',
      [id, needs]
    );
    return { id, path: new URL(approvalUrl).pathname };
  }

  const expire = ({ id }: Filed) =>
    sql(
      `UPDATE admin_approvals
          SET created_at = created_at - 600000, expires_at = expires_at - 600000 WHERE id = $1`,
      [id]
    );
  const spoilDisplay = ({ id }: Filed) =>
    sql(`UPDATE admin_approvals SET display = '{}' WHERE id = $1`, [id]);
  async function statusOf({ id }: Filed) {
    const { rows } = await sql(
      'SELECT status, jsonb_array_length(approvals) AS given FROM admin_approvals WHERE id = $1',
      [id]
    );
    return (rows as { status: string; given: number }[])[0];
  }
  const UNDECIDED = { status: 'pending', given: 0 };

  async function signOut({ userId }: Admin): Promise<void> {
    const { rows } = await sql('SELECT id FROM sessions WHERE user_id = $1', [
      userId,
    ]);
    const actor = { type: 'user', id: userId } as const;
    for (const { id: sid } of rows as { id: string }[]) {
      await app.sessionService.revoke({
        realmId: operatorRealm.id,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
    }
  }
  /** Takes an admin's role away. */
  async function dismiss({ userId }: Admin): Promise<void> {
    const { adminGrants } = app.repositories;
    for (const { id } of await adminGrants.listByUser(
      operatorRealm.id,
      userId
    )) {
      await adminGrants.revoke(operatorRealm.id, id);
    }
  }

  /** Runs `run` on a server with no factor, as one with passkeys off is. */
  async function withoutFactor<T>(run: () => Promise<T>): Promise<T> {
    const holder = app as { approvalFactor: ApprovalFactor | null };
    const held = holder.approvalFactor;
    holder.approvalFactor = null;
    try {
      return await run();
    } finally {
      holder.approvalFactor = held;
    }
  }

  // --- The browser ---------------------------------------------------------------------------------

  const visit = ({ path }: Filed, who = requester) =>
    browser.get(browser.copyOf(who.jar), path);

  /** Opens the approval's URL, which leads to a page at the approval step. */
  async function open({ path }: Filed, who = requester): Promise<AtPage> {
    const jar = browser.copyOf(who.jar);
    return browser.expectAt(jar, await browser.get(jar, path), 'approval');
  }

  /** What `who`'s passkey answers the step shown. */
  async function approval(at: AtPage, who = requester, credentialId?: string) {
    const { params } = await browser.stepOf(at);
    const challenge = String(params?.[APPROVAL]?.['challenge']);
    return {
      decision: 'approve',
      webauthn_response: test.assertion(
        { challenge },
        who.approver,
        credentialId
      ),
    };
  }
  const DENY = { decision: 'deny' };
  /** An assertion that answers no challenge of the approval. */
  const wrongAssertion = () => ({
    decision: 'approve',
    webauthn_response: test.assertion(
      { challenge: 'c3BlbnQ' },
      requester.approver
    ),
  });

  const expectEnd = (response: LightMyRequestResponse, result: string) =>
    expect(response.headers['location'], response.body).toBe(
      `${ORIGIN}/approvals/status?result=${result}`
    );

  /** One walk, whose `run` answers with a response of the server. */
  const answers = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    run: () => Promise<LightMyRequestResponse>
  ) => walk({ given, events, ends }, async () => httpAnswer(await run()));

  /** One walk to a store that fails: `run` is given what makes it fail, to do when the walk is there. */
  const breaks = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    fault: Fault,
    run: (fail: () => void) => Promise<LightMyRequestResponse>
  ) =>
    answers(given, events, `server_error.${ends}`, async () => {
      let failed = () => false;
      const response = await run(() => {
        ({ failed } = fault());
      });
      expect(failed(), 'the store failed').toBe(true);
      vi.restoreAllMocks();
      return response;
    });

  const later = () =>
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60 * 60_000 });

  describe('an admin opens the approval URL', () => {
    it('is sent to the ceremony page, which reads the step and the operation', async () => {
      const at = await open(await file());
      await answers({}, ['START'], 'atCeremonyPage', async () => at.response);
      await walk({ events: AT_STEP, ends: 'showingStep' }, () =>
        browser.stepAnswer(at)
      );
      await answers({}, [...AT_STEP, 'READ_PERSONAL'], 'showingPersonal', () =>
        browser.personalOf(at)
      );
      await walk(
        { events: [...AT_STEP, 'READ_PERSONAL', 'READ'], ends: 'showingStep' },
        () => browser.stepAnswer(at)
      );
    });

    it('is asked to sign in first, and told nothing else apart', async () => {
      const refused = (
        given: Given,
        ends: string,
        run: () => Promise<LightMyRequestResponse>
      ) =>
        answers(given, ['START'], ends, async () => {
          const page = await run();
          expect(page.headers['set-cookie']).toBeUndefined();
          return page;
        });
      const filed = await file();
      await refused(
        { session: 'absent' },
        'sign_in_required.no_session',
        async () => {
          const page = await browser.get(new CookieJar(), filed.path);
          expect(page.body).toContain('Sign in to approve');
          return page;
        }
      );

      const pages: string[] = [];
      const alike = (
        given: Given,
        ends: string,
        run: () => Promise<LightMyRequestResponse>
      ) =>
        refused(given, ends, async () => {
          const page = await run();
          pages.push(page.body);
          return page;
        });
      await alike({ factor: 'absent' }, 'bad_request.no_factor', () =>
        withoutFactor(() => visit(filed))
      );
      await alike({ ids: 'malformed' }, 'bad_request.malformed_id', () =>
        visit({ ...filed, path: `/approvals/${tenantId}/not-a-uuid` })
      );
      await alike({ approval: 'unknown' }, 'bad_request.not_found', () =>
        visit({ ...filed, path: `/approvals/${tenantId}/${randomUUID()}` })
      );
      await alike(
        { approval: 'decided' },
        'bad_request.not_pending',
        async () => {
          const late = await file();
          await expire(late);
          return visit(late);
        }
      );
      // An admin granted the role a moment ago, whom the two-admin rule refuses.
      await alike(
        { ...TWO_NEEDED, approver: 'barred' },
        'bad_request.not_allowed',
        async () => visit(await file({ needs: 2 }), await newAdmin())
      );
      await alike(
        { approval: 'unrenderable' },
        'bad_request.display',
        async () => {
          const spoilt = await file();
          await spoilDisplay(spoilt);
          return visit(spoilt);
        }
      );
      expect(new Set(pages).size).toBe(1);
      expect(pages[0]).toContain('This approval link cannot be used');
      expect(await statusOf(filed)).toEqual(UNDECIDED);
    });

    it("is sent to the realm's error page where it names one", async () => {
      const filed = await file();
      const sent = (
        given: Given,
        ends: string,
        signedIn: string,
        run: () => Promise<LightMyRequestResponse>
      ) =>
        answers(
          { ...ERROR_PAGE_NAMED, ...given },
          ['START'],
          ends,
          async () => {
            const response = await run();
            browser.expectErrorPage(response, {
              code: 'approval_refused',
              signed_in: signedIn,
            });
            return response;
          }
        );
      await browser.withErrorPage(operatorRealm.id, async () => {
        await sent(
          { session: 'absent' },
          'approval_refused.no_session',
          'false',
          () => browser.get(new CookieJar(), filed.path)
        );
        const refused = (
          given: Given,
          run: () => Promise<LightMyRequestResponse>
        ) => sent(given, 'approval_refused.at_start', 'true', run);
        await refused({ factor: 'absent' }, () =>
          withoutFactor(() => visit(filed))
        );
        await refused({ ids: 'malformed' }, () =>
          visit({ ...filed, path: '/approvals/no-realm/no-approval' })
        );
        await refused({ approval: 'unknown' }, () =>
          visit({ ...filed, path: `/approvals/${tenantId}/${randomUUID()}` })
        );
      });
    });

    it('is answered an error while a store or the factor fails', async () => {
      const fails = (effect: string, ends: string, fault: Fault) =>
        breaks(
          {},
          ['START', ...failsAt(STARTS, effect)],
          ends,
          fault,
          async (fail) => {
            const filed = await file();
            fail();
            return visit(filed);
          }
        );
      await fails('session', 'session_store', () =>
        failOnce(app.sessionService, 'get')
      );
      await fails('approval', 'approval_store', () =>
        failOnce(app.repositories.adminApprovals, 'findForApprover')
      );
      await fails('challenge', 'approval_factor', () =>
        failOnce(factor, 'createChallenge')
      );
      await fails('interaction', 'interaction_store', () =>
        failTransactionOnce(app.redis)
      );
    });
  });

  describe('the page reads the operation', () => {
    const reads = (
      then: Given,
      ends: string,
      change: (filed: Filed, who: Admin) => unknown
    ) =>
      answers(
        {},
        [...AT_STEP, { event: 'READ_PERSONAL', then }],
        ends,
        async () => {
          const who = await newAdmin();
          const filed = await file({ by: who });
          const at = await open(filed, who);
          await change(filed, who);
          return browser.personalOf(at);
        }
      );

    it('is shown nothing once it may no longer read it', async () => {
      await reads(
        { session: 'absent' },
        'interaction_expired.session_changed',
        (_, who) => signOut(who)
      );
      await reads(
        { approver: 'stranger' },
        'interaction_expired.not_a_reader',
        (_, who) => dismiss(who)
      );
      await reads(
        { approval: 'decided' },
        'interaction_expired.approval_gone',
        expire
      );
      await reads(
        { approval: 'unrenderable' },
        'server_error.display_at_personal',
        spoilDisplay
      );
    });

    it('is answered an error while a store fails', async () => {
      const fails = (
        outcome: readonly WalkEvent[],
        ends: string,
        fault: Fault
      ) =>
        breaks(
          {},
          [...AT_STEP, 'READ_PERSONAL', ...outcome],
          ends,
          fault,
          async (fail) => {
            const at = await open(await file());
            fail();
            return browser.personalOf(at);
          }
        );
      await fails(['FAIL.server'], 'session_store_at_personal', () =>
        failOnce(app.sessionService, 'get')
      );
      await fails(['DONE', 'FAIL.server'], 'approval_store_at_personal', () =>
        failOnce(app.repositories.adminApprovals, 'findForApprover')
      );
    });
  });

  describe('the admin answers', () => {
    const answering = (
      given: Given,
      then: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      outcome: readonly WalkEvent[] = []
    ) =>
      answers(
        given,
        [...AT_STEP, { event: 'ANSWER', then }, ...outcome],
        ends,
        run
      );

    it('approves', async () => {
      const approves = (events: readonly WalkEvent[], personal: boolean) =>
        answers({}, events, 'approved', async () => {
          const filed = await file();
          const at = await open(filed);
          if (personal) await browser.personalOf(at);
          const approved = await browser.answer(at, await approval(at));
          expectEnd(approved, 'approved');
          expect(await statusOf(filed)).toEqual({
            status: 'approved',
            given: 1,
          });
          return approved;
        });
      await approves([...AT_STEP, 'ANSWER'], false);
      await approves([...AT_STEP, 'READ_PERSONAL', 'ANSWER'], true);
    });

    it('approves what then waits for a second admin, who approves it too', async () => {
      const filed = await file({ needs: 2 });
      await answering(TWO_NEEDED, {}, 'approved', async () => {
        const at = await open(filed);
        const approved = await browser.answer(at, await approval(at));
        expect(await statusOf(filed)).toEqual({ status: 'pending', given: 1 });
        return approved;
      });
      await answering(SECOND, {}, 'approved', async () => {
        const at = await open(filed, second);
        const approved = await browser.answer(at, await approval(at, second));
        expect(await statusOf(filed)).toEqual({ status: 'approved', given: 2 });
        return approved;
      });
    });

    it('declines', async () => {
      await answering({}, { answer: 'deny' }, 'denied', async () => {
        const filed = await file();
        const denied = await browser.answer(await open(filed), DENY);
        expectEnd(denied, 'denied');
        expect(await statusOf(filed)).toEqual({ status: 'denied', given: 0 });
        return denied;
      });
    });

    it('cancels, and the link works on', async () => {
      for (const events of [AT_STEP, [...AT_STEP, 'READ_PERSONAL']]) {
        await answers({}, [...events, 'CANCEL'], 'cancelled', async () => {
          const filed = await file();
          const at = await open(filed);
          if (events !== AT_STEP) await browser.personalOf(at);
          const cancelled = await browser.cancel(at);
          expectEnd(cancelled, 'cancelled');
          expect(await statusOf(filed)).toEqual(UNDECIDED);
          await open(filed);
          return cancelled;
        });
      }
    });

    it("ends on the realm's error page where it names one", async () => {
      await browser.withErrorPage(operatorRealm.id, async () => {
        const ends = async (
          events: readonly WalkEvent[],
          state: string,
          says: Readonly<Record<string, string>>,
          run: (at: AtPage, filed: Filed) => Promise<LightMyRequestResponse>
        ) =>
          answers(
            ERROR_PAGE_NAMED,
            [...AT_STEP, ...events],
            state,
            async () => {
              const filed = await file();
              const response = await run(await open(filed), filed);
              browser.expectErrorPage(response, says);
              return response;
            }
          );
        const finished = (result: string) => ({
          code: 'approval_finished',
          result,
        });
        await ends(
          ['ANSWER'],
          'approval_finished.approved',
          finished('approved'),
          async (at) => browser.answer(at, await approval(at))
        );
        await ends(
          [{ event: 'ANSWER', then: { answer: 'deny' } }],
          'approval_finished.denied',
          finished('denied'),
          (at) => browser.answer(at, DENY)
        );
        await ends(
          [{ event: 'ANSWER', then: { approval: 'decided' } }],
          'approval_refused.at_answer',
          { code: 'approval_refused', signed_in: 'true' },
          async (at, filed) =>
            browser.answer(at, await approval(at), {
              meanwhile: () => expire(filed),
            })
        );
        await ends(
          ['CANCEL'],
          'approval_finished.cancelled',
          finished('cancelled'),
          (at) => browser.cancel(at)
        );
      });
    });

    it('is refused an answer outside the grammar, and can answer again', async () => {
      await answering(
        {},
        { answer: 'malformed' },
        'invalid_answer.grammar',
        async () => {
          const at = await open(await file());
          const { csrf } = await browser.stepOf(at);
          const refused = await browser.answer(
            at,
            { decision: 'later' },
            { json: true }
          );
          expect((await browser.stepOf(at)).csrf).toBe(csrf);
          return refused;
        }
      );
    });

    it('is refused what it may no longer decide', async () => {
      const refused = (
        given: Given,
        then: Given,
        run: (filed: Filed, who: Admin) => Promise<LightMyRequestResponse>
      ) =>
        answering(given, then, 'refused.at_answer', async () => {
          const who = await newAdmin();
          const filed = await file({
            by: who,
            needs: given === TWO_NEEDED ? 2 : 1,
          });
          const response = await run(filed, who);
          expectEnd(response, 'refused');
          return response;
        });
      const approvesAfter = (change: (filed: Filed, who: Admin) => unknown) => {
        return async (filed: Filed, who: Admin) => {
          const at = await open(filed, who);
          const response = await browser.answer(at, await approval(at, who), {
            meanwhile: () => change(filed, who),
          });
          expect((await statusOf(filed))?.given).toBe(0);
          return response;
        };
      };
      await refused(
        {},
        { session: 'absent' },
        approvesAfter((_, who) => signOut(who))
      );
      await refused({}, { factor: 'absent' }, async (filed, who) => {
        const at = await open(filed, who);
        const answer = await approval(at, who);
        return withoutFactor(() => browser.answer(at, answer));
      });
      await refused(
        {},
        { approver: 'stranger' },
        approvesAfter((_, who) => dismiss(who))
      );
      await refused({}, { approval: 'decided' }, approvesAfter(expire));
      // The requester's own approval is in, from another tab.
      await refused(
        TWO_NEEDED,
        { approver: 'requesterDone' },
        async (filed, who) => {
          const other = await open(filed, who);
          const answer = await approval(other, who);
          // A challenge is the approver's newest one, so the tab opened last approves.
          const first = await open(filed, who);
          expectEnd(
            await browser.answer(first, await approval(first, who)),
            'approved'
          );
          return browser.answer(other, answer);
        }
      );
    });

    it('is refused a credential of the requester for the second approval', async () => {
      await answering(
        SECOND,
        { giving: 'credentialRefused' },
        'refused.at_answer',
        async () => {
          const filed = await file({ needs: 2 });
          const own = await open(filed);
          expectEnd(await browser.answer(own, await approval(own)), 'approved');
          const shared = test.credentialOf(requester.approver);
          test.register(second.approver, shared);
          const at = await open(filed, second);
          const refused = await browser.answer(
            at,
            await approval(at, second, shared)
          );
          expectEnd(refused, 'refused');
          expect(await statusOf(filed)).toEqual({
            status: 'pending',
            given: 1,
          });
          return refused;
        }
      );
    });

    it('comes after the approval changed under it', async () => {
      const { adminApprovals } = app.repositories;
      const loses = (
        then: Given,
        method: 'addApprovalAsApprover' | 'denyAsApprover'
      ) =>
        answering(
          {},
          { ...then, giving: 'lostRace' },
          'refused.at_answer',
          async () => {
            const filed = await file();
            const at = await open(filed);
            const answer =
              then['answer'] === 'deny' ? DENY : await approval(at);
            before(adminApprovals, method, () => expire(filed));
            const refused = await browser.answer(at, answer);
            expectEnd(refused, 'refused');
            expect(await statusOf(filed)).toEqual(UNDECIDED);
            return refused;
          }
        );
      await loses({}, 'addApprovalAsApprover');
      await loses({ answer: 'deny' }, 'denyAsApprover');
    });

    it('is asked again after a refused assertion, with a new challenge', async () => {
      const given = { giving: 'notVerified' };
      const at = await open(await file());
      const asked = await approval(at);
      await answering({}, given, 'askingAfterRefusal', async () => {
        const refused = await browser.answer(at, wrongAssertion());
        expect(browser.pageOf(at.jar, refused).id).toBe(at.id);
        return refused;
      });
      await walk(
        {
          events: [...AT_STEP, { event: 'ANSWER', then: given }, 'READ'],
          ends: 'showingStep',
        },
        async () => {
          expect(await browser.stepOf(at)).toMatchObject({
            error: 'invalid_credentials',
          });
          expect(await approval(at)).not.toEqual(asked);
          return browser.stepAnswer(at);
        }
      );
      await answering(
        {},
        { ...given, approval: 'unrenderable' },
        'refused.at_answer',
        async () => {
          const filed = await file();
          const refused = await browser.answer(
            await open(filed),
            wrongAssertion(),
            {
              meanwhile: () => spoilDisplay(filed),
            }
          );
          expectEnd(refused, 'refused');
          return refused;
        }
      );
    });

    it('comes too late', async () => {
      await answers(
        {},
        [...AT_STEP, 'ANSWER', 'FAIL.expired'],
        'interaction_expired.answered_late',
        async () =>
          browser.answer(await open(await file()), DENY, { meanwhile: later })
      );
      vi.useRealTimers();
      await answers(
        {},
        [...AT_STEP, 'CANCEL', 'FAIL.expired'],
        'interaction_expired.cancelled_late',
        async () => browser.cancel(await open(await file()), later)
      );
      vi.useRealTimers();
      // The decision stands, though the interaction expired as it was made.
      await answering(
        {},
        { answer: 'deny' },
        'interaction_expired.finished_late',
        async () => {
          const filed = await file();
          const at = await open(filed);
          const { adminApprovals } = app.repositories;
          before(adminApprovals, 'denyAsApprover', async () => later());
          const late = await browser.answer(at, DENY);
          expect(await statusOf(filed)).toMatchObject({ status: 'denied' });
          return late;
        },
        failsAt(DENIES, 'end', 'FAIL.expired')
      );
    });

    it('is answered an error while a store or the factor fails, and nothing is decided', async () => {
      const { adminApprovals } = app.repositories;
      const fails = (
        then: Given,
        effects: readonly string[],
        effect: string,
        ends: string,
        fault: Fault
      ) =>
        breaks(
          {},
          [...AT_STEP, { event: 'ANSWER', then }, ...failsAt(effects, effect)],
          ends,
          fault,
          async (fail) => {
            const filed = await file();
            const at = await open(filed);
            const fields =
              then['answer'] === 'deny'
                ? DENY
                : then['giving'] === 'notVerified'
                  ? wrongAssertion()
                  : await approval(at);
            const response = await browser.answer(at, fields, {
              meanwhile: fail,
            });
            if (effect !== 'end')
              expect(await statusOf(filed)).toEqual(UNDECIDED);
            return response;
          }
        );
      const approving = (effect: string, ends: string, fault: Fault) =>
        fails({}, APPROVES, effect, ends, fault);
      await approving('turn', 'interaction_store_at_answer', () =>
        failOnce(app.redis, 'getdel')
      );
      await approving('session', 'session_store_at_answer', () =>
        failOnce(app.sessionService, 'get')
      );
      await approving('approver', 'approval_store_at_answer', () =>
        failOnce(adminApprovals, 'findForApprover')
      );
      await approving('assertion', 'approval_factor_at_answer', () =>
        failOnce(factor, 'verify')
      );
      await approving('write', 'approval_write', () =>
        failOnce(adminApprovals, 'addApprovalAsApprover')
      );
      await approving('end', 'interaction_store_at_finish', () =>
        failTransactionOnce(app.redis)
      );
      await fails({ answer: 'deny' }, DENIES, 'write', 'approval_write', () =>
        failOnce(adminApprovals, 'denyAsApprover')
      );

      const refusedAssertion = { giving: 'notVerified' };
      await fails(
        refusedAssertion,
        ASKS_AGAIN,
        'reread',
        'approval_store_at_retry',
        () => failOnce(adminApprovals, 'findForApprover', { after: 1 })
      );
      await fails(
        refusedAssertion,
        ASKS_AGAIN,
        'challenge',
        'approval_factor_at_retry',
        () => failOnce(factor, 'createChallenge')
      );

      // Only a second approval's credential is judged by the factor.
      await breaks(
        SECOND,
        [...AT_STEP, 'ANSWER', ...failsAt(APPROVES, 'credential')],
        'approval_factor_at_credential',
        () => failOnce(factor, 'isRegisteredTo'),
        async (fail) => {
          const at = await open(await file({ needs: 2 }), second);
          return browser.answer(at, await approval(at, second), {
            meanwhile: fail,
          });
        }
      );
      await breaks(
        {},
        [...AT_STEP, 'CANCEL', 'FAIL.server'],
        'interaction_store_at_cancel',
        () => failTransactionOnce(app.redis),
        async (fail) => browser.cancel(await open(await file()), fail)
      );
    });
  });

  describe('the page an approval ends on', () => {
    const status = (result: string, jar = new CookieJar()) =>
      browser.get(jar, `/approvals/status?result=${result}`);

    it('says what its result names, and claims nothing for another', async () => {
      for (const [given, ends, says] of [
        ['approved', 'approved', 'Your approval is recorded'],
        ['denied', 'denied', 'The request is declined'],
        ['cancelled', 'cancelled', 'Nothing was decided'],
        ['refused', 'refused', 'This approval link cannot be used'],
        ['other', 'not_a_result', 'This approval link cannot be used'],
      ] as const) {
        await answers(
          { result: given },
          ['STATUS'],
          `status.${ends}`,
          async () => {
            const page = await status(given);
            expect(page.body).toContain(`<h1>${says}</h1>`);
            return page;
          }
        );
      }
    });

    it("is the realm's own where it names one", async () => {
      await browser.withErrorPage(operatorRealm.id, async () => {
        const sent = (
          given: Given,
          ends: string,
          says: Readonly<Record<string, string>>,
          jar?: CookieJar
        ) =>
          answers(
            { ...ERROR_PAGE_NAMED, ...given },
            ['STATUS'],
            `status.error_page_${ends}`,
            async () => {
              const response = await status(defined(given['result']), jar);
              browser.expectErrorPage(response, says);
              return response;
            }
          );
        for (const result of ['approved', 'denied', 'cancelled']) {
          await sent({ result }, result, { code: 'approval_finished', result });
        }
        const refused = { code: 'approval_refused' };
        await sent(
          { result: 'refused' },
          'refused',
          { ...refused, signed_in: 'true' },
          browser.copyOf(requester.jar)
        );
        await sent(
          { result: 'refused', session: 'absent' },
          'refused_signed_out',
          {
            ...refused,
            signed_in: 'false',
          }
        );
        await breaks(
          { ...ERROR_PAGE_NAMED, result: 'refused' },
          ['STATUS', 'FAIL.server'],
          'session_store_at_status',
          () => failOnce(app.sessionService, 'get'),
          async (fail) => {
            fail();
            return status('refused', browser.copyOf(requester.jar));
          }
        );
      });
    });
  });
});
