import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { answering } from './testing/between';
import {
  type AdminFailureOptions,
  OPERATOR_REALM_ID,
} from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import {
  createSignedInApp,
  type SignedInApp,
  TEST_ADMIN_API_URL,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * The walks of `admin.console-step-up` (graphs/flows/admin): what the console's step-up function answers a
 * page that starts a security operation, asks for its preview or continues it, against the fake operator
 * realm's admin API.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('admin/console-step-up');

const MAX_BODY = 128 * 1024;
const JSON_POST = {
  origin: CONSOLE_ORIGIN,
  'content-type': 'application/json',
};

const CREATE_CLIENT = {
  action: 'start',
  operation: 'clients.create',
  request: {
    path: { realmId: OPERATOR_REALM_ID },
    body: { name: 'Billing', type: 'confidential' },
  },
};
const PREVIEW = {
  action: 'preview',
  operation: 'realms.policies.update',
  request: {
    path: { realmId: OPERATOR_REALM_ID },
    body: { admin: { twoAdminMandatoryOperations: [] } },
  },
};
const MALFORMED = { path: { realmId: 'not-a-realm-id' } };

const post = async (
  fetch: (path: string, init: RequestInit) => Promise<Response>,
  body: string,
  headers: Readonly<Record<string, string>> = JSON_POST
) =>
  flowAnswer(
    await fetch('/actions/step-up', { method: 'POST', headers, body })
  );

interface Page extends SignedInApp {
  /** Posts `body` as a page of the console does, with the check value of its session. */
  readonly send: (
    body: Readonly<Record<string, unknown>>,
    headers?: Readonly<Record<string, string>>
  ) => ReturnType<typeof flowAnswer>;
}

async function openPage(
  options: Parameters<typeof createSignedInApp>[0] = {}
): Promise<Page> {
  const app = await createSignedInApp(options);
  await app.browser.signIn();
  return {
    ...app,
    send: (body, headers) =>
      post(
        app.browser.fetch,
        JSON.stringify({
          csrf: csrfValue(
            TEST_SESSION_SECRET,
            app.browser.cookies.get('__Host-qauth-session') ?? ''
          ),
          returnTo: '/clients/new',
          ...body,
        }),
        { ...JSON_POST, ...headers }
      ),
  };
}

/** Starts the client's creation, whose approval is filed and waits; answers the approval's id. */
async function filed(page: Page): Promise<string> {
  const answer = await page.send(CREATE_CLIENT);
  const body = answer.body as {
    readonly kind: string;
    readonly approval: { readonly approvalId: string };
  };
  expect(body.kind).toBe('approval');
  expect(page.realm.createdClients()).toEqual([]);
  return body.approval.approvalId;
}

const adminCalls = ({ realm }: SignedInApp) =>
  realm.requests.filter(({ url }) => url.startsWith(TEST_ADMIN_API_URL)).length;

const START = ['START'] as const;
const FILED = ['START', 'FAIL.approvalRequired', 'DONE'] as const;
const DECIDED = [...FILED, 'CONTINUE', 'DONE'] as const;

/** How the admin API fails a call, by the class the graph gives the failure. */
const FAILURES: Readonly<Record<string, AdminFailureOptions>> = {
  'FAIL.freshSignIn': { status: 401, code: 'insufficient_user_authentication' },
  'FAIL.refused': { status: 409, code: 'conflict', traceId: 'trace-1' },
  'FAIL.session': { status: 401, code: 'invalid_token' },
  'FAIL.unanswered': { unreachable: true },
};
const ENDS: Readonly<Record<string, string>> = {
  'FAIL.freshSignIn': 'sign_in_again',
  'FAIL.refused': 'refused.admin_api',
  'FAIL.session': 'signed_out.session_ended',
  'FAIL.unanswered': 'refused.unavailable',
};
const failing = (...events: string[]) =>
  events.map((event) => [event, ENDS[event] ?? ''] as const);

// outside replay: a post that no page of the console sends
describe(`${flowId}, the checks of a post`, () => {
  it('is no function of a console with no sign-in', () =>
    walk(
      { given: { setUp: false }, events: START, ends: 'not_found.not_set_up' },
      () => post(createTestApp().fetch, JSON.stringify(CREATE_CLIENT))
    ));

  it.each([
    [
      'from another site',
      { origin: 'foreign' },
      'forbidden.foreign_origin',
      { origin: 'https://elsewhere.example' },
      {},
    ],
    [
      'that is a form',
      { contentType: 'other' },
      'unsupported_media_type.not_json',
      { 'content-type': 'application/x-www-form-urlencoded' },
      {},
    ],
    [
      'that says it is too large',
      { declaredSize: 'over' },
      'payload_too_large.declared',
      { 'content-length': String(MAX_BODY + 1) },
      {},
    ],
    [
      'that is too large, and does not say so',
      { readSize: 'over' },
      'payload_too_large.read',
      {},
      { reason: 'a'.repeat(MAX_BODY) },
    ],
    [
      'without the check value of the session',
      { csrf: 'wrong' },
      'forbidden.csrf',
      {},
      { csrf: 'wrong' },
    ],
    [
      'of an operation with no realm',
      { input: 'invalid' },
      'bad_request.input',
      {},
      { request: { path: {} } },
    ],
  ] as const)('refuses one %s', (_what, given, ends, headers, changed) =>
    walk({ given, events: START, ends }, async () => {
      const page = await openPage();
      const answer = await page.send({ ...CREATE_CLIENT, ...changed }, headers);
      expect(adminCalls(page)).toBe(0);
      return answer;
    })
  );

  it('refuses one that is no JSON object', () =>
    walk(
      {
        given: { input: 'notObject' },
        events: START,
        ends: 'bad_request.input',
      },
      async () => post((await openPage()).browser.fetch, 'not json')
    ));

  it('refuses one from a browser that is not signed in', () =>
    walk(
      {
        given: { session: 'none' },
        events: START,
        ends: 'signed_out.no_session',
      },
      async () =>
        post(
          (await createSignedInApp()).browser.fetch,
          JSON.stringify(CREATE_CLIENT)
        )
    ));
});

// outside replay: the function answers a page's script, and most failures are the admin API's at one moment
describe(`${flowId}, a preview`, () => {
  it('says what the change would do, and files nothing', () =>
    walk({ events: ['PREVIEW'], ends: 'preview' }, async () => {
      const page = await openPage();
      const answer = await page.send(PREVIEW);
      expect(answer.body).toMatchObject({
        preview: { approvalRequired: true, changes: [expect.anything()] },
      });
      expect(page.realm.approvals()).toEqual([]);
      return answer;
    }));

  it('sends nothing the SDK cannot build', () =>
    walk(
      {
        given: { request: 'malformedPath' },
        events: ['PREVIEW'],
        ends: 'refused.bad_request',
      },
      async () => {
        const page = await openPage();
        const answer = await page.send({ ...PREVIEW, request: MALFORMED });
        expect(adminCalls(page)).toBe(0);
        return answer;
      }
    ));

  it.each(
    failing(
      'FAIL.freshSignIn',
      'FAIL.refused',
      'FAIL.session',
      'FAIL.unanswered'
    )
  )('ends in %s: %s', (event, ends) =>
    walk({ events: ['PREVIEW', event], ends }, async () => {
      const page = await openPage();
      page.realm.failAdminApi('for the walk', {
        route: 'POST policies/preview',
        ...FAILURES[event],
      });
      return page.send(PREVIEW);
    })
  );
});

// outside replay: the function answers a page's script, and most failures are the admin API's at one moment
describe(`${flowId}, a start`, () => {
  it.each([
    [
      'is no proxy to the rest of the admin API',
      { operation: 'other' },
      'refused.not_security_operation',
      { operation: 'realms.get' },
    ],
    [
      'sends nothing the SDK cannot build',
      { request: 'malformedPath' },
      'refused.bad_request',
      { request: MALFORMED },
    ],
  ] as const)('%s', (_what, given, ends, changed) =>
    walk({ given, events: START, ends }, async () => {
      const page = await openPage();
      const answer = await page.send({ ...CREATE_CLIENT, ...changed });
      expect(adminCalls(page)).toBe(0);
      return answer;
    })
  );

  it('keeps only so many requests of one admin waiting', () =>
    walk(
      {
        given: { waitingCount: 'atCap' },
        events: START,
        ends: 'refused.too_many_waiting',
      },
      async () => {
        const page = await openPage({ maxWaitingPerAdmin: 1 });
        await filed(page);
        const calls = adminCalls(page);
        const answer = await page.send(CREATE_CLIENT);
        expect(adminCalls(page)).toBe(calls);
        return answer;
      }
    ));

  /** One of the console's own writes, which needs no approval. */
  const rename = (page: Page) => {
    const user = page.realm.userAccounts(OPERATOR_REALM_ID)[0];
    const userId = String(user?.['id']);
    return {
      userId,
      body: {
        action: 'start',
        operation: 'users.update',
        request: {
          path: { realmId: OPERATOR_REALM_ID, userId },
          headers: { 'if-match': '*' },
          body: { firstName: 'Renamed' },
        },
      },
    };
  };

  it('runs a write at once', () =>
    walk(
      { given: { operation: 'write' }, events: START, ends: 'done' },
      async () => {
        const page = await openPage();
        const { userId, body } = rename(page);
        const answer = await page.send(body);
        expect(
          page.realm
            .userAccounts(OPERATOR_REALM_ID)
            .find(({ id }) => id === userId)
        ).toMatchObject({ firstName: 'Renamed' });
        expect(page.realm.approvals()).toEqual([]);
        return answer;
      }
    ));

  it('reads no approval asked of a write', () =>
    walk(
      {
        given: { operation: 'write' },
        events: ['START', 'FAIL.approvalRequired'],
        ends: 'refused.unavailable',
      },
      async () => {
        const page = await openPage();
        const { userId, body } = rename(page);
        page.realm.failAdminApi('for the walk', {
          route: `PATCH users/${userId}`,
          status: 403,
          code: 'approval_required',
        });
        const answer = await page.send(body);
        expect(answer.body).toMatchObject({ code: 'bad_response' });
        expect(page.realm.approvals()).toEqual([]);
        return answer;
      }
    ));

  it('files the approval of a security operation, and runs nothing', () =>
    walk({ events: FILED, ends: 'awaitingDecision' }, async () => {
      const page = await openPage();
      const answer = await page.send(CREATE_CLIENT);
      expect(page.realm.approvals()).toEqual([
        { id: expect.any(String), status: 'pending' },
      ]);
      expect(page.realm.createdClients()).toEqual([]);
      return answer;
    }));

  it('asks for a fresh sign-in when the last is older than five minutes', () =>
    walk(
      { events: ['START', 'FAIL.freshSignIn'], ends: 'sign_in_again' },
      async () => {
        const page = await openPage();
        page.realm.ageSignIn(301);
        const answer = await page.send(CREATE_CLIENT);
        expect(answer.body).toEqual({
          kind: 'signInAgain',
          url: '/auth/login?fresh&returnTo=%2Fclients%2Fnew',
        });
        return answer;
      }
    ));

  it.each(failing('FAIL.refused', 'FAIL.session', 'FAIL.unanswered'))(
    'ends in %s: %s',
    (event, ends) =>
      walk({ events: ['START', event], ends }, async () => {
        const page = await openPage();
        page.realm.failAdminApi('for the walk', {
          route: 'POST clients',
          ...FAILURES[event],
        });
        return page.send(CREATE_CLIENT);
      })
  );

  it.each(failing('FAIL.refused', 'FAIL.session', 'FAIL.unanswered'))(
    'ends in %s when the approval cannot be filed: %s',
    (event, ends) =>
      walk(
        { events: ['START', 'FAIL.approvalRequired', event], ends },
        async () => {
          const page = await openPage();
          page.realm.failAdminApi('for the walk', {
            route: 'POST approvals',
            ...FAILURES[event],
          });
          const answer = await page.send(CREATE_CLIENT);
          expect(page.realm.approvals()).toEqual([]);
          return answer;
        }
      )
  );

  it('is closed when the approval it filed does not wait for anybody', () =>
    walk(
      {
        events: ['START', 'FAIL.approvalRequired', 'FAIL.closed'],
        ends: 'closed.when_filed',
      },
      async () => {
        const page = await openPage({
          between: answering(async (request, toRealm) => {
            if (!request.url.endsWith('/approvals')) return undefined;
            const answer = await toRealm(request);
            const approval = (await answer.json()) as object;
            return Response.json(
              { ...approval, status: 'denied' },
              { status: answer.status }
            );
          }),
        });
        const answer = await page.send(CREATE_CLIENT);
        expect(answer.body).toEqual({ kind: 'closed', reason: 'denied' });
        return answer;
      }
    ));
});

// outside replay: the function answers a page's script, and most failures are the admin API's at one moment
describe(`${flowId}, a continue`, () => {
  const resume = (page: Page, approvalId: string) =>
    page.send({ action: 'continue', approvalId });

  it('runs the operation once its approval is given', () =>
    walk({ events: DECIDED, ends: 'done' }, async () => {
      const page = await openPage();
      const approvalId = await filed(page);
      page.realm.decide(approvalId, 'approved');
      const answer = await resume(page, approvalId);
      expect(page.realm.createdClients()).toHaveLength(1);
      expect(page.realm.approvals()).toEqual([
        { id: approvalId, status: 'consumed' },
      ]);
      return answer;
    }));

  it('says so again while nobody decided', () =>
    walk(
      {
        events: [...FILED, 'CONTINUE', 'FAIL.pending'],
        ends: 'awaitingDecision',
      },
      async () => {
        const page = await openPage();
        const answer = await resume(page, await filed(page));
        expect(page.realm.createdClients()).toEqual([]);
        return answer;
      }
    ));

  it('knows no approval another admin filed', () =>
    walk(
      {
        given: { waiting: 'otherOrGone' },
        events: ['CONTINUE'],
        ends: 'closed.unknown_approval',
      },
      async () => {
        const page = await openPage();
        const approvalId = await filed(page);
        page.realm.decide(approvalId, 'approved');
        page.realm.signInAs('9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f');
        await page.browser.signIn();
        const answer = await resume(page, approvalId);
        expect(page.realm.createdClients()).toEqual([]);
        return answer;
      }
    ));

  it('is closed when the approval is denied', () =>
    walk(
      { events: [...FILED, 'CONTINUE', 'FAIL.closed'], ends: 'closed.decided' },
      async () => {
        const page = await openPage();
        const approvalId = await filed(page);
        page.realm.decide(approvalId, 'denied');
        const answer = await resume(page, approvalId);
        expect(answer.body).toEqual({ kind: 'closed', reason: 'denied' });
        expect(page.realm.createdClients()).toEqual([]);
        return answer;
      }
    ));

  it.each(failing('FAIL.refused', 'FAIL.session', 'FAIL.unanswered'))(
    'ends in %s when the approval cannot be read: %s',
    (event, ends) =>
      walk({ events: [...FILED, 'CONTINUE', event], ends }, async () => {
        const page = await openPage();
        const approvalId = await filed(page);
        page.realm.failAdminApi('for the walk', {
          route: `GET approvals/${approvalId}`,
          ...FAILURES[event],
        });
        return resume(page, approvalId);
      })
  );

  it('keeps the request through the fresh sign-in its retry asks for', () =>
    walk(
      {
        events: [...DECIDED, 'FAIL.freshSignIn'],
        ends: 'sign_in_again.approval_kept',
      },
      async () => {
        const page = await openPage();
        const approvalId = await filed(page);
        page.realm.decide(approvalId, 'approved');
        page.realm.ageSignIn(301);
        const answer = await resume(page, approvalId);
        expect(answer.body).toMatchObject({ approvalId });
        expect(page.realm.createdClients()).toEqual([]);
        return answer;
      }
    ));

  it.each([
    ...failing('FAIL.refused', 'FAIL.session', 'FAIL.unanswered'),
    ['FAIL.closed', 'closed.retry_refused'] as const,
  ])('ends in %s when the approved request is refused: %s', (event, ends) =>
    walk({ events: [...DECIDED, event], ends }, async () => {
      const page = await openPage();
      const approvalId = await filed(page);
      page.realm.decide(approvalId, 'approved');
      page.realm.failAdminApi('for the walk', {
        route: 'POST clients',
        ...(FAILURES[event] ?? { status: 403, code: 'approval_required' }),
      });
      const answer = await resume(page, approvalId);
      if (event === 'FAIL.closed')
        expect(answer.body).toEqual({ kind: 'closed', reason: 'mismatch' });
      expect(page.realm.createdClients()).toEqual([]);
      return answer;
    })
  );
});
