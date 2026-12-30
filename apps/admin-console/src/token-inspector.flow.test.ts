import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { INSPECT_TOKEN_ACTION_PATH } from './server/search-path';
import type { FakeOperatorRealm } from './testing/fake-operator-realm';
import { FOREIGN_TOKEN, LIVE_TOKEN } from './testing/fake-search';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * The console's own part of `admin.token-inspector` (graphs/flows/admin/token-inspector), signed in to the
 * fake realm: what POST /actions/inspect-token answers, and what a form with no script gets. The page is
 * walked in a browser, and the admin API's operation in apps/auth-server.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('admin/token-inspector');

const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
/** The largest body the action reads. */
const LIMIT = 20 * 1024;
const JSON_TYPE = { 'content-type': 'application/json' };
const OWN = { ...JSON_TYPE, origin: CONSOLE_ORIGIN };

/** A post that passes every check of the action. */
const PASSES = {
  setUp: true,
  origin: 'own',
  contentType: 'json',
  declaredSize: 'within',
  session: 'live',
  readSize: 'within',
  csrf: 'valid',
  input: 'valid',
};

interface Post {
  readonly headers?: Readonly<Record<string, string>>;
  /** Members of the body to change; `undefined` leaves one out. */
  readonly members?: Readonly<Record<string, unknown>>;
  /** The body as it is sent, in place of the JSON object. */
  readonly text?: string;
  readonly signedIn?: boolean;
  /** Brings about what the admin API answers. */
  readonly before?: (realm: FakeOperatorRealm) => void;
}

/** Posts an inspection from the browser of an admin; `calls` is how often it asked the admin API. */
async function inspect({
  headers = OWN,
  members = {},
  text,
  signedIn = true,
  before,
}: Post) {
  const { app, browser, realm } = await createSignedInApp();
  if (signedIn) await browser.signIn();
  before?.(realm);
  const response = await browser.fetch(INSPECT_TOKEN_ACTION_PATH, {
    method: 'POST',
    headers,
    body:
      text ??
      JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          browser.cookies.get('__Host-qauth-session') ?? ''
        ),
        realmId: REALM_ID,
        token: LIVE_TOKEN,
        ...members,
      }),
  });
  const answer = await flowAnswer(response);
  for (const said of [answer, app.logged])
    expect(JSON.stringify(said)).not.toContain(LIVE_TOKEN);
  const calls = realm.requests.filter(({ url }) =>
    url.includes('/tokens/inspect')
  ).length;
  return { answer, calls };
}

interface Refusal extends Post {
  readonly what: string;
  readonly given: WalkPlan['given'];
  readonly ends: string;
}

const REFUSALS: readonly Refusal[] = [
  {
    what: 'another site, whatever its Origin says',
    given: { origin: 'foreign' },
    headers: { ...OWN, 'sec-fetch-site': 'cross-site' },
    ends: 'forbidden.foreign_origin',
  },
  {
    what: 'another origin',
    given: { origin: 'foreign' },
    headers: { ...JSON_TYPE, origin: 'https://evil.example' },
    ends: 'forbidden.foreign_origin',
  },
  {
    what: 'a browser that names neither its site nor its origin',
    given: { origin: 'foreign' },
    headers: JSON_TYPE,
    ends: 'forbidden.foreign_origin',
  },
  {
    what: 'a form',
    given: { contentType: 'other' },
    headers: {
      origin: CONSOLE_ORIGIN,
      'content-type': 'application/x-www-form-urlencoded',
    },
    text: `token=${LIVE_TOKEN}`,
    ends: 'unsupported_media_type.not_json',
  },
  {
    what: 'a body that declares more than the action reads',
    given: { declaredSize: 'over' },
    headers: { ...OWN, 'content-length': String(LIMIT + 1) },
    ends: 'payload_too_large.declared',
  },
  {
    what: 'a browser that is not signed in',
    given: { session: 'none' },
    signedIn: false,
    ends: 'signed_out.no_session',
  },
  {
    what: 'a body longer than it said',
    given: { readSize: 'over' },
    members: { filler: 'a'.repeat(LIMIT) },
    ends: 'payload_too_large.read',
  },
  {
    what: 'a body that is not JSON',
    given: { input: 'notObject' },
    text: '{',
    ends: 'bad_request.input',
  },
  {
    what: 'JSON that is no object',
    given: { input: 'notObject' },
    text: '[]',
    ends: 'bad_request.input',
  },
  {
    what: 'a body with no check value',
    given: { csrf: 'wrong' },
    members: { csrf: undefined },
    ends: 'forbidden.csrf',
  },
  {
    what: 'the check value of another session',
    given: { csrf: 'wrong' },
    members: { csrf: csrfValue(TEST_SESSION_SECRET, 'another session') },
    ends: 'forbidden.csrf',
  },
  {
    what: 'a realm that is no id',
    given: { input: 'invalid' },
    members: { realmId: 'operator' },
    ends: 'bad_request.input',
  },
  {
    what: 'a token that is only spaces',
    given: { input: 'invalid' },
    members: { token: '   ' },
    ends: 'bad_request.input',
  },
  {
    what: 'a token that is too long',
    given: { input: 'invalid' },
    members: { token: 'a'.repeat(16_385) },
    ends: 'bad_request.input',
  },
];

const fails = (status: number, code: string) => (realm: FakeOperatorRealm) =>
  realm.failAdminApi('the flow test', {
    route: 'POST tokens/inspect',
    status,
    code,
  });

const ANSWERS: readonly (Refusal & { readonly event: string })[] = [
  {
    what: 'a token of the realm',
    given: { pasted: 'realmToken' },
    event: 'DONE',
    ends: 'inspect_action.inspected',
  },
  {
    what: 'a token the realm did not issue',
    given: { pasted: 'unverified' },
    members: { token: FOREIGN_TOKEN },
    event: 'DONE',
    ends: 'inspect_action.not_issued',
  },
  {
    what: 'an admin whose token the admin API no longer takes',
    given: {},
    before: fails(401, 'invalid_access_token'),
    event: 'FAIL.signedOut',
    ends: 'signed_out.session_ended',
  },
  {
    what: 'an admin past their limit',
    given: {},
    before: fails(429, 'too_many_requests'),
    event: 'FAIL.limited',
    ends: 'inspect_action.limited',
  },
  {
    what: 'an admin whose role may not inspect',
    given: {},
    before: fails(403, 'forbidden'),
    event: 'FAIL.refused',
    ends: 'refused.admin_api',
  },
  {
    what: 'an admin of another realm',
    given: {},
    before: fails(404, 'not_found'),
    event: 'FAIL.refused',
    ends: 'refused.admin_api',
  },
  {
    what: 'an admin API that fails',
    given: {},
    before: fails(500, 'internal_error'),
    event: 'FAIL.failed',
    ends: 'failed.admin_api',
  },
  {
    what: 'an admin API nobody reaches',
    given: {},
    before: (realm) =>
      realm.failAdminApi('the flow test', {
        route: 'POST tokens/inspect',
        unreachable: true,
      }),
    event: 'FAIL.failed',
    ends: 'failed.admin_api',
  },
];

// outside replay: the page never sends what these posts send, and an answer is read off the wire
describe(`${flowId}, the console’s action`, () => {
  it.each(REFUSALS)(
    'refuses $what, and asks nothing',
    ({ given, ends, ...post }) =>
      walk(
        {
          given: { ...PASSES, ...given },
          events: ['POST_INSPECTION'],
          ends,
        },
        async () => {
          const { answer, calls } = await inspect(post);
          expect(calls).toBe(0);
          return answer;
        }
      )
  );

  it('is missing while the console has no sign-in settings', () =>
    walk(
      {
        given: { ...PASSES, setUp: false },
        events: ['POST_INSPECTION'],
        ends: 'not_found.not_set_up',
      },
      async () =>
        flowAnswer(
          await createTestApp().fetch(INSPECT_TOKEN_ACTION_PATH, {
            method: 'POST',
            headers: OWN,
            body: '{}',
          })
        )
    ));

  it.each(ANSWERS)('answers $what', ({ given, event, ends, ...post }) =>
    walk(
      {
        given: { ...PASSES, ...given },
        events: ['POST_INSPECTION', event],
        ends,
      },
      async () => {
        const { answer, calls } = await inspect(post);
        expect(calls).toBeGreaterThan(0);
        return answer;
      }
    )
  );
});

// outside replay: the replay's browser runs the page's script
describe(`${flowId}, a form with no script`, () => {
  it('is refused, and its token is read by nothing', () =>
    walk(
      {
        given: PASSES,
        events: ['OPEN_PAGE', 'SUBMIT_WITHOUT_SCRIPT'],
        ends: 'method_not_allowed.no_script',
      },
      async () => {
        const { app, browser, realm } = await createSignedInApp();
        await browser.signIn();
        const html = await (await browser.fetch('/token-inspector')).text();
        const forms = html.split('<form').slice(1);
        const [tag = ''] = (
          forms.find((form) => form.includes('name="token"')) ?? ''
        ).split('>');
        // With no address of its own, the form posts to the page.
        expect(tag).toContain('method="post"');
        expect(tag).not.toContain('action=');
        const before = realm.requests.length;
        const answer = await flowAnswer(
          await browser.fetch('/token-inspector', {
            method: 'POST',
            headers: {
              origin: CONSOLE_ORIGIN,
              'content-type': 'application/x-www-form-urlencoded',
            },
            body: `token=${LIVE_TOKEN}`,
          })
        );
        expect(answer.body).toBe('Method not allowed.');
        expect(realm.requests.slice(before)).toEqual([]);
        expect(JSON.stringify(app.logged)).not.toContain(LIVE_TOKEN);
        return answer;
      }
    ));
});
