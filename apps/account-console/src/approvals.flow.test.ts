import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { AccountActions, ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  APPROVED_OPERATION,
  FAKE_APPROVAL_LIFETIME_MS,
  FAKE_PASSKEY_CREATED_AT,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import {
  createSignedInApp,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * The whole round of a change that needs the person's passkey (#1665), by the
 * console's own handler against the fake realm: no section of the console has
 * such a change yet, so the action is the test's.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

/** A part of the input nobody but the account API may read. */
const SECRET = 'a-key-nobody-else-may-read';
const AGENT = 'agent:1';
const PATH = '/agents/agent%3A1/root-ceiling';

interface Change {
  readonly agentId: string;
  readonly key: string;
}

/** What is approved and what is sent, from one place. */
const change = (input: unknown) => {
  const { agentId, key } = input as Change;
  return { params: { agentId }, body: { key } };
};

const ACTIONS: AccountActions = {
  'agents.rootCeiling': {
    input: (value) => value,
    approval: (input) => ({ operation: APPROVED_OPERATION, ...change(input) }),
    run: async (api, input, { approval }) => {
      const { params, body } = change(input);
      const path = `/agents/${encodeURIComponent(params.agentId)}/root-ceiling`;
      return (await api.call('PUT', path, body, { approval })).data;
    },
  },
};

const RUN = {
  action: 'run',
  name: 'agents.rootCeiling',
  input: { agentId: AGENT, key: SECRET },
};

const poster =
  (browser: TestBrowser) =>
  async (fields: Readonly<Record<string, unknown>>) => {
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          browser.cookies.get('__Host-qauth-session') ?? ''
        ),
        returnTo: '/connected-apps',
        ...fields,
      }),
    });
    const text = await response.text();
    expect(text).not.toContain(SECRET);
    return JSON.parse(text) as ActionResult;
  };

async function signedIn(passkeys = 1) {
  const setup = await createSignedInApp({ actions: ACTIONS });
  const { browser, realm } = setup;
  for (const subject of [PERSON_SUBJECT, OTHER_SUBJECT]) {
    realm.setPasskeys(
      subject,
      Array.from({ length: passkeys }, () => ({
        id: crypto.randomUUID(),
        nickname: 'Phone',
        backedUp: true,
        createdAt: FAKE_PASSKEY_CREATED_AT,
        lastUsedAt: null,
      }))
    );
  }
  await browser.signIn();
  const post = poster(browser);
  /** Runs the change, which has to wait for its approval. */
  const ask = async () => {
    const asked = await post(RUN);
    if (asked.kind !== 'approve') throw new Error(`answered ${asked.kind}`);
    const approvalId = realm.approvalsOf(PERSON_SUBJECT).at(-1)?.id ?? '';
    return { ...asked, approvalId };
  };
  return { ...setup, post, ask };
}

let app: Awaited<ReturnType<typeof signedIn>>;

// Before the console starts: its runner takes the clock once.
beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
  app = await signedIn();
});

afterEach(() => {
  expect(JSON.stringify(app.app.logged)).not.toContain(SECRET);
  vi.useRealTimers();
});

const statusOf = (id: string) =>
  app.realm.approvalsOf(PERSON_SUBJECT).find((held) => held.id === id)?.status;

describe('a change that needs the person’s passkey', () => {
  it('waits for the approval of exactly that change, and is made once it is given', async () => {
    const { post, realm } = app;
    const asked = await post(RUN);
    const [filed] = realm.approvalsOf(PERSON_SUBJECT);
    expect(asked).toEqual({
      kind: 'approve',
      id: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
      name: 'agents.rootCeiling',
      url: `${TEST_ISSUER}/approve/${filed?.id}`,
      expiresAt: new Date(Date.now() + FAKE_APPROVAL_LIFETIME_MS).toISOString(),
    });
    const { id } = asked as { id: string };

    // Asked as often as the page likes, it goes on waiting.
    expect(await post({ action: 'resume', id })).toEqual(asked);
    expect(await post({ action: 'resume', id })).toEqual(asked);
    expect(realm.changes()).toEqual([]);

    realm.answerApproval(filed?.id ?? '', 'approved');
    // Two pages ask at once: one of them makes the change.
    const answers = await Promise.all([
      post({ action: 'resume', id }),
      post({ action: 'resume', id }),
    ]);
    expect(answers.map(({ kind }) => kind).sort()).toEqual(['closed', 'done']);
    expect(await post({ action: 'resume', id })).toEqual({ kind: 'closed' });

    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'PUT',
        path: PATH,
        body: { key: SECRET },
      },
    ]);
    const calls = realm.requests.filter(({ url }) => url.endsWith(PATH));
    expect(calls.map(({ headers }) => headers.get('qauth-approval'))).toEqual([
      null,
      filed?.id,
    ]);
    expect(realm.approvalsOf(PERSON_SUBJECT)).toHaveLength(1);
  });

  it('is not made when the person declines it', async () => {
    const { post, realm, ask } = app;
    const { id, approvalId } = await ask();
    realm.answerApproval(approvalId, 'declined');
    expect(await post({ action: 'resume', id })).toEqual({
      kind: 'refused',
      status: 403,
      code: 'approval_declined',
      name: 'agents.rootCeiling',
    });
    expect(await post({ action: 'resume', id })).toEqual({ kind: 'closed' });
    expect(realm.changes()).toEqual([]);
  });

  it('is not made once the approval has run out, given or not', async () => {
    const { post, realm, ask } = app;
    const pending = await ask();
    const given = await ask();
    realm.answerApproval(given.approvalId, 'approved');
    vi.setSystemTime(Date.now() + FAKE_APPROVAL_LIFETIME_MS);
    for (const { id } of [pending, given]) {
      expect(await post({ action: 'resume', id })).toMatchObject({
        kind: 'refused',
        status: 410,
        code: 'approval_expired',
      });
    }
    expect(realm.changes()).toEqual([]);
  });

  it('is called off with its approval taken back, which can no longer be given', async () => {
    const { post, realm, ask } = app;
    const { id, approvalId } = await ask();
    expect(await post({ action: 'cancel', id })).toEqual({ kind: 'cancelled' });
    expect(statusOf(approvalId)).toBe('withdrawn');
    expect(await post({ action: 'resume', id })).toEqual({ kind: 'closed' });
    expect(realm.changes()).toEqual([]);
  });

  it('is resumed and called off by its own person in its own browser alone', async () => {
    const { post, realm, ask, newBrowser } = app;
    const { id, approvalId } = await ask();
    realm.answerApproval(approvalId, 'approved');

    const sameElsewhere = newBrowser();
    await sameElsewhere.signIn();
    const other = newBrowser();
    realm.signInAs(OTHER_SUBJECT);
    await other.signIn();
    for (const browser of [sameElsewhere, other]) {
      for (const action of ['resume', 'cancel']) {
        expect(await poster(browser)({ action, id })).toEqual({
          kind: 'closed',
        });
      }
    }
    expect(realm.changes()).toEqual([]);
    expect(statusOf(approvalId)).toBe('approved');
    expect(await post({ action: 'resume', id })).toMatchObject({
      kind: 'done',
    });
  });

  it('is refused, not sent round again, when what it changes has changed since', async () => {
    const { post, realm, ask } = app;
    const first = await ask();
    const second = await ask();
    realm.answerApproval(first.approvalId, 'approved');
    realm.answerApproval(second.approvalId, 'approved');
    expect(await post({ action: 'resume', id: second.id })).toMatchObject({
      kind: 'done',
    });
    expect(await post({ action: 'resume', id: first.id })).toMatchObject({
      kind: 'refused',
      status: 403,
      code: 'approval_required',
    });
    expect(realm.changes()).toHaveLength(1);
    expect(realm.approvalsOf(PERSON_SUBJECT)).toHaveLength(2);
  });

  it('keeps the approval through a sign-in the account API asks for, and uses it after', async () => {
    const { post, realm, ask, browser } = app;
    const { id, approvalId } = await ask();
    realm.answerApproval(approvalId, 'approved');
    realm.ageSignIn(600);
    const again = await post({ action: 'resume', id });
    expect(again.kind).toBe('signInAgain');
    const { url } = again as { url: string };
    await browser.signIn(url);
    const back = new URL(
      new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '',
      CONSOLE_ORIGIN
    ).searchParams.get('resume');

    expect(await post({ action: 'resume', id: back })).toMatchObject({
      kind: 'confirm',
    });
    expect(
      await post({ action: 'resume', id: back, confirmed: true })
    ).toMatchObject({ kind: 'done' });
    expect(realm.changes()).toHaveLength(1);
    expect(realm.approvalsOf(PERSON_SUBJECT)).toMatchObject([
      { id: approvalId, status: 'used' },
    ]);
  });

  it('is refused when the account has no passkey to approve it with', async () => {
    app = await signedIn(0);
    expect(await app.post(RUN)).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'passkey_required',
      name: 'agents.rootCeiling',
    });
    expect(app.realm.changes()).toEqual([]);
  });
});
