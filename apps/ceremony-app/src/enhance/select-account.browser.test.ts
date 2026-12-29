import { holdNavigations } from '@qauth-labs/ui/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import SOURCE from './select-account.js?raw';

/**
 * The account chooser's script (`select-account.js`), run on a page shaped as
 * the screen renders it, with `fetch` stubbed.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const PERSONAL = `/interaction/v1-rc.0/${ID}/personal`;
const SELECT_ACCOUNT = 'urn:qauth:ia:select_account:v1-rc.0';
const IDENTIFIER = 'urn:qauth:ia:identifier:v1-rc.0';

const PAGE = `
  <div data-chooser>
    <h1>Choose an account</h1>
    <p data-chooser-open>Continue with an account</p>
    <p role="status" data-chooser-loading hidden>Loading your accounts…</p>
    <div role="alert" data-chooser-failed hidden>Your accounts could not be loaded</div>
    <div role="alert" data-chooser-ended hidden>This sign-in has ended</div>
    <ul data-chooser-list hidden></ul>
    <template data-chooser-row><li>
      <form method="post" action="${ANSWER}">
        <input type="hidden" name="type" value="${SELECT_ACCOUNT}">
        <input type="hidden" name="csrf" value="csrf-1">
        <input type="hidden" name="account">
        <button type="submit"><strong data-row="identifier"></strong>
          <span data-row="current">Signed in, last used on this browser</span>
          <span data-row="signed-in">Signed in</span></button>
        <button type="submit" name="decision" value="sign_out" data-row="sign-out">Sign out of this account</button>
      </form>
    </li></template>
    <div data-chooser-open data-chooser-another>
      <form method="post" action="${ANSWER}">
        <input type="hidden" name="type" value="${IDENTIFIER}">
        <input type="hidden" name="csrf" value="csrf-1">
        <button type="submit">Use another account</button>
      </form>
    </div>
  </div>`;

type Answer = Response | Promise<Response>;
let calls: Request[];
let held: ReturnType<typeof holdNavigations>;

/** Run the script; `answers` are the API's, in order. */
function run(...answers: Answer[]): void {
  document.body.innerHTML = PAGE;
  calls = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    calls.push(new Request(new URL(input, 'http://realm.test'), init));
    const answer = answers.shift();
    if (answer === undefined) throw new Error('no answer');
    return answer;
  });
  new Function(SOURCE)();
}

const shown = () =>
  ['loading', 'failed', 'ended', 'list'].filter(
    (part) =>
      !(document.querySelector(`[data-chooser-${part}]`) as HTMLElement).hidden
  );
const open = () =>
  [...document.querySelectorAll<HTMLElement>('[data-chooser-open]')].map(
    (el) => !el.hidden
  );
const rows = () => [...document.querySelectorAll('[data-chooser-list] > li')];

const list = (...accounts: unknown[]) =>
  Response.json({
    step: SELECT_ACCOUNT,
    data: { [SELECT_ACCOUNT]: { accounts } },
  });
const ALICE = {
  account: 'ref-alice',
  identifier: 'alice@example.com',
  current: true,
};
const WORK = {
  account: 'ref-work',
  identifier: 'alice@work.example',
  current: false,
};
const gone = () =>
  Response.json({ code: 'interaction_expired' }, { status: 410 });

beforeEach(() => {
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
  held = holdNavigations();
});

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the account chooser’s script (#658)', () => {
  it('says it is loading until the read is answered', async () => {
    run(new Promise<Response>(() => undefined));
    await expect.poll(() => calls).toHaveLength(1);
    expect(shown()).toEqual(['loading']);
    expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
  });

  it('draws one row per account, each a form with its own reference and state', async () => {
    run(list(ALICE, WORK));
    await expect.poll(shown).toEqual(['list']);
    expect(open()).toEqual([true, true]);
    expect(
      rows().map((row) => ({
        account: row.querySelector<HTMLInputElement>('[name="account"]')?.value,
        text: row
          .querySelector('button')
          ?.textContent?.replace(/\s+/g, ' ')
          .trim(),
      }))
    ).toEqual([
      {
        account: 'ref-alice',
        text: 'alice@example.com Signed in, last used on this browser',
      },
      { account: 'ref-work', text: 'alice@work.example Signed in' },
    ]);
    // Nothing is sent before a person presses a button.
    expect(calls).toHaveLength(1);
  });

  it('names the account in each "Sign out of this account"', async () => {
    run(list(ALICE, WORK));
    await expect.poll(rows).toHaveLength(2);
    const names = rows().map((row) => {
      const button = row.querySelector('[value="sign_out"]');
      return button
        ?.getAttribute('aria-labelledby')
        ?.split(' ')
        .map((id) => document.getElementById(id)?.textContent)
        .join(' ');
    });
    expect(names).toEqual([
      'Sign out of this account alice@example.com',
      'Sign out of this account alice@work.example',
    ]);
  });

  it('writes an identifier as text, never as markup', async () => {
    run(list({ ...ALICE, identifier: '<img src=x>' }));
    await expect.poll(rows).toHaveLength(1);
    expect(document.querySelector('img')).toBeNull();
    expect(rows()[0]?.querySelector('strong')?.textContent).toBe('<img src=x>');
  });

  it('goes on to the sign-in by itself when no account is left', async () => {
    run(
      gone(),
      Response.json({ result: 'redirect', location: '/ui/interaction/next' })
    );
    // In place of the chooser: Back must not return to a page that sends itself on.
    await expect
      .poll(() => held)
      .toEqual([
        { type: 'replace', url: '/ui/interaction/next', formData: null },
      ]);
    expect(calls).toHaveLength(2);
    expect(calls[1]?.method).toBe('POST');
    expect(new URL(calls[1]?.url ?? '').pathname).toBe(ANSWER);
    expect(await calls[1]?.json()).toEqual({
      type: IDENTIFIER,
      csrf: 'csrf-1',
    });
  });

  it('says the sign-in has ended, and offers nothing to press, when that is refused too', async () => {
    run(gone(), gone());
    await expect.poll(shown).toEqual(['ended']);
    expect(open()).toEqual([false, false]);
    expect(held).toEqual([]);
    expect(calls).toHaveLength(2);
  });

  it.each([
    ['throttled', () => [new Response('{}', { status: 429 })]],
    ['unavailable', () => [new Response('', { status: 503 })]],
    ['unreachable', () => []],
    [
      'of another step',
      () => [Response.json({ step: IDENTIFIER, data: { [IDENTIFIER]: {} } })],
    ],
    [
      'ended, and its switch throttled',
      () => [gone(), new Response('{}', { status: 429 })],
    ],
  ])(
    'says the list could not be loaded when the read is %s',
    async (_name, answers) => {
      run(...answers());
      await expect.poll(shown).toEqual(['failed']);
      // "Use another account" still works.
      expect(open()).toEqual([true, true]);
      expect(rows()).toEqual([]);
      expect(held).toEqual([]);
    }
  );
});
