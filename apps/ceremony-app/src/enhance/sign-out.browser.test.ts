import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import SOURCE from './sign-out.js?raw';

/**
 * The sign-out screen's script (`sign-out.js`), run on a page shaped as the
 * screen renders it, with `fetch` stubbed.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const PERSONAL = `/interaction/v1-rc.0/${ID}/personal`;
const LOGOUT_CONFIRM = 'urn:qauth:ia:logout_confirm:v1-rc.0';

const PAGE = `
  <p data-personal-line hidden>Signed in as <strong data-personal="identifier"></strong></p>
  <form method="post" action="${ANSWER}">
    <input type="hidden" name="type" value="${LOGOUT_CONFIRM}">
    <input type="hidden" name="csrf" value="csrf-1">
    <button type="submit" name="decision" value="logout">Sign out</button>
    <button type="submit" name="decision" value="logout_all" data-all-accounts>Sign out of all accounts on this browser</button>
    <button type="submit" name="decision" value="stay">Stay signed in</button>
  </form>`;

let calls: Request[];
/** Resolves once the script has read the personal data's answer. */
let read: Promise<void>;

function run(personal: unknown): void {
  document.body.innerHTML = PAGE;
  calls = [];
  read = new Promise((done) => {
    vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
      const request = new Request(new URL(input, 'http://realm.test'), init);
      calls.push(request);
      const response =
        personal === undefined
          ? new Response('{}', { status: 403 })
          : Response.json(personal);
      const json = response.json.bind(response);
      response.json = () => {
        const body = json();
        void body.then(() => done());
        return body;
      };
      return response;
    });
  });
  new Function(SOURCE)();
}

/** Until the script has done what follows from the answer. */
const settle = async () => {
  await read;
  await new Promise((resolve) => setTimeout(resolve, 0));
};
const line = () =>
  document.querySelector('[data-personal-line]') as HTMLElement;
const allAccounts = () =>
  document.querySelector('[data-all-accounts]') as HTMLElement;

beforeEach(() => {
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
});

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the sign-out script (#708)', () => {
  it('names the account the sign-out is for, and keeps "all accounts" for several', async () => {
    run({
      step: LOGOUT_CONFIRM,
      data: {
        [LOGOUT_CONFIRM]: {
          accounts: [
            { identifier: 'alice@example.com', current: true },
            { identifier: 'alice@work.example', current: false },
          ],
        },
      },
    });
    await settle();
    expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(line().hidden).toBe(false);
    expect(line().textContent).toBe('Signed in as alice@example.com');
    expect(allAccounts().hidden).toBe(false);
  });

  it('hides "all accounts" when one account is signed in', async () => {
    run({
      step: LOGOUT_CONFIRM,
      data: {
        [LOGOUT_CONFIRM]: {
          accounts: [{ identifier: 'alice@example.com', current: true }],
        },
      },
    });
    await settle();
    expect(allAccounts().hidden).toBe(true);
    expect(line().textContent).toBe('Signed in as alice@example.com');
  });

  it('writes the identifier as text, never as markup', async () => {
    run({
      step: LOGOUT_CONFIRM,
      data: {
        [LOGOUT_CONFIRM]: {
          accounts: [{ identifier: '<img src=x>', current: true }],
        },
      },
    });
    await settle();
    expect(document.querySelector('img')).toBeNull();
    expect(line().textContent).toBe('Signed in as <img src=x>');
  });

  it('leaves the page as the server drew it without personal data', async () => {
    for (const personal of [undefined, { step: LOGOUT_CONFIRM, data: {} }]) {
      run(personal);
      await settle();
      expect(line().hidden).toBe(true);
      expect(allAccounts().hidden).toBe(false);
    }
  });
});
