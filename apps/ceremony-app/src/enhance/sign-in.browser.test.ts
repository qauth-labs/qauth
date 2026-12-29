import { holdNavigations } from '@qauth-labs/ui/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import SOURCE from './sign-in.js?raw';

/**
 * The sign-in screens' script (`sign-in.js`), run on a page shaped as the
 * screens render it, with `fetch` stubbed.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const PERSONAL = `/interaction/v1-rc.0/${ID}/personal`;

/** Whether `request` is the personal read. */
const isPersonal = (request: Request) =>
  new URL(request.url).pathname === PERSONAL;
const IDENTIFIER = 'urn:qauth:ia:identifier:v1-rc.0';
const PASSWORD = 'urn:qauth:ia:password:v1-rc.0';
const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';

const ALERTS = `
  <div role="alert" data-answer-alert="429" hidden>Too many attempts
    <span>You can try again <span data-wait>in a little while</span>.</span></div>
  <div role="alert" data-answer-alert="503" hidden>Sign-in is not available right now</div>`;

const IDENTIFIER_PAGE = `
  <form method="post" action="${ANSWER}" data-answer>
    <input type="hidden" name="type" value="${IDENTIFIER}">
    <input type="hidden" name="csrf" value="csrf-1">
    <input name="login_hint" data-personal="login_hint">
    ${ALERTS}
    <button type="submit">Continue</button>
  </form>`;

const PASSWORD_PAGE = `
  <p data-personal-line hidden>Signing in as <strong data-personal="identifier"></strong></p>
  <form method="post" action="${ANSWER}" data-answer>
    <input type="hidden" name="type" value="${PASSWORD}">
    <input type="hidden" name="csrf" value="csrf-1">
    <input autocomplete="username" readonly hidden data-personal="identifier">
    <input type="password" name="password">
    ${ALERTS}
    <button type="submit">Sign in</button>
  </form>`;

/** The consent page: its decision form posts as a plain form, never as JSON. */
const CONSENT_PAGE = `
  <p data-personal-line hidden>Signed in as <strong data-personal="identifier"></strong></p>
  <form method="post" action="${ANSWER}">
    <input type="hidden" name="type" value="${IDENTIFIER}">
    <input type="hidden" name="csrf" value="csrf-1">
    <button type="submit">Not you? Sign out</button>
  </form>
  <form method="post" action="${ANSWER}">
    <input type="hidden" name="type" value="${CONSENT}">
    <input type="hidden" name="csrf" value="csrf-1">
    <input type="checkbox" name="remember" value="true" checked>
    <button type="submit" name="decision" value="deny">Deny</button>
    <button type="submit" name="decision" value="allow">Allow</button>
  </form>`;

type Answer = (request: Request) => Response | Promise<Response>;

let calls: Request[];
let held: ReturnType<typeof holdNavigations>;
/** The script's `location.reload()`, as the browser is asked for it. */
const RELOAD = { type: 'reload', url: `/ui/interaction/${ID}`, formData: null };

/** Draw `html`, answer the API with `personal` and `answer`, and run the script. */
function run(
  html: string,
  personal: unknown,
  answer: Answer = () => new Response(null)
) {
  document.documentElement.lang = 'en';
  document.body.innerHTML = html;
  calls = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const request = new Request(new URL(input, 'http://realm.test'), init);
    calls.push(request);
    if (isPersonal(request)) {
      return personal === undefined
        ? new Response('{}', { status: 403 })
        : Response.json(personal);
    }
    return answer(request);
  });
  new Function(SOURCE)();
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
/** Until the personal read is done with, filled in or given up. */
const personalRead = () =>
  (window as unknown as { qauthPersonal?: Promise<unknown> }).qauthPersonal;

const input = (name: string) =>
  document.querySelector(`[name=${name}]`) as HTMLInputElement;
const press = (name: string) =>
  userEvent.click(page.getByRole('button', { name }));
/** The calls that are answers, not the personal read. */
const answered = () => calls.filter((request) => !isPersonal(request));

const alert = (status: string) =>
  document.querySelector(`[data-answer-alert="${status}"]`) as HTMLElement;

beforeEach(() => {
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
  sessionStorage.clear();
  held = holdNavigations();
});

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the sign-in script', () => {
  describe('fills in the personal data', () => {
    it('puts the request’s login_hint in an empty identifier field', async () => {
      run(IDENTIFIER_PAGE, {
        step: IDENTIFIER,
        data: { [IDENTIFIER]: { login_hint: 'alice@example.com' } },
      });
      await personalRead();
      expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
      expect(calls[0]?.headers.get('accept')).toBe('application/json');
      expect(input('login_hint').value).toBe('alice@example.com');
    });

    it('keeps the step’s personal data for the passkey script, or nothing when it has none', async () => {
      const user = {
        id: 'dXNlcg',
        name: 'alice@example.com',
        displayName: 'alice@example.com',
      };
      const CREATE = 'urn:qauth:ia:webauthn_create:v1-rc.0';
      run(IDENTIFIER_PAGE, {
        step: CREATE,
        data: { [CREATE]: { user, excludeCredentials: [] } },
      });
      await expect(personalRead()).resolves.toEqual({
        user,
        excludeCredentials: [],
      });
      run(IDENTIFIER_PAGE, undefined);
      await expect(personalRead()).resolves.toBeUndefined();
    });

    it('never replaces what the person typed', async () => {
      // The read is still out while the person types.
      let release: () => void = () => undefined;
      vi.stubGlobal('fetch', async () => {
        await new Promise<void>((resolve) => (release = resolve));
        return Response.json({
          step: IDENTIFIER,
          data: { [IDENTIFIER]: { login_hint: 'alice@example.com' } },
        });
      });
      document.body.innerHTML = IDENTIFIER_PAGE;
      new Function(SOURCE)();
      await userEvent.fill(input('login_hint'), 'bob@example.com');
      release();
      await personalRead();
      expect(input('login_hint').value).toBe('bob@example.com');
    });

    it('names the account on the password page, for the person and the password manager', async () => {
      run(PASSWORD_PAGE, {
        step: PASSWORD,
        data: { [PASSWORD]: { identifier: 'alice@example.com' } },
      });
      await personalRead();
      const line = document.querySelector(
        '[data-personal-line]'
      ) as HTMLElement;
      expect(line.hidden).toBe(false);
      expect(line.textContent).toBe('Signing in as alice@example.com');
      expect(
        (document.querySelector('[autocomplete=username]') as HTMLInputElement)
          .value
      ).toBe('alice@example.com');
    });

    it('names the signed-in account on the consent page, and leaves its forms to post', async () => {
      run(CONSENT_PAGE, {
        step: CONSENT,
        data: { [CONSENT]: { identifier: 'alice@example.com' } },
      });
      await personalRead();
      expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
      const line = document.querySelector(
        '[data-personal-line]'
      ) as HTMLElement;
      expect(line.hidden).toBe(false);
      expect(line.textContent).toBe('Signed in as alice@example.com');
      // No form is marked data-answer: a press is the browser's own post.
      await press('Allow');
      await expect.poll(() => held).toHaveLength(1);
      expect(held[0]?.url).toBe(ANSWER);
      expect(Object.fromEntries(held[0]?.formData ?? [])).toEqual({
        type: CONSENT,
        csrf: 'csrf-1',
        remember: 'true',
        decision: 'allow',
      });
      expect(calls).toHaveLength(1);
    });

    it('leaves the page as it is when the read is refused or is another step’s', async () => {
      run(PASSWORD_PAGE, undefined);
      await personalRead();
      expect(
        (document.querySelector('[data-personal-line]') as HTMLElement).hidden
      ).toBe(true);

      run(PASSWORD_PAGE, { step: IDENTIFIER, data: { [IDENTIFIER]: {} } });
      await personalRead();
      expect(
        (document.querySelector('[data-personal-line]') as HTMLElement).hidden
      ).toBe(true);
    });
  });

  describe('sends the answer', () => {
    it('as JSON, once, and follows a redirect result', async () => {
      let release: (response: Response) => void = () => undefined;
      run(
        PASSWORD_PAGE,
        undefined,
        () => new Promise((resolve) => (release = resolve))
      );
      await userEvent.fill(input('password'), 'hunter2 hunter2');
      await press('Sign in');
      await press('Sign in');
      await settle();
      const answers = answered();
      expect(answers).toHaveLength(1);
      const [answer] = answers as [Request];
      expect(answer.method).toBe('POST');
      expect(new URL(answer.url).pathname).toBe(ANSWER);
      expect(answer.headers.get('content-type')).toBe('application/json');
      expect(await answer.clone().json()).toEqual({
        type: PASSWORD,
        csrf: 'csrf-1',
        password: 'hunter2 hunter2',
      });
      release(
        Response.json({
          result: 'redirect',
          location: 'https://app.example/cb?code=x',
        })
      );
      // Both presses were the script's: nothing but the redirect leaves the page.
      await expect
        .poll(() => held)
        .toEqual([
          {
            type: 'push',
            url: 'https://app.example/cb?code=x',
            formData: null,
          },
        ]);
      expect(answered()).toHaveLength(1);
    });

    it('reloads the page for the next step', async () => {
      run(IDENTIFIER_PAGE, undefined, () =>
        Response.json({ result: 'step', interaction: {} })
      );
      await press('Continue');
      await expect.poll(() => held).toEqual([RELOAD]);
    });

    it('shows a throttled answer with its wait, keeping what was typed', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () =>
          new Response('{}', { status: 429, headers: { 'retry-after': '30' } })
      );
      const field = input('login_hint');
      await userEvent.fill(field, 'alice@example.com');
      await press('Continue');
      await expect.poll(() => alert('429').hidden).toBe(false);
      expect(alert('503').hidden).toBe(true);
      expect(alert('429').textContent).toContain(
        'You can try again in 30 seconds.'
      );
      expect(field.value).toBe('alice@example.com');
      expect(held).toEqual([]);
      // The form can be sent again.
      await press('Continue');
      await expect.poll(answered).toHaveLength(2);
    });

    it('says a long wait in minutes', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () =>
          new Response('{}', { status: 429, headers: { 'retry-after': '900' } })
      );
      await press('Continue');
      await expect.poll(() => alert('429').hidden).toBe(false);
      expect(alert('429').textContent).toContain(
        'You can try again in 15 minutes.'
      );
    });

    it('keeps the general wait when the answer names none', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () => new Response('{}', { status: 429 })
      );
      await press('Continue');
      await expect.poll(() => alert('429').hidden).toBe(false);
      expect(alert('429').textContent).toContain(
        'You can try again in a little while.'
      );
    });

    it('shows the unavailable message for a 503 and for no answer at all', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () => new Response('{}', { status: 503 })
      );
      await press('Continue');
      await expect.poll(() => alert('503').hidden).toBe(false);
      expect(alert('429').hidden).toBe(true);

      run(IDENTIFIER_PAGE, undefined, () =>
        Promise.reject(new TypeError('offline'))
      );
      await press('Continue');
      await expect.poll(() => alert('503').hidden).toBe(false);
      expect(held).toEqual([]);
    });

    it('reloads the page for any other answer', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () => new Response('{}', { status: 410 })
      );
      await press('Continue');
      await expect.poll(() => held).toEqual([RELOAD]);
    });
  });

  describe('carries a restart notice across the reload (#1081)', () => {
    const NOTICES = `
      <div role="alert" data-notice="code_burned" hidden>Too many wrong codes</div>
      <div role="alert" data-notice="expired" hidden>The sign-in took too long</div>`;
    const notice = (code: string) =>
      document.querySelector(`[data-notice="${code}"]`) as HTMLElement;

    it('keeps the notice of a JSON answer that started the sign-in again, and shows it once', async () => {
      run(PASSWORD_PAGE, undefined, () =>
        Response.json({
          result: 'step',
          interaction: { step: IDENTIFIER, notice: 'expired' },
        })
      );
      await press('Sign in');
      await expect.poll(() => held).toEqual([RELOAD]);

      // The reloaded page: the first step, with every notice held hidden.
      run(NOTICES + IDENTIFIER_PAGE, undefined);
      expect(notice('expired').hidden).toBe(false);
      expect(notice('code_burned').hidden).toBe(true);
      expect(sessionStorage.length).toBe(0);

      run(NOTICES + IDENTIFIER_PAGE, undefined);
      expect(notice('expired').hidden).toBe(true);
    });

    it('shows on the next step that a recovery code the JSON answer took was used, once (#650)', async () => {
      run(PASSWORD_PAGE, undefined, () =>
        Response.json({
          result: 'step',
          interaction: {
            step: 'urn:qauth:ia:new_password:v1-rc.0',
            notice: 'recovery_code_used',
          },
        })
      );
      await press('Sign in');
      await expect.poll(() => held).toEqual([RELOAD]);

      const USED =
        '<div role="status" data-notice="recovery_code_used" hidden>Code used</div>';
      run(USED + PASSWORD_PAGE, undefined);
      expect(notice('recovery_code_used').hidden).toBe(false);
      expect(sessionStorage.length).toBe(0);
      run(USED + PASSWORD_PAGE, undefined);
      expect(notice('recovery_code_used').hidden).toBe(true);
    });

    it('keeps nothing for a next step with no notice', async () => {
      run(IDENTIFIER_PAGE, undefined, () =>
        Response.json({ result: 'step', interaction: { step: PASSWORD } })
      );
      await press('Continue');
      await expect.poll(() => held).toEqual([RELOAD]);
      expect(sessionStorage.length).toBe(0);
    });

    it('shows no notice another interaction’s answer kept', () => {
      sessionStorage.setItem(
        'qauth-notice',
        `${window.location.origin}/interaction/v1-rc.0/other/answer expired`
      );
      run(NOTICES + IDENTIFIER_PAGE, undefined);
      expect(notice('expired').hidden).toBe(true);
      expect(sessionStorage.length).toBe(0);
    });
  });

  it('does nothing on a page with no answer form', async () => {
    run('<form method="post" action="/x"></form>', undefined);
    await settle();
    expect(calls).toEqual([]);
  });
  it("sends the code page's resend, an answer with no code, as JSON once", async () => {
    const CODE = 'urn:qauth:ia:email_code:v1-rc.0';
    run(
      `<form method="post" action="${ANSWER}" data-answer>
        <input type="hidden" name="type" value="${CODE}">
        <input type="hidden" name="csrf" value="csrf-1">
        ${ALERTS}
        <button type="submit">Send a new code</button>
      </form>`,
      undefined,
      () => Response.json({ result: 'interaction', interaction: {} })
    );
    await press('Send a new code');
    await expect.poll(() => held).toEqual([RELOAD]);
    expect(answered()).toHaveLength(1);
    const [answer] = answered();
    expect(answer?.headers.get('content-type')).toBe('application/json');
    expect(await answer?.json()).toEqual({ type: CODE, csrf: 'csrf-1' });
  });
});
