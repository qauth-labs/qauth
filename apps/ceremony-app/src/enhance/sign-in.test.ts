// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The sign-in screens' script (`sign-in.js`), run on a page shaped as the
 * screens render it, with `fetch` and `location` stubbed.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'sign-in.js'), 'utf8');
const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const PERSONAL = `/interaction/v1-rc.0/${ID}/personal`;

/** Whether `request` is the personal read. */
const isPersonal = (request: Request) => new URL(request.url).pathname === PERSONAL;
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
let location: { assign: ReturnType<typeof vi.fn>; reload: ReturnType<typeof vi.fn> };

/** Draw `html`, answer the API with `personal` and `answer`, and run the script. */
function run(html: string, personal: unknown, answer: Answer = () => new Response(null)) {
  document.documentElement.lang = 'en';
  document.body.innerHTML = html;
  calls = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const request = new Request(new URL(input, 'http://realm.test'), init);
    calls.push(request);
    if (isPersonal(request)) {
      return personal === undefined ? new Response('{}', { status: 403 }) : Response.json(personal);
    }
    return answer(request);
  });
  location = { assign: vi.fn(), reload: vi.fn() };
  vi.stubGlobal('location', location);
  new Function(SOURCE)();
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function submit(): void {
  const form = document.querySelector('form') as HTMLFormElement;
  form.dispatchEvent(new Event('submit', { cancelable: true }));
}

const alert = (status: string) =>
  document.querySelector(`[data-answer-alert="${status}"]`) as HTMLElement;

beforeEach(() => {
  // jsdom resolves the form's action against the page's URL.
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
});

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

describe('the sign-in script', () => {
  describe('fills in the personal data', () => {
    it('puts the request’s login_hint in an empty identifier field', async () => {
      run(IDENTIFIER_PAGE, {
        step: IDENTIFIER,
        data: { [IDENTIFIER]: { login_hint: 'alice@example.com' } },
      });
      await settle();
      expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
      expect(calls[0]?.headers.get('accept')).toBe('application/json');
      expect((document.querySelector('[name=login_hint]') as HTMLInputElement).value).toBe(
        'alice@example.com'
      );
    });

    it('never replaces what the person typed', async () => {
      document.body.innerHTML = '';
      run(IDENTIFIER_PAGE, {
        step: IDENTIFIER,
        data: { [IDENTIFIER]: { login_hint: 'alice@example.com' } },
      });
      (document.querySelector('[name=login_hint]') as HTMLInputElement).value = 'bob@example.com';
      await settle();
      expect((document.querySelector('[name=login_hint]') as HTMLInputElement).value).toBe(
        'bob@example.com'
      );
    });

    it('names the account on the password page, for the person and the password manager', async () => {
      run(PASSWORD_PAGE, {
        step: PASSWORD,
        data: { [PASSWORD]: { identifier: 'alice@example.com' } },
      });
      await settle();
      const line = document.querySelector('[data-personal-line]') as HTMLElement;
      expect(line.hidden).toBe(false);
      expect(line.textContent).toBe('Signing in as alice@example.com');
      expect((document.querySelector('[autocomplete=username]') as HTMLInputElement).value).toBe(
        'alice@example.com'
      );
    });

    it('names the signed-in account on the consent page, and leaves its forms to post', async () => {
      run(CONSENT_PAGE, {
        step: CONSENT,
        data: { [CONSENT]: { identifier: 'alice@example.com' } },
      });
      await settle();
      expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
      const line = document.querySelector('[data-personal-line]') as HTMLElement;
      expect(line.hidden).toBe(false);
      expect(line.textContent).toBe('Signed in as alice@example.com');
      // No form is marked data-answer: a press is the browser's own post.
      const form = document.querySelectorAll('form')[1] as HTMLFormElement;
      const event = new Event('submit', { cancelable: true });
      form.dispatchEvent(event);
      expect(event.defaultPrevented).toBe(false);
      expect(calls).toHaveLength(1);
    });

    it('leaves the page as it is when the read is refused or is another step’s', async () => {
      run(PASSWORD_PAGE, undefined);
      await settle();
      expect((document.querySelector('[data-personal-line]') as HTMLElement).hidden).toBe(true);

      run(PASSWORD_PAGE, { step: IDENTIFIER, data: { [IDENTIFIER]: {} } });
      await settle();
      expect((document.querySelector('[data-personal-line]') as HTMLElement).hidden).toBe(true);
    });
  });

  describe('sends the answer', () => {
    it('as JSON, once, and follows a redirect result', async () => {
      let release: (response: Response) => void = () => undefined;
      run(PASSWORD_PAGE, undefined, () => new Promise((resolve) => (release = resolve)));
      (document.querySelector('[name=password]') as HTMLInputElement).value = 'hunter2 hunter2';
      submit();
      submit();
      await settle();
      const answers = calls.filter((request) => !isPersonal(request));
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
      release(Response.json({ result: 'redirect', location: 'https://app.example/cb?code=x' }));
      await settle();
      await settle();
      expect(location.assign).toHaveBeenCalledWith('https://app.example/cb?code=x');
    });

    it('reloads the page for the next step', async () => {
      run(IDENTIFIER_PAGE, undefined, () => Response.json({ result: 'step', interaction: {} }));
      submit();
      await settle();
      await settle();
      expect(location.reload).toHaveBeenCalled();
    });

    it('shows a throttled answer with its wait, keeping what was typed', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () => new Response('{}', { status: 429, headers: { 'retry-after': '30' } })
      );
      const field = document.querySelector('[name=login_hint]') as HTMLInputElement;
      field.value = 'alice@example.com';
      submit();
      await settle();
      await settle();
      expect(alert('429').hidden).toBe(false);
      expect(alert('503').hidden).toBe(true);
      expect(alert('429').textContent).toContain('You can try again in 30 seconds.');
      expect(field.value).toBe('alice@example.com');
      expect(location.reload).not.toHaveBeenCalled();
      // The form can be sent again.
      submit();
      await settle();
      expect(calls.filter((request) => !isPersonal(request))).toHaveLength(2);
    });

    it('says a long wait in minutes', async () => {
      run(
        IDENTIFIER_PAGE,
        undefined,
        () => new Response('{}', { status: 429, headers: { 'retry-after': '900' } })
      );
      submit();
      await settle();
      await settle();
      expect(alert('429').textContent).toContain('You can try again in 15 minutes.');
    });

    it('keeps the general wait when the answer names none', async () => {
      run(IDENTIFIER_PAGE, undefined, () => new Response('{}', { status: 429 }));
      submit();
      await settle();
      await settle();
      expect(alert('429').textContent).toContain('You can try again in a little while.');
    });

    it('shows the unavailable message for a 503 and for no answer at all', async () => {
      run(IDENTIFIER_PAGE, undefined, () => new Response('{}', { status: 503 }));
      submit();
      await settle();
      await settle();
      expect(alert('503').hidden).toBe(false);
      expect(alert('429').hidden).toBe(true);

      run(IDENTIFIER_PAGE, undefined, () => Promise.reject(new TypeError('offline')));
      submit();
      await settle();
      await settle();
      expect(alert('503').hidden).toBe(false);
    });

    it('reloads the page for any other answer', async () => {
      run(IDENTIFIER_PAGE, undefined, () => new Response('{}', { status: 410 }));
      submit();
      await settle();
      await settle();
      expect(location.reload).toHaveBeenCalled();
    });
  });

  describe('carries a restart notice across the reload (#1081)', () => {
    const NOTICES = `
      <div role="alert" data-restart-notice="code_burned" hidden>Too many wrong codes</div>
      <div role="alert" data-restart-notice="expired" hidden>The sign-in took too long</div>`;
    const notice = (code: string) =>
      document.querySelector(`[data-restart-notice="${code}"]`) as HTMLElement;

    beforeEach(() => sessionStorage.clear());

    it('keeps the notice of a JSON answer that started the sign-in again, and shows it once', async () => {
      run(PASSWORD_PAGE, undefined, () =>
        Response.json({ result: 'step', interaction: { step: IDENTIFIER, notice: 'expired' } })
      );
      submit();
      await settle();
      await settle();
      expect(location.reload).toHaveBeenCalled();

      // The reloaded page: the first step, with every notice held hidden.
      run(NOTICES + IDENTIFIER_PAGE, undefined);
      expect(notice('expired').hidden).toBe(false);
      expect(notice('code_burned').hidden).toBe(true);
      expect(sessionStorage.length).toBe(0);

      run(NOTICES + IDENTIFIER_PAGE, undefined);
      expect(notice('expired').hidden).toBe(true);
    });

    it('keeps nothing for a next step with no notice', async () => {
      run(IDENTIFIER_PAGE, undefined, () =>
        Response.json({ result: 'step', interaction: { step: PASSWORD } })
      );
      submit();
      await settle();
      await settle();
      expect(sessionStorage.length).toBe(0);
    });

    it('shows no notice another interaction’s answer kept', () => {
      sessionStorage.setItem(
        'qauth-notice',
        'http://realm.test/interaction/v1-rc.0/other/answer expired'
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

  describe('the code page\'s "Send a new code"', () => {
    const CODE = 'urn:qauth:ia:email_code:v1-rc.0';
    const codePage = (wait: number) => `
      <form method="post" action="${ANSWER}" data-answer>
        <input type="hidden" name="type" value="${CODE}">
        <input type="hidden" name="csrf" value="csrf-1">
        <input name="otp">
        <button type="submit">Verify</button>
      </form>
      <form method="post" action="${ANSWER}" data-answer>
        <input type="hidden" name="type" value="${CODE}">
        <input type="hidden" name="csrf" value="csrf-1">
        <p id="resend-wait" data-resend-wait>You can ask for a new code in ${wait} seconds.</p>
        ${ALERTS}
        <button type="submit" data-resend-after="${wait}" aria-describedby="resend-wait">Send a new code</button>
      </form>`;
    const resend = () => document.querySelector('[data-resend-after]') as HTMLButtonElement;

    afterEach(() => {
      vi.useRealTimers();
    });

    it("is disabled until the read's resend_after has passed, then works", () => {
      vi.useFakeTimers({ toFake: ['setTimeout'] });
      run(codePage(60), undefined);
      expect(resend().disabled).toBe(true);
      vi.advanceTimersByTime(59_000);
      expect(resend().disabled).toBe(true);
      expect((document.querySelector('[data-resend-wait]') as HTMLElement).hidden).toBe(false);
      vi.advanceTimersByTime(1_000);
      expect(resend().disabled).toBe(false);
      expect((document.querySelector('[data-resend-wait]') as HTMLElement).hidden).toBe(true);
      expect(resend().hasAttribute('aria-describedby')).toBe(false);
    });

    it('works at once when a new code is due', () => {
      run(codePage(0), undefined);
      expect(resend().disabled).toBe(false);
    });

    it('sends the step with no code once it works, which asks for a new one', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout'] });
      run(codePage(1), undefined, () => Response.json({ result: 'interaction', interaction: {} }));
      vi.advanceTimersByTime(1_000);
      vi.useRealTimers();
      const form = resend().form as HTMLFormElement;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
      await settle();
      const answer = calls.find((request) => !isPersonal(request));
      expect(await answer?.json()).toEqual({ type: CODE, csrf: 'csrf-1' });
      expect(location.reload).toHaveBeenCalled();
    });
  });
});
