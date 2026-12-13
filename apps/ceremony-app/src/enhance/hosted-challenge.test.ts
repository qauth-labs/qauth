// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { HOSTED_CHALLENGE_PROVIDERS } from '../server/challenge-frame';

/**
 * A hosted bot challenge's two scripts (#1021): the page's (`hosted-challenge.js`), run on a page
 * shaped as the challenge screen renders it, and the frame's (`challenge-frame.js`), run in a frame
 * of the challenge host. Each runs with the globals it reads handed in, so a test plays the other
 * side of every message: the frame for the page's script, the page and the provider for the
 * frame's.
 */

const PAGE_SOURCE = readFileSync(join(import.meta.dirname, 'hosted-challenge.js'), 'utf8');
const FRAME_SOURCE = readFileSync(join(import.meta.dirname, 'challenge-frame.js'), 'utf8');

const REALM = 'https://realm.example';
const CHALLENGE = 'https://challenge.example';
const SITE_KEY = '0x4AAAAAAA-site_key.1';

type Listener = (event: { data: unknown; origin: string; source: unknown }) => void;

/** Runs `source` with `globals` in place of the browser's, and returns its message listener. */
function runScript(source: string, globals: Record<string, unknown>): Listener | undefined {
  let listener: Listener | undefined;
  const names = Object.keys(globals);
  new Function(...names, 'addEventListener', source)(
    ...names.map((name) => globals[name]),
    (type: string, handler: Listener) => {
      if (type === 'message') listener = handler;
    }
  );
  return listener;
}

afterEach(() => {
  vi.useRealTimers();
  document.head.innerHTML = '';
  document.body.innerHTML = '';
});

describe('the hosted challenge’s page script', () => {
  /** The challenge page with a hosted provider's frame, as the screen renders it. */
  function page() {
    document.body.innerHTML = `
      <div role="alert" data-challenge-broken hidden>The check cannot run in this browser.</div>
      <iframe src="${CHALLENGE}/ui/challenge/" title="Check" data-challenge-frame
        data-provider="turnstile" data-site-key="${SITE_KEY}"></iframe>
      <form method="post" action="/interaction/v1-rc.0/id/answer" data-hosted-challenge>
        <input type="hidden" name="captcha_token" value="">
        <p role="status" data-challenge-status data-done="Done. Press Continue." hidden>Done. Press Continue.</p>
        <button type="submit" disabled>Continue</button>
      </form>`;
    const frame = document.querySelector('iframe') as HTMLIFrameElement;
    const frameWindow = { postMessage: vi.fn() };
    Object.defineProperty(frame, 'contentWindow', { value: frameWindow });
    vi.useFakeTimers();
    const listener = runScript(PAGE_SOURCE, {
      document,
      matchMedia: () => ({ matches: false }),
      setTimeout,
    });
    if (listener === undefined) throw new Error('the script listens for no message');
    const fromFrame = (data: unknown, origin = CHALLENGE, source: unknown = frameWindow) =>
      listener({ data, origin, source });
    return { frame, frameWindow, fromFrame };
  }

  const token = () => (document.querySelector('[name=captcha_token]') as HTMLInputElement).value;
  const button = () => document.querySelector('[type=submit]') as HTMLButtonElement;
  const status = () => document.querySelector('[data-challenge-status]') as HTMLElement;
  const broken = () => document.querySelector('[data-challenge-broken]') as HTMLElement;

  it('starts the frame, to the challenge host’s origin alone, with the provider and site key', () => {
    const { frameWindow, fromFrame } = page();
    const start = {
      type: 'qauth-challenge:start',
      provider: 'turnstile',
      siteKey: SITE_KEY,
      theme: 'light',
    };
    // Once as it runs, in case the frame was ready first; again when the frame says it is.
    expect(frameWindow.postMessage).toHaveBeenCalledWith(start, CHALLENGE);
    fromFrame({ type: 'qauth-challenge:ready' });
    expect(frameWindow.postMessage).toHaveBeenCalledTimes(2);
    expect(frameWindow.postMessage).toHaveBeenLastCalledWith(start, CHALLENGE);
  });

  it('puts the frame’s token in the form and enables Continue', () => {
    const { fromFrame } = page();
    fromFrame({ type: 'qauth-challenge:token', token: 'provider.token-value_1' });
    expect(token()).toBe('provider.token-value_1');
    expect(button().disabled).toBe(false);
    expect(status().hidden).toBe(false);
    expect(status().textContent).toBe('Done. Press Continue.');
    expect(broken().hidden).toBe(true);
  });

  it('drops a message from any other window or origin', () => {
    const { fromFrame } = page();
    const message = { type: 'qauth-challenge:token', token: 'forged' };
    fromFrame(message, REALM);
    fromFrame(message, 'null');
    fromFrame(message, CHALLENGE, {});
    fromFrame(message, CHALLENGE, window);
    expect(token()).toBe('');
    expect(button().disabled).toBe(true);
  });

  it('refuses a token that is not the step’s answer, with the error state', () => {
    for (const bad of ['', 'with space', 'a'.repeat(4097), 42, 'tab\there', 'é']) {
      const { fromFrame } = page();
      fromFrame({ type: 'qauth-challenge:token', token: bad });
      expect(token(), String(bad)).toBe('');
      expect(button().disabled).toBe(true);
      expect(broken().hidden).toBe(false);
    }
  });

  it('disables Continue again when the token expires, and shows the error state on an error', () => {
    const { fromFrame } = page();
    fromFrame({ type: 'qauth-challenge:token', token: 'first' });
    fromFrame({ type: 'qauth-challenge:expired' });
    expect(token()).toBe('');
    expect(button().disabled).toBe(true);
    expect(status().hidden).toBe(true);
    expect(broken().hidden).toBe(true);
    fromFrame({ type: 'qauth-challenge:error' });
    expect(broken().hidden).toBe(false);
    // A token after an error, such as the provider's own retry, still counts.
    fromFrame({ type: 'qauth-challenge:token', token: 'second' });
    expect(token()).toBe('second');
    expect(broken().hidden).toBe(true);
  });

  it('fits the frame to the height it asks for, within bounds', () => {
    const { frame, fromFrame } = page();
    fromFrame({ type: 'qauth-challenge:size', height: 65 });
    expect(frame.style.height).toBe('65px');
    for (const bad of [0, -1, 721, 65.5, '100', null]) {
      fromFrame({ type: 'qauth-challenge:size', height: bad });
      expect(frame.style.height, String(bad)).toBe('65px');
    }
  });

  it('shows the error state when the frame says nothing within 15 seconds', () => {
    page();
    vi.advanceTimersByTime(14_999);
    expect(broken().hidden).toBe(true);
    vi.advanceTimersByTime(1);
    expect(broken().hidden).toBe(false);
    expect(button().disabled).toBe(true);
  });

  it('keeps the page as it is once the frame has answered', () => {
    const { fromFrame } = page();
    fromFrame({ type: 'qauth-challenge:started' });
    vi.advanceTimersByTime(60_000);
    expect(broken().hidden).toBe(true);
  });

  it('does nothing on a page without a hosted challenge', () => {
    document.body.innerHTML = '<form data-pow="x"><button type="submit" disabled></button></form>';
    expect(
      runScript(PAGE_SOURCE, { document, matchMedia: () => ({ matches: false }), setTimeout })
    ).toBe(undefined);
  });
});

describe('the hosted challenge’s frame script', () => {
  interface Provider {
    render: ReturnType<typeof vi.fn>;
  }

  /** The frame's document and its script, framed by a page whose messages the test sends. */
  function frame() {
    document.body.innerHTML = '<div data-challenge-widget></div>';
    const page = { postMessage: vi.fn() };
    const frameWindow: Record<string, unknown> = {};
    const observed: Element[] = [];
    class FakeResizeObserver {
      private readonly callback: () => void;
      constructor(callback: () => void) {
        this.callback = callback;
      }
      observe(element: Element) {
        observed.push(element);
        this.callback();
      }
    }
    const listener = runScript(FRAME_SOURCE, {
      parent: page,
      window: frameWindow,
      document,
      ResizeObserver: FakeResizeObserver,
    });
    if (listener === undefined) throw new Error('the script listens for no message');
    const fromPage = (data: unknown, origin = REALM, source: unknown = page) =>
      listener({ data, origin, source });
    const start = (extra: Record<string, unknown> = {}) =>
      fromPage({
        type: 'qauth-challenge:start',
        provider: 'turnstile',
        siteKey: SITE_KEY,
        theme: 'dark',
        ...extra,
      });
    /** The provider's script, as the frame appended it, loaded: its API in place as `name`. */
    const load = (name: string, render = vi.fn()): Provider => {
      const provider: Provider = { render };
      frameWindow[name] = provider;
      (frameWindow['qauthChallengeLoaded'] as () => void)();
      return provider;
    };
    return { page, fromPage, start, load, observed };
  }

  const scripts = () =>
    [...document.head.querySelectorAll('script')].map((script) => script.getAttribute('src'));
  const messages = (page: { postMessage: ReturnType<typeof vi.fn> }) =>
    page.postMessage.mock.calls.map(([message, origin]) => ({ message, origin }));

  it('says it is ready with nothing in the message', () => {
    const { page } = frame();
    expect(messages(page)).toEqual([{ message: { type: 'qauth-challenge:ready' }, origin: '*' }]);
  });

  it('loads Turnstile’s script, renders it, and sends its token to the page’s origin alone', () => {
    const { page, start, load, observed } = frame();
    start();
    expect(scripts()).toEqual([
      'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=qauthChallengeLoaded',
    ]);
    const turnstile = load('turnstile');
    expect(turnstile.render).toHaveBeenCalledOnce();
    const [widget, options] = turnstile.render.mock.calls[0] as [Element, Record<string, unknown>];
    expect(widget).toBe(document.querySelector('[data-challenge-widget]'));
    expect(observed).toEqual([widget]);
    expect(options).toMatchObject({ sitekey: SITE_KEY, theme: 'dark' });
    expect(options).not.toHaveProperty('open-callback');
    (options['callback'] as (token: string) => void)('turnstile-token');
    (options['expired-callback'] as () => void)();
    (options['error-callback'] as () => void)();
    expect(messages(page).slice(1)).toEqual([
      { message: { type: 'qauth-challenge:started' }, origin: REALM },
      { message: { type: 'qauth-challenge:size', height: 0 }, origin: REALM },
      { message: { type: 'qauth-challenge:token', token: 'turnstile-token' }, origin: REALM },
      { message: { type: 'qauth-challenge:expired' }, origin: REALM },
      { message: { type: 'qauth-challenge:error' }, origin: REALM },
    ]);
  });

  it('loads hCaptcha’s script, and asks for room while its picture challenge is open', () => {
    const { page, start, load } = frame();
    start({ provider: 'hcaptcha', theme: 'light' });
    expect(scripts()).toEqual([
      'https://js.hcaptcha.com/1/api.js?render=explicit&recaptchacompat=off&onload=qauthChallengeLoaded',
    ]);
    const hcaptcha = load('hcaptcha');
    const [, options] = hcaptcha.render.mock.calls[0] as [Element, Record<string, unknown>];
    expect(options).toMatchObject({ sitekey: SITE_KEY, theme: 'light' });
    (options['open-callback'] as () => void)();
    (options['close-callback'] as () => void)();
    expect(messages(page).slice(-2)).toEqual([
      { message: { type: 'qauth-challenge:size', height: 600 }, origin: REALM },
      { message: { type: 'qauth-challenge:size', height: 0 }, origin: REALM },
    ]);
  });

  it('takes the first start from the page that frames it alone', () => {
    const { page, fromPage, start } = frame();
    // Another window, an opaque origin and another message are not a start.
    fromPage(
      { type: 'qauth-challenge:start', provider: 'turnstile', siteKey: SITE_KEY },
      REALM,
      {}
    );
    fromPage({ type: 'qauth-challenge:start', provider: 'turnstile', siteKey: SITE_KEY }, 'null');
    fromPage({ type: 'qauth-challenge:token', token: 'x' });
    fromPage('qauth-challenge:start');
    expect(scripts()).toEqual([]);
    expect(page.postMessage).toHaveBeenCalledOnce();
    start();
    // A second start, from another origin even, changes nothing.
    start({ provider: 'hcaptcha' });
    fromPage(
      { type: 'qauth-challenge:start', provider: 'hcaptcha', siteKey: SITE_KEY },
      'https://other.example'
    );
    expect(scripts()).toHaveLength(1);
    expect(messages(page).every(({ origin }) => origin === '*' || origin === REALM)).toBe(true);
  });

  it('says it failed for a provider it does not know, or a site key that is not one', () => {
    for (const extra of [
      { provider: 'example' },
      { provider: 'constructor' },
      { provider: '__proto__' },
      { siteKey: 'with space' },
      { siteKey: '' },
      { siteKey: 'a'.repeat(257) },
      { siteKey: 42 },
    ]) {
      document.head.innerHTML = '';
      const { page, start } = frame();
      start(extra);
      expect(scripts(), JSON.stringify(extra)).toEqual([]);
      expect(messages(page).slice(1)).toEqual([
        { message: { type: 'qauth-challenge:started' }, origin: REALM },
        { message: { type: 'qauth-challenge:error' }, origin: REALM },
      ]);
    }
  });

  it('says it failed when the provider’s script does not load or render', () => {
    const { page, start } = frame();
    start();
    (document.head.querySelector('script') as HTMLScriptElement).dispatchEvent(new Event('error'));
    expect(messages(page).at(-1)).toEqual({
      message: { type: 'qauth-challenge:error' },
      origin: REALM,
    });

    document.head.innerHTML = '';
    const again = frame();
    again.start();
    again.load(
      'turnstile',
      vi.fn(() => {
        throw new Error('render failed');
      })
    );
    expect(messages(again.page).at(-1)).toEqual({
      message: { type: 'qauth-challenge:error' },
      origin: REALM,
    });
  });

  it('runs only in a frame', () => {
    document.body.innerHTML = '<div data-challenge-widget></div>';
    const top = { postMessage: vi.fn() };
    expect(
      runScript(FRAME_SOURCE, { parent: top, window: top, document, ResizeObserver: undefined })
    ).toBe(undefined);
    expect(top.postMessage).not.toHaveBeenCalled();
  });

  it('knows the providers the server lets the page frame, and no other', () => {
    const table = FRAME_SOURCE.slice(
      FRAME_SOURCE.indexOf('const PROVIDERS = {'),
      FRAME_SOURCE.indexOf('};', FRAME_SOURCE.indexOf('const PROVIDERS = {'))
    );
    const names = [...table.matchAll(/^ {4}([a-z]+): \{$/gm)].map(([, name]) => name);
    expect(names).toEqual([...HOSTED_CHALLENGE_PROVIDERS]);
  });
});
