import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { DeviceConfirmScreen } from '../screens/device/confirm-screen';
import HOLD from './consent.js?raw';
import SOURCE from './device-confirm.js?raw';

/**
 * The device confirmation page's script (`device-confirm.js`), run on the page
 * the confirmation renders, with the personal read (`window.qauthPersonal`,
 * which the sign-in script keeps) given as the test's. The consent page's script
 * (`consent.js`), which the page loads before it, runs too: it holds Continue
 * for a second once the script lets it go.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const DEVICE_CONFIRM = 'urn:qauth:ia:device_confirm:v1-rc.0';

const READ: Interaction = {
  step: DEVICE_CONFIRM,
  alternatives: [],
  params: {
    [DEVICE_CONFIRM]: {
      user_code: 'WDJB-MJHT',
      requested_at: '2030-01-01T10:00:00Z',
    },
  },
  csrf: 'csrf-1',
  brand: { font: 'inter', darkMode: 'disabled' },
  expiresAt: '2030-01-01T10:04:30Z',
};

const one = (name: string) =>
  document.querySelector(`[data-device-${name}]`) as HTMLElement;
const button = (decision: string) =>
  document.querySelector(`button[value="${decision}"]`) as HTMLButtonElement;
/** The rows as a person reads them: the label, the value and, when it shows, who declared it. */
const rows = () =>
  [...one('details').querySelectorAll('div')].map((row) =>
    [...row.children]
      .filter((cell) => !(cell as HTMLElement).hidden)
      .map((c) => c.textContent)
  );
const settle = () => vi.advanceTimersByTimeAsync(0);

/** The page as the server renders it, in `lang`, with the script run on it. */
function run(personal: unknown, lang = 'en'): void {
  document.documentElement.lang = lang;
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(DeviceConfirmScreen, {
        interactionId: ID,
        interaction: READ,
      }),
    })
  );
  (window as { qauthPersonal?: unknown }).qauthPersonal = personal;
  new Function(HOLD)();
  new Function(SOURCE)();
}

/** Whether Continue says it waits. */
const held = () => button('confirm').getAttribute('aria-disabled') === 'true';

/** The scripts' listeners end with the test: they are on the window and the document. */
let listeners: AbortController;

beforeEach(() => {
  vi.useFakeTimers();
  listeners = new AbortController();
  for (const target of [window, document]) {
    const add = target.addEventListener.bind(target);
    vi.spyOn(target, 'addEventListener').mockImplementation(((
      type: string,
      listener: () => void
    ) => add(type, listener, { signal: listeners.signal })) as never);
  }
  vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
});

afterEach(() => {
  listeners.abort();
  vi.restoreAllMocks();
  vi.useRealTimers();
  document.body.innerHTML = '';
  delete (window as { qauthPersonal?: unknown }).qauthPersonal;
});

describe('the device confirmation script (#661)', () => {
  it('holds Continue back until where the request came from is on the page', async () => {
    run(
      Promise.resolve({
        location: { country: 'DE', region: 'Bavaria' },
        network: { asn: 64500, name: 'Example Broadband' },
        user_agent: 'ExampleTV/4.2 (Linux; Android 14)',
      })
    );
    expect(button('confirm').disabled).toBe(true);
    expect(button('deny').disabled).toBe(false);
    expect(one('loading').hidden).toBe(false);
    for (const name of ['loaded', 'details', 'failed', 'text']) {
      expect(one(name).hidden, name).toBe(true);
    }
    await settle();

    expect(rows()).toEqual([
      [
        'Location',
        'Bavaria, Germany',
        'Approximate, from the device’s network address',
      ],
      [
        'Network',
        'Example Broadband, AS64500',
        'The name the network gives itself',
      ],
      [
        'Device',
        'ExampleTV/4.2 (Linux; Android 14)',
        'What the device says it is, not checked',
      ],
    ]);
    expect(button('confirm').disabled).toBe(false);
    expect(one('details').hidden).toBe(false);
    for (const name of ['loading', 'failed', 'text'])
      expect(one(name).hidden, name).toBe(true);
    // A screen reader hears that they came, in the region that said they were loading.
    const status = document.querySelector('[role="status"]') as HTMLElement;
    expect(status.contains(one('loading'))).toBe(true);
    expect(status.contains(one('loaded'))).toBe(true);
    expect(one('loaded').hidden).toBe(false);
  });

  it('says what is unknown, and shows the part of a row that is known', async () => {
    run(Promise.resolve({}));
    await settle();
    expect(rows()).toEqual([
      ['Location', 'Location unknown'],
      ['Network', 'Network unknown'],
      ['Device', 'Device unknown'],
    ]);
    expect(button('confirm').disabled).toBe(false);

    run(
      Promise.resolve({ location: { country: 'NL' }, network: { asn: 64500 } })
    );
    await settle();
    expect(rows().map(([, value]) => value)).toEqual([
      'Netherlands',
      'AS64500',
      'Device unknown',
    ]);
  });

  it('names the country in the page’s language', async () => {
    run(Promise.resolve({ location: { country: 'DE' } }), 'de');
    await settle();
    expect(rows()[0]?.[1]).toBe('Deutschland');
  });

  it('shows what the device sent as text, never as markup', async () => {
    run(Promise.resolve({ user_agent: '<img src=x onerror=alert(1)>' }));
    await settle();
    expect(one('user-agent').textContent).toBe('<img src=x onerror=alert(1)>');
    expect(document.querySelector('img')).toBeNull();
  });

  it.each([
    ['brought nothing', Promise.resolve(undefined)],
    ['was never made', undefined],
  ])(
    'holds Continue back when the read %s, with a way to try again',
    async (_, personal) => {
      run(personal);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(one('failed').hidden).toBe(false);
      for (const name of ['loading', 'loaded', 'details', 'text']) {
        expect(one(name).hidden, name).toBe(true);
      }
      expect(button('confirm').disabled).toBe(true);
      expect(button('deny').disabled).toBe(false);
      const again = one('failed').querySelector('a');
      expect(again?.textContent).toBe('Try again');
      expect(again?.getAttribute('href')).toBe(`/ui/interaction/${ID}`);
    }
  );

  it('holds Continue back when what the read brought cannot be drawn', async () => {
    run(Promise.resolve({ location: { country: 'not a country' } }));
    await settle();
    expect(one('failed').hidden).toBe(false);
    expect(one('details').hidden).toBe(true);
    expect(button('confirm').disabled).toBe(true);
  });

  it('gives up on a read that does not end, and takes it when it comes after all', async () => {
    let answer: (own: unknown) => void = () => undefined;
    run(new Promise((resolve) => (answer = resolve)));
    await vi.advanceTimersByTimeAsync(9_999);
    expect(one('failed').hidden).toBe(true);
    await vi.advanceTimersByTimeAsync(1);
    expect(one('failed').hidden).toBe(false);
    expect(button('confirm').disabled).toBe(true);

    answer({ user_agent: 'ExampleTV/4.2' });
    await settle();
    expect(one('failed').hidden).toBe(true);
    expect(one('user-agent').textContent).toBe('ExampleTV/4.2');
    expect(button('confirm').disabled).toBe(false);
  });

  it('takes no press on Continue in the first second the details are on the page', async () => {
    const sent: string[] = [];
    const record = (event: SubmitEvent) => {
      if (event.defaultPrevented) return;
      event.preventDefault();
      sent.push((event.submitter as HTMLButtonElement).value);
    };
    document.body.addEventListener('submit', record);
    try {
      let answer: (own: unknown) => void = () => undefined;
      run(new Promise((resolve) => (answer = resolve)));
      // The page was in front of the person for longer than that before they came.
      await vi.advanceTimersByTimeAsync(5_000);
      answer({});
      await settle();
      expect(held()).toBe(true);
      button('confirm').click();
      await vi.advanceTimersByTimeAsync(900);
      button('confirm').click();
      expect(sent).toEqual([]);

      await vi.advanceTimersByTimeAsync(100);
      expect(held()).toBe(false);
      button('confirm').click();
      expect(sent).toEqual(['confirm']);
    } finally {
      document.body.removeEventListener('submit', record);
    }
  });

  it('holds Continue again when another window was over the page, and never Deny', async () => {
    run(Promise.resolve({}));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(held()).toBe(false);
    window.dispatchEvent(new Event('blur'));
    expect(held()).toBe(true);
    expect(button('deny').getAttribute('aria-disabled')).toBeNull();
    window.dispatchEvent(new Event('focus'));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(held()).toBe(false);
  });

  it('never sends the form', async () => {
    const submitted = vi
      .spyOn(HTMLFormElement.prototype, 'submit')
      .mockImplementation(() => undefined);
    const requested = vi
      .spyOn(HTMLFormElement.prototype, 'requestSubmit')
      .mockImplementation(() => undefined);
    run(Promise.resolve({}));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(submitted).not.toHaveBeenCalled();
    expect(requested).not.toHaveBeenCalled();
  });
});
