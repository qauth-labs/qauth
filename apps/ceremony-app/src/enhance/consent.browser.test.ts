import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ConsentScreen } from '../screens/consent/consent-screen';
import SOURCE from './consent.js?raw';

/**
 * The consent page's script (`consent.js`), run on the page the consent renders. The page's
 * visibility and focus are the test's, and so is the clock.
 */

const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';

const READ: Interaction = {
  step: CONSENT,
  alternatives: [],
  params: {
    [CONSENT]: {
      scopes: [],
      resources: [],
      audience: [],
      remember_default: true,
    },
  },
  csrf: 'csrf-1',
  brand: { font: 'inter', darkMode: 'disabled' },
  expiresAt: '2030-01-01T10:04:30Z',
} as never;

const button = (decision: string) =>
  document.querySelector(`button[value="${decision}"]`) as HTMLButtonElement;

/** Whether Allow says it waits. */
const held = () => button('allow').getAttribute('aria-disabled') === 'true';

let sent: string[] = [];
const page = { hidden: false, focus: true };
/** The script's listeners end with the test: they are on the window and the document. */
let listeners: AbortController;

const record = (event: SubmitEvent) => {
  if (event.defaultPrevented) return;
  event.preventDefault();
  sent.push((event.submitter as HTMLButtonElement).value);
};

beforeEach(() => {
  vi.useFakeTimers();
  sent = [];
  page.hidden = false;
  page.focus = true;
  listeners = new AbortController();
  for (const target of [window, document]) {
    const add = target.addEventListener.bind(target);
    vi.spyOn(target, 'addEventListener').mockImplementation(((
      type: string,
      listener: () => void
    ) => add(type, listener, { signal: listeners.signal })) as never);
  }
  vi.spyOn(document, 'hidden', 'get').mockImplementation(() => page.hidden);
  vi.spyOn(document, 'hasFocus').mockImplementation(() => page.focus);
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(ConsentScreen, {
        interactionId: 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU',
        interaction: READ,
      }),
    })
  );
  document.body.addEventListener('submit', record);
});

afterEach(() => {
  listeners.abort();
  document.body.removeEventListener('submit', record);
  vi.restoreAllMocks();
  vi.useRealTimers();
  document.body.innerHTML = '';
});

const run = () => new Function(SOURCE)();

describe('the consent script', () => {
  it('sends nothing for a press on Allow in the page’s first moments, then lets it go', () => {
    run();
    button('allow').click();
    vi.advanceTimersByTime(900);
    button('allow').click();
    expect(sent).toEqual([]);

    vi.advanceTimersByTime(100);
    button('allow').click();
    expect(sent).toEqual(['allow']);
  });

  it('takes Deny at once', () => {
    run();
    button('deny').click();
    expect(sent).toEqual(['deny']);
  });

  it('holds Allow back again when another window was over the page', () => {
    run();
    vi.advanceTimersByTime(1000);
    page.focus = false;
    window.dispatchEvent(new Event('blur'));
    vi.advanceTimersByTime(60_000);
    button('allow').click();

    page.focus = true;
    window.dispatchEvent(new Event('focus'));
    button('allow').click();
    expect(sent).toEqual([]);

    vi.advanceTimersByTime(1000);
    button('allow').click();
    expect(sent).toEqual(['allow']);
  });

  it('counts no time while the page is hidden, and waits on after a press', () => {
    page.hidden = true;
    run();
    vi.advanceTimersByTime(60_000);
    expect(held()).toBe(true);

    page.hidden = false;
    document.dispatchEvent(new Event('visibilitychange'));
    vi.advanceTimersByTime(900);
    window.dispatchEvent(new Event('pointerdown'));
    vi.advanceTimersByTime(400);
    expect(held()).toBe(true);
    vi.advanceTimersByTime(100);
    expect(held()).toBe(false);
  });

  it('works in a browser that reports no focus, a second after a press on the page', () => {
    page.focus = false;
    run();
    vi.advanceTimersByTime(60_000);
    expect(held()).toBe(true);
    window.dispatchEvent(new Event('pointerdown'));
    vi.advanceTimersByTime(1000);
    expect(held()).toBe(false);
  });

  it('opens to a person whose presses are slow, and stays held under quick ones', () => {
    run();
    for (let press = 0; press < 20; press += 1) {
      window.dispatchEvent(new Event('pointerdown'));
      vi.advanceTimersByTime(300);
    }
    expect(held()).toBe(true);
    vi.advanceTimersByTime(300);
    expect(held()).toBe(false);
  });

  it('keeps Allow in the tab order and the focus where it is while it waits', () => {
    window.focus();
    run();
    expect(button('allow').disabled).toBe(false);
    button('allow').focus();
    window.dispatchEvent(new Event('blur'));
    window.dispatchEvent(new Event('focus'));
    expect(document.activeElement).toBe(button('allow'));
    button('deny').focus();
    vi.advanceTimersByTime(1000);
    expect(held()).toBe(false);
    expect(document.activeElement).toBe(button('deny'));
  });
});
