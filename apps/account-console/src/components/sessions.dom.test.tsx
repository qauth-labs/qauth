// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { SessionsPage } from './sessions';
import type { ConsoleSessions } from './sessions-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const THIS = '3f2a9c1e-7b4d-4e8f-9a6b-1c2d3e4f5a6b';
const PHONE = '7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e';

const SESSIONS: ConsoleSessions = {
  items: [
    {
      id: THIS,
      current: true,
      createdAt: '2026-12-21T08:14:05Z',
      lastSeenAt: '2026-12-21T08:31:40Z',
      device: 'Firefox on Linux',
      location: { country: 'DE', region: 'Berlin' },
    },
    {
      id: PHONE,
      current: false,
      createdAt: '2026-12-18T22:05:10Z',
      lastSeenAt: '2026-12-20T23:41:00Z',
      device: 'Safari on iPhone',
    },
  ],
  more: false,
};

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** The action route answering each post with the next of `results`, and what it was sent. */
function answering(...results: ActionResult[]) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      const result = results[Math.min(bodies.length, results.length) - 1];
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

async function renderPage(sessions: ConsoleSessions = SESSIONS) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <SessionsPage sessions={sessions} csrf="check" />
      </I18nProvider>
    );
  });
}

/** The button whose text is `text`, in `scope`. */
function button(text: string, scope: ParentNode = document): HTMLButtonElement {
  const found = [...scope.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === text
  );
  if (found === undefined) throw new Error(`no button "${text}"`);
  return found;
}

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

/** Let the page's effects and the dialog's frame run; focus moves are awaited where they are checked. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

const dialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');

describe('the sessions list', () => {
  it('marks this browser’s session, says an unknown location, and ends no session of its own', async () => {
    await renderPage();
    const mine = container.querySelector(`[data-session="${THIS}"]`);
    expect(mine?.hasAttribute('data-current-session')).toBe(true);
    expect(mine?.textContent).toContain(en.t('account.sessions.this-session'));
    expect(mine?.textContent).toContain('Berlin, Germany');
    expect(mine?.querySelector('button')).toBeNull();
    const phone = container.querySelector(`[data-session="${PHONE}"]`);
    expect(phone?.textContent).toContain(en.t('account.sessions.location.unknown'));
    // The heading names the entry, and describes its button.
    const heading = phone?.querySelector('h3');
    expect(phone?.getAttribute('aria-labelledby')).toBe(heading?.id);
    expect(phone?.querySelector('button')?.getAttribute('aria-describedby')).toBe(heading?.id);
  });

  it('ends one session, takes it off the list, says so and moves the focus there', async () => {
    const bodies = answering({ kind: 'done', name: 'sessions.end', data: { ended: PHONE } });
    await renderPage();
    await press(button(en.t('account.sessions.end')));
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'sessions.end',
        input: { sessionId: PHONE },
      },
    ]);
    expect(container.querySelector(`[data-session="${PHONE}"]`)).toBeNull();
    const outcome = container.querySelector<HTMLElement>('[data-session-outcome]');
    expect(outcome?.textContent).toBe(
      en.t('account.sessions.ended', { device: 'Safari on iPhone' })
    );
    expect(outcome?.querySelector('[role="status"]')).not.toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('says a session ended already, and takes it off the list', async () => {
    answering({ kind: 'refused', status: 404, code: 'not_found', name: 'sessions.end' });
    await renderPage();
    await press(button(en.t('account.sessions.end')));
    expect(container.querySelector(`[data-session="${PHONE}"]`)).toBeNull();
    expect(container.querySelector('[data-session-outcome]')?.textContent).toBe(
      en.t('account.sessions.already-ended', { device: 'Safari on iPhone' })
    );
  });

  it('keeps a session it could not end, and never calls an undecided end not made', async () => {
    answering({ kind: 'refused', status: 502, code: 'account_api_unavailable' });
    await renderPage();
    await press(button(en.t('account.sessions.end')));
    expect(container.querySelector(`[data-session="${PHONE}"]`)).not.toBeNull();
    expect(container.querySelector('[data-session-outcome]')?.textContent).toBe(
      en.t('account.action.undecided', { errorCode: 'account_api_unavailable' })
    );
  });
});

describe('sign out everywhere', () => {
  it('asks first, in a dialog that takes the focus and gives it back when cancelled', async () => {
    const bodies = answering({ kind: 'done', name: 'sessions.endAll', data: null });
    await renderPage();
    const opener = button(en.t('account.sessions.everywhere.open'));
    await press(opener);
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(en.t('account.sessions.everywhere.dialog.title'));
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    expect(bodies).toEqual([]);

    await press(button(en.t('account.sessions.everywhere.dialog.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('opens afresh each time: this browser not kept, and no earlier answer', async () => {
    answering({ kind: 'refused', status: 502, code: 'account_api_unavailable' });
    await renderPage();
    const opener = button(en.t('account.sessions.everywhere.open'));
    await press(opener);
    await act(async () => {
      dialogOf()?.querySelector<HTMLInputElement>('input[type="checkbox"]')?.click();
    });
    await press(
      button(en.t('account.sessions.everywhere.dialog.confirm-others'), dialogOf() ?? document)
    );
    expect(dialogOf()?.textContent).toContain(
      en.t('account.action.undecided', { errorCode: 'account_api_unavailable' })
    );
    await press(button(en.t('account.sessions.everywhere.dialog.cancel'), dialogOf() ?? document));
    await press(opener);
    expect(dialogOf()?.querySelector<HTMLInputElement>('input[type="checkbox"]')?.checked).toBe(
      false
    );
    expect(dialogOf()?.textContent).not.toContain('account_api_unavailable');
  });

  it('closes on Escape, ending nothing, and gives the focus back', async () => {
    const bodies = answering({ kind: 'done', name: 'sessions.endAll', data: null });
    await renderPage();
    const opener = button(en.t('account.sessions.everywhere.open'));
    await press(opener);
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
      );
    });
    await settle();
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('signs out everywhere, this browser too, then signs out of the console', async () => {
    const bodies = answering({ kind: 'done', name: 'sessions.endAll', data: null });
    const submit = vi
      .spyOn(HTMLFormElement.prototype, 'submit')
      .mockImplementation(() => undefined);
    await renderPage();
    await press(button(en.t('account.sessions.everywhere.open')));
    await press(button(en.t('account.sessions.everywhere.dialog.confirm'), dialogOf() ?? document));
    expect(bodies.map((body) => body['name'])).toEqual(['sessions.endAll']);
    expect(submit).toHaveBeenCalledTimes(1);
    const form = submit.mock.contexts[0] as HTMLFormElement;
    expect(form.getAttribute('action')).toBe('/auth/logout');
    expect(form.getAttribute('method')).toBe('post');
    expect(new FormData(form).get('csrf')).toBe('check');
    expect(dialogOf()?.textContent).toContain(en.t('account.sessions.everywhere.signing-out'));
  });

  it('keeps this browser when asked: the everywhere-else action, and the renewal it answers', async () => {
    const bodies = answering({
      kind: 'renewSignIn',
      url: '/auth/login?returnTo=%2Fsessions%3Frenewed%3Dabc',
    });
    const submit = vi
      .spyOn(HTMLFormElement.prototype, 'submit')
      .mockImplementation(() => undefined);
    await renderPage();
    await press(button(en.t('account.sessions.everywhere.open')));
    const dialog = dialogOf();
    const keep = dialog?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    expect(keep?.checked).toBe(false);
    await act(async () => {
      keep?.click();
    });
    expect(keep?.checked).toBe(true);
    // The button says what it does now.
    await press(
      button(en.t('account.sessions.everywhere.dialog.confirm-others'), dialogOf() ?? document)
    );
    expect(bodies.map((body) => body['name'])).toEqual(['sessions.endOthers']);
    expect(submit).not.toHaveBeenCalled();
    expect(dialogOf()?.textContent).toContain(en.t('account.sessions.everywhere.renewing'));
  });

  it('says a refusal in the dialog, which stays open', async () => {
    answering({ kind: 'refused', status: 409, code: 'sign_in_not_renewed', name: 'x' });
    await renderPage();
    await press(button(en.t('account.sessions.everywhere.open')));
    await press(button(en.t('account.sessions.everywhere.dialog.confirm'), dialogOf() ?? document));
    expect(dialogOf()?.textContent).toContain(
      en.t('account.action.refused', { errorCode: 'sign_in_not_renewed' })
    );
  });
});
