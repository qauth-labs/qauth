// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { type PasskeyOutcome, PasskeysPage } from './passkeys';
import type { ConsolePasskeys } from './passkeys-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const PHONE = '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b';
const KEY = '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5c';
const NEW = '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5e';

const PHONE_PASSKEY = {
  id: PHONE,
  nickname: 'Phone',
  provider: 'Example Passkey Manager',
  backedUp: true,
  createdAt: '2026-10-02T09:30:00Z',
  lastUsedAt: '2026-12-21T08:14:05Z',
} as const;

const PASSKEYS: ConsolePasskeys = {
  items: [
    {
      id: KEY,
      nickname: 'Blue security key',
      backedUp: false,
      createdAt: '2026-11-18T16:45:12Z',
      lastUsedAt: null,
    },
    PHONE_PASSKEY,
  ],
  more: false,
  available: true,
  passwordSet: true,
};

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', '/security/passkeys');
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

async function renderPage(passkeys: ConsolePasskeys = PASSKEYS, preview?: PasskeyOutcome) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <PasskeysPage
          passkeys={passkeys}
          csrf="check"
          {...(preview === undefined ? {} : { preview })}
        />
      </I18nProvider>
    );
  });
  await settle();
}

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
async function renderResumed(search: string, result: ActionResult, passkeys = PASSKEYS) {
  window.history.replaceState(null, '', `/security/passkeys?${search}`);
  const post = vi.fn<ActionPost>(async () => result);
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <PasskeysPage passkeys={passkeys} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
  });
  await settle();
  return post;
}

/** The button whose text is `text`, in `scope`. */
function button(text: string, scope: ParentNode = document): HTMLButtonElement {
  const found = [...scope.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === text
  );
  if (found === undefined) throw new Error(`no button "${text}"`);
  return found;
}

/** The Rename or Remove button of one passkey. */
function buttonOf(passkeyId: string, text: string): HTMLButtonElement {
  const entry = container.querySelector(`[data-passkey="${passkeyId}"]`);
  if (entry === null) throw new Error(`no passkey ${passkeyId}`);
  return button(text, entry);
}

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

/** Let the page's effects and the dialog's frames run; focus moves are awaited where they are checked. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

const dialogOf = () => document.querySelector<HTMLElement>('[role="dialog"]');
const alertDialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const outcomeText = () => container.querySelector('[data-passkey-outcome]')?.textContent;

describe('the passkey list', () => {
  it('names each entry by its heading, which describes its buttons', async () => {
    await renderPage();
    const phone = container.querySelector(`[data-passkey="${PHONE}"]`);
    const heading = phone?.querySelector('h3');
    expect(heading?.textContent).toBe('Phone');
    expect(phone?.getAttribute('aria-labelledby')).toBe(heading?.id);
    for (const text of [en.t('account.passkeys.rename'), en.t('account.passkeys.remove')]) {
      expect(buttonOf(PHONE, text).getAttribute('aria-describedby')).toBe(heading?.id);
    }
    // Once the page runs, Add a passkey is enabled.
    expect(button(en.t('account.passkeys.add.button')).disabled).toBe(false);
  });

  it('marks the only passkey of an account with no password as its only way in', async () => {
    await renderPage({ ...PASSKEYS, items: [PHONE_PASSKEY], passwordSet: false });
    expect(container.querySelector('[data-only-way-in]')?.textContent).toBe(
      en.t('account.passkeys.only-way')
    );
  });
});

describe('adding a passkey', () => {
  it('runs the add action and follows the realm’s set-up', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign, href: window.location.href });
    const url = '/auth/login?action=setup_passkey&returnTo=%2Fsecurity%2Fpasskeys%3Frenewed%3Dabc';
    const bodies = answering({ kind: 'setUpPasskey', url });
    await renderPage();
    await press(button(en.t('account.passkeys.add.button')));
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/security/passkeys',
        action: 'run',
        name: 'passkeys.add',
      },
    ]);
    expect(assign).toHaveBeenCalledWith(url);
  });

  it('says why it cannot add, when the realm refuses', async () => {
    answering({ kind: 'refused', status: 409, code: 'passkeys_unavailable', name: 'passkeys.add' });
    await renderPage();
    await press(button(en.t('account.passkeys.add.button')));
    expect(container.querySelector('[data-add-passkey]')?.textContent).toContain(
      en.t('account.passkeys.unavailable')
    );
  });

  it('names the new passkey back from the set-up, and the recovery codes of a first factor', async () => {
    const withNew: ConsolePasskeys = {
      ...PASSKEYS,
      items: [
        {
          id: NEW,
          nickname: 'Firefox on Linux',
          backedUp: false,
          createdAt: '2026-12-21T08:20:00Z',
          lastUsedAt: null,
        },
      ],
    };
    await renderResumed(
      'renewed=AAAAAAAAAAAAAAAAAAAAAA',
      { kind: 'done', name: 'passkeys.add', data: { known: [], firstFactor: true } },
      withNew
    );
    expect(outcomeText()).toBe(
      `${en.t('account.passkeys.added', { passkey: 'Firefox on Linux' })} ${en.t(
        'account.passkeys.added.recovery-codes'
      )}`
    );
  });

  it('says no passkey was added when the set-up came back with none new', async () => {
    await renderResumed('renewed=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'done',
      name: 'passkeys.add',
      data: { known: [KEY, PHONE], firstFactor: false },
    });
    expect(outcomeText()).toBe(en.t('account.passkeys.none-added'));
  });
});

describe('renaming a passkey', () => {
  it('opens a dialog with its name, which gives the focus back to Rename when cancelled', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(PHONE, en.t('account.passkeys.rename'));
    await press(opener);
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(en.t('account.passkeys.rename.title'));
    const field = dialog?.querySelector<HTMLInputElement>('input[name="nickname"]');
    expect(field?.value).toBe('Phone');
    expect(field?.maxLength).toBe(64);
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.passkeys.rename.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('says a name it cannot take under the field, and sends nothing', async () => {
    const bodies = answering();
    await renderPage();
    await press(buttonOf(PHONE, en.t('account.passkeys.rename')));
    const field = dialogOf()?.querySelector<HTMLInputElement>('input[name="nickname"]');
    await act(async () => {
      if (field) field.value = '<script>';
      dialogOf()?.querySelector('form')?.requestSubmit();
    });
    await settle();
    expect(field?.getAttribute('aria-invalid')).toBe('true');
    expect(field?.getAttribute('aria-describedby')).toContain('passkey-nickname-error');
    expect(document.getElementById('passkey-nickname-error')?.textContent).toBe(
      en.t('account.passkeys.rename.invalid')
    );
    expect(document.activeElement).toBe(field);
    expect(bodies).toEqual([]);
  });

  it('renames it, closes, gives the focus back to Rename, and says the new name', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'passkeys.rename',
      data: { renamed: { id: PHONE, nickname: 'Work phone' } },
    });
    await renderPage();
    const opener = buttonOf(PHONE, en.t('account.passkeys.rename'));
    await press(opener);
    const field = dialogOf()?.querySelector<HTMLInputElement>('input[name="nickname"]');
    await act(async () => {
      if (field) field.value = ' Work phone ';
      dialogOf()?.querySelector('form')?.requestSubmit();
    });
    await settle();
    expect(bodies.map((body) => body['input'])).toEqual([
      { passkeyId: PHONE, nickname: 'Work phone' },
    ]);
    expect(dialogOf()).toBeNull();
    expect(container.querySelector(`[data-passkey="${PHONE}"] h3`)?.textContent).toBe('Work phone');
    expect(outcomeText()).toBe(en.t('account.passkeys.renamed', { passkey: 'Work phone' }));
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it('finishes a rename that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'done',
      name: 'passkeys.rename',
      data: { renamed: { id: PHONE, nickname: 'Work phone' } },
    });
    expect(container.querySelector(`[data-passkey="${PHONE}"] h3`)?.textContent).toBe('Work phone');
    expect(outcomeText()).toBe(en.t('account.passkeys.renamed', { passkey: 'Work phone' }));
    // The page says it; the shell says nothing more.
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });
});

describe('removing a passkey', () => {
  it('asks first, in an alert dialog that gives the focus back to Remove when kept', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(KEY, en.t('account.passkeys.remove'));
    await press(opener);
    const dialog = alertDialogOf();
    expect(dialog?.textContent).toContain(
      en.t('account.passkeys.remove.title', { passkey: 'Blue security key' })
    );
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.passkeys.remove.cancel'), dialog ?? document));
    expect(alertDialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('closes on Escape, removing nothing, and gives the focus back', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(KEY, en.t('account.passkeys.remove'));
    await press(opener);
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
      );
    });
    await settle();
    expect(alertDialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('removes it, takes it off the list, says so and moves the focus there', async () => {
    const bodies = answering({ kind: 'done', name: 'passkeys.remove', data: { removed: KEY } });
    await renderPage();
    await press(buttonOf(KEY, en.t('account.passkeys.remove')));
    await press(button(en.t('account.passkeys.remove.confirm'), alertDialogOf() ?? document));
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['passkeys.remove', { passkeyId: KEY }],
    ]);
    expect(alertDialogOf()).toBeNull();
    await vi.waitFor(() => expect(container.querySelector(`[data-passkey="${KEY}"]`)).toBeNull());
    expect(outcomeText()).toBe(en.t('account.passkeys.removed', { passkey: 'Blue security key' }));
    const outcome = container.querySelector<HTMLElement>('[data-passkey-outcome]');
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('says a refusal in the dialog, which stays open', async () => {
    answering({ kind: 'refused', status: 409, code: 'last_credential', name: 'passkeys.remove' });
    await renderPage({ ...PASSKEYS, items: [PHONE_PASSKEY], passwordSet: false });
    await press(buttonOf(PHONE, en.t('account.passkeys.remove')));
    await press(button(en.t('account.passkeys.remove.confirm'), alertDialogOf() ?? document));
    expect(alertDialogOf()?.textContent).toContain(en.t('account.passkeys.last-credential'));
    expect(container.querySelector(`[data-passkey="${PHONE}"]`)).not.toBeNull();
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'done',
      name: 'passkeys.remove',
      data: { removed: KEY },
    });
    expect(container.querySelector(`[data-passkey="${KEY}"]`)).toBeNull();
    expect(outcomeText()).toBe(en.t('account.passkeys.removed', { passkey: 'Blue security key' }));
  });

  it('says a refusal that came back from a new sign-in on the page', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'refused',
      status: 409,
      code: 'second_factor_required',
      name: 'passkeys.remove',
    });
    expect(outcomeText()).toBe(en.t('account.passkeys.second-factor-required'));
    expect(container.querySelector(`[data-passkey="${KEY}"]`)).not.toBeNull();
  });
});

describe('the outcomes the checks show', () => {
  it('shows a preview with nothing sent', async () => {
    const bodies = answering();
    await renderPage(PASSKEYS, { kind: 'removed', nickname: 'Old phone' });
    expect(outcomeText()).toBe(en.t('account.passkeys.removed', { passkey: 'Old phone' }));
    expect(bodies).toEqual([]);
  });
});
