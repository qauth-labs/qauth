// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { ResumedAction } from './account-action';
import { AccountDeletionPage } from './account-deletion';
import type { AccountDeletion } from './account-deletion-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const DELETION: AccountDeletion = {
  allowed: true,
  sessions: 3,
  consents: 0,
  credentials: 2,
  clients: 0,
  apiKeys: 0,
};

const refused = (status: number, code: string): ActionResult => ({
  kind: 'refused',
  status,
  code,
  name: 'account.delete',
});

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
  window.history.replaceState(null, '', '/');
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** The action route answering each post with the next of `results`, and what it was sent. */
function answering(...results: ActionResult[]) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      const result = results[Math.min(bodies.length, results.length - 1)];
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

async function renderPage(deletion: AccountDeletion = DELETION) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <AccountDeletionPage deletion={deletion} csrf="check" />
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

/** Let the page's effects and the dialog's frames run; focus moves are awaited where they are checked. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

const field = () => container.querySelector<HTMLInputElement>('#deletion-word');
const opener = () => button(en.t('account.deletion.form.submit'), container);
const dialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const answerOf = () => container.querySelector<HTMLElement>('[data-deletion-answer]');
const confirmButton = () => button(en.t('account.deletion.dialog.confirm'), dialogOf() ?? document);

/** Type `text` and press the form's button. */
async function ask(text: string) {
  const input = field();
  if (input === null) throw new Error('no field');
  input.value = text;
  await press(opener());
}

describe('the typed confirmation', () => {
  it('opens no dialog for another word, and says which one under the field', async () => {
    const bodies = answering(refused(500, 'internal_error'));
    await renderPage();
    await ask('yes');
    expect(dialogOf()).toBeNull();
    expect(field()?.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(field());
    const error = document.getElementById(field()?.getAttribute('aria-describedby') ?? '');
    expect(error?.textContent).toBe(en.t('account.deletion.form.mistyped', { word: 'delete' }));

    await ask(' Delete ');
    expect(dialogOf()).not.toBeNull();
    expect(field()?.getAttribute('aria-invalid')).toBeNull();
    expect(bodies).toEqual([]);
  });

  it('shows a developer’s apps and keys, and nobody else theirs', async () => {
    await renderPage();
    expect(container.textContent).not.toContain(en.t('account.deletion.goes.api-keys'));
    expect(container.textContent).toContain('3 browsers and devices');
    expect(container.textContent).toContain('None');
    await renderPage({ ...DELETION, clients: 1, apiKeys: 2 });
    expect(container.textContent).toContain('1 app, which stops working for everyone');
    expect(container.textContent).toContain('2 keys, which stop working');
  });
});

describe('the confirm dialog', () => {
  it('takes the focus, and gives it back on Cancel and on Escape with nothing deleted', async () => {
    const bodies = answering(refused(500, 'internal_error'));
    await renderPage();
    await ask('delete');
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(en.t('account.deletion.dialog.title'));
    expect(dialog?.textContent).toContain(en.t('account.deletion.dialog.sign-in'));
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.deletion.dialog.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener()));

    await press(opener());
    await act(async () => {
      document.activeElement?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true })
      );
    });
    await settle();
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener()));
    expect(bodies).toEqual([]);
  });

  it('sends the confirmation, and leaves for the signed-out page once the account is gone', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { href: 'https://account.example/security/delete-account', assign });
    const bodies = answering({
      kind: 'ended',
      name: 'account.delete',
      url: '/signed-out?deleted=true',
    });
    await renderPage();
    await ask('delete');
    await press(confirmButton());
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/security/delete-account',
        action: 'run',
        name: 'account.delete',
        input: { confirmation: 'delete-account' },
      },
    ]);
    expect(assign.mock.calls).toEqual([['/signed-out?deleted=true']]);
    // The page is leaving: nothing more is pressed, and the dialog does not close.
    expect(dialogOf()).not.toBeNull();
    expect(button(en.t('account.deletion.dialog.cancel'), dialogOf() ?? document).disabled).toBe(
      true
    );
  });

  it('follows the sign-in the account API asks for', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { href: 'https://account.example/security/delete-account', assign });
    answering({ kind: 'signInAgain', url: '/auth/login?maxAge=300&returnTo=%2F' });
    await renderPage();
    await ask('delete');
    await press(confirmButton());
    expect(assign.mock.calls).toEqual([['/auth/login?maxAge=300&returnTo=%2F']]);
    expect(dialogOf()).not.toBeNull();
  });
});

describe('a deletion that did not go through', () => {
  it('is said on the page, which takes the focus, and can be tried again', async () => {
    const bodies = answering(refused(429, 'too_many_requests'), refused(502, 'unknown'));
    await renderPage();
    await ask('delete');
    await press(confirmButton());
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() =>
      expect(answerOf()?.textContent).toBe(
        en.t('account.deletion.refused', { errorCode: 'too_many_requests' })
      )
    );
    await vi.waitFor(() => expect(document.activeElement).toBe(answerOf()));

    // Nothing of the account's own answered: it may be gone, so the page never says it is not.
    await press(opener());
    await press(confirmButton());
    await vi.waitFor(() =>
      expect(answerOf()?.textContent).toBe(
        en.t('account.deletion.undecided', { errorCode: 'unknown' })
      )
    );
    await vi.waitFor(() => expect(document.activeElement).toBe(answerOf()));
    expect(bodies).toHaveLength(2);
  });

  it('says to ask an admin when only an admin deletes the account', async () => {
    for (const code of ['disabled_by_realm', 'conflict']) {
      answering(refused(code === 'conflict' ? 409 : 403, code));
      await act(async () => root.unmount());
      root = createRoot(container);
      await renderPage();
      await ask('delete');
      await press(confirmButton());
      const blocked = () => container.querySelector('[data-deletion-blocked]');
      await vi.waitFor(() =>
        expect(blocked()?.textContent, code).toBe(en.t('account.deletion.blocked'))
      );
      expect(field(), code).toBeNull();
      await vi.waitFor(() => expect(document.activeElement, code).toBe(blocked()));
    }
  });
});

describe('a deletion resumed after a new sign-in', () => {
  async function resume(result: ActionResult) {
    window.history.replaceState(null, '', '/security/delete-account?resume=abc');
    const navigate = vi.fn();
    const post = vi.fn(async () => result);
    await act(async () => {
      root.render(
        <I18nProvider locale="en">
          <ResumedAction csrf="check" post={post} navigate={navigate}>
            <AccountDeletionPage deletion={DELETION} csrf="check" />
          </ResumedAction>
        </I18nProvider>
      );
    });
    await settle();
    return navigate;
  }

  it('leaves for the signed-out page once the account is gone', async () => {
    const navigate = await resume({
      kind: 'ended',
      name: 'account.delete',
      url: '/signed-out?deleted=true',
    });
    expect(navigate.mock.calls).toEqual([['/signed-out?deleted=true']]);
    const said = container.querySelector('[data-resumed-action]');
    expect(said?.textContent).toContain(en.t('account.deletion.done'));
    expect(said?.querySelector('a')?.getAttribute('href')).toBe('/signed-out?deleted=true');
  });

  it('says a refusal on the page, in place of the shell', async () => {
    const navigate = await resume(refused(429, 'too_many_requests'));
    expect(navigate).not.toHaveBeenCalled();
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
    expect(answerOf()?.textContent).toBe(
      en.t('account.deletion.refused', { errorCode: 'too_many_requests' })
    );
    expect(document.activeElement).toBe(answerOf());
  });
});
