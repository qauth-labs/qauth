// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { LinkedSignInsPage } from './linked-sign-ins';
import { LINKED_SIGN_INS_PREVIEWS, type LinkedSignIns } from './linked-sign-ins-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const PATH = '/security/linked-sign-ins';
const LINKED = LINKED_SIGN_INS_PREVIEWS.linked;
const WORK = LINKED.accounts[0];
const WALLET = LINKED.wallets.items[0];

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', PATH);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** The action route answering each post with `result`, and what it was sent. */
function answering(result: ActionResult) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

/** Let the page's effects and the dialog's frames run; focus moves are awaited where they are checked. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

async function renderPage(links: LinkedSignIns = LINKED) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <LinkedSignInsPage links={links} csrf="check" />
      </I18nProvider>
    );
  });
  await settle();
}

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
async function renderResumed(parameter: string, result: ActionResult) {
  window.history.replaceState(null, '', `${PATH}?${parameter}=AAAAAAAAAAAAAAAAAAAAAA`);
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={vi.fn<ActionPost>(async () => result)} navigate={vi.fn()}>
          <LinkedSignInsPage links={LINKED} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
  });
  await settle();
}

/** The button whose text is `text`, in `scope`. */
function button(text: string, scope: ParentNode = document): HTMLButtonElement {
  const found = [...scope.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === text
  );
  if (found === undefined) throw new Error(`no button "${text}"`);
  return found;
}

const entry = (id: string) => container.querySelector(`[data-linked-sign-in="${id}"]`);
const removeOf = (id: string) =>
  button(en.t('account.linked-sign-ins.remove'), entry(id) ?? document.createElement('p'));

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

const dialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const outcomeText = () => container.querySelector('[data-link-outcome]')?.textContent;

describe('linking', () => {
  it('runs the provider’s or the wallet’s action and follows the realm’s sign-in', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign, href: window.location.href });
    const url = '/auth/login?link=oidc_school&returnTo=%2Fsecurity%2Flinked-sign-ins';
    const bodies = answering({ kind: 'link', url });
    await renderPage();
    await press(button(en.t('account.linked-sign-ins.add.button', { provider: 'Example School' })));
    await press(button(en.t('account.linked-sign-ins.wallet.add.button')));
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: PATH,
        action: 'run',
        name: 'linkedAccounts.add',
        input: { provider: 'oidc_school' },
      },
      { csrf: 'check', returnTo: PATH, action: 'run', name: 'wallets.add' },
    ]);
    expect(assign.mock.calls).toEqual([[url], [url]]);
    expect(container.querySelector('[data-link-account]')?.textContent).toContain(
      en.t('account.action.linking')
    );
  });

  it('says beside the button why it cannot link', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'provider_unavailable',
      name: 'linkedAccounts.add',
    });
    await renderPage();
    await press(button(en.t('account.linked-sign-ins.add.button', { provider: 'Example School' })));
    expect(container.querySelector('[data-link-account]')?.textContent).toContain(
      en.t('account.linked-sign-ins.provider-unavailable')
    );
  });

  it('says what was linked, or that nothing was, back from the realm', async () => {
    const start = { kind: 'account', provider: WORK.provider, name: 'Example Work' };
    const done = (known: readonly string[]): ActionResult => ({
      kind: 'done',
      name: 'linkedAccounts.add',
      data: { ...start, known },
    });
    await renderResumed('renewed', done([]));
    expect(outcomeText()).toBe(
      en.t('account.linked-sign-ins.linked', { provider: 'Example Work' })
    );
    act(() => root.unmount());
    root = createRoot(container);
    await renderResumed('renewed', done([WORK.id]));
    expect(outcomeText()).toBe(
      en.t('account.linked-sign-ins.none-linked', { provider: 'Example Work' })
    );
  });

  it('says the same of a wallet', async () => {
    await renderResumed('renewed', {
      kind: 'done',
      name: 'wallets.add',
      data: { kind: 'wallet', known: [{ id: WALLET.id, linkedAt: WALLET.linkedAt }] },
    });
    expect(outcomeText()).toBe(en.t('account.linked-sign-ins.wallet.none-linked'));
  });

  it('says before that another wallet may replace the linked one, and after that it did', async () => {
    const warning = () => container.querySelector('[data-wallet-replaces]');
    await renderPage({ ...LINKED, wallets: { items: [], linkable: true } });
    expect(warning()).toBeNull();
    act(() => root.unmount());
    root = createRoot(container);
    await renderResumed('renewed', {
      kind: 'done',
      name: 'wallets.add',
      data: { kind: 'wallet', known: [{ id: WALLET.id, linkedAt: '2026-10-01T00:00:00Z' }] },
    });
    expect(warning()?.textContent).toBe(en.t('account.linked-sign-ins.wallet.add.replaces'));
    expect(outcomeText()).toBe(en.t('account.linked-sign-ins.wallet.replaced'));
  });
});

describe('removing', () => {
  it('asks first, in an alert dialog that gives the focus back to Remove when kept', async () => {
    const bodies = answering({ kind: 'done', name: 'linkedAccounts.remove', data: {} });
    await renderPage();
    const opener = removeOf(WORK.id);
    await press(opener);
    const dialog = dialogOf();
    expect(dialog?.textContent).toContain(
      en.t('account.linked-sign-ins.remove.title', { name: 'Example Work' })
    );
    expect(dialog?.textContent).toContain('ada@work.example');
    await vi.waitFor(() => expect(dialog?.contains(document.activeElement)).toBe(true));
    await press(button(en.t('account.linked-sign-ins.remove.cancel'), dialog ?? document));
    expect(dialogOf()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(opener));
    expect(bodies).toEqual([]);
  });

  it('removes a wallet by its own action, says so and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'wallets.remove',
      data: { removed: WALLET.id },
    });
    await renderPage();
    await press(removeOf(WALLET.id));
    await press(button(en.t('account.linked-sign-ins.remove.confirm'), dialogOf() ?? document));
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['wallets.remove', { id: WALLET.id }],
    ]);
    await vi.waitFor(() => expect(entry(WALLET.id)).toBeNull());
    expect(outcomeText()).toBe(en.t('account.linked-sign-ins.wallet.removed'));
    const outcome = container.querySelector<HTMLElement>('[data-link-outcome]');
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('says in the dialog that it is the last way to sign in, and what to add first', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
      name: 'linkedAccounts.remove',
    });
    await renderPage();
    await press(removeOf(WORK.id));
    await press(button(en.t('account.linked-sign-ins.remove.confirm'), dialogOf() ?? document));
    expect(dialogOf()?.textContent).toContain(en.t('account.linked-sign-ins.last-credential'));
    expect(dialogOf()?.querySelector('a')?.getAttribute('href')).toBe('/security/passkeys');
    expect(entry(WORK.id)).not.toBeNull();
  });

  it('names no passkey to add where the realm offers none', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
      name: 'linkedAccounts.remove',
    });
    await renderPage({
      ...LINKED_SIGN_INS_PREVIEWS['only-way-in'],
      removable: true,
      passkeysOffered: false,
    });
    expect(entry(WORK.id)?.querySelector('[data-only-way-in]')?.textContent).toBe(
      en.t('account.linked-sign-ins.only-way.no-passkeys')
    );
    await press(removeOf(WORK.id));
    await press(button(en.t('account.linked-sign-ins.remove.confirm'), dialogOf() ?? document));
    expect(dialogOf()?.textContent).toContain(
      en.t('account.linked-sign-ins.last-credential.no-passkeys')
    );
    expect(dialogOf()?.querySelector('a')).toBeNull();
  });

  it('offers the provider again, and marks the way in that is left, once an account is removed', async () => {
    answering({ kind: 'done', name: 'linkedAccounts.remove', data: { removed: WORK.id } });
    await renderPage({ ...LINKED, ownWayIn: false });
    expect(container.querySelector('[data-link-provider="oidc_work"]')).toBeNull();
    expect(container.querySelector('[data-only-way-in]')).toBeNull();
    await press(removeOf(WORK.id));
    await press(button(en.t('account.linked-sign-ins.remove.confirm'), dialogOf() ?? document));
    await vi.waitFor(() => expect(entry(WORK.id)).toBeNull());
    expect(container.querySelector('[data-link-provider="oidc_work"] button')).not.toBeNull();
    expect(entry(WALLET.id)?.querySelector('[data-only-way-in]')).not.toBeNull();
  });

  it('takes one that was already removed off the list, and says so', async () => {
    answering({ kind: 'refused', status: 404, code: 'not_found', name: 'linkedAccounts.remove' });
    await renderPage();
    await press(removeOf(WORK.id));
    await press(button(en.t('account.linked-sign-ins.remove.confirm'), dialogOf() ?? document));
    await vi.waitFor(() => expect(entry(WORK.id)).toBeNull());
    expect(outcomeText()).toBe(en.t('account.linked-sign-ins.already-removed'));
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume', {
      kind: 'done',
      name: 'linkedAccounts.remove',
      data: { removed: WORK.id },
    });
    expect(entry(WORK.id)).toBeNull();
    expect(outcomeText()).toBe(
      en.t('account.linked-sign-ins.removed', { provider: 'Example Work' })
    );
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('marks the only way in, and offers no removal the sign-in could not confirm', async () => {
    await renderPage({ ...LINKED_SIGN_INS_PREVIEWS['only-way-in'], removable: true });
    expect(entry(WORK.id)?.querySelector('[data-only-way-in]')?.textContent).toBe(
      en.t('account.linked-sign-ins.only-way')
    );
    await renderPage(LINKED_SIGN_INS_PREVIEWS['only-way-in']);
    expect(entry(WORK.id)?.querySelector('button')).toBeNull();
    expect(container.querySelector('[data-not-removable]')?.getAttribute('role')).toBe('note');
  });
});

describe('with wallet sign-in off', () => {
  it('says nothing about wallets', async () => {
    await renderPage(LINKED_SIGN_INS_PREVIEWS['no-wallets']);
    expect(container.textContent).not.toMatch(/wallet/i);
    expect(container.querySelector('[data-add-wallet]')).toBeNull();
    // Every provider the realm offers is linked: the page says so.
    expect(container.textContent).toContain(en.t('account.linked-sign-ins.add.none-left'));
  });
});
