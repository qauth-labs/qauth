import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { LinkedSignInsPage } from './linked-sign-ins';
import {
  LINKED_SIGN_INS_PREVIEWS,
  type LinkedSignIns,
} from './linked-sign-ins-data';

const en = translatorFor('en');

const PATH = '/security/linked-sign-ins';
const LINKED = LINKED_SIGN_INS_PREVIEWS.linked;
const WORK = LINKED.accounts[0];
const WALLET = LINKED.wallets.items[0];

beforeEach(() => window.history.replaceState(null, '', PATH));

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

const linkedPage = (links: LinkedSignIns) => (
  <I18nProvider locale="en">
    <LinkedSignInsPage links={links} csrf="check" />
  </I18nProvider>
);

const renderPage = (links: LinkedSignIns = LINKED) => render(linkedPage(links));

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
function renderResumed(parameter: string, result: ActionResult) {
  window.history.replaceState(
    null,
    '',
    `${PATH}?${parameter}=AAAAAAAAAAAAAAAAAAAAAA`
  );
  return render(
    <I18nProvider locale="en">
      <ResumedAction
        csrf="check"
        post={vi.fn<ActionPost>(async () => result)}
        navigate={vi.fn()}
      >
        <LinkedSignInsPage links={LINKED} csrf="check" />
      </ResumedAction>
    </I18nProvider>
  );
}

const entry = (id: string) =>
  document.querySelector(`[data-linked-sign-in="${id}"]`);
/** The Remove button of one linked sign-in. */
function removeOf(id: string) {
  const found = entry(id);
  if (found === null) throw new Error(`no linked sign-in ${id}`);
  return page
    .elementLocator(found)
    .getByRole('button', { name: en.t('account.linked-sign-ins.remove') });
}

const addSchool = page.getByRole('button', {
  name: en.t('account.linked-sign-ins.add.button', {
    provider: 'Example School',
  }),
});
const dialog = page.getByRole('alertdialog');
const cancel = dialog.getByRole('button', {
  name: en.t('account.linked-sign-ins.remove.cancel'),
});
const confirm = dialog.getByRole('button', {
  name: en.t('account.linked-sign-ins.remove.confirm'),
});
const outcome = () => document.querySelector('[data-link-outcome]');
const outcomeText = () => outcome()?.textContent;
const linkAccountText = () =>
  document.querySelector('[data-link-account]')?.textContent;

describe('linking', () => {
  it('runs the provider’s or the wallet’s action and follows the realm’s sign-in', async () => {
    const held = holdNavigations();
    const url =
      '/auth/login?link=oidc_school&returnTo=%2Fsecurity%2Flinked-sign-ins';
    const bodies = answering({ kind: 'link', url });
    await renderPage();
    await userEvent.click(addSchool);
    await userEvent.click(
      page.getByRole('button', {
        name: en.t('account.linked-sign-ins.wallet.add.button'),
      })
    );
    await expect
      .poll(() => held)
      .toEqual([
        { type: 'push', url, formData: null },
        { type: 'push', url, formData: null },
      ]);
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
    await expect
      .poll(linkAccountText)
      .toContain(en.t('account.action.linking'));
  });

  it('says beside the button why it cannot link', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'provider_unavailable',
      name: 'linkedAccounts.add',
    });
    await renderPage();
    await userEvent.click(addSchool);
    await expect
      .poll(linkAccountText)
      .toContain(en.t('account.linked-sign-ins.provider-unavailable'));
  });

  it('says what was linked, or that nothing was, back from the realm', async () => {
    const start = {
      kind: 'account',
      provider: WORK.provider,
      name: 'Example Work',
    };
    const done = (known: readonly string[]): ActionResult => ({
      kind: 'done',
      name: 'linkedAccounts.add',
      data: { ...start, known },
    });
    const first = await renderResumed('renewed', done([]));
    await expect
      .poll(outcomeText)
      .toBe(
        en.t('account.linked-sign-ins.linked', { provider: 'Example Work' })
      );
    await first.unmount();
    await renderResumed('renewed', done([WORK.id]));
    await expect.poll(outcomeText).toBe(
      en.t('account.linked-sign-ins.none-linked', {
        provider: 'Example Work',
      })
    );
  });

  it('says the same of a wallet', async () => {
    await renderResumed('renewed', {
      kind: 'done',
      name: 'wallets.add',
      data: {
        kind: 'wallet',
        known: [{ id: WALLET.id, linkedAt: WALLET.linkedAt }],
      },
    });
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.linked-sign-ins.wallet.none-linked'));
  });

  it('says before that another wallet may replace the linked one, and after that it did', async () => {
    const warning = () => document.querySelector('[data-wallet-replaces]');
    const first = await renderPage({
      ...LINKED,
      wallets: { items: [], linkable: true },
    });
    expect(warning()).toBeNull();
    await first.unmount();
    await renderResumed('renewed', {
      kind: 'done',
      name: 'wallets.add',
      data: {
        kind: 'wallet',
        known: [{ id: WALLET.id, linkedAt: '2026-10-01T00:00:00Z' }],
      },
    });
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.linked-sign-ins.wallet.replaced'));
    expect(warning()?.textContent).toBe(
      en.t('account.linked-sign-ins.wallet.add.replaces')
    );
  });
});

describe('removing', () => {
  it('asks first, in an alert dialog that gives the focus back to Remove when kept', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'linkedAccounts.remove',
      data: {},
    });
    await renderPage();
    const opener = removeOf(WORK.id);
    await userEvent.click(opener);
    await expect
      .element(dialog)
      .toMatchTextContent(
        en.t('account.linked-sign-ins.remove.title', { name: 'Example Work' })
      );
    await expect.element(dialog).toMatchTextContent('ada@work.example');
    await expect
      .poll(() => dialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.click(cancel);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('removes a wallet by its own action, says so and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'wallets.remove',
      data: { removed: WALLET.id },
    });
    await renderPage();
    await userEvent.click(removeOf(WALLET.id));
    await userEvent.click(confirm);
    await expect.poll(() => entry(WALLET.id)).toBeNull();
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['wallets.remove', { id: WALLET.id }],
    ]);
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.linked-sign-ins.wallet.removed'));
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('says in the dialog that it is the last way to sign in, and what to add first', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
      name: 'linkedAccounts.remove',
    });
    await renderPage();
    await userEvent.click(removeOf(WORK.id));
    await userEvent.click(confirm);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.linked-sign-ins.last-credential'));
    expect(dialog.element().querySelector('a')?.getAttribute('href')).toBe(
      '/security/passkeys'
    );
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
    expect(
      entry(WORK.id)?.querySelector('[data-only-way-in]')?.textContent
    ).toBe(en.t('account.linked-sign-ins.only-way.no-passkeys'));
    await userEvent.click(removeOf(WORK.id));
    await userEvent.click(confirm);
    await expect
      .element(dialog)
      .toMatchTextContent(
        en.t('account.linked-sign-ins.last-credential.no-passkeys')
      );
    expect(dialog.element().querySelector('a')).toBeNull();
  });

  it('offers the provider again, and marks the way in that is left, once an account is removed', async () => {
    answering({
      kind: 'done',
      name: 'linkedAccounts.remove',
      data: { removed: WORK.id },
    });
    await renderPage({ ...LINKED, ownWayIn: false });
    expect(
      document.querySelector('[data-link-provider="oidc_work"]')
    ).toBeNull();
    expect(document.querySelector('[data-only-way-in]')).toBeNull();
    await userEvent.click(removeOf(WORK.id));
    await userEvent.click(confirm);
    await expect.poll(() => entry(WORK.id)).toBeNull();
    expect(
      document.querySelector('[data-link-provider="oidc_work"] button')
    ).not.toBeNull();
    expect(
      entry(WALLET.id)?.querySelector('[data-only-way-in]')
    ).not.toBeNull();
  });

  it('takes one that was already removed off the list, and says so', async () => {
    answering({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'linkedAccounts.remove',
    });
    await renderPage();
    await userEvent.click(removeOf(WORK.id));
    await userEvent.click(confirm);
    await expect.poll(() => entry(WORK.id)).toBeNull();
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.linked-sign-ins.already-removed'));
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume', {
      kind: 'done',
      name: 'linkedAccounts.remove',
      data: { removed: WORK.id },
    });
    await expect
      .poll(outcomeText)
      .toBe(
        en.t('account.linked-sign-ins.removed', { provider: 'Example Work' })
      );
    expect(entry(WORK.id)).toBeNull();
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('marks the only way in, and offers no removal the sign-in could not confirm', async () => {
    const screen = await renderPage({
      ...LINKED_SIGN_INS_PREVIEWS['only-way-in'],
      removable: true,
    });
    expect(
      entry(WORK.id)?.querySelector('[data-only-way-in]')?.textContent
    ).toBe(en.t('account.linked-sign-ins.only-way'));
    await screen.rerender(linkedPage(LINKED_SIGN_INS_PREVIEWS['only-way-in']));
    expect(entry(WORK.id)?.querySelector('button')).toBeNull();
    expect(
      document.querySelector('[data-not-removable]')?.getAttribute('role')
    ).toBe('note');
  });
});

describe('with wallet sign-in off', () => {
  it('says nothing about wallets', async () => {
    const { container } = await renderPage(
      LINKED_SIGN_INS_PREVIEWS['no-wallets']
    );
    expect(container.textContent).not.toMatch(/wallet/i);
    expect(document.querySelector('[data-add-wallet]')).toBeNull();
    // Every provider the realm offers is linked: the page says so.
    expect(container.textContent).toContain(
      en.t('account.linked-sign-ins.add.none-left')
    );
  });
});
