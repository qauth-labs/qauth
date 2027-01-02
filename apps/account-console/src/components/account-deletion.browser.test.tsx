import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { ResumedAction } from './account-action';
import { AccountDeletionPage } from './account-deletion';
import type { AccountDeletion } from './account-deletion-data';

const en = translatorFor('en');

const DELETION: AccountDeletion = {
  allowed: true,
  sessions: 3,
  consents: 0,
  credentials: 2,
  clients: 0,
  apiKeys: 0,
  agents: 0,
  activeAgents: 0,
};

const refused = (status: number, code: string): ActionResult => ({
  kind: 'refused',
  status,
  code,
  name: 'account.delete',
});

beforeEach(() =>
  window.history.replaceState(null, '', '/security/delete-account')
);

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

const inEnglish = (node: React.ReactNode) => (
  <I18nProvider locale="en">{node}</I18nProvider>
);

const pageOf = (deletion: AccountDeletion) =>
  inEnglish(<AccountDeletionPage deletion={deletion} csrf="check" />);

const renderPage = async (deletion: AccountDeletion = DELETION) =>
  await render(pageOf(deletion));

const field = page.getByLabelText(
  en.t('account.deletion.form.label', { word: 'delete' })
);
const opener = page.getByRole('button', {
  name: en.t('account.deletion.form.submit'),
});
const dialog = page.getByRole('alertdialog');
const cancelButton = dialog.getByRole('button', {
  name: en.t('account.deletion.dialog.cancel'),
});
const confirmButton = dialog.getByRole('button', {
  name: en.t('account.deletion.dialog.confirm'),
});
const answerOf = () =>
  document.querySelector<HTMLElement>('[data-deletion-answer]');

/** Type `text` and press the form's button. */
async function ask(text: string) {
  await userEvent.fill(field, text);
  await userEvent.click(opener);
}

const focusInDialog = () =>
  expect
    .poll(() => dialog.element().contains(document.activeElement))
    .toBe(true);

describe('the typed confirmation', () => {
  it('opens no dialog for another word, and says which one under the field', async () => {
    const bodies = answering(refused(500, 'internal_error'));
    await renderPage();
    await ask('yes');
    await expect.element(field).toHaveAttribute('aria-invalid', 'true');
    await expect.element(field).toHaveFocus();
    await expect
      .element(field)
      .toHaveAccessibleDescription(
        en.t('account.deletion.form.mistyped', { word: 'delete' })
      );
    await expect.element(dialog).not.toBeInTheDocument();

    await ask(' Delete ');
    await expect.element(dialog).toBeVisible();
    await expect.element(field).not.toHaveAttribute('aria-invalid');
    expect(bodies).toEqual([]);
  });

  it('shows a developer’s apps and keys, and nobody else theirs', async () => {
    const screen = await renderPage();
    const { container } = screen;
    expect(container.textContent).not.toContain(
      en.t('account.deletion.goes.api-keys')
    );
    expect(container.textContent).toContain('3 browsers and devices');
    expect(container.textContent).toContain('None');
    await screen.rerender(pageOf({ ...DELETION, clients: 1, apiKeys: 2 }));
    await expect
      .poll(() => container.textContent)
      .toContain('1 app, which stops working for everyone');
    expect(container.textContent).toContain('2 keys, which stop working');
  });

  it('says how many agents go, to whoever owns one (#1715)', async () => {
    const screen = await renderPage();
    const { container } = screen;
    expect(container.textContent).not.toContain(
      en.t('account.deletion.goes.agents')
    );
    await screen.rerender(pageOf({ ...DELETION, agents: 2 }));
    await expect
      .poll(() => container.textContent)
      .toContain('2 agents. Nobody gets their names again');
  });
});

describe('the confirm dialog', () => {
  it('takes the focus, and gives it back on Cancel and on Escape with nothing deleted', async () => {
    const bodies = answering(refused(500, 'internal_error'));
    await renderPage();
    await ask('delete');
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.deletion.dialog.title'));
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.deletion.dialog.sign-in'));
    await focusInDialog();
    await userEvent.click(cancelButton);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();

    await userEvent.click(opener);
    await focusInDialog();
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('sends the confirmation, and leaves for the signed-out page once the account is gone', async () => {
    const bodies = answering({
      kind: 'ended',
      name: 'account.delete',
      url: '/signed-out?deleted=true',
    });
    const held = holdNavigations();
    await renderPage();
    await ask('delete');
    await userEvent.click(confirmButton);
    await expect
      .poll(() => held)
      .toEqual([
        { type: 'push', url: '/signed-out?deleted=true', formData: null },
      ]);
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/security/delete-account',
        action: 'run',
        name: 'account.delete',
        input: { confirmation: 'delete-account' },
      },
    ]);
    // The page is leaving: nothing more is pressed, and the dialog does not close.
    await expect.element(dialog).toBeVisible();
    await expect.element(cancelButton).toBeDisabled();
  });

  it('follows the sign-in the account API asks for', async () => {
    answering({
      kind: 'signInAgain',
      url: '/auth/login?maxAge=300&returnTo=%2F',
    });
    const held = holdNavigations();
    await renderPage();
    await ask('delete');
    await userEvent.click(confirmButton);
    await expect
      .poll(() => held)
      .toEqual([
        {
          type: 'push',
          url: '/auth/login?maxAge=300&returnTo=%2F',
          formData: null,
        },
      ]);
    await expect.element(dialog).toBeVisible();
  });
});

describe('a deletion that did not go through', () => {
  it('is said on the page, which takes the focus, and can be tried again', async () => {
    const bodies = answering(
      refused(429, 'too_many_requests'),
      refused(502, 'unknown')
    );
    await renderPage();
    await ask('delete');
    await userEvent.click(confirmButton);
    await expect
      .poll(() => answerOf()?.textContent)
      .toBe(
        en.t('account.deletion.refused', { errorCode: 'too_many_requests' })
      );
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.poll(() => document.activeElement).toBe(answerOf());

    // Nothing of the account's own answered: it may be gone, so the page never says it is not.
    await userEvent.click(opener);
    await userEvent.click(confirmButton);
    await expect
      .poll(() => answerOf()?.textContent)
      .toBe(en.t('account.deletion.undecided', { errorCode: 'unknown' }));
    await expect.poll(() => document.activeElement).toBe(answerOf());
    expect(bodies).toHaveLength(2);
  });

  it('says to ask an admin when only an admin deletes the account', async () => {
    for (const code of ['disabled_by_realm', 'conflict']) {
      answering(refused(code === 'conflict' ? 409 : 403, code));
      const screen = await renderPage();
      await ask('delete');
      await userEvent.click(confirmButton);
      const blocked = () => document.querySelector('[data-deletion-blocked]');
      await expect
        .poll(() => blocked()?.textContent, { message: code })
        .toBe(en.t('account.deletion.blocked'));
      await expect.element(field).not.toBeInTheDocument();
      await expect
        .poll(() => document.activeElement, { message: code })
        .toBe(blocked());
      await screen.unmount();
    }
  });

  it('says to deactivate the agents when one is active since the page was read (#1715)', async () => {
    answering(refused(409, 'active_agents'));
    await renderPage();
    await ask('delete');
    await userEvent.click(confirmButton);
    const blocked = () => document.querySelector('[data-deletion-blocked]');
    await expect
      .poll(() => blocked()?.textContent)
      .toBe(en.t('account.deletion.agents-active'));
    await expect.element(field).not.toBeInTheDocument();
    await expect.poll(() => document.activeElement).toBe(blocked());
  });
});

describe('a deletion resumed after a new sign-in', () => {
  async function resume(result: ActionResult) {
    window.history.replaceState(
      null,
      '',
      '/security/delete-account?resume=abc'
    );
    const navigate = vi.fn();
    const post = vi.fn(async () => result);
    await render(
      inEnglish(
        <ResumedAction csrf="check" post={post} navigate={navigate}>
          <AccountDeletionPage deletion={DELETION} csrf="check" />
        </ResumedAction>
      )
    );
    return navigate;
  }

  it('leaves for the signed-out page once the account is gone', async () => {
    const navigate = await resume({
      kind: 'ended',
      name: 'account.delete',
      url: '/signed-out?deleted=true',
    });
    await expect
      .poll(() => navigate.mock.calls)
      .toEqual([['/signed-out?deleted=true']]);
    const said = () => document.querySelector('[data-resumed-action]');
    await expect
      .poll(() => said()?.textContent)
      .toContain(en.t('account.deletion.done'));
    expect(said()?.querySelector('a')?.getAttribute('href')).toBe(
      '/signed-out?deleted=true'
    );
  });

  it('says a refusal on the page, in place of the shell', async () => {
    const navigate = await resume(refused(429, 'too_many_requests'));
    await expect
      .poll(() => answerOf()?.textContent)
      .toBe(
        en.t('account.deletion.refused', { errorCode: 'too_many_requests' })
      );
    await expect.poll(() => document.activeElement).toBe(answerOf());
    expect(navigate).not.toHaveBeenCalled();
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });
});
