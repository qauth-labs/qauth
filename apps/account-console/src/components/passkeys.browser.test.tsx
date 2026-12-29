import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { type PasskeyOutcome, PasskeysPage } from './passkeys';
import type { ConsolePasskeys } from './passkeys-data';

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

beforeEach(() => window.history.replaceState(null, '', '/security/passkeys'));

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

async function renderPage(
  passkeys: ConsolePasskeys = PASSKEYS,
  preview?: PasskeyOutcome
) {
  await render(
    <I18nProvider locale="en">
      <PasskeysPage
        passkeys={passkeys}
        csrf="check"
        {...(preview === undefined ? {} : { preview })}
      />
    </I18nProvider>
  );
}

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
async function renderResumed(
  search: string,
  result: ActionResult,
  passkeys = PASSKEYS
) {
  window.history.replaceState(null, '', `/security/passkeys?${search}`);
  const post = vi.fn<ActionPost>(async () => result);
  await render(
    <I18nProvider locale="en">
      <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
        <PasskeysPage passkeys={passkeys} csrf="check" />
      </ResumedAction>
    </I18nProvider>
  );
  return post;
}

const entry = (passkeyId: string) =>
  document.querySelector(`[data-passkey="${passkeyId}"]`);
const headingOf = (passkeyId: string) =>
  entry(passkeyId)?.querySelector('h3')?.textContent;

/** The Rename or Remove button of one passkey. */
function buttonOf(passkeyId: string, name: string) {
  const found = entry(passkeyId);
  if (found === null) throw new Error(`no passkey ${passkeyId}`);
  return page.elementLocator(found).getByRole('button', { name });
}

const add = page.getByRole('button', {
  name: en.t('account.passkeys.add.button'),
});
const dialog = page.getByRole('dialog');
const field = dialog.getByRole('textbox', {
  name: en.t('account.passkeys.rename.label'),
});
const save = dialog.getByRole('button', {
  name: en.t('account.passkeys.rename.save'),
});
const alertDialog = page.getByRole('alertdialog');
const confirmRemove = alertDialog.getByRole('button', {
  name: en.t('account.passkeys.remove.confirm'),
});
const outcome = () => document.querySelector('[data-passkey-outcome]');
const outcomeText = () => outcome()?.textContent;

describe('the passkey list', () => {
  it('names each entry by its heading, which describes its buttons', async () => {
    await renderPage();
    const phone = entry(PHONE);
    const heading = phone?.querySelector('h3');
    expect(heading?.textContent).toBe('Phone');
    expect(phone?.getAttribute('aria-labelledby')).toBe(heading?.id);
    for (const text of [
      en.t('account.passkeys.rename'),
      en.t('account.passkeys.remove'),
    ]) {
      expect(
        buttonOf(PHONE, text).element().getAttribute('aria-describedby')
      ).toBe(heading?.id);
    }
    // Once the page runs, Add a passkey is enabled.
    await expect.element(add).toBeEnabled();
  });

  it('marks the only passkey of an account with no password as its only way in', async () => {
    await renderPage({
      ...PASSKEYS,
      items: [PHONE_PASSKEY],
      passwordSet: false,
    });
    expect(document.querySelector('[data-only-way-in]')?.textContent).toBe(
      en.t('account.passkeys.only-way')
    );
  });
});

describe('adding a passkey', () => {
  it('runs the add action and follows the realm’s set-up', async () => {
    const held = holdNavigations();
    const url =
      '/auth/login?action=setup_passkey&returnTo=%2Fsecurity%2Fpasskeys%3Frenewed%3Dabc';
    const bodies = answering({ kind: 'setUpPasskey', url });
    await renderPage();
    await userEvent.click(add);
    await expect
      .poll(() => held)
      .toEqual([{ type: 'push', url, formData: null }]);
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/security/passkeys',
        action: 'run',
        name: 'passkeys.add',
      },
    ]);
  });

  it('says why it cannot add, when the realm refuses', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'passkeys_unavailable',
      name: 'passkeys.add',
    });
    await renderPage();
    await userEvent.click(add);
    await expect
      .poll(() => document.querySelector('[data-add-passkey]')?.textContent)
      .toContain(en.t('account.passkeys.unavailable'));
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
      {
        kind: 'done',
        name: 'passkeys.add',
        data: { known: [], firstFactor: true },
      },
      withNew
    );
    await expect
      .poll(outcomeText)
      .toBe(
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
    await expect.poll(outcomeText).toBe(en.t('account.passkeys.none-added'));
  });
});

describe('renaming a passkey', () => {
  it('opens a dialog with its name, which gives the focus back to Rename when cancelled', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(PHONE, en.t('account.passkeys.rename'));
    await userEvent.click(opener);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.passkeys.rename.title'));
    await expect.element(field).toHaveValue('Phone');
    await expect.element(field).toHaveAttribute('name', 'nickname');
    await expect.element(field).toHaveAttribute('maxlength', '64');
    await expect
      .poll(() => dialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.click(
      dialog.getByRole('button', {
        name: en.t('account.passkeys.rename.cancel'),
      })
    );
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('says a name it cannot take under the field, and sends nothing', async () => {
    const bodies = answering();
    await renderPage();
    await userEvent.click(buttonOf(PHONE, en.t('account.passkeys.rename')));
    await userEvent.fill(field, '<script>');
    await userEvent.click(save);
    await expect.element(field).toHaveAttribute('aria-invalid', 'true');
    expect(field.element().getAttribute('aria-describedby')).toContain(
      'passkey-nickname-error'
    );
    expect(document.getElementById('passkey-nickname-error')?.textContent).toBe(
      en.t('account.passkeys.rename.invalid')
    );
    await expect.element(field).toHaveFocus();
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
    await userEvent.click(opener);
    await userEvent.fill(field, ' Work phone ');
    await userEvent.click(save);
    await expect.element(dialog).not.toBeInTheDocument();
    expect(bodies.map((body) => body['input'])).toEqual([
      { passkeyId: PHONE, nickname: 'Work phone' },
    ]);
    await expect.poll(() => headingOf(PHONE)).toBe('Work phone');
    expect(outcomeText()).toBe(
      en.t('account.passkeys.renamed', { passkey: 'Work phone' })
    );
    await expect.element(opener).toHaveFocus();
  });

  it('finishes a rename that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'done',
      name: 'passkeys.rename',
      data: { renamed: { id: PHONE, nickname: 'Work phone' } },
    });
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.passkeys.renamed', { passkey: 'Work phone' }));
    expect(headingOf(PHONE)).toBe('Work phone');
    // The page says it; the shell says nothing more.
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });
});

describe('removing a passkey', () => {
  it('asks first, in an alert dialog that gives the focus back to Remove when kept', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(KEY, en.t('account.passkeys.remove'));
    await userEvent.click(opener);
    await expect
      .element(alertDialog)
      .toMatchTextContent(
        en.t('account.passkeys.remove.title', { passkey: 'Blue security key' })
      );
    await expect
      .poll(() => alertDialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.click(
      alertDialog.getByRole('button', {
        name: en.t('account.passkeys.remove.cancel'),
      })
    );
    await expect.element(alertDialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('closes on Escape, removing nothing, and gives the focus back', async () => {
    const bodies = answering();
    await renderPage();
    const opener = buttonOf(KEY, en.t('account.passkeys.remove'));
    await userEvent.click(opener);
    await expect
      .poll(() => alertDialog.element().contains(document.activeElement))
      .toBe(true);
    await userEvent.keyboard('{Escape}');
    await expect.element(alertDialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('removes it, takes it off the list, says so and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'passkeys.remove',
      data: { removed: KEY },
    });
    await renderPage();
    await userEvent.click(buttonOf(KEY, en.t('account.passkeys.remove')));
    await userEvent.click(confirmRemove);
    await expect.element(alertDialog).not.toBeInTheDocument();
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['passkeys.remove', { passkeyId: KEY }],
    ]);
    await expect.poll(() => entry(KEY)).toBeNull();
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.passkeys.removed', { passkey: 'Blue security key' }));
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('says a refusal in the dialog, which stays open', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
      name: 'passkeys.remove',
    });
    await renderPage({
      ...PASSKEYS,
      items: [PHONE_PASSKEY],
      passwordSet: false,
    });
    await userEvent.click(buttonOf(PHONE, en.t('account.passkeys.remove')));
    await userEvent.click(confirmRemove);
    await expect
      .element(alertDialog)
      .toMatchTextContent(en.t('account.passkeys.last-credential'));
    expect(entry(PHONE)).not.toBeNull();
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'done',
      name: 'passkeys.remove',
      data: { removed: KEY },
    });
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.passkeys.removed', { passkey: 'Blue security key' }));
    expect(entry(KEY)).toBeNull();
  });

  it('says a refusal that came back from a new sign-in on the page', async () => {
    await renderResumed('resume=AAAAAAAAAAAAAAAAAAAAAA', {
      kind: 'refused',
      status: 409,
      code: 'second_factor_required',
      name: 'passkeys.remove',
    });
    await expect
      .poll(outcomeText)
      .toBe(en.t('account.passkeys.second-factor-required'));
    expect(entry(KEY)).not.toBeNull();
  });
});

describe('the outcomes the checks show', () => {
  it('shows a preview with nothing sent', async () => {
    const bodies = answering();
    await renderPage(PASSKEYS, { kind: 'removed', nickname: 'Old phone' });
    expect(outcomeText()).toBe(
      en.t('account.passkeys.removed', { passkey: 'Old phone' })
    );
    expect(bodies).toEqual([]);
  });
});
