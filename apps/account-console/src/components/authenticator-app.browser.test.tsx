import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { qrCodePathOf } from '../server/qr-code';
import { type ActionPost, ResumedAction } from './account-action';
import { AuthenticatorAppPage } from './authenticator-app';
import type {
  ConsoleAuthenticatorApp,
  TotpSetUp,
} from './authenticator-app-data';
import { PREVIEW_RECOVERY_CODES } from './recovery-codes-data';

const en = translatorFor('en');

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const URI = `otpauth://totp/Example:person%40example.com?secret=${SECRET}&issuer=Example`;
const SET_UP: TotpSetUp = {
  secret: SECRET,
  qr: qrCodePathOf(URI) as NonNullable<ReturnType<typeof qrCodePathOf>>,
  expiresAt: '2026-12-21T09:40:00Z',
};
/** The made-up key of a set-up started a second later: "TestSecret", twice, in base32. */
const LATER = 'KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU';
const OFF: ConsoleAuthenticatorApp = { enabled: false };
const ON: ConsoleAuthenticatorApp = { enabled: true };

beforeEach(() =>
  window.history.replaceState(null, '', '/security/authenticator-app')
);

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

/** An answer held back until the test lets it go. */
function heldBack() {
  let settle: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    settle = resolve;
  });
  return { promise, resolve: () => settle?.() };
}

const inEnglish = (node: React.ReactNode) => (
  <I18nProvider locale="en">{node}</I18nProvider>
);

const renderPage = async (app: ConsoleAuthenticatorApp = OFF) =>
  await render(inEnglish(<AuthenticatorAppPage app={app} csrf="check" />));

/** The page under the shell's resume, which reads `result` back for `?resume=`. */
async function renderResumed(
  result: ActionResult,
  app: ConsoleAuthenticatorApp = OFF
) {
  window.history.replaceState(
    null,
    '',
    '/security/authenticator-app?resume=AAAAAAAAAAAAAAAAAAAAAA'
  );
  const post = vi.fn<ActionPost>(async () => result);
  await render(
    inEnglish(
      <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
        <AuthenticatorAppPage app={app} csrf="check" />
      </ResumedAction>
    )
  );
}

const button = (name: string) => page.getByRole('button', { name });
const setUpButton = button(en.t('account.totp.set-up.button'));
const restartButton = button(en.t('account.totp.set-up.restart'));
const removeButton = button(en.t('account.totp.remove.button'));
const doneButton = button(en.t('account.recovery-codes.sheet.done'));
const dialog = page.getByRole('alertdialog');
const confirmRemoval = dialog.getByRole('button', {
  name: en.t('account.totp.remove.confirm'),
});
const codeField = page.getByLabelText(en.t('account.totp.set-up.code'));

/** Type `code` in the first code's field and send it. */
async function submitCode(code: string) {
  await userEvent.fill(codeField, code);
  await userEvent.click(button(en.t('account.totp.set-up.verify')));
}

const find = (selector: string) => () => document.querySelector(selector);
const panel = find('[data-totp-set-up-panel]');
const setUpStart = find('[data-totp-set-up-start]');
const codes = find('[data-codes]');
const outcome = find('[data-totp-outcome]');
const outcomeText = () => outcome()?.textContent;
const keyText = () => document.querySelector('[data-totp-key]')?.textContent;
const status = () =>
  document
    .querySelector('[data-totp-status]')
    ?.getAttribute('data-totp-status');

describe('setting up an authenticator app', () => {
  it('starts a set-up and shows its QR code, its key and the first code’s field', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'totp.enrol',
      data: SET_UP,
    });
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await expect.poll(keyText).toBe(SECRET);
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['totp.enrol', undefined],
    ]);
    const qr = container.querySelector('svg[data-qr-code]');
    expect(qr?.getAttribute('role')).toBe('img');
    expect(qr?.getAttribute('aria-label')).toBe(en.t('account.totp.set-up.qr'));
    expect(qr?.getAttribute('viewBox')).toBe(
      `0 0 ${SET_UP.qr?.size} ${SET_UP.qr?.size}`
    );
    expect(qr?.querySelector('path')?.getAttribute('d')).toBe(SET_UP.qr?.path);
    // Set up is gone: the set-up's first line takes the focus.
    await expect.poll(() => document.activeElement).toBe(setUpStart());
    await expect.element(codeField).toHaveAttribute('inputmode', 'numeric');
    await expect
      .element(codeField)
      .toHaveAttribute('autocomplete', 'one-time-code');
    // No image address, and no link, carries the secret.
    expect(container.querySelector('img')).toBeNull();
    expect(container.innerHTML).not.toContain('otpauth:');
    expect(
      [...container.querySelectorAll('a')].some((link) =>
        link.href.includes(SECRET)
      )
    ).toBe(false);
  });

  it('says a code that is not six digits under the field, and sends nothing', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'totp.enrol',
      data: SET_UP,
    });
    await renderPage();
    await userEvent.click(setUpButton);
    await submitCode('12 34');
    await expect
      .poll(() => find('#totp-code-error')()?.textContent)
      .toBe(en.t('account.totp.set-up.code-invalid', { digits: 6 }));
    expect(bodies).toHaveLength(1);
    await expect.element(codeField).toHaveAttribute('aria-invalid', 'true');
    await expect.element(codeField).toHaveFocus();
  });

  it('says a wrong code under the field, keeps the same key, and takes the code with spaces out', async () => {
    const bodies = answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'refused',
        status: 400,
        code: 'invalid_code',
        name: 'totp.confirm',
      }
    );
    await renderPage();
    await userEvent.click(setUpButton);
    await submitCode(' 123 456 ');
    await expect
      .poll(() => find('#totp-code-error')()?.textContent)
      .toBe(en.t('account.totp.set-up.wrong-code'));
    expect(bodies[1]).toMatchObject({
      name: 'totp.confirm',
      input: { code: '123456' },
    });
    await expect.element(codeField).toHaveAttribute('aria-invalid', 'true');
    await expect.element(codeField).toHaveValue('');
    await expect.element(codeField).toHaveFocus();
    expect(keyText()).toBe(SECRET);
  });

  it('adds the app with a right code, and shows the first recovery codes once, focused', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'done',
        name: 'totp.confirm',
        data: {
          enabledAt: '2026-12-21T09:31:00Z',
          recoveryCodes: PREVIEW_RECOVERY_CODES,
        },
      }
    );
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await submitCode('123456');
    await expect
      .poll(outcomeText)
      .toBe(
        `${en.t('account.totp.added')} ${en.t('account.totp.added.recovery-codes')}`
      );
    expect(panel()).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
    expect(status()).toBe('on');
    const shown = [...container.querySelectorAll('[data-codes] li')].map(
      (item) => item.textContent
    );
    expect(shown).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    const heading = container.querySelector('[data-recovery-code-sheet] h2');
    await expect.poll(() => document.activeElement).toBe(heading);

    // Done asks for the confirmation first, then forgets the codes.
    await userEvent.click(doneButton);
    const saved = page.getByRole('checkbox');
    await expect.element(saved).toHaveAttribute('aria-invalid', 'true');
    await expect.element(saved).toHaveFocus();
    expect(codes()).not.toBeNull();
    await userEvent.click(saved);
    await userEvent.click(doneButton);
    await expect.poll(codes).toBeNull();
    expect(container.innerHTML).not.toContain(PREVIEW_RECOVERY_CODES.codes[0]);
    // The Done that was pressed is gone with the sheet: the focus moves to what the page says.
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('says the app is added, and moves the focus there, with no codes for a later factor', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'done',
        name: 'totp.confirm',
        data: { enabledAt: '2026-12-21T09:31:00Z' },
      }
    );
    await renderPage();
    await userEvent.click(setUpButton);
    await submitCode('123456');
    await expect.poll(outcomeText).toBe(en.t('account.totp.added'));
    expect(find('[data-recovery-code-sheet]')()).toBeNull();
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('offers to start again when the sign-in grew too old, or the set-up lapsed', async () => {
    for (const code of ['insufficient_user_authentication', 'not_found']) {
      const bodies = answering(
        { kind: 'done', name: 'totp.enrol', data: SET_UP },
        {
          kind: 'refused',
          status: code === 'not_found' ? 404 : 401,
          code,
          name: 'totp.confirm',
        },
        {
          kind: 'done',
          name: 'totp.enrol',
          data: { ...SET_UP, secret: 'A'.repeat(32) },
        }
      );
      const screen = await renderPage();
      await userEvent.click(setUpButton);
      await submitCode('123456');
      await expect
        .poll(() => panel()?.textContent)
        .toContain(
          code === 'not_found'
            ? en.t('account.totp.set-up.lapsed')
            : en.t('account.totp.set-up.sign-in-too-old')
        );
      await expect.element(restartButton).toHaveFocus();
      await userEvent.click(restartButton);
      await expect.poll(keyText).toBe('A'.repeat(32));
      await expect.poll(() => document.activeElement).toBe(setUpStart());
      expect(bodies.map((body) => body['name'])).toEqual([
        'totp.enrol',
        'totp.confirm',
        'totp.enrol',
      ]);
      await screen.unmount();
    }
  });

  it('forgets the set-up on Cancel, and gives the focus back to Set up', async () => {
    answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await userEvent.click(button(en.t('account.totp.set-up.cancel')));
    await expect.poll(panel).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
    await expect.element(setUpButton).toHaveFocus();
  });

  it('forgets the set-up when the page is left, so no back-forward copy keeps its key', async () => {
    answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await expect.poll(keyText).toBe(SECRET);
    // The page listens from an effect of the same commit as this focus move.
    await expect.poll(() => document.activeElement).toBe(setUpStart());
    window.dispatchEvent(new Event('pagehide'));
    // At once: the page may be frozen as soon as the event is handled.
    expect(panel()).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
  });

  it('gives the focus back to the code’s field after a refusal that leaves the set-up open', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'refused',
        status: 503,
        code: 'service_unavailable',
        name: 'totp.confirm',
      }
    );
    await renderPage();
    await userEvent.click(setUpButton);
    await submitCode('123456');
    await expect
      .poll(() => panel()?.textContent)
      .toContain(
        en.t('account.action.refused', { errorCode: 'service_unavailable' })
      );
    await expect.element(codeField).toHaveFocus();
    await expect.element(codeField).toHaveValue('123456');
  });

  it('says why a set-up cannot start', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'totp.enrol',
    });
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await expect
      .poll(() => container.textContent)
      .toContain(en.t('account.totp.conflict'));
    expect(panel()).toBeNull();
  });

  it('shows the set-up a new sign-in started, on the page it came back to', async () => {
    await renderResumed({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    await expect.poll(keyText).toBe(SECRET);
    expect(panel()).not.toBeNull();
    // The shell says nothing of it: the page does.
    expect(find('[data-resumed-action]')()).toBeNull();
  });

  it('shows the key the resume made in place of the page’s own, which it stopped (#1838)', async () => {
    const id = 'AAAAAAAAAAAAAAAAAAAAAA';
    const address = `/security/authenticator-app?resume=${id}`;
    window.history.replaceState(null, '', address);
    answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    const post = vi.fn<ActionPost>(async (body) =>
      body['confirmed'] === true
        ? {
            kind: 'done',
            name: 'totp.enrol',
            data: { secret: LATER, expiresAt: '2026-12-21T09:40:01Z' },
          }
        : { kind: 'confirm', id, name: 'totp.enrol', page: address }
    );
    await render(
      inEnglish(
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <AuthenticatorAppPage app={OFF} csrf="check" />
        </ResumedAction>
      )
    );
    const yes = button(en.t('account.action.confirm.yes'));
    await expect.element(yes).toBeVisible();
    // The page's own button, while the shell still asks.
    await userEvent.click(setUpButton);
    await expect.poll(keyText).toBe(SECRET);

    await userEvent.click(yes);

    await expect.poll(keyText).toBe(LATER);
  });

  it.each(['own', 'resumed'] as const)(
    'keeps the newer key, %s, when the older one is answered late (#1838)',
    async (newer) => {
      const id = 'AAAAAAAAAAAAAAAAAAAAAA';
      const address = `/security/authenticator-app?resume=${id}`;
      window.history.replaceState(null, '', address);
      const name = 'totp.enrol';
      const later = {
        secret: LATER,
        expiresAt: '2026-12-21T09:40:01Z',
      };
      const answers = {
        own: heldBack(),
        resumed: heldBack(),
      };
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => {
          await answers.own.promise;
          const data = newer === 'own' ? later : SET_UP;
          return Response.json({ kind: 'done', name, data });
        })
      );
      const post = vi.fn<ActionPost>(async (body) => {
        if (body['confirmed'] !== true)
          return { kind: 'confirm', id, name, page: address };
        await answers.resumed.promise;
        const data = newer === 'resumed' ? later : SET_UP;
        return { kind: 'done', name, data };
      });
      await render(
        inEnglish(
          <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
            <AuthenticatorAppPage app={OFF} csrf="check" />
          </ResumedAction>
        )
      );
      // Both are on their way before either is answered.
      await userEvent.click(button(en.t('account.action.confirm.yes')));
      await userEvent.click(setUpButton);

      answers[newer].resolve();
      await expect.poll(keyText).toBe(later.secret);
      answers[newer === 'own' ? 'resumed' : 'own'].resolve();

      await expect.poll(find('[data-resumed-action]')).toBeNull();
      // The older answer had time to change the page.
      await new Promise((settled) => setTimeout(settled, 100));
      expect(keyText()).toBe(later.secret);
      // Once cancelled, no key comes back.
      await userEvent.click(button(en.t('account.totp.set-up.cancel')));
      await expect.poll(panel).toBeNull();
    }
  );
});

describe('removing the authenticator app', () => {
  it('asks first in an alert dialog, removes it, says so and moves the focus there', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'totp.remove',
      data: { removed: true },
    });
    await renderPage(ON);
    await userEvent.click(removeButton);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.totp.remove.body'));
    expect(dialog.element().getAttribute('aria-labelledby')).toBeTruthy();
    await userEvent.click(confirmRemoval);
    await expect.poll(outcomeText).toBe(en.t('account.totp.removed'));
    expect(bodies.map((body) => body['name'])).toEqual(['totp.remove']);
    await expect.element(dialog).not.toBeInTheDocument();
    expect(status()).toBe('off');
    await expect.poll(() => document.activeElement).toBe(outcome());
  });

  it('takes the first recovery codes off the page when the app they came with is removed', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'done',
        name: 'totp.confirm',
        data: {
          enabledAt: '2026-12-21T09:31:00Z',
          recoveryCodes: PREVIEW_RECOVERY_CODES,
        },
      },
      { kind: 'done', name: 'totp.remove', data: { removed: true } }
    );
    const { container } = await renderPage();
    await userEvent.click(setUpButton);
    await submitCode('123456');
    await expect.poll(codes).not.toBeNull();
    await userEvent.click(removeButton);
    await userEvent.click(confirmRemoval);
    await expect.poll(outcomeText).toBe(en.t('account.totp.removed'));
    // The realm deletes the codes of a credential still new: none is left on the page.
    expect(codes()).toBeNull();
    expect(container.innerHTML).not.toContain(PREVIEW_RECOVERY_CODES.codes[0]);
  });

  it('keeps it on Keep it, and gives the focus back to Remove', async () => {
    const bodies = answering();
    await renderPage(ON);
    await userEvent.click(removeButton);
    await userEvent.click(
      dialog.getByRole('button', { name: en.t('account.totp.remove.cancel') })
    );
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(removeButton).toHaveFocus();
    expect(bodies).toEqual([]);
  });

  it('says the realm’s refusal of the last second factor in the dialog', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'second_factor_required',
      name: 'totp.remove',
    });
    await renderPage(ON);
    await userEvent.click(removeButton);
    await userEvent.click(confirmRemoval);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.totp.second-factor-required'));
    expect(status()).toBe('on');
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed(
      { kind: 'done', name: 'totp.remove', data: { removed: true } },
      ON
    );
    await expect.poll(outcomeText).toBe(en.t('account.totp.removed'));
    expect(status()).toBe('off');
  });
});
