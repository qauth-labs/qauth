// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { qrCodePathOf } from '../server/qr-code';
import { type ActionPost, ResumedAction } from './account-action';
import { AuthenticatorAppPage } from './authenticator-app';
import type { ConsoleAuthenticatorApp, TotpSetUp } from './authenticator-app-data';
import { PREVIEW_RECOVERY_CODES } from './recovery-codes-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const URI = `otpauth://totp/Example:person%40example.com?secret=${SECRET}&issuer=Example`;
const SET_UP: TotpSetUp = {
  secret: SECRET,
  qr: qrCodePathOf(URI) as NonNullable<ReturnType<typeof qrCodePathOf>>,
  expiresAt: '2026-12-21T09:40:00Z',
};
const OFF: ConsoleAuthenticatorApp = { enabled: false };
const ON: ConsoleAuthenticatorApp = { enabled: true };

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', '/security/authenticator-app');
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

async function renderPage(app: ConsoleAuthenticatorApp = OFF) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <AuthenticatorAppPage app={app} csrf="check" />
      </I18nProvider>
    );
  });
  await settle();
}

/** The page under the shell's resume, which reads `result` back for `?resume=`. */
async function renderResumed(result: ActionResult, app: ConsoleAuthenticatorApp = OFF) {
  window.history.replaceState(
    null,
    '',
    '/security/authenticator-app?resume=AAAAAAAAAAAAAAAAAAAAAA'
  );
  const post = vi.fn<ActionPost>(async () => result);
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <AuthenticatorAppPage app={app} csrf="check" />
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

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

/** Type `code` in the first code's field and send it. */
async function submitCode(code: string) {
  const field = codeField();
  await act(async () => {
    field.value = code;
  });
  await press(button(en.t('account.totp.set-up.verify')));
}

/** Let the page's effects and the dialog's frames run. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

const codeField = () => container.querySelector<HTMLInputElement>('#totp-code') as HTMLInputElement;
const panel = () => container.querySelector('[data-totp-set-up-panel]');
const alertDialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const outcomeText = () => container.querySelector('[data-totp-outcome]')?.textContent;

describe('setting up an authenticator app', () => {
  it('starts a set-up and shows its QR code, its key and the first code’s field', async () => {
    const bodies = answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['totp.enrol', undefined],
    ]);
    const qr = container.querySelector('svg[data-qr-code]');
    expect(qr?.getAttribute('role')).toBe('img');
    expect(qr?.getAttribute('aria-label')).toBe(en.t('account.totp.set-up.qr'));
    expect(qr?.getAttribute('viewBox')).toBe(`0 0 ${SET_UP.qr?.size} ${SET_UP.qr?.size}`);
    expect(qr?.querySelector('path')?.getAttribute('d')).toBe(SET_UP.qr?.path);
    expect(container.querySelector('[data-totp-key]')?.textContent).toBe(SECRET);
    // Set up is gone: the set-up's first line takes the focus.
    await vi.waitFor(() =>
      expect(document.activeElement).toBe(container.querySelector('[data-totp-set-up-start]'))
    );
    expect(codeField().getAttribute('inputmode')).toBe('numeric');
    expect(codeField().getAttribute('autocomplete')).toBe('one-time-code');
    // No image address, and no link, carries the secret.
    expect(container.querySelector('img')).toBeNull();
    expect(container.innerHTML).not.toContain('otpauth:');
    expect([...container.querySelectorAll('a')].some((link) => link.href.includes(SECRET))).toBe(
      false
    );
  });

  it('says a code that is not six digits under the field, and sends nothing', async () => {
    const bodies = answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode('12 34');
    expect(bodies).toHaveLength(1);
    expect(codeField().getAttribute('aria-invalid')).toBe('true');
    expect(container.querySelector('#totp-code-error')?.textContent).toBe(
      en.t('account.totp.set-up.code-invalid', { digits: 6 })
    );
    expect(document.activeElement).toBe(codeField());
  });

  it('says a wrong code under the field, keeps the same key, and takes the code with spaces out', async () => {
    const bodies = answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      { kind: 'refused', status: 400, code: 'invalid_code', name: 'totp.confirm' }
    );
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode(' 123 456 ');
    expect(bodies[1]).toMatchObject({ name: 'totp.confirm', input: { code: '123456' } });
    expect(container.querySelector('#totp-code-error')?.textContent).toBe(
      en.t('account.totp.set-up.wrong-code')
    );
    expect(codeField().getAttribute('aria-invalid')).toBe('true');
    expect(codeField().value).toBe('');
    await vi.waitFor(() => expect(document.activeElement).toBe(codeField()));
    expect(container.querySelector('[data-totp-key]')?.textContent).toBe(SECRET);
  });

  it('adds the app with a right code, and shows the first recovery codes once, focused', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'done',
        name: 'totp.confirm',
        data: { enabledAt: '2026-12-21T09:31:00Z', recoveryCodes: PREVIEW_RECOVERY_CODES },
      }
    );
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode('123456');
    expect(panel()).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
    expect(container.querySelector('[data-totp-status]')?.getAttribute('data-totp-status')).toBe(
      'on'
    );
    expect(outcomeText()).toBe(
      `${en.t('account.totp.added')} ${en.t('account.totp.added.recovery-codes')}`
    );
    const codes = [...container.querySelectorAll('[data-codes] li')].map(
      (item) => item.textContent
    );
    expect(codes).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    const heading = container.querySelector('[data-recovery-code-sheet] h2');
    await vi.waitFor(() => expect(document.activeElement).toBe(heading));

    // Done asks for the confirmation first, then forgets the codes.
    await press(button(en.t('account.recovery-codes.sheet.done')));
    const saved = container.querySelector<HTMLInputElement>('#recovery-codes-saved');
    expect(saved?.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(saved);
    expect(container.querySelector('[data-codes]')).not.toBeNull();
    await press(saved as HTMLInputElement);
    await press(button(en.t('account.recovery-codes.sheet.done')));
    expect(container.querySelector('[data-codes]')).toBeNull();
    expect(container.innerHTML).not.toContain(PREVIEW_RECOVERY_CODES.codes[0]);
    // The Done that was pressed is gone with the sheet: the focus moves to what the page says.
    const outcome = container.querySelector('[data-totp-outcome]');
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('says the app is added, and moves the focus there, with no codes for a later factor', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      { kind: 'done', name: 'totp.confirm', data: { enabledAt: '2026-12-21T09:31:00Z' } }
    );
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode('123456');
    expect(outcomeText()).toBe(en.t('account.totp.added'));
    expect(container.querySelector('[data-recovery-code-sheet]')).toBeNull();
    const outcome = container.querySelector('[data-totp-outcome]');
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('offers to start again when the sign-in grew too old, or the set-up lapsed', async () => {
    for (const code of ['insufficient_user_authentication', 'not_found']) {
      const bodies = answering(
        { kind: 'done', name: 'totp.enrol', data: SET_UP },
        { kind: 'refused', status: code === 'not_found' ? 404 : 401, code, name: 'totp.confirm' },
        { kind: 'done', name: 'totp.enrol', data: { ...SET_UP, secret: 'A'.repeat(32) } }
      );
      await renderPage();
      await press(button(en.t('account.totp.set-up.button')));
      await submitCode('123456');
      expect(panel()?.textContent).toContain(
        code === 'not_found'
          ? en.t('account.totp.set-up.lapsed')
          : en.t('account.totp.set-up.sign-in-too-old')
      );
      await vi.waitFor(() =>
        expect(document.activeElement).toBe(button(en.t('account.totp.set-up.restart')))
      );
      await press(button(en.t('account.totp.set-up.restart')));
      await vi.waitFor(() =>
        expect(document.activeElement).toBe(container.querySelector('[data-totp-set-up-start]'))
      );
      expect(bodies.map((body) => body['name'])).toEqual([
        'totp.enrol',
        'totp.confirm',
        'totp.enrol',
      ]);
      expect(container.querySelector('[data-totp-key]')?.textContent).toBe('A'.repeat(32));
      act(() => root.unmount());
      root = createRoot(container);
    }
  });

  it('forgets the set-up on Cancel, and gives the focus back to Set up', async () => {
    answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await press(button(en.t('account.totp.set-up.cancel')));
    expect(panel()).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
    await vi.waitFor(() =>
      expect(document.activeElement).toBe(button(en.t('account.totp.set-up.button')))
    );
  });

  it('forgets the set-up when the page is left, so no back-forward copy keeps its key', async () => {
    answering({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    expect(container.querySelector('[data-totp-key]')?.textContent).toBe(SECRET);
    await act(async () => {
      window.dispatchEvent(new Event('pagehide'));
    });
    expect(panel()).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
  });

  it('gives the focus back to the code’s field after a refusal that leaves the set-up open', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      { kind: 'refused', status: 503, code: 'service_unavailable', name: 'totp.confirm' }
    );
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode('123456');
    expect(panel()).not.toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(codeField()));
    expect(codeField().value).toBe('123456');
  });

  it('says why a set-up cannot start', async () => {
    answering({ kind: 'refused', status: 409, code: 'conflict', name: 'totp.enrol' });
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    expect(container.textContent).toContain(en.t('account.totp.conflict'));
    expect(panel()).toBeNull();
  });

  it('shows the set-up a new sign-in started, on the page it came back to', async () => {
    await renderResumed({ kind: 'done', name: 'totp.enrol', data: SET_UP });
    expect(panel()).not.toBeNull();
    expect(container.querySelector('[data-totp-key]')?.textContent).toBe(SECRET);
    // The shell says nothing of it: the page does.
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });
});

describe('removing the authenticator app', () => {
  it('asks first in an alert dialog, removes it, says so and moves the focus there', async () => {
    const bodies = answering({ kind: 'done', name: 'totp.remove', data: { removed: true } });
    await renderPage(ON);
    await press(button(en.t('account.totp.remove.button')));
    const dialog = alertDialogOf();
    expect(dialog?.getAttribute('aria-labelledby')).toBeTruthy();
    expect(dialog?.textContent).toContain(en.t('account.totp.remove.body'));
    await press(button(en.t('account.totp.remove.confirm'), dialog ?? document));
    expect(bodies.map((body) => body['name'])).toEqual(['totp.remove']);
    expect(alertDialogOf()).toBeNull();
    await vi.waitFor(() => expect(outcomeText()).toBe(en.t('account.totp.removed')));
    expect(container.querySelector('[data-totp-status]')?.getAttribute('data-totp-status')).toBe(
      'off'
    );
    const outcome = container.querySelector('[data-totp-outcome]');
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome));
  });

  it('takes the first recovery codes off the page when the app they came with is removed', async () => {
    answering(
      { kind: 'done', name: 'totp.enrol', data: SET_UP },
      {
        kind: 'done',
        name: 'totp.confirm',
        data: { enabledAt: '2026-12-21T09:31:00Z', recoveryCodes: PREVIEW_RECOVERY_CODES },
      },
      { kind: 'done', name: 'totp.remove', data: { removed: true } }
    );
    await renderPage();
    await press(button(en.t('account.totp.set-up.button')));
    await submitCode('123456');
    expect(container.querySelector('[data-codes]')).not.toBeNull();
    await press(button(en.t('account.totp.remove.button')));
    await press(button(en.t('account.totp.remove.confirm'), alertDialogOf() ?? document));
    await vi.waitFor(() => expect(outcomeText()).toBe(en.t('account.totp.removed')));
    // The realm deletes the codes of a credential still new: none is left on the page.
    expect(container.querySelector('[data-codes]')).toBeNull();
    expect(container.innerHTML).not.toContain(PREVIEW_RECOVERY_CODES.codes[0]);
  });

  it('keeps it on Keep it, and gives the focus back to Remove', async () => {
    const bodies = answering();
    await renderPage(ON);
    const remove = button(en.t('account.totp.remove.button'));
    await press(remove);
    await press(button(en.t('account.totp.remove.cancel'), alertDialogOf() ?? document));
    expect(alertDialogOf()).toBeNull();
    expect(bodies).toEqual([]);
    await vi.waitFor(() => expect(document.activeElement).toBe(remove));
  });

  it('says the realm’s refusal of the last second factor in the dialog', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'second_factor_required',
      name: 'totp.remove',
    });
    await renderPage(ON);
    await press(button(en.t('account.totp.remove.button')));
    await press(button(en.t('account.totp.remove.confirm'), alertDialogOf() ?? document));
    expect(alertDialogOf()?.textContent).toContain(en.t('account.totp.second-factor-required'));
    expect(container.querySelector('[data-totp-status]')?.getAttribute('data-totp-status')).toBe(
      'on'
    );
  });

  it('finishes a removal that waited for a new sign-in, on the page it came back to', async () => {
    await renderResumed({ kind: 'done', name: 'totp.remove', data: { removed: true } }, ON);
    expect(outcomeText()).toBe(en.t('account.totp.removed'));
    expect(container.querySelector('[data-totp-status]')?.getAttribute('data-totp-status')).toBe(
      'off'
    );
  });
});
