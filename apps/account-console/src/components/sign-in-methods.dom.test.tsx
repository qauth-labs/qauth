// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { ResumedAction } from './account-action';
import { SecurityPage } from './sign-in-methods';
import type { SignInMethods } from './sign-in-methods-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const PASSWORD_ONLY: SignInMethods = {
  password: { set: true, changedAt: null, minLength: 12, maxLength: 256 },
  passkeys: { count: 0, available: true },
  totp: { enabled: false },
  recoveryCodes: { remaining: 0 },
  linkedAccounts: { count: 0, providers: [] },
  wallets: { count: 0, available: false },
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
  window.history.replaceState(null, '', '/');
  vi.unstubAllGlobals();
});

/** The action route answering `result` to every post, and what it was sent. */
function answering(result: ActionResult) {
  const bodies: unknown[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

async function changeWith(current: string, next: string) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <SecurityPage methods={PASSWORD_ONLY} csrf="check" />
      </I18nProvider>
    );
  });
  const field = (id: string) => container.querySelector<HTMLInputElement>(`#${id}`);
  const currentField = field('current-password');
  const nextField = field('new-password');
  if (currentField === null || nextField === null) throw new Error('no password fields');
  currentField.value = current;
  nextField.value = next;
  await act(async () => {
    container
      .querySelector('form')
      ?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
  return { currentField, nextField };
}

describe('the password change form', () => {
  it('posts the two passwords once as the password.change action', async () => {
    const bodies = answering({ kind: 'refused', status: 400, code: 'invalid_current_password' });
    await changeWith('old one', 'a new and long one');
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'password.change',
        input: { currentPassword: 'old one', newPassword: 'a new and long one' },
      },
    ]);
  });

  it('says a wrong current password under its field, and moves focus there', async () => {
    answering({ kind: 'refused', status: 400, code: 'invalid_current_password' });
    const { currentField, nextField } = await changeWith('old one', 'a new and long one');
    expect(currentField.getAttribute('aria-invalid')).toBe('true');
    expect(currentField.getAttribute('aria-describedby')).toBe('current-password-error');
    expect(container.querySelector('#current-password-error')?.textContent).toBe(
      en.t('account.security.password.wrong-current')
    );
    expect(nextField.hasAttribute('aria-invalid')).toBe(false);
    expect(document.activeElement).toBe(currentField);
  });

  it('lists a refused new password’s reasons under it, the unknown left out, and moves focus there', async () => {
    answering({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['too_short', 'breached', 'a_later_reason'],
    });
    const { nextField } = await changeWith('old one', 'short');
    expect(nextField.getAttribute('aria-invalid')).toBe('true');
    expect(nextField.getAttribute('aria-describedby')).toBe('new-password-rule new-password-error');
    const reasons = [...container.querySelectorAll('[data-reason]')].map((item) => [
      item.getAttribute('data-reason'),
      item.textContent,
    ]);
    expect(reasons).toEqual([
      ['too_short', en.t('account.security.password.reason.too-short', { min: 12 })],
      ['breached', en.t('account.security.password.reason.breached')],
    ]);
    expect(document.activeElement).toBe(nextField);
  });

  it('says a held-back account waits, and any other refusal by its code', async () => {
    answering({ kind: 'refused', status: 429, code: 'too_many_requests' });
    await changeWith('old one', 'a new and long one');
    expect(container.textContent).toContain(en.t('account.security.password.throttled'));

    act(() => root.unmount());
    root = createRoot(container);
    answering({ kind: 'refused', status: 404, code: 'not_found' });
    await changeWith('old one', 'a new and long one');
    expect(container.textContent).toContain(
      en.t('account.action.refused', { errorCode: 'not_found' })
    );
  });

  it('says a refusal the shell read back after a new sign-in under its field, and moves focus there (#685)', async () => {
    window.history.replaceState(null, '', '/security?resume=AAAAAAAAAAAAAAAAAAAAAA');
    const bodies = answering({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['blocklisted'],
      name: 'password.change',
    });
    await act(async () => {
      root.render(
        <I18nProvider locale="en">
          <ResumedAction csrf="check">
            <SecurityPage methods={PASSWORD_ONLY} csrf="check" />
          </ResumedAction>
        </I18nProvider>
      );
    });
    expect(bodies).toEqual([
      { csrf: 'check', returnTo: '/security', action: 'resume', id: 'AAAAAAAAAAAAAAAAAAAAAA' },
    ]);
    const nextField = container.querySelector<HTMLInputElement>('#new-password');
    expect(nextField?.getAttribute('aria-invalid')).toBe('true');
    expect(container.querySelector('[data-reason="blocklisted"]')?.textContent).toBe(
      en.t('account.security.password.reason.blocklisted')
    );
    expect(document.activeElement).toBe(nextField);
    // Said once, on the form: the shell's own alert stays out.
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });
});
