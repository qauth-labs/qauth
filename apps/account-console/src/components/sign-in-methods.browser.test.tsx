import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { ResumedAction } from './account-action';
import { SecurityPage } from './sign-in-methods';
import type { SignInMethods } from './sign-in-methods-data';

const en = translatorFor('en');

const PASSWORD_ONLY: SignInMethods = {
  password: { set: true, changedAt: null, minLength: 12, maxLength: 256 },
  passkeys: { count: 0, available: true },
  totp: { enabled: false },
  recoveryCodes: { remaining: 0 },
  linkedAccounts: { count: 0, providers: [] },
  wallets: { count: 0, available: false },
};

beforeEach(() => window.history.replaceState(null, '', '/'));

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

const passwordField = (id: string) => {
  const found = document.querySelector<HTMLInputElement>(`#${id}`);
  if (found === null) throw new Error('no password fields');
  return found;
};

async function changeWith(current: string, next: string) {
  const screen = await render(
    <I18nProvider locale="en">
      <SecurityPage methods={PASSWORD_ONLY} csrf="check" />
    </I18nProvider>
  );
  const currentField = passwordField('current-password');
  const nextField = passwordField('new-password');
  await userEvent.fill(currentField, current);
  await userEvent.fill(nextField, next);
  await userEvent.click(
    page.getByRole('button', { name: en.t('account.security.password.submit') })
  );
  return { screen, currentField, nextField };
}

describe('the password change form', () => {
  it('posts the two passwords once as the password.change action', async () => {
    const bodies = answering({
      kind: 'refused',
      status: 400,
      code: 'invalid_current_password',
    });
    const { currentField } = await changeWith('old one', 'a new and long one');
    await expect.element(currentField).toHaveAttribute('aria-invalid', 'true');
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/',
        action: 'run',
        name: 'password.change',
        input: {
          currentPassword: 'old one',
          newPassword: 'a new and long one',
        },
      },
    ]);
  });

  it('says a wrong current password under its field, and moves focus there', async () => {
    answering({
      kind: 'refused',
      status: 400,
      code: 'invalid_current_password',
    });
    const { currentField, nextField } = await changeWith(
      'old one',
      'a new and long one'
    );
    await expect.element(currentField).toHaveAttribute('aria-invalid', 'true');
    expect(currentField.getAttribute('aria-describedby')).toBe(
      'current-password-error'
    );
    expect(document.querySelector('#current-password-error')?.textContent).toBe(
      en.t('account.security.password.wrong-current')
    );
    expect(nextField.hasAttribute('aria-invalid')).toBe(false);
    await expect.element(currentField).toHaveFocus();
  });

  it('lists a refused new password’s reasons under it, the unknown left out, and moves focus there', async () => {
    answering({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['too_short', 'breached', 'a_later_reason'],
    });
    const { nextField } = await changeWith('old one', 'short');
    await expect.element(nextField).toHaveAttribute('aria-invalid', 'true');
    expect(nextField.getAttribute('aria-describedby')).toBe(
      'new-password-rule new-password-error'
    );
    const reasons = [...document.querySelectorAll('[data-reason]')].map(
      (item) => [item.getAttribute('data-reason'), item.textContent]
    );
    expect(reasons).toEqual([
      [
        'too_short',
        en.t('account.security.password.reason.too-short', { min: 12 }),
      ],
      ['breached', en.t('account.security.password.reason.breached')],
    ]);
    await expect.element(nextField).toHaveFocus();
  });

  it('says a held-back account waits, and any other refusal by its code', async () => {
    answering({ kind: 'refused', status: 429, code: 'too_many_requests' });
    const { screen } = await changeWith('old one', 'a new and long one');
    await expect
      .poll(() => document.body.textContent)
      .toContain(en.t('account.security.password.throttled'));

    await screen.unmount();
    answering({ kind: 'refused', status: 404, code: 'not_found' });
    await changeWith('old one', 'a new and long one');
    await expect
      .poll(() => document.body.textContent)
      .toContain(en.t('account.action.refused', { errorCode: 'not_found' }));
  });

  it('says a refusal the shell read back after a new sign-in under its field, and moves focus there (#685)', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const bodies = answering({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['blocklisted'],
      name: 'password.change',
    });
    await render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check">
          <SecurityPage methods={PASSWORD_ONLY} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
    await expect
      .poll(() => passwordField('new-password').getAttribute('aria-invalid'))
      .toBe('true');
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/security',
        action: 'resume',
        id: 'AAAAAAAAAAAAAAAAAAAAAA',
      },
    ]);
    expect(
      document.querySelector('[data-reason="blocklisted"]')?.textContent
    ).toBe(en.t('account.security.password.reason.blocklisted'));
    await expect.element(passwordField('new-password')).toHaveFocus();
    // Said once, on the form: the shell's own alert stays out.
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });
});
