import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { AddressChangePage, type AddressChangeView } from './address-change';
import { ADDRESSES_PREVIEWS, type ConsoleAddresses } from './addresses-data';
import { ProfilePage } from './profile';
import { PREVIEW_NO_DETAILS } from './profile-data';

const en = translatorFor('en');

const PASSWORD: ConsoleAddresses = {
  signInAddress: 'person@example.com',
  contactAddress: 'person@example.com',
  signInAddressChange: 'allowed',
};
const NEW = 'new-address@example.com';
const CHANGED: ConsoleAddresses = {
  ...PASSWORD,
  signInAddress: NEW,
  contactAddress: NEW,
};
const STARTED = {
  use: 'sign_in',
  address: NEW,
  expiresAt: '2026-12-21T09:40:00Z',
};

beforeEach(() => window.history.replaceState(null, '', '/profile/address'));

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

const inEnglish = (node: React.ReactNode) => (
  <I18nProvider locale="en">{node}</I18nProvider>
);

async function renderPage(
  addresses: ConsoleAddresses = PASSWORD,
  preview?: AddressChangeView
) {
  await render(
    inEnglish(
      <AddressChangePage
        addresses={addresses}
        csrf="check"
        {...(preview === undefined ? {} : { preview })}
      />
    )
  );
}

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
async function renderResumed(
  result: ActionResult,
  addresses: ConsoleAddresses = PASSWORD,
  parameter: 'resume' | 'renewed' = 'resume'
) {
  window.history.replaceState(
    null,
    '',
    `/profile/address?${parameter}=AAAAAAAAAAAAAAAAAAAAAA`
  );
  const post = vi.fn<ActionPost>(async () => result);
  await render(
    inEnglish(
      <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
        <AddressChangePage addresses={addresses} csrf="check" />
      </ResumedAction>
    )
  );
}

const button = (name: string) => page.getByRole('button', { name });
const addressField = page.getByLabelText(en.t('account.address.form.label'));
const codeField = page.getByLabelText(en.t('account.address.code.label'));
const textOf = (selector: string) => () =>
  document.querySelector(selector)?.textContent;
const current = textOf('[data-current-address]');
const outcome = () => document.querySelector('[data-address-outcome]');
const codeSentTo = textOf('[data-code-sent-to]');

/** Type `value` in `field` and send its form. */
async function submit(
  field: typeof addressField,
  value: string,
  label: string
) {
  await userEvent.fill(field, value);
  await userEvent.click(button(label));
}

const sendAddress = (value: string) =>
  submit(addressField, value, en.t('account.address.form.submit'));
const sendCode = (value: string) =>
  submit(codeField, value, en.t('account.address.code.submit'));

describe('the address page’s form', () => {
  it('shows the address the account signs in with, and a field for a new one', async () => {
    await renderPage();
    expect(current()).toBe('person@example.com');
    expect(document.querySelector('h1')?.textContent).toBe(
      en.t('account.address.title')
    );
    expect(document.body.textContent).toContain(
      en.t('account.address.current.sign-in')
    );
    expect(document.body.textContent).toContain(
      en.t('account.address.form.heading.sign-in')
    );
    await expect.element(addressField).toHaveAttribute('type', 'email');
    await expect.element(addressField).toHaveAttribute('autocomplete', 'email');
    await expect
      .element(addressField)
      .toHaveAttribute('aria-describedby', 'new-address-hint');
    // The form posts by script: without it, to the action route, never as a query.
    const form = addressField.element().closest('form');
    expect(form?.getAttribute('method')).toBe('post');
    expect(form?.getAttribute('action')).toBe('/actions/account');
  });

  it('adds a contact address to a passkey-only account with none', async () => {
    await renderPage(ADDRESSES_PREVIEWS['no-contact']);
    expect(current()).toBe(en.t('account.address.current.none'));
    expect(document.body.textContent).toContain(
      en.t('account.address.current.contact')
    );
    expect(document.body.textContent).toContain(
      en.t('account.address.form.heading.add')
    );
    expect(document.body.textContent).toContain(
      en.t('account.address.intro.add')
    );
  });

  it('shows no form when the realm lets only an admin change the address', async () => {
    await renderPage(ADDRESSES_PREVIEWS.blocked);
    await expect.element(addressField).not.toBeInTheDocument();
    expect(textOf('[data-address-blocked]')()).toBe(
      en.t('account.address.blocked')
    );
    expect(current()).toBe('person@example.com');
  });

  it('says what is no address under the field, and sends nothing', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'addressChange.start',
      data: STARTED,
    });
    await renderPage();
    await sendAddress('not an address');
    await expect
      .poll(textOf('#new-address-error'))
      .toBe(en.t('account.address.form.invalid'));
    expect(bodies).toEqual([]);
    await expect.element(addressField).toHaveAttribute('aria-invalid', 'true');
    await expect.element(addressField).toHaveFocus();
  });

  it('starts the change, and asks for the code sent to the new address, the old one still current', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'addressChange.start',
      data: STARTED,
    });
    await renderPage();
    await sendAddress(`  ${NEW} `);
    await expect.poll(codeSentTo).toBe(
      en.t('account.address.code.sent', {
        digits: 8,
        address: NEW,
        minutes: 10,
      })
    );
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['addressChange.start', { address: NEW }],
    ]);
    expect(current()).toBe('person@example.com');
    await expect.element(codeField).toHaveAttribute('inputmode', 'numeric');
    await expect
      .element(codeField)
      .toHaveAttribute('autocomplete', 'one-time-code');
    await expect.element(codeField).toHaveFocus();
    // The new address is in no link of the page.
    expect(
      [...document.querySelectorAll('a')].some((link) =>
        link.href.includes(NEW)
      )
    ).toBe(false);
  });

  for (const [code, status, key] of [
    ['conflict', 409, 'account.address.form.same'],
    ['validation_error', 400, 'account.address.form.refused'],
  ] as const) {
    it(`says ${code} under the field, the focus there`, async () => {
      answering({ kind: 'refused', status, code, name: 'addressChange.start' });
      await renderPage();
      await sendAddress(NEW);
      await expect.poll(textOf('#new-address-error')).toBe(en.t(key));
      await expect
        .element(addressField)
        .toHaveAttribute('aria-invalid', 'true');
      await expect.element(addressField).toHaveFocus();
    });
  }

  it('says too many codes were sent, under the form', async () => {
    answering({
      kind: 'refused',
      status: 429,
      code: 'too_many_requests',
      name: 'addressChange.start',
    });
    await renderPage();
    await sendAddress(NEW);
    await expect
      .poll(textOf('[data-address-form]'))
      .toContain(en.t('account.address.throttled'));
    await expect.element(addressField).not.toHaveAttribute('aria-invalid');
  });

  it('shows the blocked state when the realm refuses the change', async () => {
    answering({
      kind: 'refused',
      status: 403,
      code: 'disabled_by_realm',
      name: 'addressChange.start',
    });
    await renderPage();
    await sendAddress(NEW);
    await expect.element(addressField).not.toBeInTheDocument();
    expect(document.querySelector('[data-address-blocked]')).not.toBeNull();
  });
});

describe('the address page’s code step', () => {
  const codeStep: AddressChangeView = { step: { at: 'code', address: NEW } };

  it('says a code that is not eight digits under the field, and sends nothing', async () => {
    const bodies = answering({
      kind: 'done',
      name: 'addressChange.confirm',
      data: CHANGED,
    });
    await renderPage(PASSWORD, codeStep);
    await sendCode('1234');
    await expect
      .poll(textOf('#address-code-error'))
      .toBe(en.t('account.address.code.invalid', { digits: 8 }));
    expect(bodies).toEqual([]);
  });

  it('says a wrong code under the field, empties it, and stays', async () => {
    const bodies = answering({
      kind: 'refused',
      status: 400,
      code: 'invalid_code',
      name: 'addressChange.confirm',
    });
    await renderPage(PASSWORD, codeStep);
    await sendCode(' 4071-8263 ');
    await expect
      .poll(textOf('#address-code-error'))
      .toBe(en.t('account.address.code.wrong'));
    expect(bodies[0]).toMatchObject({
      name: 'addressChange.confirm',
      input: { code: '40718263' },
    });
    await expect.element(codeField).toHaveValue('');
    await expect.element(codeField).toHaveFocus();
    expect(codeSentTo()).toContain(NEW);
  });

  for (const [code, status, message] of [
    ['not_found', 404, en.t('account.address.code.lapsed', { minutes: 10 })],
    ['conflict', 409, en.t('account.address.code.taken')],
  ] as const) {
    it(`offers to start again after ${code}, which goes back to the form`, async () => {
      answering({
        kind: 'refused',
        status,
        code,
        name: 'addressChange.confirm',
      });
      await renderPage(PASSWORD, codeStep);
      await sendCode('40718263');
      await expect.poll(textOf('[data-address-code]')).toContain(message);
      const restart = button(en.t('account.address.code.restart'));
      await expect.element(restart).toHaveFocus();
      await userEvent.click(restart);
      await expect.element(codeField).not.toBeInTheDocument();
      await expect.element(addressField).toHaveFocus();
      expect(current()).toBe('person@example.com');
    });
  }

  it('goes back to the form for another address', async () => {
    await renderPage(PASSWORD, codeStep);
    await userEvent.click(button(en.t('account.address.code.other')));
    await expect.element(codeField).not.toBeInTheDocument();
    await expect.element(addressField).toHaveFocus();
  });

  it('says a new contact address is used, and shows it as the current one', async () => {
    answering({
      kind: 'done',
      name: 'addressChange.confirm',
      data: { ...ADDRESSES_PREVIEWS['passkey-only'], contactAddress: NEW },
    });
    await renderPage(ADDRESSES_PREVIEWS['passkey-only'], codeStep);
    await sendCode('40718263');
    await expect
      .poll(() => outcome()?.textContent)
      .toBe(en.t('account.address.done.contact-changed', { address: NEW }));
    expect(current()).toBe(NEW);
    await expect.element(codeField).not.toBeInTheDocument();
    await expect.poll(() => document.activeElement).toBe(outcome());
  });
});

describe('the address page after a new sign-in', () => {
  it('opens the code step a resumed start answered, with the address it went to', async () => {
    await renderResumed({
      kind: 'done',
      name: 'addressChange.start',
      data: STARTED,
    });
    await expect.poll(codeSentTo).toBe(
      en.t('account.address.code.sent', {
        digits: 8,
        address: NEW,
        minutes: 10,
      })
    );
    // The page says it, not the shell.
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says a resumed wrong code in the code step, though it no longer knows the address', async () => {
    await renderResumed({
      kind: 'refused',
      status: 400,
      code: 'invalid_code',
      name: 'addressChange.confirm',
    });
    await expect
      .poll(codeSentTo)
      .toBe(
        en.t('account.address.code.sent-unnamed', { digits: 8, minutes: 10 })
      );
    expect(textOf('#address-code-error')()).toBe(
      en.t('account.address.code.wrong')
    );
  });

  it('says the new sign-in address after the renewal, the old one told and other sessions ended', async () => {
    await renderResumed(
      { kind: 'done', name: 'addressChange.confirm', data: CHANGED },
      CHANGED,
      'renewed'
    );
    await expect
      .poll(() => outcome()?.textContent)
      .toBe(en.t('account.address.done.sign-in', { address: NEW }));
    expect(current()).toBe(NEW);
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says a contact address added once a kept confirmation ran', async () => {
    await renderResumed(
      {
        kind: 'done',
        name: 'addressChange.confirm',
        data: { ...ADDRESSES_PREVIEWS['no-contact'], contactAddress: NEW },
      },
      ADDRESSES_PREVIEWS['no-contact']
    );
    await expect
      .poll(() => outcome()?.textContent)
      .toBe(en.t('account.address.done.contact-added', { address: NEW }));
  });
});

describe('the profile’s email address', () => {
  const profileOf = (addresses: ConsoleAddresses) =>
    inEnglish(
      <ProfilePage
        profile={PREVIEW_NO_DETAILS}
        addresses={addresses}
        languages={['en']}
        csrf="check"
      />
    );
  const renderProfile = async (addresses: ConsoleAddresses) =>
    await render(profileOf(addresses));
  const links = () =>
    [...document.querySelectorAll('[data-profile-email] a')].map((link) => [
      link.textContent,
      link.getAttribute('href'),
    ]);

  it('shows the address the account signs in with, and the link to change it', async () => {
    await renderProfile(PASSWORD);
    expect(textOf('[data-profile-email]')()).toContain(
      en.t('account.profile.email.sign-in', { address: 'person@example.com' })
    );
    expect(links()).toEqual([
      [en.t('account.profile.email.change'), '/profile/address'],
    ]);
  });

  it('says only an admin changes it when the realm blocks the change, with no link', async () => {
    await renderProfile(ADDRESSES_PREVIEWS.blocked);
    expect(document.body.textContent).toContain(
      en.t('account.profile.email.blocked')
    );
    expect(links()).toEqual([]);
  });

  it('shows a passkey-only account’s contact address, or that notices reach it only in its log', async () => {
    const screen = await renderProfile(ADDRESSES_PREVIEWS['passkey-only']);
    expect(document.body.textContent).toContain(
      en.t('account.profile.email.contact', { address: 'notices@example.com' })
    );
    expect(links()).toEqual([
      [en.t('account.profile.email.change-contact'), '/profile/address'],
    ]);
    await screen.rerender(profileOf(ADDRESSES_PREVIEWS['no-contact']));
    await expect
      .poll(() => document.body.textContent)
      .toContain(en.t('account.profile.email.none'));
    expect(links()).toEqual([
      [en.t('account.profile.email.add-contact'), '/profile/address'],
    ]);
  });
});
