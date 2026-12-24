// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { AddressChangePage, type AddressChangeView } from './address-change';
import { ADDRESSES_PREVIEWS, type ConsoleAddresses } from './addresses-data';
import { ProfilePage } from './profile';
import { PREVIEW_NO_DETAILS } from './profile-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const PASSWORD: ConsoleAddresses = {
  signInAddress: 'person@example.com',
  contactAddress: 'person@example.com',
  signInAddressChange: 'allowed',
};
const NEW = 'new-address@example.com';
const CHANGED: ConsoleAddresses = { ...PASSWORD, signInAddress: NEW, contactAddress: NEW };
const STARTED = { use: 'sign_in', address: NEW, expiresAt: '2026-12-21T09:40:00Z' };

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', '/profile/address');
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

async function renderPage(addresses: ConsoleAddresses = PASSWORD, preview?: AddressChangeView) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <AddressChangePage
          addresses={addresses}
          csrf="check"
          {...(preview === undefined ? {} : { preview })}
        />
      </I18nProvider>
    );
  });
  await settle();
}

/** The page under the shell's resume, which reads `result` back for `?resume=` or `?renewed=`. */
async function renderResumed(
  result: ActionResult,
  addresses: ConsoleAddresses = PASSWORD,
  parameter: 'resume' | 'renewed' = 'resume'
) {
  window.history.replaceState(null, '', `/profile/address?${parameter}=AAAAAAAAAAAAAAAAAAAAAA`);
  const post = vi.fn<ActionPost>(async () => result);
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <AddressChangePage addresses={addresses} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
  });
  await settle();
}

/** The button whose text is `text`. */
function button(text: string): HTMLButtonElement {
  const found = [...container.querySelectorAll('button')].find(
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

/** Let the page's effects run. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
}

const addressField = () => container.querySelector<HTMLInputElement>('#new-address');
const codeField = () => container.querySelector<HTMLInputElement>('#address-code');
const current = () => container.querySelector('[data-current-address]')?.textContent;
const outcome = () => container.querySelector('[data-address-outcome]');

/** Type `value` in `field` and send its form. */
async function submit(field: HTMLInputElement | null, value: string, label: string) {
  if (field === null) throw new Error('no field');
  await act(async () => {
    field.value = value;
  });
  await press(button(label));
}

const sendAddress = (value: string) =>
  submit(addressField(), value, en.t('account.address.form.submit'));
const sendCode = (value: string) => submit(codeField(), value, en.t('account.address.code.submit'));

describe('the address page’s form', () => {
  it('shows the address the account signs in with, and a field for a new one', async () => {
    await renderPage();
    expect(current()).toBe('person@example.com');
    expect(container.querySelector('h1')?.textContent).toBe(en.t('account.address.title'));
    expect(container.textContent).toContain(en.t('account.address.current.sign-in'));
    expect(container.textContent).toContain(en.t('account.address.form.heading.sign-in'));
    const field = addressField();
    expect(field?.type).toBe('email');
    expect(field?.getAttribute('autocomplete')).toBe('email');
    expect(field?.getAttribute('aria-describedby')).toBe('new-address-hint');
    // The form posts by script: without it, to the action route, never as a query.
    const form = field?.closest('form');
    expect(form?.getAttribute('method')).toBe('post');
    expect(form?.getAttribute('action')).toBe('/actions/account');
  });

  it('adds a contact address to a passkey-only account with none', async () => {
    await renderPage(ADDRESSES_PREVIEWS['no-contact']);
    expect(current()).toBe(en.t('account.address.current.none'));
    expect(container.textContent).toContain(en.t('account.address.current.contact'));
    expect(container.textContent).toContain(en.t('account.address.form.heading.add'));
    expect(container.textContent).toContain(en.t('account.address.intro.add'));
  });

  it('shows no form when the realm lets only an admin change the address', async () => {
    await renderPage(ADDRESSES_PREVIEWS.blocked);
    expect(addressField()).toBeNull();
    expect(container.querySelector('[data-address-blocked]')?.textContent).toBe(
      en.t('account.address.blocked')
    );
    expect(current()).toBe('person@example.com');
  });

  it('says what is no address under the field, and sends nothing', async () => {
    const bodies = answering({ kind: 'done', name: 'addressChange.start', data: STARTED });
    await renderPage();
    await sendAddress('not an address');
    expect(bodies).toEqual([]);
    expect(addressField()?.getAttribute('aria-invalid')).toBe('true');
    expect(container.querySelector('#new-address-error')?.textContent).toBe(
      en.t('account.address.form.invalid')
    );
    expect(document.activeElement).toBe(addressField());
  });

  it('starts the change, and asks for the code sent to the new address, the old one still current', async () => {
    const bodies = answering({ kind: 'done', name: 'addressChange.start', data: STARTED });
    await renderPage();
    await sendAddress(`  ${NEW} `);
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['addressChange.start', { address: NEW }],
    ]);
    expect(container.querySelector('[data-code-sent-to]')?.textContent).toBe(
      en.t('account.address.code.sent', { digits: 8, address: NEW, minutes: 10 })
    );
    expect(current()).toBe('person@example.com');
    const field = codeField();
    expect(field?.getAttribute('inputmode')).toBe('numeric');
    expect(field?.getAttribute('autocomplete')).toBe('one-time-code');
    await vi.waitFor(() => expect(document.activeElement).toBe(codeField()));
    // The new address is in no link of the page.
    expect([...container.querySelectorAll('a')].some((link) => link.href.includes(NEW))).toBe(
      false
    );
  });

  for (const [code, status, key] of [
    ['conflict', 409, 'account.address.form.same'],
    ['validation_error', 400, 'account.address.form.refused'],
  ] as const) {
    it(`says ${code} under the field, the focus there`, async () => {
      answering({ kind: 'refused', status, code, name: 'addressChange.start' });
      await renderPage();
      await sendAddress(NEW);
      expect(container.querySelector('#new-address-error')?.textContent).toBe(en.t(key));
      expect(addressField()?.getAttribute('aria-invalid')).toBe('true');
      await vi.waitFor(() => expect(document.activeElement).toBe(addressField()));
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
    expect(container.querySelector('[data-address-form]')?.textContent).toContain(
      en.t('account.address.throttled')
    );
    expect(addressField()?.hasAttribute('aria-invalid')).toBe(false);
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
    expect(addressField()).toBeNull();
    expect(container.querySelector('[data-address-blocked]')).not.toBeNull();
  });
});

describe('the address page’s code step', () => {
  const codeStep: AddressChangeView = { step: { at: 'code', address: NEW } };

  it('says a code that is not eight digits under the field, and sends nothing', async () => {
    const bodies = answering({ kind: 'done', name: 'addressChange.confirm', data: CHANGED });
    await renderPage(PASSWORD, codeStep);
    await sendCode('1234');
    expect(bodies).toEqual([]);
    expect(container.querySelector('#address-code-error')?.textContent).toBe(
      en.t('account.address.code.invalid', { digits: 8 })
    );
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
    expect(bodies[0]).toMatchObject({ name: 'addressChange.confirm', input: { code: '40718263' } });
    expect(container.querySelector('#address-code-error')?.textContent).toBe(
      en.t('account.address.code.wrong')
    );
    expect(codeField()?.value).toBe('');
    await vi.waitFor(() => expect(document.activeElement).toBe(codeField()));
    expect(container.querySelector('[data-code-sent-to]')?.textContent).toContain(NEW);
  });

  for (const [code, status, message] of [
    ['not_found', 404, en.t('account.address.code.lapsed', { minutes: 10 })],
    ['conflict', 409, en.t('account.address.code.taken')],
  ] as const) {
    it(`offers to start again after ${code}, which goes back to the form`, async () => {
      answering({ kind: 'refused', status, code, name: 'addressChange.confirm' });
      await renderPage(PASSWORD, codeStep);
      await sendCode('40718263');
      expect(container.querySelector('[data-address-code]')?.textContent).toContain(message);
      const restart = button(en.t('account.address.code.restart'));
      await vi.waitFor(() => expect(document.activeElement).toBe(restart));
      await press(restart);
      expect(codeField()).toBeNull();
      await vi.waitFor(() => expect(document.activeElement).toBe(addressField()));
      expect(current()).toBe('person@example.com');
    });
  }

  it('goes back to the form for another address', async () => {
    await renderPage(PASSWORD, codeStep);
    await press(button(en.t('account.address.code.other')));
    expect(codeField()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(addressField()));
  });

  it('says a new contact address is used, and shows it as the current one', async () => {
    answering({
      kind: 'done',
      name: 'addressChange.confirm',
      data: { ...ADDRESSES_PREVIEWS['passkey-only'], contactAddress: NEW },
    });
    await renderPage(ADDRESSES_PREVIEWS['passkey-only'], codeStep);
    await sendCode('40718263');
    expect(outcome()?.textContent).toBe(
      en.t('account.address.done.contact-changed', { address: NEW })
    );
    expect(current()).toBe(NEW);
    expect(codeField()).toBeNull();
    await vi.waitFor(() => expect(document.activeElement).toBe(outcome()));
  });
});

describe('the address page after a new sign-in', () => {
  it('opens the code step a resumed start answered, with the address it went to', async () => {
    await renderResumed({ kind: 'done', name: 'addressChange.start', data: STARTED });
    expect(container.querySelector('[data-code-sent-to]')?.textContent).toBe(
      en.t('account.address.code.sent', { digits: 8, address: NEW, minutes: 10 })
    );
    // The page says it, not the shell.
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says a resumed wrong code in the code step, though it no longer knows the address', async () => {
    await renderResumed({
      kind: 'refused',
      status: 400,
      code: 'invalid_code',
      name: 'addressChange.confirm',
    });
    expect(container.querySelector('[data-code-sent-to]')?.textContent).toBe(
      en.t('account.address.code.sent-unnamed', { digits: 8, minutes: 10 })
    );
    expect(container.querySelector('#address-code-error')?.textContent).toBe(
      en.t('account.address.code.wrong')
    );
  });

  it('says the new sign-in address after the renewal, the old one told and other sessions ended', async () => {
    await renderResumed(
      { kind: 'done', name: 'addressChange.confirm', data: CHANGED },
      CHANGED,
      'renewed'
    );
    expect(outcome()?.textContent).toBe(en.t('account.address.done.sign-in', { address: NEW }));
    expect(current()).toBe(NEW);
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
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
    expect(outcome()?.textContent).toBe(
      en.t('account.address.done.contact-added', { address: NEW })
    );
  });
});

describe('the profile’s email address', () => {
  async function renderProfile(addresses: ConsoleAddresses) {
    await act(async () => {
      root.render(
        <I18nProvider locale="en">
          <ProfilePage
            profile={PREVIEW_NO_DETAILS}
            addresses={addresses}
            languages={['en']}
            csrf="check"
          />
        </I18nProvider>
      );
    });
  }
  const links = () =>
    [...container.querySelectorAll('[data-profile-email] a')].map((link) => [
      link.textContent,
      link.getAttribute('href'),
    ]);

  it('shows the address the account signs in with, and the link to change it', async () => {
    await renderProfile(PASSWORD);
    expect(container.querySelector('[data-profile-email]')?.textContent).toContain(
      en.t('account.profile.email.sign-in', { address: 'person@example.com' })
    );
    expect(links()).toEqual([[en.t('account.profile.email.change'), '/profile/address']]);
  });

  it('says only an admin changes it when the realm blocks the change, with no link', async () => {
    await renderProfile(ADDRESSES_PREVIEWS.blocked);
    expect(container.textContent).toContain(en.t('account.profile.email.blocked'));
    expect(links()).toEqual([]);
  });

  it('shows a passkey-only account’s contact address, or that notices reach it only in its log', async () => {
    await renderProfile(ADDRESSES_PREVIEWS['passkey-only']);
    expect(container.textContent).toContain(
      en.t('account.profile.email.contact', { address: 'notices@example.com' })
    );
    expect(links()).toEqual([[en.t('account.profile.email.change-contact'), '/profile/address']]);
    await renderProfile(ADDRESSES_PREVIEWS['no-contact']);
    expect(container.textContent).toContain(en.t('account.profile.email.none'));
    expect(links()).toEqual([[en.t('account.profile.email.add-contact'), '/profile/address']]);
  });
});
