// @vitest-environment jsdom
import { I18nProvider, PSEUDO_LOCALE, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, hydrateRoot, type Root } from 'react-dom/client';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { FAKE_PROFILE } from '../testing/fake-account-realm';
import type { ConsoleAddresses } from './addresses-data';
import { ProfilePage } from './profile';
import { type ConsoleProfile, consoleProfileOf, PREVIEW_NO_DETAILS } from './profile-data';

/**
 * THE PERSON'S DETAILS AND GROUPS (#698) as the page runs them in a browser:
 * the form built from the realm's schema, what it says of a refused value,
 * and its saved, unsaved, refused and conflicting states.
 */

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const en = translatorFor('en');

const ADDRESSES: ConsoleAddresses = {
  signInAddress: 'person@example.com',
  contactAddress: 'person@example.com',
  signInAddressChange: 'allowed',
};
const PROFILE = consoleProfileOf(FAKE_PROFILE, '"first"') as ConsoleProfile;

/** The profile once `values` are saved, under the next version. */
const saved = (values: Record<string, string | null>): ConsoleProfile => ({
  ...PROFILE,
  etag: '"second"',
  fields: PROFILE.fields.map((field) =>
    Object.hasOwn(values, field.name) ? { ...field, value: values[field.name] ?? null } : field
  ),
});
const done = (profile: ConsoleProfile): ActionResult => ({
  kind: 'done',
  name: 'profile.update',
  data: profile,
});

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', '/profile');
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

const page = (profile: ConsoleProfile = PROFILE, languages: readonly string[] = ['en']) => (
  <I18nProvider locale="en">
    <ProfilePage profile={profile} addresses={ADDRESSES} languages={languages} csrf="check" />
  </I18nProvider>
);

async function render(profile?: ConsoleProfile, languages?: readonly string[]) {
  await act(async () => root.render(page(profile, languages)));
}

const block = (name: string) => container.querySelector<HTMLElement>(`[data-profile-${name}]`);
const control = (name: string) => {
  const found = container.querySelector<HTMLInputElement | HTMLSelectElement>(`#profile-${name}`);
  if (found === null) throw new Error(`the form has no control for ${name}`);
  return found;
};
const errorOf = (name: string) =>
  container.querySelector(`#profile-${name}-error`)?.textContent ?? undefined;
const unsaved = () => container.querySelector('[data-profile-unsaved]') !== null;

/** Type `text` in the control of `name`, as a person does: React hears the native event. */
async function type(name: string, text: string) {
  const field = control(name);
  const prototype =
    field instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  await act(async () => {
    Object.getOwnPropertyDescriptor(prototype, 'value')?.set?.call(field, text);
    field.dispatchEvent(
      new Event(field instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true })
    );
  });
}

async function save() {
  await act(async () => {
    block('details')?.querySelector('form')?.requestSubmit();
  });
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

/** Whether the browser would ask before the page goes. */
function asksBeforeLeaving(): boolean {
  const event = new Event('beforeunload', { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

describe('the form of the details', () => {
  it('has the control of each field’s type, its mark, its help text and its rule', async () => {
    await render();
    expect(
      [...(block('details')?.querySelectorAll('input, select') ?? [])].map((element) => [
        element.id,
        element.tagName === 'SELECT' ? 'select' : element.getAttribute('type'),
        element.getAttribute('aria-required'),
      ])
    ).toEqual([
      ['profile-nickname', 'text', 'true'],
      ['profile-pronunciation', 'text', null],
      ['profile-website', 'text', null],
      ['profile-birthdate', 'date', null],
      ['profile-office', 'select', 'true'],
    ]);
    const labels = [...(block('details')?.querySelectorAll('label') ?? [])];
    expect(labels.map((label) => label.textContent)).toEqual([
      'Nickname (required)',
      'How to say your name',
      'Website',
      'Date of birth',
      'Office (required)',
    ]);
    expect(control('nickname').value).toBe('Ada');
    expect(control('nickname').getAttribute('aria-describedby')).toBe(
      'profile-nickname-help profile-nickname-rule'
    );
    expect(container.querySelector('#profile-nickname-help')?.textContent).toBe(
      'What colleagues see beside your messages.'
    );
    expect(container.querySelector('#profile-nickname-rule')?.textContent).toBe(
      en.t('account.profile.details.rule.up-to', { max: 40 })
    );
    expect(container.querySelector('#profile-pronunciation-rule')?.textContent).toBe(
      en.t('account.profile.details.rule.between', { min: 2, max: 60 })
    );
    expect(control('birthdate').getAttribute('max')).toBe('2012-12-31');
    expect([...control('office').querySelectorAll('option')].map((o) => o.textContent)).toEqual([
      en.t('account.profile.details.choose'),
      'London',
      'Turin',
      'Remote',
    ]);
  });

  it('keeps a chosen entry the realm no longer offers until another is chosen', async () => {
    await render({
      ...PROFILE,
      fields: PROFILE.fields.map((field) =>
        field.name === 'office' ? { ...field, value: 'paris' } : field
      ),
    });
    expect(control('office').value).toBe('paris');
    expect(unsaved()).toBe(false);
  });

  it('says what is wrong under each refused field, sends nothing, and moves to the first', async () => {
    const bodies = answering(done(PROFILE));
    await render();
    await type('website', 'example');
    await type('birthdate', '2030-01-01');
    await save();
    expect(bodies).toEqual([]);
    expect(errorOf('website')).toBe(en.t('account.profile.details.refused.url'));
    expect(errorOf('birthdate')).toBe(
      en.t('account.profile.details.refused.day-between', {
        min: 'January 1, 1900',
        max: 'December 31, 2012',
      })
    );
    expect(errorOf('nickname')).toBeUndefined();
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      en.t('account.profile.details.refused.title')
    );
    expect(document.activeElement).toBe(control('website'));
    expect(control('website').getAttribute('aria-invalid')).toBe('true');
    expect(control('website').getAttribute('aria-describedby')).toBe('profile-website-error');
    // Correcting it takes its message away.
    await type('website', 'https://example.com');
    expect(errorOf('website')).toBeUndefined();
    expect(control('website').hasAttribute('aria-invalid')).toBe(false);
  });

  it('refuses a date typed in part, which reads as no date', async () => {
    const bodies = answering(done(PROFILE));
    await render();
    await type('birthdate', '');
    Object.defineProperty(control('birthdate'), 'validity', { value: { badInput: true } });
    await save();
    expect(errorOf('birthdate')).toBe(en.t('account.profile.details.refused.date'));
    expect(bodies).toEqual([]);
  });
});

describe('saving the details', () => {
  it('says there are unsaved changes, asks before the page goes, and neither once saved', async () => {
    const bodies = answering(done(saved({ nickname: 'Countess' })), done(PROFILE));
    await render();
    expect(unsaved()).toBe(false);
    expect(asksBeforeLeaving()).toBe(false);
    await type('nickname', ' Countess ');
    expect(unsaved()).toBe(true);
    expect(asksBeforeLeaving()).toBe(true);
    await save();
    expect(bodies).toEqual([
      {
        csrf: 'check',
        returnTo: '/profile',
        action: 'run',
        name: 'profile.update',
        input: { etag: '"first"', fields: { nickname: 'Countess' } },
      },
    ]);
    expect(container.textContent).toContain(en.t('account.profile.details.saved'));
    expect(control('nickname').value).toBe('Countess');
    expect(unsaved()).toBe(false);
    expect(asksBeforeLeaving()).toBe(false);
    // The next change names the version the save answered.
    await type('website', '');
    expect(container.textContent).not.toContain(en.t('account.profile.details.saved'));
    await save();
    expect(bodies[1]).toMatchObject({ input: { etag: '"second"', fields: { website: null } } });
  });

  it('takes a change back to what it was as no change', async () => {
    const bodies = answering(done(PROFILE));
    await render();
    await type('nickname', 'Countess');
    await type('nickname', 'Ada');
    expect(unsaved()).toBe(false);
    await save();
    expect(bodies).toEqual([]);
    expect(container.textContent).toContain(en.t('account.profile.details.unchanged'));
  });

  it('says a refusal of the account API under its field, and keeps what was typed', async () => {
    answering({
      kind: 'refused',
      status: 422,
      code: 'unprocessable_content',
      name: 'profile.update',
      fieldErrors: [{ pointer: '/fields/nickname', reason: 'too_long' }],
    });
    await render();
    await type('nickname', 'Countess');
    await save();
    expect(errorOf('nickname')).toBe(en.t('account.profile.details.refused.too-long', { max: 40 }));
    expect(control('nickname').value).toBe('Countess');
    expect(document.activeElement).toBe(control('nickname'));
    expect(unsaved()).toBe(true);
  });

  it('says the profile changed meanwhile, and opens it again without asking', async () => {
    answering({
      kind: 'refused',
      status: 412,
      code: 'precondition_failed',
      name: 'profile.update',
    });
    await render();
    await type('nickname', 'Countess');
    await save();
    expect(container.textContent).toContain(en.t('account.profile.details.conflict.title'));
    const reload = [...container.querySelectorAll('a')].find(
      (link) => link.textContent === en.t('account.profile.details.conflict.reload')
    );
    expect(reload?.getAttribute('href')).toBe('/profile');
    expect(asksBeforeLeaving()).toBe(true);
    // jsdom follows no link: the press alone is the test's.
    reload?.addEventListener('click', (event) => event.preventDefault());
    await act(async () => reload?.click());
    expect(asksBeforeLeaving()).toBe(false);
  });

  it('says any other failure, and keeps what was typed as unsaved', async () => {
    answering({ kind: 'refused', status: 503, code: 'service_unavailable' });
    await render();
    await type('nickname', 'Countess');
    await save();
    expect(container.querySelector('[data-profile-details] [role="alert"]')).not.toBeNull();
    expect(container.textContent).not.toContain(en.t('account.profile.details.saved'));
    expect(unsaved()).toBe(true);
  });

  it('keeps what was typed before the page’s script ran', async () => {
    act(() => root.unmount());
    container.innerHTML = renderToString(page());
    expect(block('details')?.querySelector('button')?.disabled).toBe(true);
    control('nickname').value = 'Countess';
    await act(async () => {
      root = hydrateRoot(container, page());
    });
    expect(control('nickname').value).toBe('Countess');
    expect(unsaved()).toBe(true);
    expect(block('details')?.querySelector('button')?.disabled).toBe(false);
  });
});

describe('what the person does not change here', () => {
  it('lists an admin’s fields and the verified ones, with no control', async () => {
    await render();
    const fixed = block('fixed');
    expect(fixed?.querySelectorAll('input, select, button, a')).toHaveLength(0);
    expect(fixed?.querySelector('[data-profile-value="department"]')?.textContent).toBe(
      'Analytical engines'
    );
    expect(fixed?.querySelector('[data-profile-value="costCenter"]')?.textContent).toBe(
      en.t('account.profile.fixed.none')
    );
    expect(fixed?.textContent).toContain('Where your travel is booked to.');
    expect(
      fixed?.querySelector('[data-profile-value="nationality"]')?.parentElement?.textContent
    ).toBe(`British${en.t('account.profile.fixed.verified')}`);
  });

  // A wallet's credential may give a bare year, or a date in another order.
  it.each([
    ['a day, written out', '1915-12-10', 'December 10, 1915'],
    ['a bare year, as it is stored', '1915', '1915'],
    ['a birth year left out, as it is stored', '0000-12-10', '0000-12-10'],
    ['a date in another order, as it is stored', '10.12.1915', '10.12.1915'],
  ])('shows a date the person does not edit: %s', async (_case, value, shown) => {
    await render({
      ...PROFILE,
      fields: PROFILE.fields.map((field) =>
        field.name === 'birthdate' ? { ...field, editable: false, verified: true, value } : field
      ),
    });
    expect(block('fixed')?.querySelector('[data-profile-value="birthdate"]')?.textContent).toBe(
      shown
    );
  });

  it('lists the groups by name, with no control', async () => {
    await render();
    const groups = block('groups');
    expect([...(groups?.querySelectorAll('li') ?? [])].map((item) => item.textContent)).toEqual([
      'Engineering',
      'Reading group',
    ]);
    expect(groups?.querySelectorAll('input, select, button, a')).toHaveLength(0);
    expect(groups?.textContent).not.toContain('Only the first');
  });

  it('says it lists the first 200 when there may be more', async () => {
    const many = Array.from({ length: 200 }, (_, at) => ({ id: `g${at}`, name: `Group ${at}` }));
    await render({ ...PROFILE, groups: many });
    expect(block('groups')?.textContent).toContain(
      en.t('account.profile.groups.first', { count: 200 })
    );
  });

  it('has no block for what there is nothing of', async () => {
    await render(PREVIEW_NO_DETAILS);
    expect(block('details')).toBeNull();
    expect(block('fixed')).toBeNull();
    expect(block('groups')).toBeNull();
    expect(block('language')).toBeNull();
    expect(block('email')).not.toBeNull();
  });
});

describe('the language picker', () => {
  it('shows once there is more than one language, and posts the choice with the check value', async () => {
    await render(PROFILE, ['en', PSEUDO_LOCALE]);
    const form = block('language')?.querySelector('form');
    expect(form?.getAttribute('action')).toBe('/actions/language');
    expect(form?.querySelector<HTMLInputElement>('input[name="csrf"]')?.value).toBe('check');
    expect(
      [...(form?.querySelectorAll('button') ?? [])].map((button) => [
        button.value,
        button.getAttribute('aria-current'),
      ])
    ).toEqual([
      ['en', 'true'],
      [PSEUDO_LOCALE, null],
    ]);
  });
});
