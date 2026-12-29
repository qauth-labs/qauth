import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import { ProfileScreen } from '../screens/profile/profile-screen';
import PROFILE_JS from './profile.js?raw';
import SIGN_IN_JS from './sign-in.js?raw';

/** The profile page's script (`profile.js`), run before the sign-in script on the page the screen renders. */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const PROFILE = 'urn:qauth:ia:profile:v1-rc.0';

const READ: Interaction = {
  step: PROFILE,
  alternatives: [],
  params: {
    [PROFILE]: {
      purpose: 'missing',
      fields: [
        {
          name: 'department',
          label: 'Department',
          type: 'choice',
          required: true,
          options: [
            { value: 'sales', label: 'Sales' },
            { value: 'support', label: 'Support' },
          ],
        },
        {
          name: 'nickname',
          label: 'Nickname',
          type: 'text',
          required: false,
          max_length: 40,
        },
        {
          name: 'startDate',
          label: 'Start date',
          type: 'date',
          required: false,
        },
      ],
    },
  },
  csrf: 'csrf-1',
  brand: { font: 'inter', darkMode: 'disabled' },
  expiresAt: '2030-01-01T10:04:30Z',
};

const en = translatorFor('en');

let answers: unknown[];
let held: ReturnType<typeof holdNavigations>;

const control = (name: string) =>
  document.querySelector(`[name="values.${name}"]`) as
    | HTMLInputElement
    | HTMLSelectElement;

/** The page with both scripts run on it; `personal` answers the personal read, or nothing does. */
async function run(
  personal: Record<string, unknown> | undefined,
  typed: Record<string, string> = {}
): Promise<void> {
  document.body.innerHTML = renderToString(
    createElement(I18nProvider, {
      locale: 'en',
      children: createElement(ProfileScreen, {
        interactionId: ID,
        interaction: READ,
      }),
    })
  );
  for (const [name, value] of Object.entries(typed)) {
    const el = control(name);
    if (el instanceof HTMLSelectElement)
      await userEvent.selectOptions(el, value);
    else await userEvent.fill(el, value);
  }
  answers = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    if (init?.method === 'POST') {
      answers.push(JSON.parse(String(init.body)));
      return Response.json({
        result: 'redirect',
        location: 'https://notes.example.com/callback',
      });
    }
    expect(String(input)).toMatch(/\/personal$/);
    return personal === undefined
      ? new Response('{}', { status: 503 })
      : Response.json({ step: PROFILE, data: { [PROFILE]: personal } });
  });
  // Deferred scripts run in their order, then the document says it is ready.
  new Function(PROFILE_JS)();
  new Function(SIGN_IN_JS)();
  window.dispatchEvent(new Event('DOMContentLoaded'));
  // The values are in once the personal read is, which both scripts were first to wait for.
  await (window as unknown as { qauthPersonal: Promise<unknown> })
    .qauthPersonal;
}

async function submit(): Promise<unknown> {
  await userEvent.click(
    page.getByRole('button', { name: en.t('ceremony.profile.submit') })
  );
  // The script took the press over: the only navigation is to where the answer points.
  await expect
    .poll(() => held)
    .toEqual([
      {
        type: 'push',
        url: 'https://notes.example.com/callback',
        formData: null,
      },
    ]);
  expect(answers).toHaveLength(1);
  return answers[0];
}

beforeEach(() => {
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
  held = holdNavigations();
});

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the profile page’s script (#1506)', () => {
  it('fills each field with the value known of it, and names the account', async () => {
    await run({
      identifier: 'alice@example.com',
      values: { department: 'support', startDate: '2024-02-29' },
    });
    expect(control('department').value).toBe('support');
    expect(control('startDate').value).toBe('2024-02-29');
    expect(control('nickname').value).toBe('');
    expect(document.querySelector('strong[data-personal]')?.textContent).toBe(
      'alice@example.com'
    );
  });

  it('keeps what the person filled in before the values came', async () => {
    await run({ values: { department: 'support' } }, { department: 'sales' });
    expect(control('department').value).toBe('sales');
  });

  it('sends the values as the step’s map, a field the person emptied too', async () => {
    await run({ values: { department: 'support', nickname: 'Ali' } });
    await userEvent.clear(control('nickname'));
    expect(await submit()).toEqual({
      type: PROFILE,
      csrf: 'csrf-1',
      values: { department: 'support', nickname: '', startDate: '' },
    });
  });

  it('leaves a blank field out when the values could not be read', async () => {
    await run(undefined, { department: 'sales' });
    expect(await submit()).toEqual({
      type: PROFILE,
      csrf: 'csrf-1',
      values: { department: 'sales' },
    });
  });

  it('takes no value of an object’s own members for a field’s', async () => {
    await run({ values: Object.fromEntries([['nickname', 1]]) });
    expect(control('nickname').value).toBe('');
  });
});
