import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it } from 'vitest';
import { page } from 'vitest/browser';

import { ConsentScreen } from './consent-screen';
import { CONSENT_STEP } from './steps';

/** The consent page of an agent, as its server renders it with no script, on a narrow phone (#1714). */

/** The longest `authorization_details` the auth server takes, in bytes (#1695). */
const REQUEST_MAX_BYTES = 4096;
const TYPE = 'https://schemas.qauth.dev/agent-task/v1-rc.0';

interface Right {
  readonly locations: readonly string[];
  readonly actions: readonly string[];
}

/** The longest place and the longest action, which hold no space to break a line at. */
const LONGEST: Right = {
  locations: ['l'.repeat(512)],
  actions: ['a'.repeat(128)],
};
/** As many objects as a request holds, the first with as many entries as one holds. */
const RIGHTS: readonly Right[] = [
  LONGEST,
  {
    locations: Array.from({ length: 32 }, (_, n) => `https://g.test/${n}`),
    actions: Array.from({ length: 32 }, (_, n) => `part-${n}:write`),
  },
  ...Array.from({ length: 6 }, (_, n) => ({
    locations: [
      `https://git.example.com/acme/widgets/part-${n}/${'x'.repeat(183)}`,
    ],
    actions: [`contents-${n}:read`],
  })),
];
const WORDS = {
  purpose: 'é'.repeat(100),
  task: 't'.repeat(64),
  session_ref: '~'.repeat(128),
};

const INTERACTION = {
  step: CONSENT_STEP,
  alternatives: [],
  params: {
    [CONSENT_STEP]: {
      scopes: [],
      resources: [],
      agent: {
        tree: {
          // The longest name and handle an agent may have (#1696).
          principal: {
            id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
            name: 'N'.repeat(100),
            handle: 'h'.repeat(63),
            avatar: {
              url: '/interaction/v1-rc.0/agent/a/avatar/b',
              width: 1024,
              height: 1024,
            },
          },
          agents: Array.from({ length: 16 }, (_, n) => ({
            client_id: `${n}-${'c'.repeat(200)}`,
            name: 'n'.repeat(64),
          })),
          max_depth: 4,
          continues: false,
          binding_code: 'WWWWWWWW',
          ...WORDS,
          rights: RIGHTS.map((right) => ({
            adapters: ['a'.repeat(32)],
            ...right,
          })),
        },
      },
      remember_default: true,
    },
  },
  csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
  brand: {},
  expiresAt: '2030-01-01T00:00:00Z',
} as unknown as Interaction;

afterEach(() => {
  document.body.innerHTML = '';
});

describe('the consent page of the longest request an agent may send', () => {
  it('shows all of it at 320 px, and can be answered without a script', async () => {
    const sent = JSON.stringify(
      RIGHTS.map(({ locations, actions }, index) => ({
        type: TYPE,
        locations,
        actions,
        ...(index === 0 ? { session_ref: WORDS.session_ref } : {}),
      }))
    );
    const { length } = new TextEncoder().encode(sent);
    expect(length).toBeLessThanOrEqual(REQUEST_MAX_BYTES);
    expect(length).toBeGreaterThan(REQUEST_MAX_BYTES - 64);

    await page.viewport(320, 800);
    document.body.innerHTML = renderToString(
      <I18nProvider locale="en">
        <ConsentScreen interactionId="id" interaction={INTERACTION} />
      </I18nProvider>
    );

    const shown = (name: string) =>
      [...document.querySelectorAll(`[data-${name}]`)].map(
        (element) => element.textContent
      );
    expect(shown('location')).toEqual(RIGHTS.flatMap((r) => r.locations));
    expect(shown('action')).toEqual(RIGHTS.flatMap((r) => r.actions));
    expect(shown('spawns')).toHaveLength(16);
    expect(shown('purpose')).toEqual([WORDS.purpose]);

    // Nothing is cut off, or wider than the screen.
    expect(document.documentElement.scrollWidth).toBeLessThanOrEqual(320);
    for (const element of document.querySelectorAll('li, code, p, span')) {
      const { left, right } = element.getBoundingClientRect();
      expect(left, element.outerHTML.slice(0, 80)).toBeGreaterThanOrEqual(0);
      expect(right, element.outerHTML.slice(0, 80)).toBeLessThanOrEqual(320);
    }

    for (const name of ['Allow', 'Deny'])
      await expect.element(page.getByRole('button', { name })).toBeVisible();
    const form = document.querySelector('form');
    expect(form?.method).toBe('post');
    expect(form?.querySelectorAll('button[name="decision"]')).toHaveLength(2);
  });
});
