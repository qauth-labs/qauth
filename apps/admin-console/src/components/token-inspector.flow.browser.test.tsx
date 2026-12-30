import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Route } from '../routes/_signed-in/token-inspector';
import { CONSOLE_VIEW } from '../testing/console-view';
import {
  button,
  heading,
  type HeldCalls,
  holdCalls,
} from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH THE TOKEN INSPECTOR'S PAGE (graphs/flows/admin/token-inspector), in Chromium. What the
 * console's action answers is the test's.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');

const { walk } = flowWalks('admin/token-inspector', commands);

/** Made up, and put together here so that no scan of the repository takes it for a real one. */
const TOKEN = ['header', 'claims', 'signature'].join('.');

const INSPECTION: AdminSchemas.TokenInspection = {
  issuedByRealm: true,
  tokenType: 'access_token',
  key: {
    kid: 'operator-2026-12',
    algorithm: 'ES384',
    purpose: 'token_signing',
    state: 'active',
  },
  subject: 'a-1',
  client_id: 'docs-app',
  audience: ['https://api.example.com'],
  scopes: ['openid', 'docs:read'],
  jti: 'jti-1',
  sid: null,
  treeId: null,
  issuedAt: '2026-12-20T10:00:00.000Z',
  expiresAt: '2026-12-20T10:15:00.000Z',
  expired: false,
  revocation: { token: false, session: null, key: false },
};
/** Everything that can end a token has ended this one. */
const ENDED: AdminSchemas.TokenInspection = {
  ...INSPECTION,
  key: { ...INSPECTION.key, state: 'compromised' },
  expired: true,
  revocation: { token: true, session: true, key: true },
};

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;

let calls: HeldCalls;
let given: Readonly<Record<string, unknown>> = {};
/** How the inspection fails next: in its answer, or with none. */
let failures: (() => void)[] = [];

const FIELD = page.getByRole('textbox', {
  name: en.t('ui.token-inspector.field'),
});
const INSPECT = button(en.t('ui.token-inspector.submit'));
const RESULT = heading(en.t('ui.token-inspector.result'));

/** The page says `words` once to a screen reader, and shows them beside. */
async function answers(words: string) {
  await expect.element(page.getByRole('status')).toHaveTextContent(words);
  await expect
    .poll(
      () =>
        [...document.querySelectorAll('main p')].filter(
          (line) => line.textContent === words
        ).length
    )
    .toBe(1);
  await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
  await expect.element(RESULT).not.toBeInTheDocument();
  await ready();
}

/** The form waits for a token, and the last one is nowhere on the page. */
async function ready() {
  await expect.element(FIELD).toHaveValue('');
  await expect.element(INSPECT).toBeEnabled();
  expect(document.documentElement.outerHTML).not.toContain(TOKEN);
}

const steps = {
  events: {
    INSPECT: async () => {
      await userEvent.fill(FIELD, `  ${TOKEN}\n`);
      await userEvent.click(INSPECT);
    },
    DONE: () =>
      calls.answer(
        given['pasted'] === 'realmToken'
          ? {
              kind: 'inspected',
              inspection: given['ended'] === 'some' ? ENDED : INSPECTION,
            }
          : { kind: 'not-issued' }
      ),
    'FAIL.signedOut': () => calls.answer({ kind: 'signedOut' }),
    'FAIL.limited': () => calls.answer({ kind: 'limited' }),
    'FAIL.failed': () => {
      const fail = failures.shift();
      if (fail === undefined) throw new Error('no failure is left');
      fail();
    },
  },
  states: {
    inspectorPage: async () => {
      await expect
        .element(heading(en.t('admin.token-inspector.heading')))
        .toBeVisible();
      await expect.element(RESULT).not.toBeInTheDocument();
      await ready();
    },
    inspecting: async () => {
      await expect
        .poll(() => calls.posted.at(-1))
        .toEqual({
          csrf: CONSOLE_VIEW.csrf,
          realmId: CONSOLE_VIEW.selected.id,
          token: TOKEN,
        });
      await expect
        .element(page.getByRole('status'))
        .toHaveTextContent(en.t('ui.token-inspector.inspecting'));
      await expect.element(INSPECT).toBeDisabled();
      await expect.element(FIELD).toHaveValue('');
      await expect.element(RESULT).not.toBeInTheDocument();
    },
    inspectorShowsToken: async () => {
      await expect.element(RESULT).toBeVisible();
      const ended = given['ended'] === 'some';
      const reasons = (['token', 'session', 'key', 'expired'] as const).map(
        (why) => en.t(`ui.token-inspector.ended.${why}`)
      );
      await expect
        .element(page.getByRole('status'))
        .toHaveTextContent(
          [
            en.t('ui.token-inspector.inspected'),
            ...(ended
              ? [en.t('ui.token-inspector.ended'), ...reasons]
              : [en.t('ui.token-inspector.valid')]),
          ].join(' ')
        );
      const facts = Object.fromEntries(
        [...document.querySelectorAll('main dt')].map((term) => [
          term.textContent,
          term.nextElementSibling?.textContent,
        ])
      );
      expect(facts).toMatchObject({
        [en.t('ui.token-inspector.field.type')]: en.t(
          'ui.token-inspector.type.access-token'
        ),
        [en.t('ui.token-inspector.field.key')]: 'operator-2026-12 (ES384)',
        [en.t('ui.token-inspector.field.key-state')]: en.t(
          ended
            ? 'ui.token-inspector.key-state.compromised'
            : 'ui.token-inspector.key-state.active'
        ),
        [en.t('ui.token-inspector.field.client')]: 'docs-app',
        [en.t('ui.token-inspector.field.scopes')]: 'openid docs:read',
        [en.t('ui.token-inspector.field.sid')]: en.t('ui.token-inspector.none'),
        [en.t('ui.token-inspector.field.token-revoked')]: en.t(
          ended ? 'ui.token-inspector.yes' : 'ui.token-inspector.no'
        ),
        [en.t('ui.token-inspector.field.session-revoked')]: en.t(
          ended ? 'ui.token-inspector.yes' : 'ui.token-inspector.not-applicable'
        ),
      });
      await ready();
    },
    inspectorNotIssued: () => answers(en.t('admin.token-inspector.not-issued')),
    inspectorLimited: () => answers(en.t('ui.token-inspector.limited')),
    inspectorFailed: () => answers(en.t('ui.token-inspector.failed')),
    'sign_in_required.inspector': () =>
      expect.poll(calls.went).toBe('/signed-out'),
  },
};

const WAYS: readonly Way[] = [
  {
    what: 'a token of the realm, twice',
    events: ['INSPECT', 'DONE', 'INSPECT', 'DONE'],
    ends: 'inspectorShowsToken',
  },
  {
    what: 'a token that no longer works, for every reason',
    given: { ended: 'some' },
    events: ['INSPECT', 'DONE'],
    ends: 'inspectorShowsToken',
  },
  {
    what: 'a token the realm did not issue, twice',
    given: { pasted: 'unverified' },
    events: ['INSPECT', 'DONE', 'INSPECT', 'DONE'],
    ends: 'inspectorNotIssued',
  },
  {
    what: 'too many inspections, one that fails in each way, then a session that ended',
    events: [
      ...['INSPECT', 'FAIL.limited', 'INSPECT', 'FAIL.failed'],
      ...['INSPECT', 'FAIL.failed', 'INSPECT', 'FAIL.failed'],
      ...['INSPECT', 'FAIL.signedOut'],
    ],
    ends: 'sign_in_required.inspector',
  },
];

/** What the walk from the page on reads nothing of: the admin API's part, and the console's action's. */
const ELSEWHERE = {
  token: 'valid',
  caller: 'inspector',
  body: 'valid',
  inspections: 'underLimit',
  setUp: true,
  origin: 'own',
  contentType: 'json',
  declaredSize: 'within',
  session: 'live',
  readSize: 'within',
  csrf: 'valid',
  input: 'valid',
};

// outside replay: an inspection that is refused, limited or never answered, and a second one after each answer
describe('the token inspector, step by step', () => {
  it.each(WAYS)('$what', ({ given: start, events, ends }) =>
    walk(
      {
        from: 'inspectorPage',
        given: { ...ELSEWHERE, ...start },
        events,
        ends,
      },
      async (path) => {
        given = path.given;
        calls = holdCalls();
        failures = [
          () => calls.answer({ kind: 'failed' }),
          () => calls.answer({ kind: 'refused', status: 404 }),
          () => calls.drop(),
        ];
        await render(
          <I18nProvider locale="en">
            <Page />
          </I18nProvider>
        );
        await steps.states.inspectorPage();
        await walkPage(path, steps);
        return {
          status: 200,
          headers: { Location: calls.went() },
          body: 'the page loads /signed-out in place of the current page',
        };
      }
    )
  );
});
