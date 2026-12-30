import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  button,
  heading,
  type OpenClientPage,
  openClientPage,
  press,
  reviewSteps,
  says,
} from '../testing/client-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH A CLIENT'S SESSIONS TAB (graphs/flows/admin/client-sessions), on the client's own page in
 * Chromium. What the step-up function answers is the test's.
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

const { walk } = flowWalks('admin/client-sessions', commands);

const GRACE = {
  id: 'a1000000-0000-4000-8000-000000000001',
  displayName: 'Grace Hopper',
};
const SESSION = {
  sessionId: 'a7000000-0000-4000-8000-000000000001',
  user: GRACE,
  signedInAt: '2026-12-20T08:00:00.000Z',
  firstSeenAt: '2026-12-20T08:00:00.000Z',
  expiresAt: '2026-12-31T08:00:00.000Z',
};
const FAMILY = {
  familyId: 'a8000000-0000-4000-8000-000000000001',
  user: GRACE,
  scopes: ['openid'],
  createdAt: '2026-12-20T08:00:00.000Z',
  lastUsedAt: null,
  expiresAt: '2026-12-31T08:00:00.000Z',
};

let opened: OpenClientPage;
let confirmLabel = '';
let failure = '';
const shared = reviewSteps(() => opened, 'sessions');
const dialog = page.getByRole('alertdialog');
const revokeAll = button(en.t('ui.client-sessions.all-open'));

const refuse = (status: number, code: string) => {
  failure = en.t('admin.step-up.refused', { errorCode: code });
  opened.answer({ kind: 'refused', status, code });
};

const steps = {
  events: {
    ...shared.events,
    END: async () => {
      confirmLabel = en.t('ui.client-sessions.session-confirm');
      await press(
        en.t('ui.client-sessions.end-label', { person: GRACE.displayName })
      );
    },
    REVOKE: async () => {
      confirmLabel = en.t('ui.client-sessions.family-confirm');
      await press(
        en.t('ui.client-sessions.revoke-label', { person: GRACE.displayName })
      );
    },
    REVOKE_ALL: () => userEvent.click(revokeAll),
    CONFIRM: () =>
      userEvent.click(dialog.getByRole('button', { name: confirmLabel })),
    CANCEL: (from: string) =>
      from === 'reviewing' || from === 'notMade'
        ? shared.events.CANCEL()
        : userEvent.click(
            dialog.getByRole('button', {
              name: en.t('ui.client-sessions.cancel'),
            })
          ),
    'FAIL.refused': () => refuse(409, 'conflict'),
    'FAIL.gone': () =>
      opened.answer({ kind: 'refused', status: 404, code: 'not_found' }),
    'FAIL.session': () => {
      failure = en.t('admin.step-up.signed-out');
      opened.answer({ kind: 'signedOut' });
    },
    'FAIL.unanswered': () => {
      failure = en.t('admin.step-up.lost');
      opened.drop();
    },
  },
  states: {
    ...shared.states,
    tabShown: async () => {
      await shared.noReview();
      await expect.element(dialog).not.toBeInTheDocument();
      await expect
        .element(heading(en.t('admin.clients.sessions.heading')))
        .toBeVisible();
      await expect.element(revokeAll).toBeEnabled();
    },
    askingSession: () =>
      expect
        .element(
          page.getByRole('alertdialog', {
            name: en.t('ui.client-sessions.session-title'),
          })
        )
        .toBeVisible(),
    askingFamily: () =>
      expect
        .element(
          page.getByRole('alertdialog', {
            name: en.t('ui.client-sessions.family-title'),
          })
        )
        .toBeVisible(),
    sending: () =>
      expect
        .element(
          dialog.getByRole('button', {
            name: en.t('ui.client-sessions.revoking'),
          })
        )
        .toBeDisabled(),
    sendFailed: () =>
      expect.element(dialog.getByRole('alert')).toHaveTextContent(failure),
    endedMeanwhile: async () => {
      await expect
        .element(dialog.getByRole('alert'))
        .toHaveTextContent(en.t('ui.client-sessions.error.gone'));
      opened.held.families = [];
      await opened.load(`${opened.home}?tab=sessions`);
      await says(en.t('ui.client-sessions.families-empty'));
    },
    reviewing: () => shared.reviews(en.t('admin.clients.sessions.all-review')),
    tabMoved: async () => {
      await shared.moved();
      await expect.element(revokeAll).not.toBeInTheDocument();
      await says(GRACE.displayName);
    },
  },
};

const GIVEN = { sessions: 'some' };
const MOVED = ['REVOKE_ALL', 'SAVE', 'FAIL.moved', 'CANCEL'] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a session and a refresh token, each left at its question',
    given: GIVEN,
    events: ['END', 'CANCEL', 'REVOKE', 'CANCEL'],
    ends: 'tabShown',
  },
  {
    what: "a session's end refused, unanswered and signed out, then left",
    given: GIVEN,
    events: [
      ...['END', 'CONFIRM', 'FAIL.refused', 'CONFIRM', 'FAIL.unanswered'],
      ...['CONFIRM', 'FAIL.session', 'CANCEL'],
    ],
    ends: 'tabShown',
  },
  {
    what: "a refresh token's revocation, which ended meanwhile",
    given: GIVEN,
    events: ['REVOKE', 'CONFIRM', 'FAIL.gone'],
    ends: 'endedMeanwhile',
  },
  {
    what: 'the revocation of all left, then declined twice',
    given: GIVEN,
    events: [
      ...['REVOKE_ALL', 'CANCEL', 'REVOKE_ALL', 'SAVE', 'FAIL.notRun'],
      ...['SAVE', 'FAIL.notRun', 'CANCEL'],
    ],
    ends: 'tabShown',
  },
  {
    what: 'the page loaded again, once the client moved',
    given: GIVEN,
    events: [...MOVED, 'RELOAD', 'END', 'CANCEL'],
    ends: 'tabShown',
  },
  {
    what: 'Back to the clients, once the client moved',
    given: GIVEN,
    events: [...MOVED, 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'Back to the clients',
    given: GIVEN,
    events: ['NAVIGATE'],
    ends: 'left',
  },
];

// outside replay: a replay takes the shortest way to each end, and a person has many more on the tab
describe('the Sessions tab of a client, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ given, events, ends }, async (path) => {
      opened = await openClientPage('sessions', {
        sessions: [SESSION],
        families: [FAMILY],
      });
      await walkPage(path, steps);
      return { body: { outcome: ends } };
    })
  );
});
