import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  CLIENT,
  type OpenClientPage,
  openClientPage,
  reviewSteps,
} from '../testing/client-page';
import { pressOn } from '../testing/review-focus';
import { button, heading, press } from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH A CLIENT'S DANGER ZONE (graphs/flows/admin/client-lifecycle), on the client's own page in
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

const { walk } = flowWalks('admin/client-lifecycle', commands);

let opened: OpenClientPage;
let asked = '';
const shared = reviewSteps(() => opened, 'danger');
const confirming = page.getByRole('alertdialog', {
  name: en.t('admin.clients.delete.confirm-title', {
    clientId: CLIENT.client_id,
  }),
});
const suspend = button(en.t('admin.clients.suspend.open'));
const remove = button(en.t('admin.clients.delete.open'));

const steps = {
  events: {
    ...shared.events,
    SUSPEND: async () => {
      asked = en.t('admin.clients.suspend.review');
      await pressOn(suspend);
    },
    ENABLE: async () => {
      asked = en.t('admin.clients.enable.review');
      await press(en.t('admin.clients.enable.open'));
    },
    DELETE: async () => {
      asked = en.t('admin.clients.delete.review');
      await pressOn(remove);
    },
    TYPE: () =>
      userEvent.fill(confirming.getByRole('textbox'), CLIENT.client_id),
    CONFIRM: () =>
      userEvent.click(
        confirming.getByRole('button', {
          name: en.t('admin.clients.delete.confirm'),
        })
      ),
    CANCEL: (from: string) =>
      from === 'confirmingDelete'
        ? userEvent.click(
            confirming.getByRole('button', {
              name: en.t('ui.confirm-dialog.cancel'),
            })
          )
        : shared.events.CANCEL(),
  },
  states: {
    ...shared.states,
    dangerShown: async () => {
      await shared.noReview();
      await expect.element(confirming).not.toBeInTheDocument();
      await expect
        .element(heading(en.t('admin.clients.danger.heading')))
        .toBeVisible();
      await expect.element(remove).toBeEnabled();
      expect(opened.held.client.suspended).toBe(suspend.query() === null);
    },
    confirmingDelete: () => expect.element(confirming).toBeVisible(),
    reviewing: async () => {
      await expect.element(confirming).not.toBeInTheDocument();
      await shared.reviews(asked);
    },
    dangerMoved: async () => {
      await shared.moved();
      await expect.element(remove).toBeDisabled();
    },
  },
};

const ENABLED = { status: 'enabled', developerOwned: false };
const TO_REVIEW = ['DELETE', 'TYPE', 'CONFIRM'] as const;
const MOVED = ['SUSPEND', 'SAVE', 'FAIL.moved', 'CANCEL'] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a deletion left at its question, then at its review',
    given: ENABLED,
    events: ['DELETE', 'CANCEL', ...TO_REVIEW, 'CANCEL'],
    ends: 'dangerShown',
  },
  {
    what: 'a deletion declined, saved again and declined again',
    given: ENABLED,
    events: [
      ...TO_REVIEW,
      ...['SAVE', 'FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL'],
    ],
    ends: 'dangerShown',
  },
  {
    what: 'a suspended client, whose enabling is left',
    given: { ...ENABLED, status: 'suspended' },
    events: ['ENABLE', 'CANCEL'],
    ends: 'dangerShown',
  },
  {
    what: 'the page loaded again, once the client moved',
    given: ENABLED,
    events: [...MOVED, 'RELOAD', 'SUSPEND', 'CANCEL'],
    ends: 'dangerShown',
  },
  {
    what: 'the page loaded again from the review, once the client moved',
    given: ENABLED,
    events: ['SUSPEND', 'SAVE', 'FAIL.moved', 'RELOAD'],
    ends: 'dangerShown',
  },
  {
    what: 'Back to the clients, once the client moved',
    given: ENABLED,
    events: [...MOVED, 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'Back to the clients',
    given: ENABLED,
    events: ['NAVIGATE'],
    ends: 'left',
  },
];

// outside replay: a replay takes the shortest way to each end, and a person has many more on the tab
describe('the Danger zone of a client, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ given, events, ends }, async (path) => {
      opened = await openClientPage('danger', {
        client: { ...CLIENT, suspended: path.given['status'] === 'suspended' },
      });
      await walkPage(path, steps);
      return { body: { outcome: ends } };
    })
  );
});
