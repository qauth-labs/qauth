import { describe, expect, vi } from 'vitest';
import { page } from 'vitest/browser';

import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  follow,
  heading,
  loadPage,
  main,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route } from './webhooks_.$subscriptionId';

/**
 * A delivery sent again that is left or does not run (graphs/flows/admin/webhook-deliveries), on the real tab. What its
 * loader and the step-up function answer is the test's. The reads and the links of the tab are the console's server's,
 * walked by ../../webhook-deliveries.flow.test.ts.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/webhooks', () => ({ loadWebhook: vi.fn() }));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const ID = 'f8000000-0000-4000-8000-000000000001';
const AT = '2026-12-05T09:15:00.000Z';
const DESTINATION = 'https://siem.example.com/hooks/qauth';

const delivery = (n: number, status: 'delivered' | 'pending') => ({
  id: `f8100000-0000-4000-8000-00000000000${String(n)}`,
  eventId: `f8200000-0000-4000-8000-00000000000${String(n)}`,
  eventType: 'urn:qauth:event:user.signed_in:v1-rc.0',
  status,
  attemptCount: 1,
  nextAttemptAt: status === 'pending' ? AT : null,
  finishedAt: status === 'pending' ? null : AT,
  createdAt: AT,
  updatedAt: AT,
  attempts: [],
});

const TAB = {
  kind: 'shown',
  realm: VIEW.selected,
  webhook: {
    id: ID,
    url: DESTINATION,
    description: null,
    eventTypes: 'all',
    categories: ['user', 'admin'],
    enabled: true,
    disabledReason: null,
    failures: { consecutive: 0, total: 0, lastFailureAt: null },
  },
  etag: '"2"',
  tab: 'deliveries',
  types: [
    {
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
      title: 'Signed in',
      category: 'user',
    },
  ],
  deliveries: {
    kind: 'shown',
    filters: { result: null, type: null },
    cursor: null,
    deliveries: [delivery(1, 'delivered'), delivery(2, 'pending')],
    nextCursor: null,
    cursorLost: false,
  },
  test: null,
  done: null,
  security: { 'webhooks.deliveries.redeliver': true },
};

const SEND_AGAIN = /^Send again: Signed in/;

// outside replay: the replay sends a delivery again with no way back, and its approval is always given
describe('admin.webhook-deliveries, on the page', () => {
  walkPages('admin/webhook-deliveries', {
    open: () => loadPage(Route, TAB),
    events: {
      SEND_AGAIN: () => press(SEND_AGAIN),
      SAVE: saveThroughStepUp,
      CANCEL: () => press('Back to editing'),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'refused', status: 409, code: 'conflict' });
        await closeStepUp();
      },
      NAVIGATE: () => follow('Settings'),
    },
    states: {
      historyShown: async () => {
        await expect
          .element(page.getByRole('list', { name: 'Deliveries, newest first' }))
          .toBeVisible();
        // The delivery that waits is on its way: only the finished one is sent again.
        expect(button(SEND_AGAIN).elements()).toHaveLength(1);
        await expect.element(button(SEND_AGAIN)).toBeEnabled();
        await expect
          .element(heading('Review sending it again'))
          .not.toBeInTheDocument();
      },
      reviewing: async () => {
        await expect.element(heading('Review sending it again')).toBeVisible();
        await expect
          .element(
            page
              .getByRole('table', { name: 'The changes this save makes' })
              .getByText(DESTINATION)
          )
          .toBeVisible();
        await expect.element(button(SEND_AGAIN)).toBeDisabled();
      },
      steppingUp: () => expectRunning('webhooks.deliveries.redeliver'),
      notMade: async () => {
        await expect
          .poll(main)
          .toContain('The admin API refused the operation (conflict).');
        await expect.element(button('Save changes')).toBeEnabled();
      },
      left: () => expectSentTo(`/webhooks/${ID}`),
    },
    taken: {
      'reviewing|CANCEL|0': () => expect(posts()).toEqual([]),
    },
    ways: [
      {
        what: 'a delivery not sent again: the review left, then a delivery that is on its way already',
        from: 'historyShown',
        given: {
          answer: 'missing',
          more: false,
        },
        events: [
          'SEND_AGAIN',
          'CANCEL',
          'SEND_AGAIN',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
    ],
  });
});
