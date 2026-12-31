import type { AdminSchemas } from '@qauth-labs/admin';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  field,
  follow,
  heading,
  loadPage,
  main,
  type Now,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as WebhooksRoute } from './webhooks';
import { Route as NewWebhookRoute } from './webhooks_.new';

/**
 * The ways through the webhook pages that no replay takes (graphs/flows/admin/webhooks and webhook-create): an
 * empty realm, a next page, a form that is refused, corrected and left, and an addition that does not run. The
 * pages are the real ones; what their loaders and the step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/webhooks', () => ({
  loadWebhooks: vi.fn(),
  loadNewWebhook: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const DOCS = 'https://docs.qauth.dev/integrate/webhooks/';
const ID = 'f8000000-0000-4000-8000-000000000001';

const WEBHOOK = {
  id: ID,
  url: 'https://siem.example.com/hooks/qauth',
  description: 'Security monitoring',
  eventTypes: 'all',
  categories: ['user', 'admin'],
  enabled: true,
  disabledReason: null,
  previousSecretExpiresAt: null,
  failures: { consecutive: 0, total: 0, lastFailureAt: null },
  createdAt: '2026-11-18T09:00:00.000Z',
  updatedAt: '2026-11-18T09:00:00.000Z',
  createdBy: null,
  lastDelivery: null,
} as unknown as AdminSchemas.AdminWebhookSubscriptionRead;

// outside replay: the replay takes the shortest way to each exit of the list, and opens no other site
describe('admin.webhooks, on the page', () => {
  const list = (now: Now, later: boolean) =>
    loadPage(WebhooksRoute, {
      kind: 'shown',
      realm: VIEW.selected,
      webhooks: now['webhooks'] === 'some' ? [WEBHOOK] : [],
      nextCursor: now['more'] === true ? 'page-2' : null,
      later,
      deleted: !later && now['deleted'] === true,
    });
  const deleted = page.getByText('The webhook was deleted.');

  walkPages('admin/webhooks', {
    open: (now) => list(now, now['page'] === 'later'),
    events: {
      OPEN_WEBHOOK: () => follow(WEBHOOK.url),
      ADD: () => follow('Add a webhook'),
      NEXT: async (now) => {
        await follow('Next page');
        await expectSentTo('/webhooks?cursor=page-2');
        await list(now, true);
      },
      NAVIGATE: () => follow('How webhooks work'),
    },
    states: {
      listShown: () =>
        expect
          .element(
            page.getByRole('table', { name: 'The webhooks of this realm' })
          )
          .toBeVisible(),
      emptyShown: async (now) => {
        await expect.element(heading('No webhook yet')).toBeVisible();
        await expect.element(page.getByRole('table')).not.toBeInTheDocument();
        if (now['deleted'] === true)
          await expect.element(deleted).toBeVisible();
      },
      webhookOpened: () => expectSentTo(`/webhooks/${ID}`),
      formOpened: () => expectSentTo('/webhooks/new'),
      left: () => expectSentTo(DOCS),
    },
    taken: {
      'listShown|NEXT|0': () => expect.element(deleted).not.toBeInTheDocument(),
    },
    ways: [
      {
        what: 'a next page after a deletion, and a webhook of it',
        given: { page: 'first', deleted: true, more: true },
        events: ['NEXT', 'OPEN_WEBHOOK'],
        ends: 'webhookOpened',
      },
      {
        what: 'the documentation, from a later page with nothing on it',
        given: { webhooks: 'none', page: 'later', more: false },
        events: ['NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'the form, from a realm whose last webhook was deleted',
        given: { webhooks: 'none', deleted: true, more: false },
        events: ['ADD'],
        ends: 'formOpened',
      },
      {
        what: 'the documentation, from a realm with no webhook',
        given: { webhooks: 'none', more: false },
        events: ['NAVIGATE'],
        ends: 'left',
      },
    ],
  });
});

const TYPES = [
  {
    type: 'urn:qauth:event:user.signed_in:v1-rc.0',
    title: 'Signed in',
    description: 'A person signed in.',
    category: 'user',
    severity: 'info',
  },
];
const DESTINATION_REFUSED = 'url must name a host that resolves';
const NOT_A_URL = /^Enter an absolute https URL/;
const NO_TYPE = 'Pick at least one event type.';

// outside replay: the replay takes the shortest way to each exit, and the form has many more
describe('admin.webhook-create, on the page', () => {
  /** The address in the form: another one each time the admin types. */
  let typed = '';
  let times = 0;
  walkPages('admin/webhook-create', {
    open: () =>
      loadPage(NewWebhookRoute, {
        kind: 'shown',
        realm: VIEW.selected,
        types: TYPES,
        security: { 'webhooks.create': true },
      }),
    events: {
      TYPE: async () => {
        typed = `https://intake-${String((times += 1))}.example.com/hooks`;
        await userEvent.fill(field('Destination'), typed);
        const signedIn = page.getByRole('checkbox', {
          name: 'Signed in',
          includeHidden: true,
        });
        if (signedIn.query()?.matches(':checked') === true) return;
        await userEvent.click(page.getByText('What people and apps do'));
        await userEvent.click(signedIn);
      },
      REVIEW: () => press('Review the change'),
      SAVE: saveThroughStepUp,
      CANCEL: () => press('Back to editing'),
      NAVIGATE: () => follow('All webhooks'),
      DONE: () => answerStepUp({ kind: 'done', status: 201, data: { id: ID } }),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'closed', reason: 'denied' });
        await closeStepUp();
      },
      'FAIL.addressRefused': async () => {
        await answerStepUp({
          kind: 'refused',
          status: 422,
          code: 'unprocessable_content',
          issues: [{ pointer: '/url', message: DESTINATION_REFUSED }],
        });
        await closeStepUp();
      },
    },
    states: {
      formShown: async () => {
        await expect.element(heading('The new webhook')).toBeVisible();
        await expect.element(button('Review the change')).toBeEnabled();
        await expect
          .element(heading('Review the new webhook'))
          .not.toBeInTheDocument();
      },
      reviewing: async () => {
        await expect.element(heading('Review the new webhook')).toBeVisible();
        await expect
          .element(
            page
              .getByRole('table', { name: 'The changes this save makes' })
              .getByText(typed)
          )
          .toBeVisible();
        await expect.element(button('Review the change')).toBeDisabled();
      },
      steppingUp: () => expectRunning('webhooks.create'),
      notMade: async () => {
        await expect.element(button('Save changes')).toBeEnabled();
        await expect.element(page.getByRole('alert').last()).toBeVisible();
      },
      createdUnread: async () => {
        await expect
          .element(page.getByRole('alert').getByText(/^The change was made/))
          .toBeVisible();
        await expect
          .poll(() => document.activeElement?.getAttribute('role'))
          .toBe('alert');
        await expect.element(button('Review the change')).toBeDisabled();
      },
      left: async () => {
        await expectSentTo('/webhooks');
        expect(posts()).toEqual([]);
      },
    },
    taken: {
      'formShown|REVIEW|0': async () => {
        await expect.element(page.getByText(NOT_A_URL)).toBeVisible();
        await expect.element(page.getByText(NO_TYPE)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'formShown|TYPE|0': async () => {
        await expect.element(field('Destination')).toHaveValue(typed);
        await expect.element(page.getByText(NOT_A_URL)).not.toBeInTheDocument();
        await expect.element(page.getByText(NO_TYPE)).not.toBeInTheDocument();
        expect(main()).not.toContain(DESTINATION_REFUSED);
      },
      'reviewing|CANCEL|0': () =>
        expect.element(field('Destination')).toHaveValue(typed),
      'steppingUp|FAIL.notRun|0': () =>
        expect.poll(main).toContain('The approval was declined'),
      // The refusal is said under the diff and on the field, which each hold the reason once.
      'steppingUp|FAIL.addressRefused|0': () =>
        expect.poll(() => main().split(DESTINATION_REFUSED).length).toBe(3),
      'notMade|CANCEL|0': () =>
        expect.element(field('Destination')).toHaveValue(typed),
    },
    ways: [
      {
        what: 'an entry refused, corrected and reviewed twice, and an addition that runs at the third try',
        given: { entry: 'invalid', answerRead: false },
        events: [
          'REVIEW',
          'TYPE',
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.addressRefused',
          'CANCEL',
          'TYPE',
          'REVIEW',
          'SAVE',
          'DONE',
        ],
        ends: 'createdUnread',
      },
      {
        what: 'the form left with nothing typed',
        given: { entry: 'invalid' },
        events: ['NAVIGATE'],
        ends: 'left',
      },
    ],
  });
});
