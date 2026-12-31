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
import { Route } from './webhooks_.$subscriptionId';

/**
 * The ways through a webhook's settings that no replay takes (graphs/flows/admin/webhook): an entry that is refused or
 * changes nothing, a change that does not run, a webhook that is off, changed since or gone, and a rotation whose old
 * secret stops now. The page is the real one; what its loader and the step-up function answer is the test's.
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

type Webhook = AdminSchemas.AdminWebhookSubscriptionRead;

const ID = 'f8000000-0000-4000-8000-000000000001';
const PAGE = `/webhooks/${ID}`;
const HOST = 'siem.example.com';
const URL_NOW = `https://${HOST}/hooks/qauth`;
const OLD_UNTIL = '2026-12-06T10:30:00.000Z';
const DESTINATION_REFUSED = 'url must name a host that resolves';
const NOT_A_URL = /^Enter an absolute https URL/;
const UNCHANGED = 'Nothing changed: change a value first.';
const MOVED = /^This webhook changed since the page loaded/;
const NO_VERSION = /^The admin API gave no version of this webhook/;

const webhookOf = (now: Now) =>
  ({
    id: ID,
    url: URL_NOW,
    description: 'Security monitoring',
    eventTypes: 'all',
    categories: ['user', 'admin'],
    enabled: now['webhook'] === 'on',
    disabledReason:
      now['webhook'] === 'failing'
        ? 'consecutive_failures'
        : now['webhook'] === 'off'
          ? 'disabled_by_admin'
          : null,
    previousSecretExpiresAt: now['oldSecret'] === 'running' ? OLD_UNTIL : null,
    failures: { consecutive: 10, total: 12, lastFailureAt: OLD_UNTIL },
    createdAt: '2026-11-18T09:00:00.000Z',
    updatedAt: '2026-11-18T09:00:00.000Z',
    createdBy: null,
    lastDelivery: null,
  }) as unknown as Webhook;

const load = (now: Now, done: 'rotated' | null = null) =>
  loadPage(
    Route,
    now['webhook'] === 'unknown'
      ? { kind: 'not-found' }
      : {
          kind: 'shown',
          realm: VIEW.selected,
          webhook: webhookOf(now),
          etag: now['version'] === 'read' ? '"2"' : null,
          tab: 'settings',
          types: [],
          deliveries: null,
          test: null,
          done,
          security: {
            'webhooks.update': true,
            'webhooks.test': true,
            'webhooks.rotateSecret': true,
            'webhooks.delete': true,
          },
        }
  );

const OPERATION: Readonly<Record<string, string>> = {
  'Review the change of the webhook': 'webhooks.update',
  'Review the test event': 'webhooks.test',
  'Review the new signing secret': 'webhooks.rotateSecret',
  'Review the deletion of the webhook': 'webhooks.delete',
};
/** The operation of the open review, by its heading. */
const reviewed = () =>
  Object.entries(OPERATION).find(([title]) => main().includes(title))?.[1];

const EDITS: Readonly<Record<string, string>> = {
  changed: 'https://intake.example.com/hooks',
  same: URL_NOW,
  invalid: 'http://intake.example.com/hooks',
};
const entryOf = (now: Now) => EDITS[String(now['entry'])] ?? '';
const edit = (now: Now) => userEvent.fill(field('Destination'), entryOf(now));
const overlap = page.getByRole('combobox', {
  name: 'Keep the old secret valid for',
});
const dialog = page.getByRole('alertdialog');
const phrase = page.getByRole('textbox', { name: `Type ${HOST} to confirm` });
const oldSecret = page.getByText(/^The secret before this one is valid until/);
const changes = [
  'Send a test event',
  'Make a new secret',
  'Delete the webhook',
];

/** What a page loaded again finds, but for the webhook's state. */
const READ_AGAIN = { version: 'read', oldSecret: 'none', entry: 'same' };

/** What the page says of a change the admin API refused with `status`. */
const refuse = async (status: number, code: string, issues?: object[]) => {
  await answerStepUp({ kind: 'refused', status, code, issues });
  await closeStepUp();
};

// outside replay: the replay takes the shortest way to each exit, on a webhook that is on and that nobody else changes
describe('admin.webhook, on the page', () => {
  walkPages('admin/webhook', {
    open: async (now) => {
      await load(now);
      if (now['entry'] !== 'same') await edit(now);
    },
    events: {
      TYPE: (now) =>
        dialog.query() === null ? edit(now) : userEvent.fill(phrase, HOST),
      REVIEW: () => press('Review the change'),
      TEST: () => press('Send a test event'),
      CHOOSE: () => userEvent.selectOptions(overlap, 'No time: it stops now'),
      ROTATE: () => press('Make a new secret'),
      DELETE: () => press('Delete the webhook'),
      RELOAD: async (now) => {
        await follow('Load the page again');
        await expectSentTo(PAGE);
        await load(now);
      },
      OPEN_DELIVERIES: () => follow('See what this webhook sent'),
      NAVIGATE: () => follow('How webhooks work'),
      CONFIRM: () => press('Review the deletion'),
      SAVE: saveThroughStepUp,
      CANCEL: () =>
        dialog.query() === null ? press('Back to editing') : press('Cancel'),
      CLOSE: () => press("I've stored the secret"),
      DONE: (now) =>
        answerStepUp({
          kind: 'done',
          status: 200,
          data: {
            id: ID,
            ...(now['answerRead'] === true
              ? { secret: 'whsec_unit-tests-only' }
              : {}),
            previousSecretExpiresAt: null,
          },
        }),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'closed', reason: 'expired' });
        await closeStepUp();
      },
      'FAIL.fieldRefused': () =>
        refuse(422, 'unprocessable_content', [
          { pointer: '/url', message: DESTINATION_REFUSED },
        ]),
      'FAIL.moved': () => refuse(412, 'precondition_failed'),
    },
    states: {
      webhookShown: async (now) => {
        await expect.element(heading(URL_NOW)).toBeVisible();
        await expect.element(dialog).not.toBeInTheDocument();
        expect(reviewed()).toBeUndefined();
        await expect.element(field('Destination')).toHaveValue(entryOf(now));
        if (now['webhook'] !== 'on')
          await expect.element(button('Send a test event')).toBeDisabled();
        if (now['version'] === 'read') return;
        await expect.element(page.getByText(NO_VERSION)).toBeVisible();
        await expect.element(button('Review the change')).toBeDisabled();
        await expect.element(button('Delete the webhook')).toBeDisabled();
      },
      confirmingDelete: async () => {
        await expect.element(dialog).toBeVisible();
        await expect.element(dialog.getByText(URL_NOW)).toBeVisible();
      },
      reviewing: async () => {
        await expect
          .element(
            page.getByRole('table', { name: 'The changes this save makes' })
          )
          .toBeVisible();
        for (const name of ['Review the change', ...changes])
          await expect.element(button(name)).toBeDisabled();
        expect(reviewed()).toBeDefined();
      },
      steppingUp: () => expectRunning(reviewed() ?? 'no review'),
      notMade: async () => {
        await expect.element(button('Save changes')).toBeEnabled();
        await expect.element(page.getByRole('alert').last()).toBeVisible();
      },
      revealing: async () => {
        const secret = page.getByRole('dialog', {
          name: 'The new signing secret',
        });
        await expect
          .element(secret.getByText('whsec_unit-tests-only'))
          .toBeVisible();
        await expect
          .element(secret.getByText(/^The old secret stops now\./))
          .toBeVisible();
      },
      rotated: async (now) => {
        await expectSentTo(`${PAGE}?done=rotated`);
        await load({ ...now, oldSecret: 'none', entry: 'same' }, 'rotated');
        await expect
          .element(page.getByText('The signing secret was changed.'))
          .toBeVisible();
        await expect.element(oldSecret).not.toBeInTheDocument();
        // The dialog that held the secret stood outside the page's main part.
        expect(document.body.textContent).not.toContain('whsec_');
      },
      rotatedUnread: async () => {
        await expect
          .element(
            page
              .getByRole('alert')
              .getByText(/could not read the new signing secret/)
          )
          .toBeVisible();
        await expect
          .poll(() => document.activeElement?.getAttribute('role'))
          .toBe('alert');
        for (const name of ['Review the change', ...changes])
          await expect.element(button(name)).toBeDisabled();
      },
      webhookNotFound: async () => {
        await expect.element(heading('No such webhook')).toBeVisible();
        expect(page.getByRole('main').getByRole('button').elements()).toEqual(
          []
        );
      },
      deliveriesOpened: () => expectSentTo(`${PAGE}?tab=deliveries`),
      left: () => expectSentTo('https://docs.qauth.dev/integrate/webhooks/'),
    },
    taken: {
      'webhookShown|TYPE|0': async () => {
        await expect.element(page.getByText(NOT_A_URL)).not.toBeInTheDocument();
        await expect.element(page.getByText(UNCHANGED)).not.toBeInTheDocument();
      },
      'webhookShown|REVIEW|0': async () => {
        await expect.element(page.getByText(NOT_A_URL)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'webhookShown|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'webhookShown|CHOOSE|0': () =>
        expect.element(overlap).toHaveDisplayValue('No time: it stops now'),
      'webhookShown|DELETE|0': () =>
        expect.element(button('Review the deletion')).toBeDisabled(),
      'confirmingDelete|TYPE|0': () =>
        expect.element(button('Review the deletion')).toBeEnabled(),
      'confirmingDelete|CANCEL|0': async () => {
        await expect.element(button('Delete the webhook')).toHaveFocus();
        expect(posts()).toEqual([]);
      },
      'reviewing|CANCEL|0': () =>
        expect.element(button('Delete the webhook')).toBeEnabled(),
      'steppingUp|FAIL.notRun|0': () =>
        expect.poll(main).toContain('The approval expired'),
      'steppingUp|FAIL.fieldRefused|0': () =>
        expect.poll(() => main().split(DESTINATION_REFUSED).length).toBe(3),
      'steppingUp|FAIL.moved|0': () =>
        expect.element(page.getByText(MOVED)).toBeVisible(),
      'notMade|CANCEL|0': async () => {
        if (page.getByText(MOVED).query() === null) return;
        for (const name of ['Review the change', ...changes])
          await expect.element(button(name)).toBeDisabled();
      },
      'notMade|RELOAD|0': () =>
        expect.element(page.getByText(MOVED)).not.toBeInTheDocument(),
    },
    ways: [
      {
        what: 'an entry refused, unchanged, then reviewed and never made, on a webhook another admin turned off since',
        given: { oldSecret: 'running', entry: 'invalid' },
        events: [
          'REVIEW',
          { event: 'TYPE', then: { entry: 'same' } },
          'REVIEW',
          { event: 'TYPE', then: { entry: 'changed' } },
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.fieldRefused',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.moved',
          { event: 'RELOAD', then: { ...READ_AGAIN, webhook: 'off' } },
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a test event for a webhook another admin deleted since, whose page is then gone',
        given: { entry: 'same' },
        events: [
          'TEST',
          'SAVE',
          'FAIL.moved',
          'CANCEL',
          { event: 'RELOAD', then: { ...READ_AGAIN, webhook: 'unknown' } },
        ],
        ends: 'webhookNotFound',
      },
      {
        what: 'a deletion given up in the dialog and in the review, and the deliveries of a failing webhook',
        given: { webhook: 'failing', entry: 'same' },
        events: [
          'DELETE',
          'CANCEL',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'CANCEL',
          'OPEN_DELIVERIES',
        ],
        ends: 'deliveriesOpened',
      },
      {
        what: 'a new secret that stops the old one, on a page with no version of the webhook',
        given: { version: 'none', oldSecret: 'running', entry: 'same' },
        events: [
          { event: 'CHOOSE', then: { overlap: 'none' } },
          'ROTATE',
          'SAVE',
          'DONE',
          'CLOSE',
        ],
        ends: 'rotated',
      },
      {
        what: 'a new secret the page cannot read',
        given: { entry: 'same', answerRead: false },
        events: ['ROTATE', 'SAVE', 'DONE'],
        ends: 'rotatedUnread',
      },
    ],
  });
});
