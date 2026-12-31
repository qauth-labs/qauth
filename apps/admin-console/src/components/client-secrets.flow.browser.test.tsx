import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  type OpenClientPage,
  openClientPage,
  reviewSteps,
} from '../testing/client-page';
import { button, press, says, saysNot } from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH A CLIENT'S SECRETS (graphs/flows/admin/client-secrets), on the client's own page in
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

const { walk } = flowWalks('admin/client-secrets', commands);

const secret = (n: number, label: string) => ({
  id: `c5000000-0000-4000-8000-00000000000${n}`,
  label,
  createdAt: '2026-11-05T08:00:00.000Z',
  lastUsedAt: null,
});
const FIRST = secret(1, 'first');
const SECOND = secret(2, 'second');

let opened: OpenClientPage;
let asked = '';
const shared = reviewSteps(() => opened, 'credentials');
const labelField = page.getByRole('textbox', {
  name: en.t('ui.client-secrets.label'),
});
const LABEL_REFUSED = en.t('ui.client-secrets.label-refused');

const steps = {
  events: {
    ...shared.events,
    ADD: async () => {
      asked = en.t('admin.clients.secrets.add-review');
      await press(en.t('ui.client-secrets.add'));
    },
    TYPE: () => userEvent.fill(labelField, 'rotation'),
    RETIRE: async () => {
      asked = en.t('admin.clients.secrets.retire-review');
      await press(en.t('ui.client-secrets.retire-label', { label: 'first' }));
    },
    // Added, but its answer carries no value.
    DONE: () => opened.answer({ kind: 'done', status: 201, data: {} }),
  },
  states: {
    ...shared.states,
    secretsShown: async () => {
      await shared.noReview();
      await says(FIRST.label);
      await saysNot(LABEL_REFUSED);
      await saysNot(en.t('admin.clients.moved'));
    },
    addRefused: async () => {
      await shared.noReview();
      await says(LABEL_REFUSED);
      expect(opened.posted).toEqual([]);
    },
    reviewing: () => shared.reviews(asked),
    secretsMoved: async () => {
      await shared.moved();
      await expect
        .element(button(en.t('ui.client-secrets.add')))
        .not.toBeInTheDocument();
    },
    addUnread: async () => {
      await shared.noReview();
      await says(en.t('admin.clients.create.unread'));
      await expect.element(page.getByRole('alert')).toHaveFocus();
      await expect
        .element(page.getByRole('alertdialog'))
        .not.toBeInTheDocument();
    },
  },
};

const MOVED = ['ADD', 'SAVE', 'FAIL.moved', 'CANCEL'] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a label refused twice, then corrected, and the review left',
    given: { label: 'refused' },
    events: ['ADD', 'ADD', 'TYPE', 'ADD', 'CANCEL'],
    ends: 'secretsShown',
  },
  {
    what: 'Back to the clients, after a label was refused',
    given: { label: 'refused' },
    events: ['ADD', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'a retirement declined, saved again and declined again',
    given: { held: 'two' },
    events: ['RETIRE', 'SAVE', 'FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL'],
    ends: 'secretsShown',
  },
  {
    what: 'the page loaded again, once the client moved',
    events: [...MOVED, 'RELOAD', 'ADD', 'CANCEL'],
    ends: 'secretsShown',
  },
  {
    what: 'the page loaded again from the review, once the client moved',
    events: ['ADD', 'SAVE', 'FAIL.moved', 'RELOAD'],
    ends: 'secretsShown',
  },
  {
    what: 'Back to the clients, once the client moved',
    events: [...MOVED, 'NAVIGATE'],
    ends: 'left',
  },
  { what: 'Back to the clients', events: ['NAVIGATE'], ends: 'left' },
  {
    what: 'a secret added, whose answer carries none',
    given: { answerRead: false },
    events: ['ADD', 'SAVE', 'DONE'],
    ends: 'addUnread',
  },
];

// outside replay: a replay takes the shortest way to each end, and a person has many more on the tab
describe('the secrets of a client, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ given, events, ends }, async (path) => {
      opened = await openClientPage('credentials', {
        secrets: path.given['held'] === 'two' ? [FIRST, SECOND] : [FIRST],
      });
      await steps.states.secretsShown();
      if (path.given['label'] === 'refused')
        await userEvent.fill(labelField, 'rotation\u200b');
      await walkPage(path, {
        ...steps,
        states: { ...steps.states, openingTab: null },
      });
      return { body: { outcome: ends } };
    })
  );
});
