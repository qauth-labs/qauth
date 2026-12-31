import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  CLIENT,
  type OpenClientPage,
  openClientPage,
  reviewSteps,
  role,
} from '../testing/client-page';
import { pressOn } from '../testing/review-focus';
import { button, heading, press, says, saysNot } from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH A CLIENT'S ROLES TAB (graphs/flows/admin/client-roles), on the client's own page in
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
const { walk } = flowWalks('admin/client-roles', commands);

const AUDITOR = role('a1', 'auditor');
const EXPORTER = role('a2', 'exporter');
const OWN = role('b1', 'invoices.approver', 'docs-app');
const MACHINE: typeof CLIENT = {
  ...CLIENT,
  grantTypes: ['client_credentials'],
};

const nameField = page.getByRole('textbox', {
  name: en.t('admin.clients.roles.name'),
});
const reviewButtons = page.getByRole('button', {
  name: en.t('admin.clients.review'),
});

let opened: OpenClientPage;
let asked = '';
const shared = reviewSteps(() => opened, 'roles');

const steps = {
  events: {
    ...shared.events,
    CREATE: async () => {
      asked = en.t('admin.clients.roles.review');
      await pressOn(reviewButtons.first());
    },
    TYPE: () => userEvent.fill(nameField, 'exporter'),
    REMOVE_ROLE: async () => {
      asked = en.t('admin.clients.service-roles.remove-review');
      await press(en.t('admin.users.roles.remove-label', { role: 'auditor' }));
    },
    ASSIGN_ROLE: async () => {
      asked = en.t('admin.clients.service-roles.assign-review');
      await pressOn(reviewButtons.nth(1));
    },
    OPEN_ROLE: () =>
      userEvent.click(page.getByRole('link', { name: OWN.name })),
  },
  states: {
    ...shared.states,
    left: async () => {
      await expect.poll(opened.went).toMatch(/^\/(clients|roles\/.+)$/);
      await shared.noReview();
    },
    rolesShown: async () => {
      await shared.noReview();
      await expect
        .element(heading(en.t('admin.clients.roles.heading')))
        .toBeVisible();
      await saysNot(en.t('admin.clients.problem.required'));
    },
    createRefused: async () => {
      await says(en.t('admin.clients.problem.required'));
      await shared.noReview();
    },
    reviewing: () => shared.reviews(asked),
    savingRole: async () => {
      await expect
        .poll(() => opened.posted.at(-1)?.operation)
        .toBe('roles.create');
      await expect
        .element(button(en.t('ui.diff-before-save.cancel')))
        .toBeDisabled();
      // A write opens no step-up dialog.
      await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
    },
  },
};

const EMPTY = {
  name: 'empty',
  takesRoles: true,
  holds: 'some',
  offer: 'some',
};
const MOVED = ['REMOVE_ROLE', 'SAVE', 'FAIL.moved'] as const;

const WAYS: readonly Way[] = [
  {
    what: 'a name missed twice, then given, and the review left',
    given: { name: 'empty' },
    events: ['CREATE', 'CREATE', 'TYPE', 'CREATE', 'CANCEL'],
    ends: 'rolesShown',
  },
  {
    what: 'a new role the admin API refuses, saved again and refused again',
    events: ['CREATE', 'SAVE', 'FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL'],
    ends: 'rolesShown',
  },
  {
    what: "a role's page",
    given: { roles: 'some' },
    events: ['OPEN_ROLE'],
    ends: 'left',
  },
  { what: 'Back to the clients', events: ['NAVIGATE'], ends: 'left' },
  {
    what: 'Back to the clients, after a name was missed',
    given: { name: 'empty' },
    events: ['CREATE', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'a removal in place of the role with no name, declined twice',
    given: EMPTY,
    events: [
      ...['CREATE', 'REMOVE_ROLE', 'SAVE', 'FAIL.notRun'],
      ...['SAVE', 'FAIL.notRun', 'CANCEL'],
    ],
    ends: 'createRefused',
  },
  {
    what: 'an assignment in place of the role with no name',
    given: EMPTY,
    events: ['CREATE', 'ASSIGN_ROLE', 'CANCEL', 'ASSIGN_ROLE', 'CANCEL'],
    ends: 'createRefused',
  },
  {
    what: 'an assignment and a removal, with nothing else asked',
    given: EMPTY,
    events: ['ASSIGN_ROLE', 'CANCEL', 'REMOVE_ROLE', 'CANCEL'],
    ends: 'rolesShown',
  },
  {
    what: 'the page loaded again from the review, once the roles moved',
    given: EMPTY,
    events: [...MOVED, 'RELOAD', 'REMOVE_ROLE', 'CANCEL'],
    ends: 'rolesShown',
  },
  {
    what: 'the page loaded again from the tab, once the roles moved',
    given: EMPTY,
    events: [...MOVED, 'CANCEL', 'RELOAD'],
    ends: 'rolesShown',
  },
  {
    what: 'the page loaded again after a name was missed, once the roles moved',
    given: EMPTY,
    events: [...MOVED, 'CANCEL', 'CREATE', 'RELOAD'],
    ends: 'rolesShown',
  },
];

// outside replay: a replay takes the shortest way to each end, and a person has many more on the tab
describe('the Roles tab of a client, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ given, events, ends }, async (path) => {
      const is = path.given;
      opened = await openClientPage('roles', {
        client:
          is['managed'] === false
            ? { ...MACHINE, developerId: 'd-1' }
            : MACHINE,
        roles: is['roles'] === 'some' ? [OWN] : [],
        serviceAccount: {
          held: {
            kind: 'shown',
            roles: is['holds'] === 'some' ? [AUDITOR] : [],
          },
          offered: is['offer'] === 'some' ? [AUDITOR, EXPORTER] : [],
        },
      });
      if (is['name'] === 'given') await steps.events.TYPE();
      await walkPage(path, steps);
      return { body: { outcome: ends } };
    })
  );
});
