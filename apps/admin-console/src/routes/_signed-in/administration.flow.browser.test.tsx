import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { ConsoleView, RealmSummary } from '../../server/console-data';
import {
  answerStepUp,
  button,
  closeStepUp,
  expectRunning,
  expectSentTo,
  field,
  heading,
  loadPage,
  loseStepUp,
  main,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as RolesRoute } from './admin-roles';
import { Route as AdminsRoute } from './admins';
import { Route as ApprovalsRoute } from './approvals';
import { Route as TwoAdminRoute } from './two-admin';

/**
 * The ways through the console's administration pages that no replay takes (graphs/flows/admin: `admins`,
 * `admin-roles`, `approvals`, `two-admin`): a change that is cancelled, refused, tried again or followed by
 * another. The pages are the real ones; what their loaders and the step-up function answer is the test's.
 */

const shown = vi.hoisted(() => ({ view: undefined as unknown }));

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/administration', () => ({
  loadAdmins: vi.fn(),
  loadAdminRoles: vi.fn(),
}));
vi.mock('../../server/approvals', () => ({
  APPROVAL_STATUSES: ['pending', 'cancelled'],
  loadApprovals: vi.fn(),
  loadTwoAdminRule: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => shown.view }));

type Given = Readonly<Record<string, unknown>>;

const { t } = translatorFor('en');

const ACME: RealmSummary = {
  id: '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6',
  name: 'Acme',
  issuer: 'https://acme.example',
  operator: false,
  sandboxOf: null,
};
const NOW = '2026-12-01T09:00:00.000Z';

/** The realm the pages act on, as the walk's `pageRealm` says. */
const viewOf = (given: Given): ConsoleView =>
  given['pageRealm'] === 'other'
    ? { ...VIEW, realms: [VIEW.realm, ACME], selected: ACME }
    : VIEW;

/** Opens the page of `route` on the realm of the walk. */
const open = (
  route: Parameters<typeof loadPage>[0],
  given: Given,
  data: object
) => {
  const view = viewOf(given);
  shown.view = view;
  return loadPage(route, { kind: 'shown', realm: view.selected, ...data });
};

const nothing = () => undefined;
const conflict = async () => {
  await answerStepUp({ kind: 'refused', status: 409, code: 'conflict' });
};
/** The refusal of a change, under its diff and once its dialog is closed. */
const refuse = async () => {
  await conflict();
  await closeStepUp();
};
const refusal = t('admin.step-up.refused', { errorCode: 'conflict' });
const save = () => button('Save changes');

/** The review of a change is open and holds every other change back. */
async function reviewed(title: string, others: string): Promise<void> {
  await expect.element(heading(title)).toBeVisible();
  await expect.element(save()).toBeEnabled();
  await expect.element(button(others).first()).toBeDisabled();
  expect(main()).not.toContain(refusal);
}

/** The change did not run: the page says why, and its diff stays. */
async function saidNotMade(title: string): Promise<void> {
  await expect.element(heading(title)).toBeVisible();
  await expect.poll(main).toContain(refusal);
  await expect.element(save()).toBeEnabled();
}

/** The outcome is said, has the focus, and the review is gone. */
async function said(words: string): Promise<void> {
  await expect.poll(main).toContain(words);
  await expect
    .poll(() => document.activeElement?.matches('[data-outcome]'))
    .toBe(true);
  await expect.element(save()).not.toBeInTheDocument();
}

// outside replay: the replay takes the shortest way to each exit, and none that cancels, retries or changes twice
describe('admin.admins, on the page', () => {
  const FIRST = '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c';
  const SECOND = '0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d';
  const NEW = '1b2c3d4e-5f6a-4b7c-8d8e-9f0a1b2c3d4e';
  const LINK = 'https://acme.example/enrol#token=for-this-test';

  type Change = 'add' | 'grant' | 'remove' | 'delete';
  const TITLES: Readonly<Record<Change, string>> = {
    add: t('admin.admins.add.review'),
    grant: t('admin.admins.grant.review'),
    remove: t('admin.admins.remove.review'),
    delete: t('admin.admins.delete.review'),
  };
  const OPERATIONS: Readonly<Record<Change, string>> = {
    add: 'admins.create',
    grant: 'adminGrants.create',
    remove: 'adminGrants.delete',
    delete: 'admins.delete',
  };
  let change: Change = 'add';
  /** The accounts on the page, first the one the next change is of. */
  let accounts: string[] = [];

  const grantOf = (id: string, builtIn: string) => ({
    id: `${id.slice(0, 8)}-${builtIn}`,
    role: { builtIn },
    targetRealmId: null,
    createdAt: NOW,
  });
  const accountOf = (id: string, roles: readonly string[]) => ({
    id,
    realmId: ACME.id,
    kind: 'person',
    enabled: true,
    createdAt: NOW,
    credentials: [],
    grants: roles.map((role) => grantOf(id, role)),
    approvesFrom: null,
    approvesNow: false,
  });
  const rolesOf = (given: Given) =>
    given['lastRole'] === true ? ['viewer'] : ['viewer', 'editor'];
  const removal = (id: string) =>
    t('admin.admins.remove.label', {
      grant: t('admin.admins.grant-text', {
        role: 'viewer',
        target: t('admin.administration.every-realm'),
      }),
      accountId: id,
    });
  const [grantLabel, removeLabel] = [
    () => t('admin.admins.grant.label', { accountId: accounts[0] ?? '' }),
    () => removal(accounts[0] ?? ''),
  ];

  walkPages('admin/admins', {
    open: nothing,
    events: {
      OPEN_PAGE: (given) => {
        accounts = [FIRST, SECOND];
        return open(AdminsRoute, given, {
          admins: accounts.map((id) => accountOf(id, rolesOf(given))),
          nextCursor: null,
          customRoles: [],
          security: Object.fromEntries(
            Object.values(OPERATIONS).map((operation) => [operation, true])
          ),
        });
      },
      ADD: async () => {
        change = 'add';
        await press(t('admin.admins.add.open'));
      },
      GRANT: async () => {
        change = 'grant';
        await press(grantLabel());
      },
      REMOVE: async () => {
        change = 'remove';
        await press(removeLabel());
      },
      DELETE: async () => {
        change = 'delete';
        await press(t('admin.admins.delete.open'));
      },
      REVIEW: () => press(t('admin.administration.review')),
      SAVE: saveThroughStepUp,
      CANCEL: async () => {
        const cancels = [t('admin.administration.cancel'), 'Back to editing'];
        for (const name of cancels)
          if (button(name).query() !== null) await press(name);
      },
      'FAIL.notRun': refuse,
      // The page's loader answered before it was opened; the change's answer comes from the step-up function.
      DONE: async (given) => {
        if (posts().length === 0) return;
        const first = accounts[0] ?? '';
        const data = {
          add: {
            admin: accountOf(NEW, ['viewer']),
            enrolment: { url: LINK, expiresAt: '2030-01-01T10:00:00.000Z' },
          },
          grant: accountOf(first, [...rolesOf(given), 'support']),
          remove: undefined,
          delete: undefined,
        }[change];
        await answerStepUp({
          kind: 'done',
          status: data === undefined ? 204 : 200,
          data,
        });
      },
    },
    states: {
      idle: nothing,
      readingAdmins: nothing,
      listing: async () => {
        await expect
          .element(heading(t('admin.admins.list')))
          .toBeInTheDocument();
        await expect.element(button(t('admin.admins.add.open'))).toBeEnabled();
        await expect.element(button(grantLabel())).toBeEnabled();
        await expect.element(save()).not.toBeInTheDocument();
      },
      choosingGrant: async (given) => {
        const adding = change === 'add';
        await expect
          .element(
            heading(
              adding
                ? t('admin.admins.add.heading')
                : t('admin.admins.grant.heading')
            )
          )
          .toBeVisible();
        const where = page.getByRole('combobox', {
          name: t('admin.administration.target'),
        });
        expect(where.query() !== null).toBe(given['pageRealm'] === 'operator');
        const minutes = page.getByRole('spinbutton');
        expect(minutes.query() !== null).toBe(adding);
        await expect.element(button(grantLabel())).toBeDisabled();
      },
      reviewing: () => reviewed(TITLES[change], grantLabel()),
      steppingUp: () => expectRunning(OPERATIONS[change]),
      notMade: () => saidNotMade(TITLES[change]),
      removedLast: async () => {
        await said(
          t('admin.admins.removed-last', { accountId: accounts[0] ?? '' })
        );
        // The account left the list: the next change is of the other one.
        accounts.shift();
        await expect
          .element(button(t('admin.admins.delete.open')))
          .toBeVisible();
        expect(button(removal(FIRST)).query()).toBeNull();
      },
      added: async () => {
        await said(t('admin.admins.added', { accountId: NEW }));
        expect(main()).toContain(LINK);
        await expect.element(heading(NEW)).toBeInTheDocument();
      },
      granted: async () => {
        await said(t('admin.admins.granted'));
        expect(main()).toContain('support');
      },
      removed: async () => {
        await said(t('admin.admins.removed'));
        expect(button(removeLabel()).query()).toBeNull();
        expect(button(t('admin.admins.delete.open')).query()).toBeNull();
      },
      deleted: () => said(t('admin.admins.deleted')),
    },
    ways: [
      {
        what: 'cancels a form and two reviews',
        given: { pageRealm: 'operator' },
        events: [
          'OPEN_PAGE',
          'ADD',
          'CANCEL',
          'GRANT',
          'REVIEW',
          'CANCEL',
          'REMOVE',
          'CANCEL',
        ],
        ends: 'listing',
      },
      {
        what: 'tries a refused change again, then leaves it',
        events: [
          'OPEN_PAGE',
          'ADD',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
        ],
        ends: 'listing',
      },
      {
        what: 'grants an account another role',
        events: ['OPEN_PAGE', 'GRANT', 'REVIEW', 'SAVE'],
        ends: 'granted',
      },
      {
        what: 'removes one of two roles',
        events: ['OPEN_PAGE', 'REMOVE', 'SAVE'],
        ends: 'removed',
      },
      {
        what: 'removes the last role, then deletes the account',
        given: { lastRole: true },
        events: ['OPEN_PAGE', 'REMOVE', 'SAVE', 'DELETE', 'SAVE'],
        ends: 'deleted',
      },
      {
        what: 'removes the last role, then adds an admin',
        given: { lastRole: true },
        events: ['OPEN_PAGE', 'REMOVE', 'SAVE', 'ADD', 'REVIEW', 'SAVE'],
        ends: 'added',
      },
      {
        what: "removes the last role, then grants another account's",
        given: { lastRole: true },
        events: ['OPEN_PAGE', 'REMOVE', 'SAVE', 'GRANT', 'REVIEW', 'SAVE'],
        ends: 'granted',
      },
      {
        what: "removes the last role, then another account's",
        given: { lastRole: true },
        events: ['OPEN_PAGE', 'REMOVE', 'SAVE', 'REMOVE', 'SAVE'],
        ends: 'removedLast',
      },
    ],
  });
});

// outside replay: the replay takes the shortest way to each exit, and none that cancels, retries or is refused an entry
describe('admin.admin-roles, on the page', () => {
  const AUDITOR = 'b2000000-0000-4000-8000-000000000001';

  type Change = 'create' | 'edit' | 'toggle' | 'delete';
  const TITLES: Readonly<Record<Change, string>> = {
    create: t('admin.roles.create.review'),
    edit: t('admin.roles.edit.review', { role: 'auditor' }),
    toggle: t('admin.roles.disable.review', { role: 'auditor' }),
    delete: t('admin.roles.delete.review', { role: 'auditor' }),
  };
  const OPERATIONS: Readonly<Record<Change, string>> = {
    create: 'adminRoles.create',
    edit: 'adminRoles.update',
    toggle: 'adminRoles.update',
    delete: 'adminRoles.delete',
  };
  let change: Change = 'create';

  const role = (over: object = {}) => ({
    id: AUDITOR,
    realmId: ACME.id,
    name: 'auditor',
    permissions: ['realms.read'],
    disabled: false,
    createdAt: NOW,
    updatedAt: NOW,
    ...over,
  });
  const load = (given: Given, edit: string | null) =>
    open(RolesRoute, given, {
      edit,
      roles: [role()],
      nextCursor: null,
      security: {
        'adminRoles.create': true,
        'adminRoles.update': true,
        'adminRoles.delete': true,
      },
    });
  const editLabel = t('admin.roles.edit.label', { role: 'auditor' });
  const permission = (id: string) =>
    page.getByRole('checkbox', { name: id, exact: true });

  walkPages('admin/admin-roles', {
    open: nothing,
    events: {
      OPEN_PAGE: (given) => load(given, null),
      CREATE: async () => {
        change = 'create';
        await press(t('admin.roles.create.open'));
      },
      EDIT: async (given) => {
        change = 'edit';
        await press(editLabel);
        const address = new URL(window.location.href);
        address.searchParams.set('edit', AUDITOR);
        await expectSentTo(`${address.pathname}${address.search}`);
        await load(given, AUDITOR);
      },
      TOGGLE: async () => {
        change = 'toggle';
        await press(t('admin.roles.disable.label', { role: 'auditor' }));
      },
      DELETE: async () => {
        change = 'delete';
        await press(t('admin.roles.delete.label', { role: 'auditor' }));
      },
      REVIEW: async (given) => {
        const valid = given['entry'] === 'valid';
        if (change === 'create')
          await userEvent.fill(
            field(t('admin.roles.field.name')),
            valid ? 'log-reader' : 'Log Reader'
          );
        const read = permission('realms.read');
        const other = permission('events.read');
        if (valid) await userEvent.click(other);
        else if ((read.element() as HTMLInputElement).checked)
          await userEvent.click(read);
        await press(t('admin.administration.review'));
      },
      SAVE: saveThroughStepUp,
      CANCEL: async () => {
        const cancels = [t('admin.administration.cancel'), 'Back to editing'];
        for (const name of cancels)
          if (button(name).query() !== null) await press(name);
      },
      'FAIL.notRun': refuse,
      DONE: async () => {
        if (posts().length === 0) return;
        const data = {
          create: role({ id: 'b2-new', name: 'log-reader' }),
          edit: role({ permissions: ['realms.read', 'events.read'] }),
          toggle: role({ disabled: true }),
          delete: undefined,
        }[change];
        await answerStepUp({
          kind: 'done',
          status: data === undefined ? 204 : 200,
          data,
        });
      },
    },
    states: {
      idle: nothing,
      readingRoles: nothing,
      listing: async () => {
        await expect
          .element(button(t('admin.roles.create.open')))
          .toBeVisible();
        await expect.element(button(editLabel)).toBeEnabled();
        await expect.element(save()).not.toBeInTheDocument();
        await expect.element(permission('realms.read')).not.toBeInTheDocument();
      },
      editingRole: async () => {
        const creating = change === 'create';
        await expect
          .element(
            heading(
              creating
                ? t('admin.roles.create.heading')
                : t('admin.roles.edit.heading', { role: 'auditor' })
            )
          )
          .toBeVisible();
        expect(
          (permission('realms.read').element() as HTMLInputElement).checked
        ).toBe(!creating);
      },
      entryRefused: async () => {
        await expect
          .element(page.getByRole('alert'))
          .toHaveTextContent(t('admin.roles.pick-one'));
        if (change === 'create')
          expect(main()).toContain(t('admin.roles.name-invalid'));
        await expect.element(save()).not.toBeInTheDocument();
      },
      reviewing: () => reviewed(TITLES[change], editLabel),
      steppingUp: () => expectRunning(OPERATIONS[change]),
      notMade: () => saidNotMade(TITLES[change]),
      created: async () => {
        await said(t('admin.roles.created', { role: 'log-reader' }));
        await expect.element(heading('log-reader')).toBeInTheDocument();
      },
      updated: async () => {
        await said(t('admin.roles.updated', { role: 'auditor' }));
        expect(main()).toContain(t('admin.roles.holds', { count: 2 }));
      },
      toggled: async () => {
        await said(t('admin.roles.disabled', { role: 'auditor' }));
        await expect
          .element(button(t('admin.roles.enable.label', { role: 'auditor' })))
          .toBeVisible();
      },
      deleted: async () => {
        await said(t('admin.roles.deleted', { role: 'auditor' }));
        expect(button(editLabel).query()).toBeNull();
      },
    },
    ways: [
      {
        what: 'cancels the editor, its review and two more',
        given: { pageRealm: 'operator' },
        events: [
          'OPEN_PAGE',
          'CREATE',
          'CANCEL',
          'CREATE',
          'REVIEW',
          'CANCEL',
          'TOGGLE',
          'CANCEL',
          'DELETE',
          'CANCEL',
        ],
        ends: 'listing',
      },
      {
        what: "is told what a new role's entry lacks, twice, and leaves it",
        given: { entry: 'invalid' },
        events: ['OPEN_PAGE', 'CREATE', 'REVIEW', 'REVIEW', 'CANCEL'],
        ends: 'listing',
      },
      {
        what: 'is told that a role keeps one permission at least',
        given: { entry: 'invalid' },
        events: ['OPEN_PAGE', 'EDIT', 'REVIEW'],
        ends: 'entryRefused',
      },
      {
        what: 'tries a refused change again, then leaves it',
        events: [
          'OPEN_PAGE',
          'TOGGLE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
        ],
        ends: 'listing',
      },
      {
        what: 'creates a role',
        events: ['OPEN_PAGE', 'CREATE', 'REVIEW', 'SAVE'],
        ends: 'created',
      },
      {
        what: "changes a role's permissions",
        events: ['OPEN_PAGE', 'EDIT', 'REVIEW', 'SAVE'],
        ends: 'updated',
      },
      {
        what: 'disables a role',
        events: ['OPEN_PAGE', 'TOGGLE', 'SAVE'],
        ends: 'toggled',
      },
      {
        what: 'deletes a role',
        events: ['OPEN_PAGE', 'DELETE', 'SAVE'],
        ends: 'deleted',
      },
    ],
  });
});

// outside replay: the replay takes the shortest way to each exit, and none that cancels or tries a withdrawal again
describe('admin.approvals, on the page', () => {
  const REQUEST = 'e6000000-0000-4000-8000-000000000001';
  const TITLE = 'Delete the realm Acme';
  const withdraw = t('admin.approvals.cancel.label', { operation: TITLE });
  const review = t('admin.approvals.cancel.review');
  /** A request: the admin's own, pending or used, on their tab; another admin's on the waiting tab. */
  const row = (given: Given) => {
    const own = given['tab'] === 'mine';
    const pending = !own || given['requests'] === 'ownPending';
    return {
      id: REQUEST,
      operation: 'realms.delete',
      status: pending ? 'pending' : 'consumed',
      requester: {
        accountId: own ? VIEW.subject : '3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f',
        kind: 'person',
      },
      createdAt: NOW,
      expiresAt: NOW,
      usedAt: pending ? null : NOW,
      approvals: [],
      approvalsRequired: 1,
      caller: { refusal: own ? 'own_request' : null },
      approvalUrl: `https://operator.example/approvals/${REQUEST}`,
      // The admin API keeps no rendered operation of a request that is closed.
      display: pending
        ? {
            title: TITLE,
            fields: [{ label: 'Realm', value: 'Acme' }],
            reason: { text: 'The <b>trial</b> is over' },
          }
        : null,
    };
  };

  walkPages('admin/approvals', {
    open: nothing,
    events: {
      OPEN_PAGE: (given) =>
        open(ApprovalsRoute, given, {
          tab: given['tab'],
          status: null,
          approvals: given['requests'] === 'none' ? [] : [row(given)],
          nextCursor: null,
          blocked: null,
          approvers: 2,
        }),
      WITHDRAW: () => press(withdraw),
      // A withdrawal needs no approval: Save runs it, and no dialog opens.
      SAVE: () => press('Save changes'),
      CANCEL: () => press('Back to editing'),
      'FAIL.notRun': conflict,
      DONE: async () => {
        if (posts().length > 0)
          await answerStepUp({ kind: 'done', status: 200, data: {} });
      },
    },
    states: {
      idle: nothing,
      readingApprovals: nothing,
      listing: async (given) => {
        const mine = given['tab'] === 'mine';
        await expect
          .element(
            heading(
              mine
                ? t('admin.approvals.list.mine')
                : t('admin.approvals.list.waiting')
            )
          )
          .toBeVisible();
        const pending =
          given['requests'] === 'ownPending' ||
          (!mine && given['requests'] === 'some');
        expect(main().includes(TITLE)).toBe(pending);
        expect(button(withdraw).query() !== null).toBe(
          given['requests'] === 'ownPending'
        );
        // The admin may approve what the waiting tab lists, and never a request of their own.
        const approve = page.getByRole('link', {
          name: t('admin.approvals.approve-label', { operation: TITLE }),
        });
        expect(approve.query() !== null).toBe(!mine && pending);
        await expect.element(save()).not.toBeInTheDocument();
        const details = document.querySelector('details');
        expect(details !== null).toBe(given['requests'] !== 'none');
        if (details === null || details.open) return;
        await userEvent.click(page.getByText(t('admin.approvals.details')));
        if (!pending) {
          expect(main()).toContain(t('admin.approvals.details.closed'));
          return;
        }
        await expect
          .element(
            page.getByRole('table', {
              name: t('admin.approvals.details.caption'),
            })
          )
          .toBeVisible();
        await expect
          .element(page.getByRole('blockquote'))
          .toHaveTextContent('The <b>trial</b> is over');
      },
      reviewing: () => reviewed(review, withdraw),
      steppingUp: async () => {
        await expectRunning('approvals.cancel');
        expect(posts().at(-1)).toMatchObject({
          request: {
            path: { approvalId: REQUEST },
            headers: { 'if-match': '"pending.0"' },
          },
        });
        expect(page.getByRole('dialog').query()).toBeNull();
      },
      notMade: () => saidNotMade(review),
      withdrawn: async () => {
        await said(t('admin.approvals.cancelled'));
        expect(button(withdraw).query()).toBeNull();
        expect(main()).toContain(t('admin.approvals.status.cancelled'));
        expect(main()).not.toContain(TITLE);
      },
    },
    ways: [
      ...['mine', 'waiting'].flatMap((tab) =>
        ['none', 'some'].map((requests) => ({
          what: `shows ${requests === 'none' ? 'an empty list' : 'a request it cannot withdraw'} (${tab})`,
          given: { tab, requests, approvers: 'enough', blocked: 'none' },
          events: ['OPEN_PAGE'],
          ends: 'listing',
        }))
      ),
      {
        what: 'goes back from the review',
        given: { approvers: 'enough', blocked: 'none' },
        events: ['OPEN_PAGE', 'WITHDRAW', 'CANCEL'],
        ends: 'listing',
      },
      {
        what: 'tries a refused withdrawal again, then leaves it',
        given: { approvers: 'enough', blocked: 'none' },
        events: [
          'OPEN_PAGE',
          'WITHDRAW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
        ],
        ends: 'listing',
      },
      {
        what: 'withdraws a request',
        given: { approvers: 'enough', blocked: 'none' },
        events: ['OPEN_PAGE', 'WITHDRAW', 'SAVE'],
        ends: 'withdrawn',
      },
    ],
  });
});

// outside replay: the replay takes the shortest way to each exit, and none that undoes, retries or meets a moved rule
describe('admin.two-admin, on the page', () => {
  const SET = 'admin.twoAdminMandatoryOperations';
  const SAVED = 'users.delete';
  const ADDED = 'realms.delete';
  const review = t('admin.two-admin.review-heading');
  const reset = t('admin.two-admin.reset');
  const reviewButton = t('admin.administration.review');
  const box = (operation: string) =>
    page.getByRole('checkbox', { name: operation, exact: true });
  /** What the preview or its failure said last. */
  let problem = '';
  /** The set the boxes tick. */
  const ticked = (given: Given) =>
    given['needs'] === 'one'
      ? [ADDED, SAVED]
      : given['needs'] === 'two'
        ? []
        : [SAVED];
  const preview = (given: Given, before: readonly string[]) => ({
    kind: 'preview',
    preview: {
      etag: '"realm-1"',
      class: 'security',
      approvalRequired: true,
      twoAdmin: given['needs'] === 'two' ? 'mandatory' : 'recommended',
      eligibleApprovers: 2,
      changes: [
        {
          path: SET,
          before,
          after: ticked(given),
          direction: 'neutral',
          class: 'security',
          secret: false,
        },
      ],
    },
  });
  const failPreview = async (words: string, answer: () => Promise<void>) => {
    problem = words;
    await answer();
  };

  walkPages('admin/two-admin', {
    open: nothing,
    events: {
      OPEN_PAGE: async (given) => {
        await open(TwoAdminRoute, given, {
          mandatory: [SAVED],
          operations: [ADDED, SAVED].map((operation) => ({
            operation,
            description: `Runs ${operation}.`,
            effects: ['realm-lifecycle'],
          })),
          approvers: 2,
          security: { 'realms.policies.update': true },
        });
        if (given['needs'] === 'one') await userEvent.click(box(ADDED));
        if (given['needs'] === 'two') await userEvent.click(box(SAVED));
      },
      REVIEW: () => press(reviewButton),
      RESET: () => press(reset),
      SAVE: saveThroughStepUp,
      CANCEL: () => press('Back to editing'),
      'FAIL.notRun': refuse,
      'FAIL.refused': () => failPreview(refusal, conflict),
      'FAIL.session': () =>
        failPreview(t('admin.step-up.signed-out'), () =>
          answerStepUp({ kind: 'signedOut' })
        ),
      'FAIL.unanswered': () => failPreview(t('admin.step-up.lost'), loseStepUp),
      'FAIL.moved': (given) =>
        failPreview(t('admin.two-admin.moved'), () =>
          answerStepUp(preview(given, ['clients.create']))
        ),
      'FAIL.freshSignIn': () =>
        answerStepUp({
          kind: 'signInAgain',
          url: '/auth/login?fresh&returnTo=%2Ftwo-admin',
        }),
      DONE: async (given) => {
        const last = posts().at(-1);
        if (last === undefined) return;
        await answerStepUp(
          last['action'] === 'preview'
            ? preview(given, [SAVED])
            : { kind: 'done', status: 200, data: {} }
        );
      },
    },
    states: {
      idle: nothing,
      readingRule: nothing,
      editing: async () => {
        await expect
          .element(heading(t('admin.two-admin.editor')))
          .toBeVisible();
        await expect.element(save()).not.toBeInTheDocument();
        expect(page.getByRole('alert').query()).toBeNull();
      },
      previewing: async () => {
        await expectRunning('realms.policies.update', 'preview');
        await expect.element(button(reset)).toBeDisabled();
      },
      previewFailed: async () => {
        await expect
          .element(page.getByRole('alert'))
          .toHaveTextContent(problem);
        await expect.element(save()).not.toBeInTheDocument();
      },
      reviewing: () => reviewed(review, reviewButton),
      steppingUp: async () => {
        await expectRunning('realms.policies.update');
        expect(posts().at(-1)).toMatchObject({
          request: { headers: { 'if-match': '"realm-1"' } },
        });
      },
      notMade: () => saidNotMade(review),
      signInAgain: () =>
        expectSentTo('/auth/login?fresh&returnTo=%2Ftwo-admin'),
      saved: async (given) => {
        await said(t('admin.two-admin.saved'));
        // Its setting row is an `output`: no role of its own finds it.
        const row = document.querySelector('[data-mandatory]');
        expect(row?.getAttribute('data-mandatory')).toBe(
          ticked(given).join(' ')
        );
      },
    },
    taken: {
      'editing|RESET|0': async () => {
        expect(main()).toContain(t('admin.two-admin.which.none'));
        await expect.element(button(reviewButton)).toBeDisabled();
      },
      'previewFailed|RESET|0': async () => {
        expect(main()).toContain(t('admin.two-admin.which.none'));
        await expect.element(button(reviewButton)).toBeDisabled();
      },
    },
    ways: [
      {
        what: 'undoes the ticked change',
        given: { needs: 'two', approvers: 'enough', retired: 'none' },
        events: ['OPEN_PAGE', 'RESET'],
        ends: 'editing',
      },
      {
        what: 'asks for the preview until it is had, then goes back',
        given: { approvers: 'enough', retired: 'none' },
        events: [
          'OPEN_PAGE',
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.session',
          'REVIEW',
          'FAIL.unanswered',
          'REVIEW',
          'FAIL.moved',
          'REVIEW',
          'DONE',
          'CANCEL',
        ],
        ends: 'editing',
      },
      {
        what: 'undoes the change after a failed preview',
        given: { approvers: 'enough', retired: 'none' },
        events: ['OPEN_PAGE', 'REVIEW', 'FAIL.refused', 'RESET'],
        ends: 'previewFailed',
      },
      {
        what: 'goes to a fresh sign-in',
        given: { approvers: 'enough', retired: 'none' },
        events: ['OPEN_PAGE', 'REVIEW', 'FAIL.freshSignIn'],
        ends: 'signInAgain',
      },
      {
        what: 'tries a refused change again, then leaves it',
        given: { approvers: 'enough', retired: 'none' },
        events: [
          'OPEN_PAGE',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
        ],
        ends: 'editing',
      },
      {
        what: 'takes an operation out of the set',
        given: { needs: 'two', approvers: 'enough', retired: 'none' },
        events: ['OPEN_PAGE', 'REVIEW', 'DONE', 'SAVE'],
        ends: 'saved',
      },
    ],
  });
});
