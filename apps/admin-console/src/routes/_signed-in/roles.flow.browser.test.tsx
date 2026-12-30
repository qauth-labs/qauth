import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  button,
  expectNotMade,
  expectReview,
  expectRunning,
  expectSentTo,
  field,
  follow,
  heading,
  loadPage,
  type Now,
  posts,
  press,
  refuseChange,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as RolesRoute } from './roles';
import { Route as RoleRoute } from './roles_.$roleId';

/**
 * The ways through the roles page and a role's page that no replay takes (graphs/flows/admin/roles): an entry that is
 * refused, corrected or changes nothing, a deletion that is given up, and a change that does not run or names an old
 * version. The pages are the real ones; what their loaders and the step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/roles-groups', () => ({
  loadRoles: vi.fn(),
  loadRole: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const ROLE = {
  id: 'f1000000-0000-4000-8000-000000000001',
  name: 'support',
  description: 'Answers the help desk',
  client_id: null,
  createdAt: '2026-11-03T08:00:00.000Z',
  updatedAt: '2026-11-03T08:00:00.000Z',
};
const PAGE = `/roles/${ROLE.id}`;
const NAME_RULE = /^Enter a name of letters, digits, dots/;
const UNCHANGED = 'Nothing changed: change a value first.';
const MOVED = /^The role changed since this page loaded/;
const TITLES = {
  create: 'Review the new role',
  update: 'Review the change of the role',
  delete: 'Review the deletion of the role',
};
const dialog = page.getByRole('alertdialog');

const loadList = () =>
  loadPage(RolesRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    roles: [ROLE],
    clientId: null,
    firstPage: true,
    nextCursor: null,
    done: null,
    // A new role is a write: it runs with no approval.
    security: { 'roles.create': false },
  });
const loadRolePage = () =>
  loadPage(RoleRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    role: ROLE,
    etag: '"1"',
    done: null,
    security: { 'roles.update': true, 'roles.delete': true },
  });

/** Types the form's name as the walk has it: refused, the role's own, or another one. */
const typeName = (now: Now) =>
  userEvent.fill(
    field('Name'),
    now['entry'] === 'invalid'
      ? 'help desk'
      : now['edit'] === 'unchanged'
        ? ROLE.name
        : 'help-desk'
  );
const expectNameRefused = async () => {
  await expect.element(page.getByText(NAME_RULE)).toBeVisible();
  await expect.element(field('Name')).toHaveAttribute('aria-invalid', 'true');
};
/** A walk on the page of a role the realm holds, whose form starts with a name the admin API would refuse. */
const heldRole = (edit: 'changed' | 'unchanged') => ({
  found: true,
  version: 'held',
  entry: 'invalid',
  edit,
});
/** Which of a role's changes the walk reviews. */
let change: 'update' | 'delete' = 'update';

// outside replay: the replay takes the shortest way to each exit, with an entry that passes and an approval that is given
describe('admin.roles, on the pages', () => {
  walkPages('admin/roles', {
    open: loadList,
    events: {
      CREATE: async (now) => {
        await press('New role');
        await typeName(now);
      },
      OPEN_ROLE: async (now) => {
        await follow(ROLE.name);
        await expectSentTo(PAGE);
        await loadRolePage();
        await typeName(now);
      },
      TYPE: (now) =>
        dialog.query() === null
          ? typeName(now)
          : userEvent.fill(field(`Type ${ROLE.name} to confirm`), ROLE.name),
      REVIEW: () => {
        change = 'update';
        return press('Review the change');
      },
      DELETE: () => press('Delete role'),
      CONFIRM: () => {
        change = 'delete';
        return press('Review the deletion');
      },
      CANCEL: () =>
        button('Back to editing').query() === null
          ? press('Cancel')
          : press('Back to editing'),
      SAVE: () =>
        heading(TITLES.create).query() === null
          ? saveThroughStepUp()
          : press('Save changes'),
      'FAIL.notRun': () => refuseChange(409, 'conflict'),
      'FAIL.moved': () => refuseChange(412, 'precondition_failed'),
      RELOAD: async () => {
        await follow('Load the page again');
        await expectSentTo(PAGE);
        await loadRolePage();
      },
      NAVIGATE: () => follow('Users'),
    },
    states: {
      listShown: async () => {
        await expect.element(button('New role')).toBeEnabled();
        await expect.element(field('Name')).not.toBeInTheDocument();
      },
      creating: async () => {
        await expect.element(heading('New role')).toBeVisible();
        await expect.element(page.getByText(NAME_RULE)).not.toBeInTheDocument();
      },
      createRefused: async () => {
        await expect.element(heading('New role')).toBeVisible();
        await expectNameRefused();
      },
      reviewingCreate: () => expectReview(TITLES.create),
      savingRole: () => expectRunning('roles.create'),
      createNotMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      roleShown: async () => {
        await expect.element(heading(ROLE.name)).toBeVisible();
        await expect.element(button('Review the change')).toBeEnabled();
        await expect.element(button('Delete role')).toBeEnabled();
        await expect.element(page.getByText(NAME_RULE)).not.toBeInTheDocument();
        await expect.element(page.getByText(MOVED)).not.toBeInTheDocument();
      },
      updateRefused: async () => {
        await expectNameRefused();
        await expect.element(button('Delete role')).toBeEnabled();
      },
      confirmingDelete: async () => {
        await expect
          .element(dialog.getByRole('heading'))
          .toHaveTextContent(`Delete the role ${ROLE.name}?`);
      },
      reviewing: async () => {
        await expectReview(TITLES[change]);
        await expect.element(button('Review the change')).toBeDisabled();
        await expect.element(button('Delete role')).toBeDisabled();
      },
      steppingUp: () => expectRunning(`roles.${change}`),
      notMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      roleMoved: async () => {
        await expect.element(page.getByText(MOVED)).toBeVisible();
        await expect.element(heading(TITLES[change])).not.toBeInTheDocument();
        await expect.element(button('Review the change')).toBeDisabled();
        await expect.element(button('Delete role')).toBeDisabled();
      },
      left: () => expectSentTo('/users'),
    },
    taken: {
      'creating|REVIEW|0': () => expect(posts()).toEqual([]),
      'reviewingCreate|CANCEL|0': () =>
        expect.element(field('Name')).toHaveValue('help-desk'),
      'createNotMade|CANCEL|0': () =>
        expect.element(field('Name')).toHaveValue('help-desk'),
      'roleShown|REVIEW|0': () => expect(posts()).toEqual([]),
      'roleShown|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'updateRefused|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'confirmingDelete|TYPE|0': () =>
        expect.element(button('Review the deletion')).toBeEnabled(),
      'confirmingDelete|CANCEL|0': () =>
        expect.element(button('Delete role')).toHaveFocus(),
    },
    ways: [
      {
        what: 'a new role refused, corrected, then refused by the admin API and given up',
        given: { entry: 'invalid', edit: 'changed' },
        events: [
          'CREATE',
          'REVIEW',
          'CANCEL',
          'CREATE',
          'REVIEW',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a role that stays as it is: an entry refused, then unchanged, and a deletion given up twice',
        given: heldRole('unchanged'),
        events: [
          'OPEN_ROLE',
          'REVIEW',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'REVIEW',
          'DELETE',
          'CANCEL',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a change that does not run, then names an old version, and the page loaded again',
        given: heldRole('changed'),
        events: [
          'OPEN_ROLE',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a deletion of a role that changed since, over an entry that was refused',
        given: heldRole('changed'),
        events: [
          'OPEN_ROLE',
          'REVIEW',
          'DELETE',
          'TYPE',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a role left with an entry that was refused',
        given: heldRole('changed'),
        events: ['OPEN_ROLE', 'REVIEW', 'NAVIGATE'],
        ends: 'left',
      },
    ],
  });
});
