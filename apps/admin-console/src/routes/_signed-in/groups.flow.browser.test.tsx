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
import { pressOn } from '../../testing/review-focus';
import { Route as GroupsRoute } from './groups';
import { Route as GroupRoute } from './groups_.$groupId';

/**
 * The ways through the groups page and a group's page that no replay takes (graphs/flows/admin/groups): an entry that
 * is refused or changes nothing, each answer of the member picker, a deletion that is given up, a change that does not
 * run, and what a page that holds an old version still offers. The pages are the real ones; what their loaders and the
 * step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/roles-groups', () => ({
  loadGroups: vi.fn(),
  loadGroup: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const SUPPORT = {
  id: 'f1000000-0000-4000-8000-000000000001',
  name: 'support',
  description: null,
  client_id: null,
};
const BILLING = {
  id: 'f1000000-0000-4000-8000-000000000002',
  name: 'billing',
  description: null,
  client_id: null,
};
const GROUP = {
  id: 'f2000000-0000-4000-8000-000000000001',
  name: 'Support team',
  description: 'The people who answer the help desk',
  attributes: {},
  default: false,
  roles: [SUPPORT],
  createdAt: '2026-11-04T08:00:00.000Z',
  updatedAt: '2026-11-04T08:00:00.000Z',
};
const account = (id: string, firstName: string, lastName: string) => ({
  id,
  firstName,
  lastName,
  credentials: [],
  invitation: null,
});
const GRACE = account(
  'e1000000-0000-4000-8000-000000000001',
  'Grace',
  'Hopper'
);
const ALAN = account('e1000000-0000-4000-8000-000000000002', 'Alan', 'Turing');

const PAGE = `/groups/${GROUP.id}`;
const NAME_RULE = /^Enter a name of words of letters, digits/;
const UNCHANGED = 'Nothing changed: change a value first.';
const MOVED = /^The group, or what it holds, changed since this page loaded/;
const CREATE_REVIEW = 'Review the new group';
/** Each change of a group: the heading of its review, and the operation it runs. */
const CHANGES = {
  REVIEW: ['Review the change of the group', 'groups.update'],
  ADD_ROLE: ['Review the role the group carries', 'groups.roles.assign'],
  STOP_CARRYING: [
    'Review the role the group stops carrying',
    'groups.roles.remove',
  ],
  ADD_MEMBER: ['Review the new member', 'groups.members.add'],
  TAKE_OUT: ['Review the member taken out', 'groups.members.remove'],
  CONFIRM: ['Review the deletion of the group', 'groups.delete'],
} as const;
/** What the picker says to each search, and what the admin types for it. */
const SEARCHES: Readonly<
  Record<string, { q: string; found: readonly unknown[]; failed?: true }>
> = {
  found: { q: 'alan', found: [{ account: ALAN, member: false }] },
  onlyMembers: { q: 'grace', found: [{ account: GRACE, member: true }] },
  noMatch: { q: 'nobody', found: [] },
  failed: { q: 'grace', found: [], failed: true },
};

const dialog = page.getByRole('alertdialog');
const settings = page
  .getByRole('form', { name: /^(New group|Change the group)$/ })
  .getByRole('button', { name: 'Review the change' });
const addRole = page
  .getByRole('region', { name: 'Roles it carries' })
  .getByRole('button', { name: 'Review the change' });
const search = page
  .getByRole('search', { name: 'Search the accounts' })
  .getByRole('button', { name: 'Search' });
const takeOut = button(/^Take out Grace Hopper, /);
const addMember = button(/^Add Alan Turing, /);
/** What a page that holds an old version still offers: each names no version of the group. */
const HOLDINGS = [button('Stop carrying support'), addRole, takeOut, search];

const loadList = () =>
  loadPage(GroupsRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    groups: [GROUP],
    firstPage: true,
    nextCursor: null,
    done: null,
    security: {},
  });
const loadGroupPage = (searched = 'notSearched') => {
  const answer = SEARCHES[searched];
  return loadPage(GroupRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    group: GROUP,
    etag: '"3"',
    members: [
      {
        userId: GRACE.id,
        addedAt: '2026-11-12T08:00:00.000Z',
        account: GRACE,
      },
    ],
    membersNext: null,
    membersFirstPage: true,
    roles: [SUPPORT, BILLING],
    search:
      answer === undefined
        ? null
        : {
            q: answer.q,
            results: answer.found,
            more: false,
            failed: answer.failed === true,
          },
    jobId: null,
    job: null,
    done: null,
    security: {},
  });
};
/** Searches the accounts from the group's page, which loads again with what the search found. */
const searchAccounts = async (now: Now) => {
  const searched = String(now['search']);
  const q = SEARCHES[searched]?.q ?? '';
  await userEvent.fill(
    page.getByRole('searchbox', { name: 'Name or address' }),
    q
  );
  await userEvent.click(search);
  await expectSentTo(`${PAGE}?q=${q}`);
  await loadGroupPage(searched);
};
/** Types the form's name as the walk has it: refused, the group's own, or another one. */
const typeName = (now: Now) =>
  userEvent.fill(
    field('Name'),
    now['entry'] === 'invalid'
      ? 'Help  desk'
      : now['edit'] === 'unchanged'
        ? GROUP.name
        : 'Help desk'
  );
/** What the picker says, below its field. */
const expectSearched = async (searched: unknown) => {
  const said = {
    onlyMembers: page.getByText('Already a member'),
    noMatch: page.getByText('No account matches “nobody”.'),
    failed: page.getByText(
      'The console could not search the accounts. Search again.'
    ),
    found: addMember,
  };
  for (const [answer, locator] of Object.entries(said)) {
    if (answer === searched) await expect.element(locator).toBeVisible();
    else await expect.element(locator).not.toBeInTheDocument();
  }
};

/** The change the walk reviews. */
let change: keyof typeof CHANGES = 'REVIEW';
const choose = (event: keyof typeof CHANGES, how: () => unknown) => () => {
  change = event;
  return how();
};

/** A walk on the page of a group the realm holds, that carries a role and has a member. */
const heldGroup = (
  entry: 'valid' | 'invalid',
  edit: 'changed' | 'unchanged',
  searched = 'notSearched'
) => ({
  found: true,
  version: 'held',
  carried: 'some',
  offered: 'some',
  members: 'some',
  search: searched,
  entry,
  edit,
});

// outside replay: the replay takes the shortest way to each exit, with an entry that passes and an approval that is given
describe('admin.groups, on the pages', () => {
  walkPages('admin/groups', {
    open: loadList,
    events: {
      CREATE: async (now) => {
        await press('New group');
        await typeName(now);
      },
      OPEN_GROUP: async (now) => {
        await follow(GROUP.name);
        await expectSentTo(PAGE);
        await loadGroupPage();
        // The list's link carries no search: what the picker found was searched for on the page.
        if (now['search'] !== 'notSearched') await searchAccounts(now);
        await typeName(now);
      },
      TYPE: (now) =>
        dialog.query() === null
          ? typeName(now)
          : userEvent.fill(field(`Type ${GROUP.name} to confirm`), GROUP.name),
      REVIEW: choose('REVIEW', () => pressOn(settings)),
      ADD_ROLE: choose('ADD_ROLE', () => pressOn(addRole)),
      STOP_CARRYING: choose('STOP_CARRYING', () =>
        press('Stop carrying support')
      ),
      ADD_MEMBER: choose('ADD_MEMBER', () => pressOn(addMember)),
      TAKE_OUT: choose('TAKE_OUT', () => pressOn(takeOut)),
      CONFIRM: choose('CONFIRM', () => press('Review the deletion')),
      DELETE: () => press('Delete group'),
      SEARCH: searchAccounts,
      CANCEL: () =>
        button('Back to editing').query() === null
          ? press('Cancel')
          : press('Back to editing'),
      SAVE: saveThroughStepUp,
      'FAIL.notRun': () => refuseChange(409, 'conflict'),
      'FAIL.moved': () => refuseChange(412, 'precondition_failed'),
      RELOAD: async () => {
        await follow('Load the page again');
        await expectSentTo(PAGE);
        await loadGroupPage();
      },
      NAVIGATE: () => follow('Users'),
    },
    states: {
      listShown: async () => {
        await expect.element(button('New group')).toBeEnabled();
        await expect.element(field('Name')).not.toBeInTheDocument();
      },
      creating: async () => {
        await expect.element(heading('New group')).toBeVisible();
        await expect.element(page.getByText(NAME_RULE)).not.toBeInTheDocument();
      },
      createRefused: async () => {
        await expect.element(heading('New group')).toBeVisible();
        await expect.element(page.getByText(NAME_RULE)).toBeVisible();
      },
      reviewingCreate: () => expectReview(CREATE_REVIEW),
      steppingUpCreate: () => expectRunning('groups.create'),
      createNotMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      groupShown: async (now) => {
        await expect.element(heading(GROUP.name)).toBeVisible();
        await expect.element(page.getByText(MOVED)).not.toBeInTheDocument();
        for (const offered of [...HOLDINGS, settings, button('Delete group')])
          await expect.element(offered).toBeEnabled();
        await expectSearched(now['search']);
      },
      confirmingDelete: async () => {
        await expect
          .element(dialog.getByRole('heading'))
          .toHaveTextContent(`Delete the group ${GROUP.name}?`);
      },
      reviewing: async () => {
        await expectReview(CHANGES[change][0]);
        for (const offered of [...HOLDINGS, settings, button('Delete group')])
          await expect.element(offered).toBeDisabled();
      },
      steppingUp: () => expectRunning(CHANGES[change][1]),
      notMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      groupMoved: async (now) => {
        await expect.element(page.getByText(MOVED)).toBeVisible();
        await expect
          .element(heading(CHANGES[change][0]))
          .not.toBeInTheDocument();
        await expect.element(settings).toBeDisabled();
        await expect.element(button('Delete group')).toBeDisabled();
        for (const offered of HOLDINGS)
          await expect.element(offered).toBeEnabled();
        await expectSearched(now['search']);
      },
      left: () => expectSentTo('/users'),
    },
    taken: {
      'creating|REVIEW|0': () => expect(posts()).toEqual([]),
      'reviewingCreate|CANCEL|0': () =>
        expect.element(field('Name')).toHaveValue('Help desk'),
      'createNotMade|CANCEL|0': () =>
        expect.element(field('Name')).toHaveValue('Help desk'),
      'groupShown|REVIEW|0': async () => {
        await expect.element(page.getByText(NAME_RULE)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'groupShown|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'confirmingDelete|TYPE|0': () =>
        expect.element(button('Review the deletion')).toBeEnabled(),
      'confirmingDelete|CANCEL|0': () =>
        expect.element(button('Delete group')).toHaveFocus(),
    },
    ways: [
      {
        what: 'a new group refused, corrected, then refused by the admin API and given up',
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
        what: 'a group that stays as it is: nothing changed, each answer of a search, a deletion given up twice',
        given: heldGroup('valid', 'unchanged'),
        events: [
          'OPEN_GROUP',
          'REVIEW',
          { event: 'SEARCH', then: { search: 'noMatch' } },
          { event: 'SEARCH', then: { search: 'onlyMembers' } },
          { event: 'SEARCH', then: { search: 'failed' } },
          { event: 'SEARCH', then: { search: 'notSearched' } },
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
        what: 'settings with an entry that is refused',
        given: heldGroup('invalid', 'changed'),
        events: ['OPEN_GROUP', 'REVIEW', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'settings that do not change, then what a group that moved still offers, until the page loads again',
        given: heldGroup('valid', 'changed', 'found'),
        events: [
          'OPEN_GROUP',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.moved',
          'STOP_CARRYING',
          'CANCEL',
          'ADD_ROLE',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'TAKE_OUT',
          'CANCEL',
          'ADD_MEMBER',
          'CANCEL',
          { event: 'RELOAD', then: { search: 'notSearched' } },
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a member taken out of a group that moved, and a search that loads it again',
        given: heldGroup('valid', 'changed'),
        events: [
          'OPEN_GROUP',
          'TAKE_OUT',
          'SAVE',
          'FAIL.moved',
          { event: 'SEARCH', then: { search: 'found' } },
          'ADD_MEMBER',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a group that moved, left',
        given: heldGroup('valid', 'changed'),
        events: [
          'OPEN_GROUP',
          'STOP_CARRYING',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
        ends: 'left',
      },
    ],
  });
});
