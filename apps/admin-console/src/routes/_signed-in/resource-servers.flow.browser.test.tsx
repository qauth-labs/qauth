import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerPreview,
  button,
  expectNotMade,
  expectReview,
  expectRunning,
  expectSentTo,
  field,
  follow,
  heading,
  link,
  loadPage,
  type Now,
  posts,
  press,
  PREVIEW_FAILED,
  PREVIEW_FAILURES,
  refuseChange,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { expectOutOfDateFocused } from '../../testing/review-focus';
import { Route as ListRoute } from './resource-servers';
import { Route as ServerRoute } from './resource-servers_.$resourceServerId';

/**
 * The ways through the resource server list and a resource server's page that no replay takes
 * (graphs/flows/admin/resource-servers): the filter, an entry that is refused, corrected or changes nothing, each
 * decision over such an entry or a preview that failed, a preview that reads another version, a deletion that is given
 * up, and a change that does not run. The pages are the real ones; what their loaders and the step-up function answer
 * is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/resource-servers', () => ({
  loadResourceServers: vi.fn(),
  loadResourceServer: vi.fn(),
  RESOURCE_SERVER_STATUSES: ['pending', 'approved', 'rejected', 'disabled'],
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const OWNER = {
  id: 'e1000000-0000-4000-8000-000000000001',
  firstName: 'Grace',
  lastName: 'Hopper',
  credentials: [],
  invitation: null,
};
const SERVER = {
  id: 'f5000000-0000-4000-8000-000000000001',
  resource: 'https://notes.example.com/mcp',
  name: 'Notes MCP',
  scopes: [
    { scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false },
  ],
  clients: 'any_client',
  accessTokenSigningAlg: null,
  owner: OWNER.id,
  version: 1,
  createdAt: '2026-11-14T08:00:00.000Z',
  updatedAt: '2026-11-14T08:00:00.000Z',
};
const ETAG = '"resource-server-1"';
const PAGE = `/resource-servers/${SERVER.id}`;
const NEW_NAME = 'Notes and files MCP';
const NAME_RULE = /^A name is at most \d+ characters of plain text/;
const UNCHANGED = 'Nothing changed: change a value first.';
const MOVED = /^The resource server changed since this page loaded/;
/** Each change of a resource server: the heading of its review, and the operation it runs. */
const CHANGES = {
  APPROVE: 'Review the approval of the resource server',
  REJECT: 'Review the rejection of the resource server',
  DISABLE: 'Review the disablement of the resource server',
  REVIEW: 'Review the change of the resource server',
  CONFIRM: 'Review the deletion of the resource server',
} as const;
/** The decisions a resource server's page offers in each status. */
const DECISIONS: Readonly<Record<string, readonly string[]>> = {
  pending: ['Approve', 'Reject'],
  approved: ['Disable'],
  rejected: ['Approve'],
  disabled: ['Approve'],
};
const dialog = page.getByRole('alertdialog');
const statusFilter = page.getByRole('combobox', { name: 'Status' });
const everyServer = page.getByRole('list', {
  name: 'Resource servers',
  exact: true,
});

const loadList = (now: Now, status: string | null = null) => {
  const server = { ...SERVER, status: now['status'] ?? 'pending' };
  return loadPage(ListRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    queue: [server],
    queueMore: false,
    servers: [server],
    nextCursor: null,
    firstPage: true,
    status,
    owners: { [OWNER.id]: OWNER },
    approvalRequired: true,
    done: null,
  });
};
const loadServerPage = (now: Now) =>
  loadPage(ServerRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    server: { ...SERVER, status: now['status'] },
    etag: ETAG,
    owner: OWNER,
    clients: null,
    done: null,
    security: {},
  });

/** Types the form's name as the walk has it: refused, the resource server's own, or another one. */
const typeName = (now: Now) =>
  userEvent.fill(
    field('Name'),
    now['entry'] === 'invalid'
      ? 'Notes <MCP>'
      : now['edit'] === 'unchanged'
        ? SERVER.name
        : NEW_NAME
  );
/** The decisions of its status, the form and the deletion take no press, or all of them do. */
const expectOffered = async (now: Now, offered: boolean) => {
  const decisions = DECISIONS[String(now['status'])] ?? [];
  for (const name of ['Approve', 'Reject', 'Disable'])
    if (!decisions.includes(name))
      await expect.element(button(name)).not.toBeInTheDocument();
  for (const name of [
    ...decisions,
    'Review the change',
    'Delete resource server',
  ])
    if (offered) await expect.element(button(name)).toBeEnabled();
    else await expect.element(button(name)).toBeDisabled();
};

/** The change the walk reviews. */
let change: keyof typeof CHANGES = 'REVIEW';
/** How much the page had sent when that change was chosen. */
let sentBefore = 0;
const choose = (event: keyof typeof CHANGES, name: string) => () => {
  change = event;
  sentBefore = posts().length;
  return press(name);
};
const previewed = (etag: string) =>
  answerPreview(etag, [
    change === 'REVIEW'
      ? { path: 'name', before: SERVER.name, after: NEW_NAME }
      : { path: 'status', before: 'pending', after: 'approved' },
  ]);
const operation = () =>
  change === 'CONFIRM' ? 'resourceServers.delete' : 'resourceServers.update';
const expectNothingSent = () => expect(posts()).toHaveLength(sentBefore);
const expectUnchanged = async () => {
  await expect.element(page.getByText(UNCHANGED)).toBeVisible();
  expectNothingSent();
};

/** A walk on the page of a resource server that a developer registered. */
const heldServer = (
  status: 'pending' | 'approved',
  entry: 'valid' | 'invalid',
  edit: 'changed' | 'unchanged' = 'changed'
) => ({
  queue: 'waiting',
  found: true,
  status,
  owner: 'developer',
  scopes: 'one',
  version: 'held',
  entry,
  edit,
});

// outside replay: the replay takes the shortest way to each exit, with an entry that passes and an approval that is given
describe('admin.resource-servers, on the pages', () => {
  walkPages('admin/resource-servers', {
    open: (now) => loadList(now),
    events: {
      FILTER: async (now) => {
        await userEvent.selectOptions(statusFilter, 'Waiting for approval');
        await press('Filter');
        await expectSentTo('/resource-servers?status=pending');
        await loadList(now, 'pending');
      },
      CLEAR_FILTER: async (now) => {
        await follow('Show every status');
        await expectSentTo('/resource-servers');
        await loadList(now);
      },
      OPEN_SERVER: async (now) => {
        await userEvent.click(
          everyServer.getByRole('link', { name: SERVER.name })
        );
        await expectSentTo(PAGE);
        await loadServerPage(now);
        await typeName(now);
      },
      TYPE: (now) =>
        dialog.query() === null
          ? typeName(now)
          : userEvent.fill(
              field(`Type ${SERVER.resource} to confirm`),
              SERVER.resource
            ),
      APPROVE: choose('APPROVE', 'Approve'),
      REJECT: choose('REJECT', 'Reject'),
      DISABLE: choose('DISABLE', 'Disable'),
      REVIEW: choose('REVIEW', 'Review the change'),
      CONFIRM: choose('CONFIRM', 'Review the deletion'),
      DELETE: () => press('Delete resource server'),
      CANCEL: () =>
        button('Back to editing').query() === null
          ? press('Cancel')
          : press('Back to editing'),
      SAVE: saveThroughStepUp,
      DONE: () => previewed(ETAG),
      ...PREVIEW_FAILURES,
      'FAIL.notRun': () => refuseChange(409, 'conflict'),
      // The preview read what another admin saved since, or the save was refused for the version it names.
      'FAIL.moved': () =>
        posts().at(-1)?.['action'] === 'preview'
          ? previewed('"resource-server-2"')
          : refuseChange(412, 'precondition_failed'),
      RELOAD: async (now) => {
        await follow('Load the page again');
        await expectSentTo(PAGE);
        await loadServerPage(now);
      },
      NAVIGATE: () => follow('Users'),
    },
    states: {
      listShown: async () => {
        await expect.element(heading('Waiting for approval')).toBeVisible();
        await expect.element(everyServer).toBeVisible();
      },
      serverShown: async (now) => {
        await expect.element(heading(SERVER.name)).toBeVisible();
        await expectOffered(now, true);
        await expect.element(button('Remove scope 1')).toBeDisabled();
        await expect.element(page.getByText(MOVED)).not.toBeInTheDocument();
        // What the form says of a refused entry stays until the entry is reviewed again.
        if (now['entry'] === 'valid')
          await expect
            .element(page.getByText(NAME_RULE))
            .not.toBeInTheDocument();
      },
      updateRefused: async (now) => {
        await expect.element(page.getByText(NAME_RULE)).toBeVisible();
        await expect
          .element(field('Name'))
          .toHaveAttribute('aria-invalid', 'true');
        await expectOffered(now, true);
      },
      previewing: async (now) => {
        await expectRunning('resourceServers.update', 'preview');
        await expectOffered(now, false);
      },
      previewFailed: async (now) => {
        await expect.element(page.getByRole('alert')).toBeVisible();
        await expectOffered(now, true);
      },
      confirmingDelete: async () => {
        await expect
          .element(dialog.getByRole('heading'))
          .toHaveTextContent(`Delete the resource server ${SERVER.resource}?`);
      },
      reviewing: async (now) => {
        await expectReview(CHANGES[change]);
        await expectOffered(now, false);
      },
      steppingUp: () => expectRunning(operation()),
      notMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      serverMoved: async (now) => {
        await expect.element(page.getByText(MOVED)).toBeVisible();
        await expectOutOfDateFocused();
        await expect.element(heading(CHANGES[change])).not.toBeInTheDocument();
        await expectOffered(now, false);
      },
      left: () => expectSentTo('/users'),
    },
    taken: {
      'listShown|FILTER|0': async () => {
        await expect
          .element(statusFilter)
          .toHaveDisplayValue('Waiting for approval');
        await expect.element(link('Show every status')).toBeVisible();
      },
      'listShown|CLEAR_FILTER|0': async () => {
        await expect.element(statusFilter).toHaveDisplayValue('Any');
        await expect.element(link('Show every status')).not.toBeInTheDocument();
      },
      'serverShown|REVIEW|0': expectNothingSent,
      'updateRefused|REVIEW|0': expectNothingSent,
      'previewFailed|REVIEW|0': expectNothingSent,
      'serverShown|REVIEW|1': expectUnchanged,
      'updateRefused|REVIEW|1': expectUnchanged,
      'previewFailed|REVIEW|1': expectUnchanged,
      'previewing|FAIL.refused|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.refused)).toBeVisible(),
      'previewing|FAIL.session|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.session)).toBeVisible(),
      'previewing|FAIL.unanswered|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.unanswered)).toBeVisible(),
      'confirmingDelete|TYPE|0': () =>
        expect.element(button('Review the deletion')).toBeEnabled(),
      'confirmingDelete|CANCEL|0': () =>
        expect.element(button('Delete resource server')).toHaveFocus(),
    },
    ways: [
      {
        what: 'one that waits and stays as it is: the filter, an entry refused, then unchanged, and each decision given up',
        given: heldServer('pending', 'invalid', 'unchanged'),
        events: [
          'FILTER',
          'CLEAR_FILTER',
          'OPEN_SERVER',
          'REVIEW',
          'REVIEW',
          'APPROVE',
          'FAIL.refused',
          'REVIEW',
          'REJECT',
          'FAIL.session',
          'REJECT',
          'FAIL.unanswered',
          'APPROVE',
          'DONE',
          'CANCEL',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'REVIEW',
          'DELETE',
          'CANCEL',
          'REJECT',
          'FAIL.refused',
          'REVIEW',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'one approved, whose disablement does not run, and that another admin disabled since',
        given: heldServer('approved', 'invalid'),
        events: [
          'OPEN_SERVER',
          'REVIEW',
          'DISABLE',
          'FAIL.refused',
          'DISABLE',
          'DONE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.moved',
          { event: 'RELOAD', then: { status: 'disabled' } },
          'APPROVE',
          'DONE',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a deletion of one that changed since, over an entry that was refused',
        given: heldServer('pending', 'invalid'),
        events: [
          'OPEN_SERVER',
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
        what: 'one rejected over an entry that was refused, then a deletion given up after a preview that failed',
        given: heldServer('pending', 'invalid'),
        events: [
          'OPEN_SERVER',
          'REVIEW',
          'REJECT',
          'FAIL.refused',
          'DELETE',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'one left after a preview that failed',
        given: heldServer('pending', 'valid'),
        events: ['OPEN_SERVER', 'APPROVE', 'FAIL.refused', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'one left with an entry that was refused',
        given: heldServer('pending', 'invalid'),
        events: ['OPEN_SERVER', 'REVIEW', 'NAVIGATE'],
        ends: 'left',
      },
    ],
  });
});
