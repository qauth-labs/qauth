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
import { Route as ScopesRoute } from './scopes';
import { Route as ScopeRoute } from './scopes_.$scopeId';

/**
 * The ways through the scope catalog page and a scope's page that no replay takes (graphs/flows/admin/scopes): an entry
 * that is refused, corrected or changes nothing, a preview that fails or reads another version, a removal that is given
 * up, and a change that does not run. The pages are the real ones; what their loaders and the step-up function answer
 * is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/scopes', () => ({
  loadScopes: vi.fn(),
  loadScope: vi.fn(),
  SCOPE_TABS: ['settings', 'mappers'],
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const SCOPE = {
  id: 'f4000000-0000-4000-8000-000000000011',
  scope: 'invoices:read',
  text: { en: 'Read your invoices' },
  sensitive: false,
  clients: 'any_client',
  system: false,
  version: 2,
  createdAt: '2026-11-10T08:00:00.000Z',
  updatedAt: '2026-11-12T08:00:00.000Z',
};
const ETAG = '"scope-2"';
const PAGE = `/scopes/${SCOPE.id}`;
const NEW_TEXT = 'See your invoices';
const TEXT_RULE = /^Give each language once, with a tag such as en/;
const UNCHANGED = 'Nothing changed: change a value first.';
const MOVED = /^The scope changed since this page loaded/;
const CREATE_REVIEW = 'Review the new scope';
const TITLES = {
  update: 'Review the change of the scope',
  delete: 'Review the removal of the scope',
};
const dialog = page.getByRole('alertdialog');
const english = field('English (en)');

const loadList = () =>
  loadPage(ScopesRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    scopes: [SCOPE],
    nextCursor: null,
    firstPage: true,
    done: null,
    clients: null,
    security: {},
  });
const loadScopePage = () =>
  loadPage(ScopeRoute, {
    kind: 'shown',
    realm: VIEW.selected,
    scope: SCOPE,
    etag: ETAG,
    done: null,
    tab: 'settings',
    clients: null,
    mappers: null,
    security: {},
  });

/** Types the form's English text as the walk has it: refused, the scope's own, or another one. */
const typeText = (now: Now) =>
  userEvent.fill(
    english,
    now['entry'] === 'invalid'
      ? 'Read <your> invoices'
      : now['edit'] === 'unchanged'
        ? SCOPE.text.en
        : NEW_TEXT
  );
const previewed = (etag: string) =>
  answerPreview(etag, [
    { path: 'text', before: SCOPE.text, after: { en: NEW_TEXT } },
  ]);
/** The form and Remove scope take no press, or both do. */
const expectOffered = async (offered: boolean) => {
  for (const name of ['Review the change', 'Remove scope'])
    if (offered) await expect.element(button(name)).toBeEnabled();
    else await expect.element(button(name)).toBeDisabled();
};
/** Which of a scope's changes the walk reviews. */
let change: 'update' | 'delete' = 'update';

/** A walk on the page of a scope that an admin added to the catalog. */
const heldScope = (
  entry: 'valid' | 'invalid',
  edit: 'changed' | 'unchanged'
) => ({ found: true, system: false, version: 'held', entry, edit });

// outside replay: the replay takes the shortest way to each exit, with an entry that passes and an approval that is given
describe('admin.scopes, on the pages', () => {
  walkPages('admin/scopes', {
    open: loadList,
    events: {
      CREATE: async (now) => {
        await press('New scope');
        await userEvent.fill(field('Scope'), 'reports:read');
        await typeText(now);
      },
      OPEN_SCOPE: async (now) => {
        await follow(SCOPE.scope);
        await expectSentTo(PAGE);
        await loadScopePage();
        await typeText(now);
      },
      TYPE: (now) =>
        dialog.query() === null
          ? typeText(now)
          : userEvent.fill(
              field(`Type ${SCOPE.scope} to confirm`),
              SCOPE.scope
            ),
      REVIEW: () => {
        change = 'update';
        return press('Review the change');
      },
      DELETE: () => press('Remove scope'),
      CONFIRM: () => {
        change = 'delete';
        return press('Review the removal');
      },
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
          ? previewed('"scope-3"')
          : refuseChange(412, 'precondition_failed'),
      RELOAD: async () => {
        await follow('Load the page again');
        await expectSentTo(PAGE);
        await loadScopePage();
      },
      NAVIGATE: () => follow('Users'),
    },
    states: {
      listShown: async () => {
        await expect.element(button('New scope')).toBeEnabled();
        await expect.element(english).not.toBeInTheDocument();
      },
      creating: async () => {
        await expect.element(heading('New scope')).toBeVisible();
        await expect.element(page.getByText(TEXT_RULE)).not.toBeInTheDocument();
      },
      createRefused: async () => {
        await expect.element(heading('New scope')).toBeVisible();
        await expect.element(page.getByText(TEXT_RULE)).toBeVisible();
      },
      reviewingCreate: () => expectReview(CREATE_REVIEW),
      savingScope: () => expectRunning('scopes.create'),
      createNotMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      scopeShown: async () => {
        await expect.element(heading(SCOPE.scope)).toBeVisible();
        await expectOffered(true);
        await expect.element(page.getByText(TEXT_RULE)).not.toBeInTheDocument();
        await expect.element(page.getByText(MOVED)).not.toBeInTheDocument();
      },
      updateRefused: async () => {
        await expect.element(page.getByText(TEXT_RULE)).toBeVisible();
        await expect.element(english).toHaveAttribute('aria-invalid', 'true');
        await expectOffered(true);
      },
      previewing: async () => {
        await expectRunning('scopes.update', 'preview');
        await expectOffered(false);
      },
      previewFailed: async () => {
        await expect.element(page.getByRole('alert')).toBeVisible();
        await expect.element(english).toHaveValue(NEW_TEXT);
        await expectOffered(true);
      },
      confirmingDelete: async () => {
        await expect
          .element(dialog.getByRole('heading'))
          .toHaveTextContent(`Remove the scope ${SCOPE.scope}?`);
      },
      reviewing: async () => {
        await expectReview(TITLES[change]);
        await expectOffered(false);
      },
      steppingUp: () => expectRunning(`scopes.${change}`),
      notMade: () =>
        expectNotMade('The admin API refused the operation (conflict).'),
      scopeMoved: async () => {
        await expect.element(page.getByText(MOVED)).toBeVisible();
        await expectOutOfDateFocused();
        await expect.element(heading(TITLES[change])).not.toBeInTheDocument();
        await expectOffered(false);
      },
      left: () => expectSentTo('/users'),
    },
    taken: {
      'creating|REVIEW|0': () => expect(posts()).toEqual([]),
      'reviewingCreate|CANCEL|0': () =>
        expect.element(english).toHaveValue(NEW_TEXT),
      'createNotMade|CANCEL|0': () =>
        expect.element(english).toHaveValue(NEW_TEXT),
      'scopeShown|REVIEW|0': () => expect(posts()).toEqual([]),
      'scopeShown|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'updateRefused|REVIEW|1': async () => {
        await expect.element(page.getByText(UNCHANGED)).toBeVisible();
        expect(posts()).toEqual([]);
      },
      'previewing|FAIL.refused|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.refused)).toBeVisible(),
      'previewing|FAIL.session|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.session)).toBeVisible(),
      'previewing|FAIL.unanswered|0': () =>
        expect.element(page.getByText(PREVIEW_FAILED.unanswered)).toBeVisible(),
      'confirmingDelete|TYPE|0': () =>
        expect.element(button('Review the removal')).toBeEnabled(),
      'confirmingDelete|CANCEL|0': () =>
        expect.element(button('Remove scope')).toHaveFocus(),
    },
    ways: [
      {
        what: 'a new scope refused, corrected, then refused by the admin API and given up',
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
        what: 'a scope that stays as it is: an entry refused, then unchanged, and a removal given up twice',
        given: heldScope('invalid', 'unchanged'),
        events: [
          'OPEN_SCOPE',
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
        what: 'a change whose preview fails three times, that does not run, then finds the scope changed',
        given: heldScope('invalid', 'changed'),
        events: [
          'OPEN_SCOPE',
          'REVIEW',
          { event: 'TYPE', then: { entry: 'valid' } },
          'REVIEW',
          'FAIL.refused',
          'REVIEW',
          'FAIL.session',
          'REVIEW',
          'FAIL.unanswered',
          'REVIEW',
          'DONE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'FAIL.moved',
          'RELOAD',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a removal of a scope that changed since, over an entry that was refused',
        given: heldScope('invalid', 'changed'),
        events: [
          'OPEN_SCOPE',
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
        what: 'a removal given up after a preview that failed',
        given: heldScope('valid', 'changed'),
        events: [
          'OPEN_SCOPE',
          'REVIEW',
          'FAIL.refused',
          'DELETE',
          'CANCEL',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'a scope left after a preview that failed',
        given: heldScope('valid', 'changed'),
        events: ['OPEN_SCOPE', 'REVIEW', 'FAIL.refused', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'a scope left with an entry that was refused',
        given: heldScope('invalid', 'changed'),
        events: ['OPEN_SCOPE', 'REVIEW', 'NAVIGATE'],
        ends: 'left',
      },
    ],
  });
});
