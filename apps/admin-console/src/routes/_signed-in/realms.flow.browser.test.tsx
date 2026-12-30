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
  link,
  loadPage,
  main,
  type Now,
  posts,
  press,
  saveThroughStepUp,
  VIEW,
  walkPages,
} from '../../testing/page-walk';
import { Route as RealmsRoute } from './realms';
import { Route as NewRealmRoute } from './realms_.new';

/**
 * The ways through the realm list and the new-realm page that no replay takes (graphs/flows/admin/realms):
 * the search, simple mode, another realm's admin, and a form that is refused, corrected and sent again. The
 * pages are the real ones; what their loaders and the step-up function answer is the test's.
 */

// A page's loader runs on the server alone: the browser has neither it nor what Start keeps a request in.
vi.mock('@tanstack/react-start', () => ({ createServerOnlyFn: vi.fn() }));
vi.mock('../../server/realms', () => ({
  REALM_STATES: ['enabled', 'disabled'],
  loadRealms: vi.fn(),
  loadNewRealm: vi.fn(),
}));
vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

const ACME_ID = '1f0d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c';
const ROW = {
  enabled: true,
  endpointHosts: [],
  sandboxOf: null,
  createdAt: '2026-11-18T09:00:00.000Z',
};
const OPERATOR_ROW = {
  ...ROW,
  id: VIEW.realm.id,
  name: 'Operator',
  operator: true,
  issuer: 'https://operator.example',
};
const ACME_ROW = {
  ...ROW,
  id: ACME_ID,
  name: 'Acme',
  operator: false,
  issuer: 'https://acme.example',
};

const NAME = 'Initech';
const ISSUER = 'https://auth.initech.example';
const API_REASON = 'Realm host is not a bare host';
const SPLIT = 'Split the operator realm first';

const refused = (status: number, code: string, issues?: object[]) => ({
  kind: 'refused',
  status,
  code,
  ...(issues === undefined ? {} : { issues }),
});

const openList = (now: Now, filters: object = {}) =>
  loadPage(
    RealmsRoute,
    now['admin'] === 'realmLocal'
      ? { kind: 'operator-only' }
      : {
          kind: 'shown',
          realms: now['alone'] === true ? [OPERATOR_ROW] : [ACME_ROW],
          filters,
          nextCursor: null,
          firstPage: true,
          operatorAlone: now['alone'] === true,
          done: null,
        }
  );
const openForm = (now: Now, formAsked: boolean) =>
  loadPage(NewRealmRoute, {
    kind: 'shown',
    operatorAlone: now['alone'] === true,
    formAsked,
    security: { 'realms.create': true },
  });

const invalidFields = () => document.querySelectorAll('[aria-invalid="true"]');
const nothingSent = () => expect(posts()).toEqual([]);

// outside replay: the replay takes the shortest way to each exit, and its console signs in to the operator realm alone
describe('admin.realms, on the pages', () => {
  /** Where the way out that was taken leads. */
  let leftFor = '';
  walkPages('admin/realms', {
    open: (now) => openList(now),
    events: {
      SEARCH: async (now) => {
        await userEvent.fill(
          page.getByRole('searchbox', { name: 'Search' }),
          'exa'
        );
        await press('Search');
        await expectSentTo('/realms?q=exa&state=');
        await openList(now, { q: 'exa' });
      },
      OPEN_REALM: (now) =>
        follow(now['alone'] === true ? OPERATOR_ROW.name : ACME_ROW.name),
      NEW_REALM: async (now) => {
        await follow('New realm');
        await expectSentTo('/realms/new');
        await openForm(now, false);
      },
      OPEN_FORM: async (now) => {
        await follow('Create a realm anyway');
        await expectSentTo('/realms/new?form=open');
        await openForm(now, true);
      },
      NAVIGATE: async () => {
        const back = link('Back to the realms').query() !== null;
        leftFor = back ? '/realms' : '/clients';
        await follow(back ? 'Back to the realms' : 'Clients');
      },
      TYPE: async () => {
        await userEvent.fill(field('Name'), NAME);
        await userEvent.fill(field('Issuer'), ISSUER);
        // Typing what is there already is no change: the refused value is typed anew.
        await userEvent.type(field('Issuer'), 'x{Backspace}');
      },
      REVIEW: async (now) => {
        const untouched = field('Name').element() as HTMLInputElement;
        if (now['entry'] === 'valid' && untouched.value === '') {
          await userEvent.fill(field('Name'), NAME);
          await userEvent.fill(field('Issuer'), ISSUER);
        }
        await press('Review the change');
      },
      SAVE: saveThroughStepUp,
      CANCEL: () => press('Back to editing'),
      DONE: () =>
        answerStepUp({ kind: 'done', status: 201, data: { id: ACME_ID } }),
      'FAIL.onField': () =>
        answerStepUp(
          refused(422, 'unprocessable_content', [
            { pointer: '/issuer', message: API_REASON },
          ])
        ),
      'FAIL.splitFirst': () => answerStepUp(refused(409, 'conflict')),
      'FAIL.notRun': async () => {
        await answerStepUp({ kind: 'closed', reason: 'denied' });
        await closeStepUp();
      },
    },
    states: {
      listShown: async () => {
        await expect
          .element(heading('Realms of this deployment'))
          .toBeVisible();
        await expect.element(link('Acme')).toBeVisible();
        await expect.element(heading(SPLIT)).not.toBeInTheDocument();
      },
      splitShown: async () => {
        await expect.element(heading(SPLIT)).toBeVisible();
        await expect
          .element(heading('Realms of this deployment'))
          .toBeVisible();
        expect(main()).toContain(`qauth realm split --realm ${VIEW.realm.id}`);
      },
      splitInPlaceOfForm: async () => {
        await expect.element(heading(SPLIT)).toBeVisible();
        await expect.element(field('Issuer')).not.toBeInTheDocument();
        expect(main()).toContain(`qauth realm split --realm ${VIEW.realm.id}`);
      },
      creating: async () => {
        await expect.element(heading('Name and issuer')).toBeVisible();
        await expect
          .element(page.getByText(/^The issuer host is permanent/))
          .toBeVisible();
        await expect.poll(() => invalidFields().length).toBe(0);
      },
      entryRefused: async () => {
        await expect.element(field('Name')).toHaveFocus();
        await expect.element(page.getByText('Enter a name.')).toBeVisible();
        await expect.element(page.getByText('Enter an issuer.')).toBeVisible();
        expect(invalidFields()).toHaveLength(2);
        nothingSent();
      },
      reviewing: async () => {
        await expect.element(heading('Review the new realm')).toBeVisible();
        const changes = page.getByRole('table', {
          name: 'The changes this save makes',
        });
        await expect.element(changes.getByText(ISSUER)).toBeVisible();
        await expect
          .element(changes.getByText(NAME, { exact: true }))
          .toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
      },
      creatingRealm: () => expectRunning('realms.create'),
      refusedOnField: async () => {
        await expect.element(page.getByText(API_REASON)).toBeVisible();
        await expect.element(field('Issuer')).toHaveFocus();
        await expect
          .element(field('Issuer'))
          .toHaveAttribute('aria-invalid', 'true');
        await expect.element(field('Issuer')).toHaveValue(ISSUER);
        await expect.element(field('Name')).toHaveValue(NAME);
      },
      splitAsked: async () => {
        await expect
          .element(
            page
              .getByRole('alert')
              .getByText(
                /Split the operator realm first, with qauth realm split\.$/
              )
          )
          .toBeVisible();
        await expect.element(field('Issuer')).toHaveValue(ISSUER);
        expect(invalidFields()).toHaveLength(0);
      },
      notCreated: async () => {
        await expect.poll(main).toContain('The approval was declined');
        await expect.element(heading('Review the new realm')).toBeVisible();
        await expect.element(button('Save changes')).toBeEnabled();
      },
      created: () => expectSentTo(`/realms/${ACME_ID}?done=created`),
      realmOpened: (now) =>
        expectSentTo(
          `/realms/${now['alone'] === true ? VIEW.realm.id : ACME_ID}`
        ),
      operatorRealmOnly: async () => {
        await expect
          .element(
            page.getByText(
              'Only an admin of the operator realm manages realms. You manage your own realm.'
            )
          )
          .toBeVisible();
        await expect.element(link('New realm')).not.toBeInTheDocument();
        await expect
          .element(page.getByRole('searchbox'))
          .not.toBeInTheDocument();
      },
      left: () => expectSentTo(leftFor),
    },
    taken: {
      'listShown|SEARCH|0': () =>
        expect
          .element(page.getByRole('searchbox', { name: 'Search' }))
          .toHaveValue('exa'),
      'creating|NAVIGATE|0': nothingSent,
      'entryRefused|NAVIGATE|0': nothingSent,
      'reviewing|CANCEL|0': () =>
        expect.element(field('Issuer')).toHaveValue(ISSUER),
      'notCreated|CANCEL|0': () =>
        expect.element(field('Issuer')).toHaveValue(ISSUER),
    },
    ways: [
      {
        what: 'a search, then the form left',
        events: ['SEARCH', 'NEW_REALM', 'NAVIGATE'],
        ends: 'left',
      },
      { what: 'the list left', events: ['NAVIGATE'], ends: 'left' },
      {
        what: 'a realm of the list',
        events: ['OPEN_REALM'],
        ends: 'realmOpened',
      },
      {
        what: 'an entry refused twice, corrected, reviewed and refused by the admin API on its field',
        given: { entry: 'invalid' },
        events: [
          'NEW_REALM',
          'REVIEW',
          'REVIEW',
          'TYPE',
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.onField',
          'TYPE',
          'REVIEW',
          'SAVE',
          'FAIL.onField',
          'REVIEW',
          'SAVE',
          'FAIL.onField',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'an entry refused, and the form left',
        given: { entry: 'invalid' },
        events: ['NEW_REALM', 'REVIEW', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'simple mode, searched, then its realm',
        given: { alone: true },
        events: ['SEARCH', 'OPEN_REALM'],
        ends: 'realmOpened',
      },
      {
        what: 'simple mode left from the list',
        given: { alone: true },
        events: ['NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'simple mode left from the new-realm page',
        given: { alone: true },
        events: ['NEW_REALM', 'NAVIGATE'],
        ends: 'left',
      },
      {
        what: 'simple mode, the form all the same, a refusal until the split ran, and a realm declined and then created',
        given: { alone: true },
        events: [
          'NEW_REALM',
          'OPEN_FORM',
          'REVIEW',
          'SAVE',
          'FAIL.splitFirst',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'DONE',
        ],
        ends: 'created',
      },
      {
        what: 'simple mode, the form refused and left',
        given: { alone: true },
        events: [
          'NEW_REALM',
          'OPEN_FORM',
          'REVIEW',
          'SAVE',
          'FAIL.splitFirst',
          'NAVIGATE',
        ],
        ends: 'left',
      },
      {
        what: 'another realm’s admin',
        given: { admin: 'realmLocal' },
        events: [],
        ends: 'operatorRealmOnly',
      },
    ],
  });
});
