import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import { MAPPER_OPERATIONS } from '../../server/mappers';
import type { ScopeView } from '../../server/scopes';
import { OPERATOR_VIEW } from '../../testing/operator-view';
import {
  button,
  changeSteps,
  field,
  follow,
  heading,
  type OpenedPage,
  openPage,
  press,
  says,
  saysNot,
  securityOf,
  walkPage,
} from '../../testing/provider-page';
import { Route } from './scopes_.$scopeId';

/**
 * Every way through the token mappers' tab (graphs/flows/admin/mappers), on a scope's page. A client's page
 * draws the same tab, which the replay walks.
 */

vi.mock('../../server/csrf', () => ({
  csrfValue: vi.fn(),
  isCsrfValue: vi.fn(),
}));
vi.mock('../../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('../_signed-in', () => ({ useConsoleView: () => OPERATOR_VIEW }));

const en = translatorFor('en');
const { walk } = flowWalks('admin/mappers', commands);

type Mapper = AdminSchemas.AdminTokenMapper;

const SCOPE_ID = 'f4000000-0000-4000-8000-000000000011';
const AT = `/scopes/${SCOPE_ID}?tab=mappers`;
const MOST = 50;
const TIMES = {
  createdAt: '2026-11-01T08:00:00.000Z',
  updatedAt: '2026-11-01T08:00:00.000Z',
};

const NAME = en.t('admin.mappers.field.name');
const CLAIM = en.t('admin.mappers.claim.name');
const ADD = en.t('admin.mappers.create.open');
const REVIEW = en.t('admin.administration.review');
const CANCEL = en.t('admin.administration.cancel');
const CONFIRM = en.t('admin.mappers.delete.confirm');
const MOVED = en.t('admin.mappers.moved');
const FULL = en.t('admin.mappers.full', { count: MOST });
const NO_NAME = en.t('admin.mappers.problem.name', { count: 100 });
const RESERVED = en.t('admin.mappers.problem.reserved', {
  claim: 'Email',
  reserved: 'email',
});
const UNCHANGED = en.t('admin.realm-roles.unchanged');
const NEW = en.t('admin.mappers.create.heading');
const editOf = (mapper: string) => en.t('admin.mappers.edit-label', { mapper });
const deleteOf = (mapper: string) =>
  en.t('admin.mappers.delete.open-label', { mapper });
const claimOf = (mapper: string) => mapper.toLowerCase();

const mapper = (index: number, name: string): Mapper => ({
  id: `f6000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  client_id: null,
  scope: 'invoices:read',
  name,
  definition: {
    type: 'attribute',
    claim: [claimOf(name)],
    tokens: ['access_token'],
    attribute: 'department',
  },
  version: 4,
  ...TIMES,
});
const TWO = [mapper(1, 'Department'), mapper(2, 'Office')];
const HELD = {
  none: [],
  some: TWO,
  full: [
    ...TWO,
    ...Array.from({ length: MOST - 2 }, (_, i) => mapper(i + 3, `M${i}`)),
  ],
} satisfies Record<string, Mapper[]>;

interface Given {
  readonly mappers: keyof typeof HELD;
  readonly entry: 'valid' | 'invalid' | 'reserved';
  readonly edit: 'changed' | 'unchanged';
}

let given: Given;
let opened: OpenedPage;
let moved: boolean;
/** Whether the admin typed an entry the editor takes. */
let fixed: boolean;
/** The mapper the editor holds, `''` for a new one, `null` while it is closed. */
let edited: string | null;
/** What the editor says of the last Review the change. */
let faults: 'none' | 'reserved' | 'invalid';
let saidUnchanged: boolean;
let asked: { readonly operation: string; readonly name: string };
const change = changeSteps(() => opened);
const dialog = page.getByRole('alertdialog');

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;
const open = () => {
  const data = vi.spyOn(Route, 'useLoaderData');
  return openPage(AT, (url) => {
    data.mockReturnValue({
      kind: 'shown',
      realm: OPERATOR_VIEW.selected,
      scope: {
        id: SCOPE_ID,
        scope: 'invoices:read',
        text: { en: 'Read your invoices' },
        sensitive: false,
        clients: 'any_client',
        system: false,
        version: 2,
        ...TIMES,
      },
      etag: '"scope-2"',
      done: null,
      tab: 'mappers',
      clients: null,
      mappers: {
        kind: 'shown',
        attachment: { scope: 'invoices:read' },
        mappers: HELD[given.mappers],
        more: false,
        resources: [],
        fields: ['department', 'office'],
        done: url.searchParams.get('done') as 'mapper-created' | null,
        security: securityOf(MAPPER_OPERATIONS),
      },
      security: {},
    } satisfies ScopeView as never);
    return <Page />;
  });
};

/** Types the entry the graph starts from in the editor that just opened. */
const typeEntry = async () => {
  const fill = (name: string, value: string) =>
    userEvent.fill(field(name), value);
  if (edited === '') {
    await fill(NAME, 'Desk');
    await fill(CLAIM, 'desk');
  } else if (given.edit === 'changed') await fill(NAME, 'Division');
  if (fixed) return;
  if (given.entry === 'reserved') await fill(CLAIM, 'Email');
  if (given.entry === 'invalid') await fill(NAME, '');
};

const openEditor = async (name: string) => {
  await press(name === '' ? ADD : editOf(name));
  edited = name;
  faults = 'none';
  saidUnchanged = false;
  await expect.element(field(NAME)).toHaveValue(name);
  await expect
    .poll(() => document.activeElement?.hasAttribute('data-mapper-form'))
    .toBe(true);
  await typeEntry();
};

const editorHeading = () =>
  edited === ''
    ? NEW
    : en.t('admin.mappers.update.heading', { mapper: edited ?? '' });

const showsList = async () => {
  await change.noReview();
  await expect.element(dialog).not.toBeInTheDocument();
  expect(document.querySelectorAll('[data-mapper]')).toHaveLength(
    HELD[given.mappers].length
  );
  if (given.mappers === 'none') await says(en.t('admin.mappers.none'));
  await (moved ? says(MOVED) : saysNot(MOVED));
  const offered = async (name: string, is = !moved) =>
    is
      ? expect.element(button(name)).toBeEnabled()
      : expect.element(button(name)).toBeDisabled();
  if (given.mappers !== 'none')
    for (const name of [editOf('Office'), deleteOf('Office')])
      await offered(name);
  if (edited !== null) {
    await expect.element(heading(editorHeading())).toBeVisible();
    await expect.element(button(ADD)).not.toBeInTheDocument();
    for (const name of [REVIEW, CANCEL]) await offered(name);
    return;
  }
  await expect.element(button(REVIEW)).not.toBeInTheDocument();
  await offered(ADD, !moved && given.mappers !== 'full');
  await (given.mappers === 'full' ? says(FULL) : saysNot(FULL));
};

const showsEditor = async () => {
  await showsList();
  await (faults === 'reserved' ? says(RESERVED) : saysNot(RESERVED));
  await (faults === 'invalid' ? says(NO_NAME) : saysNot(NO_NAME));
  await (saidUnchanged ? says(UNCHANGED) : saysNot(UNCHANGED));
  const reserved = page.getByRole('list', {
    name: en.t('admin.mappers.reserved.list'),
  });
  await (faults === 'reserved'
    ? expect.element(reserved).toBeVisible()
    : expect.element(reserved).not.toBeInTheDocument());
};

const reviewed = (operation: string, name: string) => {
  asked = { operation, name };
};
const reloaded = async () => {
  await change.closeDialog();
  await follow(en.t('admin.users.moved-action'));
  moved = false;
  edited = null;
  await opened.load(AT);
};
const loadedAgain = async (done: string, text: string) => {
  await opened.load(`${AT}&done=${done}`);
  await says(text);
  await expect
    .poll(() => document.activeElement?.hasAttribute('data-outcome'))
    .toBe(true);
};

/** The states of an open editor, whose Cancel closes it. */
const EDITOR = ['editing', 'reservedRefused', 'entryRefused'];

const steps = {
  events: {
    ADD: () => openEditor(''),
    // From an open editor, the other mapper's.
    EDIT: () => openEditor(edited === null ? 'Department' : 'Office'),
    TYPE: async (from: string) => {
      if (from === 'confirmingDelete') {
        await expect.element(button(CONFIRM)).toBeDisabled();
        await userEvent.fill(dialog.getByRole('textbox'), 'Department');
        return;
      }
      fixed = true;
      const name = edited === '' ? 'Desk' : (edited ?? '');
      await userEvent.fill(field(NAME), name);
      await userEvent.fill(field(CLAIM), claimOf(name));
      await typeEntry();
    },
    REVIEW: async (from: string, alternative: number) => {
      await press(REVIEW);
      // Editing has an alternative for each fault; a refused editor has one, for the same fault again.
      if (alternative === 0 || (from === 'editing' && alternative === 1)) {
        faults = given.entry === 'reserved' ? 'reserved' : 'invalid';
        return;
      }
      faults = 'none';
      saidUnchanged = edited !== '' && given.edit === 'unchanged';
      if (edited === '')
        reviewed('create', en.t('admin.mappers.create.review'));
      else
        reviewed(
          'update',
          en.t('admin.mappers.update.review', { mapper: edited ?? '' })
        );
    },
    DELETE: () => press(deleteOf('Department')),
    CONFIRM: async () => {
      await press(CONFIRM);
      reviewed(
        'delete',
        en.t('admin.mappers.delete.review', { mapper: 'Department' })
      );
    },
    CANCEL: async (from: string) => {
      if (from === 'confirmingDelete')
        await userEvent.click(
          dialog.getByRole('button', { name: en.t('ui.confirm-dialog.cancel') })
        );
      else if (EDITOR.includes(from)) {
        await press(CANCEL);
        edited = null;
        faults = 'none';
        saidUnchanged = false;
      } else await change.cancel();
    },
    SAVE: change.save,
    RELOAD: reloaded,
    NAVIGATE: () => follow(en.t('admin.scopes.back')),
    DONE: change.done,
    'FAIL.notRun': () => change.refuse(409, 'conflict'),
    'FAIL.moved': () => {
      moved = true;
      change.refuse(412, 'precondition_failed');
    },
  },
  states: {
    listShown: showsList,
    editing: showsEditor,
    reservedRefused: async () => {
      expect(faults).toBe('reserved');
      await showsEditor();
    },
    entryRefused: async () => {
      expect(faults).toBe('invalid');
      await showsEditor();
    },
    confirmingDelete: () =>
      expect
        .element(dialog)
        .toHaveAccessibleName(
          en.t('admin.mappers.delete.confirm-title', { mapper: 'Department' })
        ),
    reviewing: async () => {
      await change.reviewing(asked.name, `mappers.${asked.operation}`);
      await expect
        .element(button(edited === null ? ADD : REVIEW))
        .toBeDisabled();
    },
    steppingUp: async () => {
      await change.steppingUp(`mappers.${asked.operation}`);
      const { request } = opened.posted.at(-1)?.body ?? {};
      if (asked.operation === 'create')
        expect(request?.body).toEqual({
          scope: 'invoices:read',
          name: 'Desk',
          definition: {
            type: 'attribute',
            claim: ['desk'],
            tokens: ['access_token', 'id_token'],
            attribute: 'department',
          },
        });
      else expect(request?.headers).toEqual({ 'if-match': '"4"' });
      if (asked.operation === 'update')
        expect(request?.body).toEqual({ name: 'Division' });
    },
    notMade: async () => {
      await change.notMade();
      await (moved ? says(MOVED) : saysNot(MOVED));
    },
    movedNotMade: async () => {
      await change.notMade();
      await says(MOVED);
    },
    mapperMoved: async () => {
      expect(moved).toBe(true);
      await showsList();
    },
    created: () =>
      loadedAgain('mapper-created', en.t('admin.mappers.done.created')),
    updated: () =>
      loadedAgain('mapper-updated', en.t('admin.mappers.done.updated')),
    deleted: () =>
      loadedAgain('mapper-deleted', en.t('admin.mappers.done.deleted')),
    left: () => expect.poll(opened.went).toBe('/scopes'),
  },
};

const DELETION = ['DELETE', 'TYPE', 'CONFIRM'];

// outside replay: a replay walks the main story and the exits, never a refused entry, a way back or a mapper that moved
describe('the token mappers of a scope, as graphs/flows/admin/mappers draws them', () => {
  it.for<{
    readonly what: string;
    readonly from: Given;
    readonly events: readonly string[];
    readonly ends: string;
  }>([
    {
      what: 'a new mapper of a claim the server sets, twice, then of another claim, and dropped',
      from: { mappers: 'none', entry: 'reserved', edit: 'changed' },
      events: [
        ...['ADD', 'REVIEW', 'REVIEW', 'CANCEL', 'ADD', 'REVIEW', 'TYPE'],
        ...['REVIEW', 'CANCEL', 'CANCEL', 'NAVIGATE'],
      ],
      ends: 'left',
    },
    {
      what: 'a new mapper with no name, twice, then named, refused twice and added',
      from: { mappers: 'none', entry: 'invalid', edit: 'changed' },
      events: [
        ...['ADD', 'REVIEW', 'REVIEW', 'CANCEL', 'ADD', 'REVIEW', 'TYPE'],
        ...['REVIEW', 'SAVE', 'FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL'],
        ...['REVIEW', 'SAVE', 'DONE'],
      ],
      ends: 'created',
    },
    {
      what: 'a mapper given a reserved claim, put back as it was, and two deletions thought better of',
      from: { mappers: 'some', entry: 'reserved', edit: 'unchanged' },
      events: [
        ...['EDIT', 'REVIEW', 'DELETE', 'CANCEL', 'EDIT', 'REVIEW', 'TYPE'],
        ...['REVIEW', 'DELETE', 'CANCEL', 'CANCEL', 'DELETE', 'CANCEL'],
      ],
      ends: 'listShown',
    },
    {
      what: 'a mapper left with no name, put back as it was, then deletions left and refused',
      from: { mappers: 'some', entry: 'invalid', edit: 'unchanged' },
      events: [
        ...['EDIT', 'REVIEW', 'DELETE', 'CANCEL', 'EDIT', 'REVIEW', 'TYPE'],
        ...['REVIEW', 'CANCEL', ...DELETION, 'CANCEL'],
        ...[...DELETION, 'SAVE', 'FAIL.notRun', 'CANCEL'],
      ],
      ends: 'listShown',
    },
    {
      what: 'a change of a mapper changed since, tried again, then made on the page loaded again',
      from: { mappers: 'some', entry: 'reserved', edit: 'changed' },
      events: [
        ...['EDIT', 'REVIEW', 'TYPE', 'REVIEW', 'SAVE', 'FAIL.moved', 'SAVE'],
        ...['FAIL.notRun', 'CANCEL', 'RELOAD', 'EDIT', 'REVIEW', 'SAVE'],
        ...['DONE'],
      ],
      ends: 'updated',
    },
    {
      what: 'a change of a mapper changed since, and the tab left',
      from: { mappers: 'some', entry: 'invalid', edit: 'changed' },
      events: [
        ...['EDIT', 'REVIEW', 'TYPE', 'REVIEW', 'SAVE', 'FAIL.moved'],
        ...['CANCEL', 'NAVIGATE'],
      ],
      ends: 'left',
    },
    {
      what: 'a mapper saved as it is, two refusals read on the page loaded again, then a deletion',
      from: { mappers: 'some', entry: 'valid', edit: 'unchanged' },
      events: [
        ...['EDIT', 'REVIEW', 'EDIT', 'CANCEL'],
        ...[...DELETION, 'SAVE', 'FAIL.moved', 'RELOAD'],
        ...['ADD', 'REVIEW', 'SAVE', 'FAIL.moved', 'SAVE', 'FAIL.notRun'],
        ...['RELOAD', ...DELETION, 'SAVE', 'DONE'],
      ],
      ends: 'deleted',
    },
    {
      what: 'a scope that holds the most',
      from: { mappers: 'full', entry: 'valid', edit: 'changed' },
      events: ['DELETE', 'CANCEL'],
      ends: 'listShown',
    },
  ])('$what', async ({ from, events, ends }) => {
    given = from;
    await walk(
      { given: { attachment: 'scope', ...given }, events, ends },
      async (path) => {
        moved = false;
        fixed = given.entry === 'valid';
        edited = null;
        faults = 'none';
        saidUnchanged = false;
        opened = await open();
        await showsList();
        await walkPage(path, steps);
        return { body: { outcome: ends } };
      }
    );
  });
});
