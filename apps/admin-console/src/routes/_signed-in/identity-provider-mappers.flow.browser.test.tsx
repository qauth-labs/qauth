import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  IDENTITY_PROVIDER_OPERATIONS,
  type IdentityProviderView,
} from '../../server/identity-providers';
import { OPERATOR_VIEW } from '../../testing/operator-view';
import {
  button,
  changeSteps,
  field,
  follow,
  oidcProvider,
  type OpenedPage,
  openPage,
  press,
  says,
  saysNot,
  securityOf,
  walkPage,
} from '../../testing/provider-page';
import { Route } from './identity-providers_.$provider';

/** Every way through a provider's Mappers tab (graphs/flows/admin/identity-provider-mappers), on the page itself. */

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
const { walk } = flowWalks('admin/identity-provider-mappers', commands);

type Mapper = AdminSchemas.AdminUpstreamProviderMapper;

const AT = '/identity-providers/oidc_workforce?tab=mappers';
const MOST = 50;
const ADD = en.t('admin.mappers.create.open');
const REVIEW = en.t('admin.administration.review');
const CANCEL = en.t('admin.administration.cancel');
const CONFIRM = en.t('admin.mappers.delete.confirm');
const MOVED = en.t('admin.mappers.moved');
const FULL = en.t('admin.providers.mappers.full', { count: MOST });
const NO_NAME = en.t('admin.mappers.problem.name', { count: 100 });
const RESERVED = en.t('admin.providers.mappers.problem.reserved-attribute');
const UNCHANGED = en.t('admin.realm-roles.unchanged');
const SAYS = [NO_NAME, RESERVED, UNCHANGED];
const editOf = (mapper: string) => en.t('admin.mappers.edit-label', { mapper });
const deleteOf = (mapper: string) =>
  en.t('admin.mappers.delete.open-label', { mapper });

const mapper = (index: number, name: string): Mapper => ({
  id: `f7000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
  provider: 'oidc_workforce',
  name,
  definition: { claim: [name.toLowerCase()], attribute: 'department' },
  version: 4,
  createdAt: '2026-11-01T08:00:00.000Z',
  updatedAt: '2026-11-01T08:00:00.000Z',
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
let held: keyof typeof HELD;
/** What another admin left of the mappers, which RELOAD reads. */
let since: keyof typeof HELD;
let moved: boolean;
/** The heading of the editor that is open, and what the editor says of the last Review the change. */
let editor: string | null;
let said: string | null;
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
      provider: oidcProvider('workforce', 'Workforce'),
      etag: '"provider-1"',
      tab: 'mappers',
      mappers: {
        kind: 'shown',
        mappers: HELD[held],
        more: false,
        // With no fields to pick from, the attribute is typed, so a reserved one can be.
        fields: given.entry === 'reserved' ? null : ['department', 'office'],
      },
      done: url.searchParams.get('done') as 'mapper-created' | null,
      security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
    } satisfies IdentityProviderView as never);
    return <Page />;
  });
};

const NAME = en.t('admin.mappers.field.name');
const ATTRIBUTE = en.t('admin.mappers.field.attribute');
const typeName = (name: string) => userEvent.fill(field(NAME), name);

const showsList = async () => {
  await change.noReview();
  await expect.element(dialog).not.toBeInTheDocument();
  await expect
    .poll(() => document.querySelectorAll('[data-mapper]').length)
    .toBe(HELD[held].length);
  if (held === 'none') await says(en.t('admin.providers.mappers.none'));
  await (moved ? says(MOVED) : saysNot(MOVED));
  const editable = async (name: string) =>
    moved
      ? expect.element(button(name)).toBeDisabled()
      : expect.element(button(name)).toBeEnabled();
  if (held !== 'none')
    for (const name of [editOf('Office'), deleteOf('Office')])
      await editable(name);
  if (editor !== null) {
    await expect.element(button(ADD)).not.toBeInTheDocument();
    for (const name of [REVIEW, CANCEL]) await editable(name);
    return;
  }
  await expect.element(page.getByRole('form')).not.toBeInTheDocument();
  await (held === 'full' ? says(FULL) : saysNot(FULL));
  await (held === 'full'
    ? expect.element(button(ADD)).toBeDisabled()
    : editable(ADD));
};

const steps = {
  events: {
    ADD: async () => {
      await press(ADD);
      editor = en.t('admin.mappers.create.heading');
      said = null;
      await expect.element(page.getByRole('form')).toHaveFocus();
      await typeName(given.entry === 'invalid' ? '' : 'Desk');
      await userEvent.fill(field(en.t('admin.mappers.claim.name')), 'desk');
      if (given.entry === 'reserved')
        await userEvent.fill(field(ATTRIBUTE), 'roles');
      else await userEvent.selectOptions(field(ATTRIBUTE), 'office');
    },
    EDIT: async () => {
      // From an open editor, the other mapper's.
      const name = editor === null ? 'Department' : 'Office';
      await press(editOf(name));
      editor = en.t('admin.mappers.update.heading', { mapper: name });
      said = null;
      await expect.element(field(NAME)).toHaveValue(name);
      if (given.edit === 'changed') await typeName('Division');
    },
    TYPE: async (from: string) => {
      if (from === 'editing') await typeName('Desk');
      else {
        await expect.element(button(CONFIRM)).toBeDisabled();
        await userEvent.fill(dialog.getByRole('textbox'), 'Department');
      }
    },
    REVIEW: async (_from: string, alternative: number) => {
      await press(REVIEW);
      said =
        alternative === 0
          ? given.entry === 'reserved'
            ? RESERVED
            : NO_NAME
          : alternative === 1
            ? UNCHANGED
            : null;
      asked =
        alternative === 2
          ? { operation: 'create', name: en.t('admin.mappers.create.review') }
          : {
              operation: 'update',
              name: en.t('admin.mappers.update.review', {
                mapper: 'Department',
              }),
            };
    },
    DELETE: () => press(deleteOf('Department')),
    CONFIRM: async () => {
      await press(CONFIRM);
      asked = {
        operation: 'delete',
        name: en.t('admin.mappers.delete.review', { mapper: 'Department' }),
      };
    },
    CANCEL: async (from: string) => {
      if (from === 'editing') {
        await press(CANCEL);
        editor = null;
        said = null;
      } else if (from === 'confirmingDelete')
        await userEvent.click(
          dialog.getByRole('button', { name: en.t('ui.confirm-dialog.cancel') })
        );
      else await change.cancel();
    },
    SAVE: change.save,
    RELOAD: async () => {
      await change.closeDialog();
      await follow(en.t('admin.users.moved-action'));
      held = since;
      moved = false;
      editor = null;
      said = null;
      await opened.load(AT);
    },
    NAVIGATE: () => follow(en.t('admin.providers.back')),
    DONE: change.done,
    'FAIL.notRun': () => change.refuse(409, 'conflict'),
    'FAIL.moved': () => {
      moved = true;
      change.refuse(404, 'not_found');
    },
  },
  states: {
    listShown: showsList,
    editing: async () => {
      await showsList();
      await expect
        .element(page.getByRole('form'))
        .toHaveAccessibleName(editor ?? '');
      if (said !== null) await says(said);
      for (const text of SAYS) if (text !== said) await saysNot(text);
    },
    confirmingDelete: async () => {
      await expect.element(dialog).toHaveAccessibleName(
        en.t('admin.mappers.delete.confirm-title', {
          mapper: 'Department',
        })
      );
    },
    reviewing: async () => {
      await change.reviewing(
        asked.name,
        `upstreamProviders.mappers.${asked.operation}`
      );
      if (held !== 'none')
        await expect.element(button(editOf('Office'))).toBeDisabled();
      await expect
        .element(button(editor === null ? ADD : REVIEW))
        .toBeDisabled();
    },
    steppingUp: async () => {
      await change.steppingUp(`upstreamProviders.mappers.${asked.operation}`);
      const { request } = opened.posted.at(-1)?.body ?? {};
      if (asked.operation === 'create')
        expect(request?.body).toEqual({
          name: 'Desk',
          definition: { claim: ['desk'], attribute: 'office' },
        });
      else expect(request?.headers).toEqual({ 'if-match': '"4"' });
      if (asked.operation === 'update')
        expect(request?.body).toEqual({ name: 'Division' });
    },
    notMade: async () => {
      await change.notMade();
      await (moved ? says(MOVED) : saysNot(MOVED));
    },
    created: async () => {
      await opened.load(`${AT}&done=mapper-created`);
      await says(en.t('admin.mappers.done.created'));
    },
    updated: async () => {
      await opened.load(`${AT}&done=mapper-updated`);
      await says(en.t('admin.mappers.done.updated'));
    },
    left: () => expect.poll(opened.went).toBe('/identity-providers'),
  },
};

const DELETION = ['DELETE', 'TYPE', 'CONFIRM'];

// outside replay: a replay walks the main story and the exits, never a refused entry, a way back or a mapper that moved
describe('a provider’s Mappers tab, as graphs/flows/admin/identity-provider-mappers draws it', () => {
  it.for<{
    readonly what: string;
    readonly from: Given;
    readonly events: readonly string[];
    readonly ends: string;
    readonly since?: typeof since;
  }>([
    {
      what: 'a new mapper with no name, named, its review left, refused twice, then dropped',
      from: { mappers: 'none', entry: 'invalid', edit: 'changed' },
      events: [
        ...['ADD', 'REVIEW', 'TYPE', 'REVIEW', 'CANCEL', 'REVIEW', 'SAVE'],
        ...['FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL', 'CANCEL'],
      ],
      ends: 'listShown',
    },
    {
      what: 'a mapper saved as it is, another one opened, and two deletions thought better of',
      from: { mappers: 'some', entry: 'valid', edit: 'unchanged' },
      events: [
        ...['EDIT', 'REVIEW', 'EDIT', 'DELETE', 'CANCEL', 'CANCEL'],
        ...['DELETE', 'CANCEL'],
      ],
      ends: 'listShown',
    },
    {
      what: 'deletions left and refused, a change of a mapper gone since, then a new one in an empty list',
      from: { mappers: 'some', entry: 'valid', edit: 'changed' },
      events: [
        ...[...DELETION, 'CANCEL', ...DELETION, 'SAVE', 'FAIL.notRun'],
        ...['CANCEL', 'EDIT', 'REVIEW', 'SAVE', 'FAIL.moved', 'CANCEL'],
        ...['RELOAD', 'ADD', 'REVIEW', 'SAVE', 'DONE'],
      ],
      since: 'none',
      ends: 'created',
    },
    {
      what: 'a deletion of a mapper gone since, then a change in a list that is full now',
      from: { mappers: 'some', entry: 'valid', edit: 'changed' },
      events: [
        ...[...DELETION, 'SAVE', 'FAIL.moved', 'RELOAD'],
        ...['EDIT', 'REVIEW', 'SAVE', 'DONE'],
      ],
      since: 'full',
      ends: 'updated',
    },
    {
      what: 'a mapper that would write a role',
      from: { mappers: 'some', entry: 'reserved', edit: 'changed' },
      events: ['ADD', 'REVIEW', 'CANCEL', 'NAVIGATE'],
      ends: 'left',
    },
  ])('$what', async ({ from, events, ends, since: left }) => {
    given = from;
    await walk(
      {
        given: { ...given },
        events: events.map((event) =>
          event === 'RELOAD' && left !== undefined
            ? { event, then: { mappers: left } }
            : event
        ),
        ends,
      },
      async (path) => {
        held = given.mappers;
        since = left ?? held;
        moved = false;
        editor = null;
        said = null;
        opened = await open();
        await showsList();
        await walkPage(path, steps);
        return { body: { outcome: ends } };
      }
    );
  });
});
