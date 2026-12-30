import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import type { PreviewAccount } from '../../server/mappers';
import { OPERATOR_VIEW } from '../../testing/operator-view';
import {
  button,
  field,
  follow,
  heading,
  type OpenedPage,
  openPage,
  press,
  says,
  saysNot,
  walkPage,
} from '../../testing/provider-page';
import {
  SCOPE_MAPPERS_AT,
  scopeMapper,
  scopeMappersView,
} from '../../testing/scope-mappers';
import { Route } from './scopes_.$scopeId';

/**
 * Every way through the preview of a token mapper (graphs/flows/admin/mapper-preview), on a scope's page. A
 * client's page draws the same preview, which the replay walks.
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
const { walk } = flowWalks('admin/mapper-preview', commands);

const FIND = en.t('admin.mappers.preview.find');
const RUN = en.t('admin.mappers.preview.run');
const NO_ACCOUNT = en.t('admin.mappers.preview.no-account');
const FORBIDDEN = en.t('admin.mappers.preview.forbidden');
const GONE = en.t('admin.mappers.preview.gone');
const FAILED = en.t('admin.mappers.preview.failed');
const FAULTS = [FORBIDDEN, GONE, FAILED];

const MAPPER = scopeMapper(1, 'Department');
const account = (index: number, first: string): PreviewAccount => ({
  id: `a1000000-0000-4000-8000-00000000000${index}`,
  name: `${first} Hopper`,
  address: `${first.toLowerCase()}@example.com`,
  enabled: true,
});
const GRACE = account(1, 'Grace');
const ALAN = account(2, 'Alan');
const FOUND = { one: [GRACE], some: [GRACE, ALAN], none: [] } satisfies Record<
  string,
  PreviewAccount[]
>;
const textOf = ({ name, address }: PreviewAccount) => `${name} (${address})`;

interface Given {
  readonly mapper: 'chosen' | 'none';
  readonly accounts: keyof typeof FOUND;
}

let given: Given;
let opened: OpenedPage;
/** What the last search answered, `null` before one was. */
let listed: readonly PreviewAccount[] | null;
let picked: PreviewAccount | null;
/** The account of the run under way, then of the claims shown. */
let ran: PreviewAccount | null;
let shown: PreviewAccount | null;
let fault: string | null;

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;
const open = () => {
  const data = vi.spyOn(Route, 'useLoaderData');
  return openPage(SCOPE_MAPPERS_AT, (url) => {
    data.mockReturnValue(
      scopeMappersView(given.mapper === 'chosen' ? [MAPPER] : [], url) as never
    );
    return <Page />;
  });
};

const radio = (held: PreviewAccount) =>
  page.getByRole('radio', { name: textOf(held), exact: true });

/** Everything the preview shows, whatever the state: the accounts, the one picked, the claims and the fault. */
const showsPreview = async (busy: boolean) => {
  if (given.mapper === 'none')
    await says(en.t('admin.mappers.preview.no-mapper'));
  await (busy
    ? expect.element(button(FIND)).toBeDisabled()
    : expect.element(button(FIND)).toBeEnabled());
  await (busy || picked === null || given.mapper === 'none'
    ? expect.element(button(RUN)).toBeDisabled()
    : expect.element(button(RUN)).toBeEnabled());
  await (listed?.length === 0 ? says(NO_ACCOUNT) : saysNot(NO_ACCOUNT));
  for (const held of [GRACE, ALAN]) {
    if (!listed?.includes(held))
      await expect.element(radio(held)).not.toBeInTheDocument();
    else if (held === picked) await expect.element(radio(held)).toBeChecked();
    else await expect.element(radio(held)).not.toBeChecked();
  }
  const result = (held: PreviewAccount) =>
    heading(
      en.t('admin.mappers.preview.result', {
        mapper: MAPPER.name,
        account: textOf(held),
      })
    );
  for (const held of [GRACE, ALAN])
    await (held === shown
      ? expect.element(result(held)).toBeVisible()
      : expect.element(result(held)).not.toBeInTheDocument());
  for (const text of FAULTS)
    await (text === fault ? says(text) : saysNot(text));
};
const idle = () => showsPreview(false);

const posted = (body: object) =>
  expect
    .poll(() => opened.posted.at(-1))
    .toEqual({
      route: '/actions/mapper-preview',
      body: {
        csrf: OPERATOR_VIEW.csrf,
        realmId: OPERATOR_VIEW.selected.id,
        ...body,
      },
    });

const steps = {
  events: {
    FIND: async () => {
      await userEvent.fill(
        field(en.t('admin.mappers.preview.query')),
        ' hopper '
      );
      await press(FIND);
      fault = null;
    },
    PICK: async () => {
      picked = picked === GRACE ? ALAN : GRACE;
      await userEvent.click(radio(picked));
    },
    RUN: async () => {
      await press(RUN);
      ran = picked;
      shown = null;
      fault = null;
    },
    DONE: (from: string) => {
      if (from === 'searching') {
        listed = FOUND[given.accounts];
        picked = listed.length === 1 ? GRACE : null;
        opened.answer({ kind: 'accounts', accounts: listed, more: false });
        return;
      }
      shown = ran;
      opened.answer({
        kind: 'claims',
        claims: {
          accessToken: { department: 'Research' },
          idToken: {},
          userinfo: {},
          audiences: [],
        },
      });
    },
    'FAIL.refused': (from: string) => {
      const [status, code] =
        from === 'searching' ? [403, 'forbidden'] : [404, 'not_found'];
      fault = from === 'searching' ? FORBIDDEN : GONE;
      opened.answer({ kind: 'refused', status, code, errors: [] });
    },
    'FAIL.session': () => opened.answer({ kind: 'signedOut' }, 401),
    'FAIL.failed': (from: string) => {
      fault = FAILED;
      if (from === 'searching') opened.drop();
      else opened.answer({ kind: 'failed' });
    },
    NAVIGATE: () => follow(en.t('admin.scopes.back')),
  },
  states: {
    previewShown: idle,
    searching: async () => {
      await posted({ q: 'hopper' });
      await showsPreview(true);
    },
    noAccount: async () => {
      expect(listed).toEqual([]);
      await idle();
    },
    accountsShown: async () => {
      expect(listed).not.toEqual([]);
      await idle();
    },
    dryRunning: async () => {
      await posted({ userId: ran?.id, definition: MAPPER.definition });
      await showsPreview(true);
    },
    claimsShown: async () => {
      expect(shown).not.toBeNull();
      await idle();
      const blocks = document.querySelectorAll('[data-preview-token]');
      expect([...blocks].map((block) => block.textContent)).toEqual([
        'Access token{\n  "department": "Research"\n}',
        'ID tokenAdds nothing.',
        'Userinfo responseAdds nothing.',
        'Access token audience (aud)Adds no audience.',
      ]);
    },
    previewFailed: async () => {
      expect(fault).not.toBeNull();
      await idle();
    },
    signedOut: () => expect.poll(opened.went).toBe('/signed-out'),
    left: () => expect.poll(opened.went).toBe('/scopes'),
  },
};

// outside replay: a replay searches one account the fake realm holds, never none, several, or a refusal
describe('the preview of a token mapper, as graphs/flows/admin/mapper-preview draws it', () => {
  it.for<{
    readonly what: string;
    readonly from: Given;
    readonly events: readonly string[];
    readonly ends: string;
  }>([
    {
      what: 'one of several accounts picked, run twice, then a search refused and two runs that fail',
      from: { mapper: 'chosen', accounts: 'some' },
      events: [
        ...['FIND', 'DONE', 'FIND', 'PICK', 'DONE', 'PICK', 'RUN', 'PICK'],
        ...['DONE', 'PICK', 'RUN', 'DONE', 'FIND', 'FAIL.refused', 'PICK'],
        ...['RUN', 'FAIL.refused', 'RUN', 'FAIL.failed', 'NAVIGATE'],
      ],
      ends: 'left',
    },
    {
      what: 'several accounts, and none picked',
      from: { mapper: 'chosen', accounts: 'some' },
      events: ['FIND', 'DONE', 'NAVIGATE'],
      ends: 'left',
    },
    {
      what: 'no account, whatever the next search does',
      from: { mapper: 'chosen', accounts: 'none' },
      events: [
        'FIND',
        'DONE',
        'FIND',
        'FAIL.failed',
        'FIND',
        'DONE',
        'NAVIGATE',
      ],
      ends: 'left',
    },
    {
      what: 'no mapper to run for the account found, then a session that ended',
      from: { mapper: 'none', accounts: 'one' },
      events: ['FIND', 'DONE', 'FIND', 'FAIL.session'],
      ends: 'signedOut',
    },
    {
      what: 'a session that ended before the run',
      from: { mapper: 'chosen', accounts: 'one' },
      events: ['FIND', 'DONE', 'RUN', 'FAIL.session'],
      ends: 'signedOut',
    },
    {
      what: 'the tab left before any search',
      from: { mapper: 'chosen', accounts: 'one' },
      events: ['NAVIGATE'],
      ends: 'left',
    },
  ])('$what', async ({ from, events, ends }) => {
    given = from;
    await walk({ given: { ...given }, events, ends }, async (path) => {
      listed = null;
      picked = null;
      ran = null;
      shown = null;
      fault = null;
      opened = await open();
      await idle();
      await walkPage(path, steps);
      return { body: { outcome: ends } };
    });
  });
});
