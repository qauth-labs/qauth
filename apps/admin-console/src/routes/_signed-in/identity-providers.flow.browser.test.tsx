import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page } from 'vitest/browser';

import {
  IDENTITY_PROVIDER_OPERATIONS,
  type IdentityProvidersView,
} from '../../server/identity-providers';
import { OPERATOR_VIEW } from '../../testing/operator-view';
import {
  button,
  changeSteps,
  follow,
  oidcProvider,
  type OpenedPage,
  openPage,
  press,
  says,
  saysNot,
  walkPage,
} from '../../testing/provider-page';
import { Route } from './identity-providers';

/** Every way through the identity provider list (graphs/flows/admin/identity-providers), on the page itself. */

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
const { walk } = flowWalks('admin/identity-providers', commands);

const HELD = {
  none: [],
  one: [oidcProvider('workforce', 'Workforce')],
  several: [
    oidcProvider('workforce', 'Workforce'),
    oidcProvider('partners', 'Partners'),
  ],
} satisfies Record<string, AdminSchemas.AdminUpstreamProvider[]>;
type Providers = keyof typeof HELD;

const UNDO = en.t('admin.providers.order.reset');
const REVIEW = en.t('admin.providers.order.open');
const SAVED = ['Workforce', 'Partners'];
const MOVED = ['Partners', 'Workforce'];

const listed = () =>
  Array.from(
    document.querySelectorAll('[data-provider] a'),
    (name) => name.textContent
  );

let opened: OpenedPage;
let held: Providers;
/** What the providers are once the page is loaded again. */
let since: Providers;
let etag: string;
/** The order the page should show: `order` of the graph. */
let order: string[];
let stale: boolean;
const change = changeSteps(() => opened);

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;
const open = (providers: Providers) => {
  held = providers;
  etag = '"order-1"';
  order = SAVED;
  stale = false;
  const data = vi.spyOn(Route, 'useLoaderData');
  return openPage('/identity-providers', (url) => {
    data.mockReturnValue({
      kind: 'shown',
      realm: OPERATOR_VIEW.selected,
      providers: HELD[held],
      more: false,
      etag,
      plugins: [],
      done: url.searchParams.get('done') as 'reordered' | null,
      security: Object.fromEntries(
        IDENTITY_PROVIDER_OPERATIONS.map((id) => [id, true])
      ),
    } satisfies IdentityProvidersView as never);
    return <Page />;
  });
};

const staleNotice = en.t('admin.providers.order.stale');

/** The list, its order, and which of its buttons may be pressed. */
const showsList = async () => {
  await change.noReview();
  if (held !== 'several') {
    await expect.poll(listed).toEqual(HELD[held].map((p) => p.displayName));
    await expect.element(button(REVIEW)).not.toBeInTheDocument();
    return;
  }
  await expect.poll(listed).toEqual(order);
  const reviewable = order === MOVED && !stale;
  for (const name of [REVIEW, UNDO])
    await (reviewable
      ? expect.element(button(name)).toBeEnabled()
      : expect.element(button(name)).toBeDisabled());
  await (stale ? says(staleNotice) : saysNot(staleNotice));
};

const steps = {
  events: {
    OPEN_PROVIDER: () => follow('Workforce'),
    ADD: () => follow(en.t('admin.providers.add')),
    NAVIGATE: () => follow(en.t('admin.providers.docs')),
    MOVE: async () => {
      await press(
        en.t('admin.providers.order.down-label', { provider: 'Workforce' })
      );
      order = MOVED;
      await expect.element(page.getByRole('status')).toHaveTextContent(
        en.t('admin.providers.order.moved', {
          provider: 'Workforce',
          count: 2,
        })
      );
    },
    UNDO: async () => {
      await press(UNDO);
      order = SAVED;
    },
    REVIEW: () => press(REVIEW),
    SAVE: change.save,
    CANCEL: change.cancel,
    DONE: change.done,
    'FAIL.notRun': () => change.answer({ kind: 'closed', reason: 'denied' }),
    'FAIL.moved': () => {
      change.refuse(412, 'precondition_failed');
      stale = true;
    },
    RELOAD: async () => {
      await change.closeDialog();
      await follow(en.t('admin.users.moved-action'));
      held = since;
      etag = '"order-2"';
      order = SAVED;
      stale = false;
      await opened.load('/identity-providers');
    },
  },
  states: {
    listShown: showsList,
    reviewing: async () => {
      await change.reviewing(
        en.t('admin.providers.order.review'),
        'upstreamProviders.reorder'
      );
      for (const name of [REVIEW, UNDO])
        await expect.element(button(name)).toBeDisabled();
    },
    steppingUp: async () => {
      await change.steppingUp('upstreamProviders.reorder');
      expect(opened.posted.at(-1)?.body.request).toMatchObject({
        headers: { 'if-match': etag },
        body: { providers: ['oidc_partners', 'oidc_workforce'] },
      });
    },
    notMade: async () => {
      await change.notMade();
      await (stale ? says(staleNotice) : saysNot(staleNotice));
    },
    reordered: async () => {
      await opened.load('/identity-providers?done=reordered');
      await says(en.t('admin.providers.done.reordered'));
    },
    providerOpened: () =>
      expect.poll(opened.went).toBe('/identity-providers/oidc_workforce'),
    formOpened: () => expect.poll(opened.went).toBe('/identity-providers/new'),
    left: () =>
      expect.poll(opened.went).toMatch(/^https:\/\/docs\.qauth\.dev\//),
  },
};

const REFUSED = ['MOVE', 'REVIEW', 'SAVE', 'FAIL.notRun'];
const STALE = ['MOVE', 'REVIEW', 'SAVE', 'FAIL.moved'];

interface Way {
  readonly what: string;
  readonly events: readonly string[];
  readonly ends: string;
  /** What another admin left of the providers, which RELOAD reads. */
  readonly since?: Providers;
}

// outside replay: a replay walks the main story and the exits, never the moves undone or the refused order
describe('the identity provider list, as graphs/flows/admin/identity-providers draws it', () => {
  it.for<Way>([
    {
      what: 'moves undone, then a review left with the moves kept',
      events: ['MOVE', 'UNDO', 'MOVE', 'REVIEW', 'CANCEL'],
      ends: 'listShown',
    },
    {
      what: 'an order declined twice, then left',
      events: [...REFUSED, 'SAVE', 'FAIL.notRun', 'CANCEL'],
      ends: 'listShown',
    },
    {
      what: 'an order declined, then approved',
      events: [...REFUSED, 'SAVE', 'DONE'],
      ends: 'reordered',
    },
    {
      what: 'the providers changed since: the page loaded again from the review',
      since: 'several',
      events: [...STALE, 'RELOAD', ...REFUSED],
      ends: 'notMade',
    },
    {
      what: 'the providers changed since: the review left, the page loaded again with one of them',
      since: 'one',
      events: [...STALE, 'CANCEL', 'RELOAD', 'OPEN_PROVIDER'],
      ends: 'providerOpened',
    },
    {
      what: 'the providers changed since: none of them is left',
      since: 'none',
      events: [...STALE, 'RELOAD', 'ADD'],
      ends: 'formOpened',
    },
    {
      what: 'the documentation',
      events: ['NAVIGATE'],
      ends: 'left',
    },
  ])('$what', async ({ events, ends, since: left = 'several' }) => {
    await walk(
      {
        given: { providers: 'several' },
        events: events.map((event) =>
          event === 'RELOAD' ? { event, then: { providers: left } } : event
        ),
        ends,
      },
      async (path) => {
        since = left;
        opened = await open('several');
        await showsList();
        await walkPage(path, steps);
        return { body: { outcome: ends } };
      }
    );
  });
});
