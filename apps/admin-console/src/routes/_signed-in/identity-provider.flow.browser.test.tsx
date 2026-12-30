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

/** Every way through a provider's settings tab (graphs/flows/admin/identity-provider), on the page itself. */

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
const { walk } = flowWalks('admin/identity-provider', commands);

const SECRET = 'a-client-secret-of-the-tests';
const REVIEW = en.t('admin.administration.review');
const TEST = en.t('admin.providers.test.run');
const TURN_ON = en.t('admin.providers.enable.open');
const TURN_OFF = en.t('admin.providers.disable.open');
const DELETE = en.t('admin.providers.delete.open');
const CONFIRM = en.t('admin.providers.delete.confirm');
const MOVED = en.t('admin.providers.moved');

const PROBLEM = en.t('admin.providers.problem.client-id', { count: 255 });
const UNCHANGED = en.t('admin.realm-roles.unchanged');
const UNLINK_FIRST = en.t('admin.providers.unlink.missing');
const PASSED = en.t('admin.providers.test.passed');
const NO_HOST = en.t('admin.providers.test.finding.host-unreachable');
const NOT_RUN = en.t('admin.providers.test.failed');
const REFUSED = en.t('admin.step-up.refused', { errorCode: 'forbidden' });
const LOST = en.t('admin.step-up.lost');
const SIGNED_OUT = en.t('admin.step-up.signed-out');

/** The start of a walk: what the realm holds, and what the admin typed. */
interface Given {
  readonly found: boolean;
  readonly version: 'held' | 'none';
  readonly kind: 'oidc' | 'plugin';
  readonly enabled: boolean;
  readonly linked: boolean;
  readonly entry: 'valid' | 'invalid';
  readonly edit: 'changed' | 'unchanged' | 'trust';
  readonly secret: 'none' | 'typed';
  readonly provider: 'sound' | 'faulty';
}

let given: Given;
let opened: OpenedPage;
let held: AdminSchemas.AdminUpstreamProviderDetail;
let etag: string | null;
let moved: boolean;
/** What another admin left of the provider, which RELOAD reads. */
let since: { readonly enabled: boolean; readonly linked: boolean };
/** What the form and the test say of what was last pressed. */
let formSays: string | null;
let testSays: string | null;
/** The operation of the change under review, and what its review is called. */
let asked: { readonly operation: string; readonly name: string };
const change = changeSteps(() => opened);
const at = () => `/identity-providers/${held.provider}`;

const dialog = page.getByRole('alertdialog');
const review = (operation: string, name: string) => {
  asked = { operation: `upstreamProviders.${operation}`, name };
};
const named = { provider: 'Workforce' };

const holds = ({ kind, enabled, linked }: Given) => {
  const count = linked ? 2 : 0;
  held = oidcProvider('workforce', 'Workforce', {
    enabled,
    linkedCredentials: count,
    ...(kind === 'plugin'
      ? {
          kind,
          provider: 'campus',
          plugin: 'example-campus',
          oidc: null,
          redirectUri: null,
        }
      : {}),
  });
};

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;
const open = () => {
  const data = vi.spyOn(Route, 'useLoaderData');
  return openPage(at(), (url) => {
    data.mockReturnValue(
      (given.found
        ? {
            kind: 'shown',
            realm: OPERATOR_VIEW.selected,
            provider: held,
            etag,
            tab: 'settings',
            mappers: null,
            done: url.searchParams.get('done') as 'updated' | null,
            security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
          }
        : { kind: 'not-found' }) satisfies IdentityProviderView as never
    );
    return <Page />;
  });
};

const CLIENT_ID = en.t('admin.providers.field.client-id');
/** Types what the walk starts from. */
const typeEntry = async () => {
  const { entry, edit, secret } = given;
  if (edit === 'trust')
    await userEvent.fill(
      field(en.t('admin.providers.field.issuer')),
      'https://other.example'
    );
  if (edit === 'changed')
    await userEvent.fill(field(en.t('admin.providers.field.name')), 'Staff');
  if (secret === 'typed')
    await userEvent.fill(field(en.t('admin.providers.field.secret')), SECRET);
  if (entry === 'invalid') await userEvent.clear(field(CLIENT_ID));
};

const FORM_SAYS = [PROBLEM, UNCHANGED, UNLINK_FIRST, REFUSED, LOST, SIGNED_OUT];
const TEST_SAYS = [PASSED, NO_HOST, NOT_RUN];
const saysOnly = async (said: string | null, all: readonly string[]) => {
  if (said !== null) await says(said);
  for (const text of all) if (text !== said) await saysNot(text);
};

const showsPage = async () => {
  await change.noReview();
  await expect.element(dialog).not.toBeInTheDocument();
  await saysOnly(formSays, FORM_SAYS);
  await saysOnly(testSays, TEST_SAYS);
  await (moved ? says(MOVED) : saysNot(MOVED));
  const stale = en.t('admin.providers.stale');
  await (etag === null ? says(stale) : saysNot(stale));
  const changeable = etag !== null && !moved;
  for (const name of [REVIEW, held.enabled ? TURN_OFF : TURN_ON, DELETE])
    await (changeable
      ? expect.element(button(name)).toBeEnabled()
      : expect.element(button(name)).toBeDisabled());
  await (held.kind === 'oidc'
    ? expect.element(button(TEST)).toBeEnabled()
    : expect.element(button(TEST)).not.toBeInTheDocument());
  await says(en.t('admin.providers.linked', { count: held.linkedCredentials }));
};

const reload = async () => {
  await change.closeDialog();
  await follow(en.t('admin.users.moved-action'));
  given = { ...given, ...since };
  holds(given);
  etag = '"provider-2"';
  moved = false;
  formSays = null;
  testSays = null;
  await opened.load(at());
};

/** The page loaded again after a change, which says what was done and shows the provider as it is now. */
const loadedAgain = async (
  done: string,
  after: Partial<AdminSchemas.AdminUpstreamProviderDetail>,
  outcome: string
) => {
  held = { ...held, ...after };
  await opened.load(`${at()}?done=${done}`);
  await says(outcome);
};

const steps = {
  events: {
    TYPE: async (from: string) => {
      if (from === 'confirmingDelete') {
        await expect.element(button(CONFIRM)).toBeDisabled();
        await userEvent.fill(dialog.getByRole('textbox'), held.provider);
      } else await userEvent.fill(field(CLIENT_ID), 'qauth-2');
    },
    UNLINK: async () => {
      await userEvent.click(
        page.getByRole('checkbox', {
          name: en.t('admin.providers.unlink.confirm', { count: 2 }),
        })
      );
      formSays = null;
    },
    REVIEW: async (_from: string, alternative: number) => {
      await press(REVIEW);
      formSays = [PROBLEM, UNLINK_FIRST, UNCHANGED][alternative] ?? null;
      review('update', en.t('admin.providers.update.review', named));
    },
    TEST: () => press(TEST),
    SWITCH: async () => {
      const on = held.enabled;
      await press(on ? TURN_OFF : TURN_ON);
      if (on) review('disable', en.t('admin.providers.disable.review', named));
      else review('enable', en.t('admin.providers.enable.review', named));
    },
    DELETE: () => press(DELETE),
    CONFIRM: async () => {
      await press(CONFIRM);
      review('delete', en.t('admin.providers.delete.review', named));
    },
    CANCEL: async (from: string) => {
      if (from === 'confirmingDelete')
        await press(en.t('ui.confirm-dialog.cancel'));
      else await change.cancel();
    },
    SAVE: change.save,
    RELOAD: reload,
    NAVIGATE: () => follow(en.t('admin.providers.back')),
    DONE: (from: string) => {
      if (from === 'sealing') {
        formSays = null;
        opened.answer({ kind: 'done', status: 200, data: { sealed: 's-1' } });
      } else if (from === 'testing') {
        const ok = given.provider === 'sound';
        testSays = ok ? PASSED : NO_HOST;
        opened.answer({
          kind: 'tested',
          test: {
            ok,
            finding: ok ? null : 'host_unreachable',
            target: ok ? null : 'issuer',
            detail: null,
            endpoints: null,
            checkedAt: '2026-12-01T08:00:00.000Z',
          } satisfies AdminSchemas.AdminUpstreamProviderTest,
        });
      } else change.done();
    },
    'FAIL.refused': (from: string) => {
      if (from === 'testing') {
        testSays = NOT_RUN;
        opened.answer({ kind: 'failed' });
      } else {
        formSays = REFUSED;
        opened.answer({ kind: 'refused', status: 403, code: 'forbidden' });
      }
    },
    'FAIL.session': () => {
      formSays = SIGNED_OUT;
      opened.answer({ kind: 'signedOut' }, 401);
    },
    'FAIL.unanswered': (from: string) => {
      if (from === 'testing') testSays = NOT_RUN;
      else formSays = LOST;
      opened.drop();
    },
    'FAIL.notRun': () => change.answer({ kind: 'closed', reason: 'expired' }),
    'FAIL.moved': () => {
      moved = true;
      change.refuse(412, 'precondition_failed');
    },
  },
  states: {
    providerShown: showsPage,
    providerNotFound: async () => {
      await says(en.t('admin.providers.not-found.heading'));
      await expect.element(button(REVIEW)).not.toBeInTheDocument();
    },
    testing: async () => {
      await says(en.t('admin.providers.test.running'));
      await expect.element(button(TEST)).toBeDisabled();
      expect(opened.posted.at(-1)).toEqual({
        route: '/actions/provider-test',
        body: {
          csrf: OPERATOR_VIEW.csrf,
          realmId: OPERATOR_VIEW.selected.id,
          provider: 'oidc_workforce',
        },
      });
    },
    sealing: async () => {
      for (const name of [REVIEW, TURN_OFF, DELETE])
        await expect.element(button(name)).toBeDisabled();
      expect(opened.posted.at(-1)?.body).toMatchObject({
        action: 'start',
        operation: 'secrets.seal',
        request: {
          body: {
            operation: 'upstreamProviders.update',
            params: { provider: 'oidc_workforce' },
            value: SECRET,
          },
        },
      });
    },
    confirmingDelete: async () => {
      await expect
        .element(dialog)
        .toHaveAccessibleName(
          en.t('admin.providers.delete.confirm-title', named)
        );
    },
    reviewing: async () => {
      await change.reviewing(asked.name, asked.operation);
      for (const name of [REVIEW, held.enabled ? TURN_OFF : TURN_ON, DELETE])
        await expect.element(button(name)).toBeDisabled();
      await expect
        .element(page.getByRole('table'))
        .not.toHaveTextContent(SECRET);
    },
    steppingUp: async () => {
      await change.steppingUp(asked.operation);
      const { request } = opened.posted.at(-1)?.body ?? {};
      expect(request?.headers).toEqual({ 'if-match': etag });
      if (asked.operation === 'upstreamProviders.update')
        expect(request?.body).toEqual(
          given.edit === 'trust'
            ? {
                oidc: { issuer: 'https://other.example' },
                clientSecret: { sealed: 's-1' },
                unlinkCredentials: true,
              }
            : { displayName: 'Staff', oidc: { client_id: 'qauth-2' } }
        );
    },
    notMade: async () => {
      await change.notMade();
      await (moved ? says(MOVED) : saysNot(MOVED));
    },
    updated: () =>
      loadedAgain(
        'updated',
        { linkedCredentials: 0 },
        en.t('admin.providers.done.updated')
      ),
    turnedOn: async () => {
      await loadedAgain(
        'enabled',
        { enabled: true },
        en.t('admin.providers.done.enabled')
      );
      await expect.element(button(TURN_OFF)).toBeEnabled();
    },
    turnedOff: async () => {
      await loadedAgain(
        'disabled',
        { enabled: false },
        en.t('admin.providers.done.disabled')
      );
      await expect.element(button(TURN_ON)).toBeEnabled();
    },
    deleted: () =>
      expect.poll(opened.went).toBe('/identity-providers?done=deleted'),
    signedOut: () => expect.poll(opened.went).toBe('/signed-out'),
    left: () => expect.poll(opened.went).toBe('/identity-providers'),
  },
};

const START: Given = {
  found: true,
  version: 'held',
  kind: 'oidc',
  enabled: true,
  linked: true,
  entry: 'valid',
  edit: 'unchanged',
  secret: 'none',
  provider: 'sound',
};

const DELETION = ['DELETE', 'TYPE', 'CONFIRM', 'SAVE'];

// outside replay: a replay walks the main story and the exits, never a refused entry, a retry or a page gone stale
describe('a provider’s settings tab, as graphs/flows/admin/identity-provider draws it', () => {
  it.for<{
    readonly what: string;
    readonly from?: Partial<Given>;
    readonly events: readonly string[];
    readonly ends: string;
    readonly since?: typeof since;
  }>([
    {
      what: 'a field that is not taken, put right, then a change refused twice and left',
      from: { entry: 'invalid', edit: 'changed' },
      events: [
        ...['REVIEW', 'TYPE', 'REVIEW', 'CANCEL', 'REVIEW', 'SAVE'],
        ...['FAIL.notRun', 'SAVE', 'FAIL.notRun', 'CANCEL'],
      ],
      ends: 'providerShown',
    },
    {
      what: 'another issuer: the links not given up, the secret not sealed, then all of it done',
      from: { edit: 'trust', secret: 'typed' },
      events: [
        ...['REVIEW', 'UNLINK', 'REVIEW', 'FAIL.refused'],
        ...['REVIEW', 'FAIL.session', 'REVIEW', 'FAIL.unanswered'],
        ...['REVIEW', 'DONE', 'SAVE', 'DONE'],
      ],
      ends: 'updated',
    },
    {
      what: 'nothing changed, and a test that runs the third time',
      events: [
        ...['REVIEW', 'TEST', 'FAIL.refused'],
        ...['TEST', 'FAIL.unanswered', 'TEST', 'DONE'],
      ],
      ends: 'providerShown',
    },
    {
      what: 'a test that finds the host away, and a session that ends before the next',
      from: { provider: 'faulty' },
      events: ['TEST', 'DONE', 'TEST', 'FAIL.session'],
      ends: 'signedOut',
    },
    {
      what: 'turned on',
      from: { enabled: false },
      events: ['SWITCH', 'SAVE', 'DONE'],
      ends: 'turnedOn',
    },
    {
      what: 'a plugin turned off',
      from: { kind: 'plugin' },
      events: ['SWITCH', 'SAVE', 'FAIL.notRun', 'SAVE', 'DONE'],
      ends: 'turnedOff',
    },
    {
      what: 'a deletion thought better of, then of a provider changed since, which is off now',
      events: [
        ...['DELETE', 'CANCEL', ...DELETION, 'FAIL.moved', 'CANCEL', 'RELOAD'],
        ...['SWITCH', 'SAVE', 'DONE'],
      ],
      since: { enabled: false, linked: false },
      ends: 'turnedOn',
    },
    {
      what: 'a deletion of a provider changed since, loaded again from the review, then deleted',
      events: [...DELETION, 'FAIL.moved', 'RELOAD', ...DELETION, 'DONE'],
      since: { enabled: true, linked: true },
      ends: 'deleted',
    },
    {
      what: 'a page with no version of the provider, which offers no change',
      from: { version: 'none' },
      events: ['NAVIGATE'],
      ends: 'left',
    },
    {
      what: 'no such provider',
      from: { found: false },
      events: [],
      ends: 'providerNotFound',
    },
  ])('$what', async ({ from, events, ends, since: left }) => {
    given = { ...START, ...from };
    await walk(
      {
        given: { ...given },
        events: events.map((event) =>
          event === 'RELOAD' && left !== undefined
            ? { event, then: left }
            : event
        ),
        ends,
      },
      async (path) => {
        since = left ?? START;
        etag = given.version === 'held' ? '"provider-1"' : null;
        moved = false;
        formSays = null;
        testSays = null;
        holds(given);
        opened = await open();
        if (given.found) await typeEntry();
        await walkPage(path, steps);
        return { body: { outcome: ends } };
      }
    );
  });
});
