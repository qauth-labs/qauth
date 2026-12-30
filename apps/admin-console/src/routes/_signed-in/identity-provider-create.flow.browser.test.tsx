import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  IDENTITY_PROVIDER_OPERATIONS,
  type NewIdentityProviderView,
} from '../../server/identity-providers';
import { OPERATOR_VIEW } from '../../testing/operator-view';
import {
  button,
  changeSteps,
  field,
  follow,
  type OpenedPage,
  openPage,
  press,
  says,
  saysNot,
  securityOf,
  walkPage,
} from '../../testing/provider-page';
import { Route } from './identity-providers_.new';

/** Every way through a new provider's form (graphs/flows/admin/identity-provider-create), on the page itself. */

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
const { walk } = flowWalks('admin/identity-provider-create', commands);

const SECRET = 'a-client-secret-of-the-tests';
const REVIEW = en.t('admin.administration.review');
const ALIAS = en.t('admin.providers.field.alias');
const TAKEN = en.t('admin.providers.problem.alias-taken');
const REFUSED = en.t('admin.step-up.refused', { errorCode: 'forbidden' });
const LOST = en.t('admin.step-up.lost');
const SIGNED_OUT = en.t('admin.step-up.signed-out');
const SAYS = [TAKEN, REFUSED, LOST, SIGNED_OUT];

interface Given {
  readonly room: 'free' | 'full';
  readonly entry: 'valid' | 'invalid';
  readonly secret: 'typed' | 'none';
}

let given: Given;
let opened: OpenedPage;
/** What the page says of the last Review the change. */
let said: string | null;
const change = changeSteps(() => opened);

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;
const open = () => {
  vi.spyOn(Route, 'useLoaderData').mockReturnValue({
    kind: 'shown',
    realm: OPERATOR_VIEW.selected,
    taken: ['oidc_workforce'],
    generic: given.room === 'full' ? 32 : 1,
    security: securityOf(IDENTITY_PROVIDER_OPERATIONS),
  } satisfies NewIdentityProviderView as never);
  return openPage('/identity-providers/new', () => <Page />);
};

const typeEntry = async () => {
  const type = (name: string, value: string) =>
    userEvent.fill(field(name), value);
  await type(en.t('admin.providers.field.name'), 'Suppliers');
  await type(ALIAS, given.entry === 'valid' ? 'suppliers' : 'workforce');
  await type(en.t('admin.providers.field.issuer'), 'https://suppliers.example');
  await type(en.t('admin.providers.field.client-id'), 'qauth-suppliers');
  if (given.secret === 'typed')
    await type(en.t('admin.providers.field.secret'), SECRET);
  else
    await userEvent.selectOptions(
      page.getByRole('combobox', {
        name: en.t('admin.providers.field.method'),
      }),
      'private_key_jwt'
    );
};

const steps = {
  events: {
    TYPE: () => userEvent.fill(field(ALIAS), 'suppliers'),
    REVIEW: async (_from: string, alternative: number) => {
      await press(REVIEW);
      said = alternative === 0 ? TAKEN : null;
    },
    NAVIGATE: () => follow(en.t('admin.providers.back')),
    CANCEL: change.cancel,
    SAVE: change.save,
    DONE: (from: string) => {
      if (from === 'sealing')
        opened.answer({ kind: 'done', status: 200, data: { sealed: 's-1' } });
      else change.done();
    },
    'FAIL.refused': () => {
      said = REFUSED;
      opened.answer({ kind: 'refused', status: 403, code: 'forbidden' });
    },
    'FAIL.session': () => {
      said = SIGNED_OUT;
      opened.answer({ kind: 'signedOut' }, 401);
    },
    'FAIL.unanswered': () => {
      said = LOST;
      opened.drop();
    },
    'FAIL.notRun': () => change.refuse(409, 'conflict'),
  },
  states: {
    formShown: async () => {
      await change.noReview();
      if (said !== null) await says(said);
      for (const text of SAYS) if (text !== said) await saysNot(text);
      await expect.element(button(REVIEW)).toBeEnabled();
    },
    sealing: async () => {
      await expect.element(button(REVIEW)).toBeDisabled();
      expect(opened.posted.at(-1)?.body).toMatchObject({
        action: 'start',
        operation: 'secrets.seal',
        request: {
          body: { operation: 'upstreamProviders.create', value: SECRET },
        },
      });
    },
    reviewing: async () => {
      await change.reviewing(
        en.t('admin.providers.create.review'),
        'upstreamProviders.create'
      );
      await expect.element(button(REVIEW)).toBeDisabled();
      await expect
        .element(page.getByRole('table'))
        .not.toHaveTextContent(SECRET);
    },
    steppingUp: async () => {
      await change.steppingUp('upstreamProviders.create');
      const body = opened.posted.at(-1)?.body.request?.body;
      expect(body).toMatchObject({
        alias: 'suppliers',
        displayName: 'Suppliers',
      });
      const sealed = { clientSecret: { sealed: 's-1' } };
      if (given.secret === 'typed') expect(body).toMatchObject(sealed);
      else expect(body).not.toHaveProperty('clientSecret');
    },
    notMade: change.notMade,
    created: () =>
      expect
        .poll(opened.went)
        .toBe('/identity-providers/oidc_suppliers?done=created'),
    noRoom: async () => {
      await says(en.t('admin.providers.create.full', { count: 32 }));
      await expect.element(button(REVIEW)).not.toBeInTheDocument();
    },
    left: () => expect.poll(opened.went).toBe('/identity-providers'),
  },
};

const START: Given = { room: 'free', entry: 'valid', secret: 'typed' };

// outside replay: a replay walks the main story and the way out, never a refused entry, a secret not sealed or a full realm
describe('a new provider’s form, as graphs/flows/admin/identity-provider-create draws it', () => {
  it.for<{
    readonly what: string;
    readonly from?: Partial<Given>;
    readonly events: readonly string[];
    readonly ends: string;
  }>([
    {
      what: 'an alias taken, put right, a secret not sealed three times, then added',
      from: { entry: 'invalid' },
      events: [
        ...['REVIEW', 'TYPE', 'REVIEW', 'FAIL.refused'],
        ...['REVIEW', 'FAIL.session', 'REVIEW', 'FAIL.unanswered'],
        ...['REVIEW', 'DONE', 'SAVE', 'DONE'],
      ],
      ends: 'created',
    },
    {
      what: 'no secret to seal: a review left, then one refused, saved again and left',
      from: { secret: 'none' },
      events: [
        ...['REVIEW', 'CANCEL', 'REVIEW', 'SAVE', 'FAIL.notRun'],
        ...['SAVE', 'FAIL.notRun', 'CANCEL', 'NAVIGATE'],
      ],
      ends: 'left',
    },
    {
      what: 'a realm with no room',
      from: { room: 'full' },
      events: [],
      ends: 'noRoom',
    },
  ])('$what', async ({ from, events, ends }) => {
    given = { ...START, ...from };
    await walk({ given: { ...given }, events, ends }, async (path) => {
      said = null;
      opened = await open();
      if (given.room === 'free') await typeEntry();
      await walkPage(path, steps);
      return { body: { outcome: ends } };
    });
  });
});
