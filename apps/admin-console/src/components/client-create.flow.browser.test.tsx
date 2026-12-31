import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Route } from '../routes/_signed-in/clients_.new';
import { securityOf } from '../server/administration';
import { CLIENTS_OPERATIONS, type NewClientView } from '../server/clients';
import { CLIENT } from '../testing/client-page';
import { CONSOLE_VIEW } from '../testing/console-view';
import {
  button,
  changeSteps,
  heading,
  holdCalls,
  press,
  says,
  saysNot,
} from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH THE NEW-CLIENT PAGE (graphs/flows/admin/client-create), in Chromium. What the step-up
 * function answers is the test's.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');

const { walk } = flowWalks('admin/client-create', commands);

const NAME = 'Invoices';
/** Made up, and put together here so that no scan of the repository takes it for a real one. */
const SECRET = ['made', 'up', 'for', 'this', 'test'].join('-');

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;

/** Opens /clients/new, with the query of `url`. */
async function openNewClient(url: string) {
  const calls = holdCalls();
  vi.spyOn(Route, 'useLoaderData').mockReturnValue({
    realm: CONSOLE_VIEW.selected,
    limits: null,
    grants: { deviceCode: true, idJag: false },
    security: securityOf(CLIENTS_OPERATIONS),
  } satisfies NewClientView as never);
  const search = vi.spyOn(Route, 'useSearch');
  let loads = 0;
  const node = (at: string) => {
    search.mockReturnValue(
      Object.fromEntries(
        new URL(at, 'https://console.example').searchParams
      ) as never
    );
    loads += 1;
    return (
      <I18nProvider locale="en">
        <Page key={loads} />
      </I18nProvider>
    );
  };
  const screen = await render(node(url));
  return {
    ...calls,
    async load(next: string) {
      await expect.poll(calls.went).toBe(next);
      await screen.rerender(node(next));
    },
  };
}

let opened: Awaited<ReturnType<typeof openNewClient>>;
let given: Readonly<Record<string, unknown>> = {};
/** The refusal that stands for a missing answer, where the console itself answers the page. */
let unread: { readonly status: number; readonly code: string } | undefined;
const shared = changeSteps(() => opened);

const link = (name: string) => page.getByRole('link', { name, exact: true });
const WIZARD = {
  first: en.t('ui.client-wizard.type.heading'),
  details: en.t('ui.client-wizard.details.heading'),
  review: en.t('ui.client-wizard.review.heading'),
  create: en.t('ui.client-wizard.review.create'),
};
const nameOfForm = page.getByRole('textbox', {
  name: en.t('admin.clients.field.name'),
  exact: true,
});
const REVIEW_CHANGE = en.t('admin.clients.review');
const isAdvanced = () => given['form'] === 'advanced';
const reveal = page.getByRole('dialog', {
  name: en.t('admin.clients.advanced.created'),
});

const FAILED_TITLE = en.t('ui.client-wizard.review.failed');
/** The client may exist: the page says why, never that it was not created, and leads to the client list alone. */
async function mayExist(why: string) {
  await shared.noReview();
  const alert = page.getByRole('alert');
  await expect.element(alert).toMatchTextContent(MAY_EXIST_TITLE);
  await expect.element(alert).toMatchTextContent(why);
  await saysNot(FAILED_TITLE);
  await expect
    .element(link(en.t('ui.client-wizard.review.clients')))
    .toHaveAttribute('href', '/clients');
  for (const again of [WIZARD.create, REVIEW_CHANGE, WIZARD_BACK])
    await expect.element(button(again)).not.toBeInTheDocument();
  if (isAdvanced()) {
    await expect.element(alert).toHaveFocus();
    await expect.element(nameOfForm).toBeDisabled();
    await expect.element(nameOfForm).toHaveValue(NAME);
  } else {
    await expect.element(heading(WIZARD.review)).toHaveFocus();
    await says(NAME);
  }
}
const MAY_EXIST_TITLE = en.t('ui.client-wizard.review.may-exist');
const WIZARD_BACK = en.t('ui.client-wizard.back');
/** The one alert of the page holds these words and no other. */
const alertSays = (...words: readonly string[]) =>
  expect.element(page.getByRole('alert')).toHaveTextContent(words.join(''));

/** Walks the wizard from the step it is on to its review. */
async function toWizardReview() {
  if (heading(WIZARD.first).query() !== null) {
    await userEvent.click(
      page.getByText(en.t('ui.client-wizard.type.web.title'), { exact: true })
    );
    await press(en.t('ui.client-wizard.continue'));
  }
  if (heading(WIZARD.details).query() !== null) {
    await userEvent.fill(
      page.getByRole('textbox', {
        name: en.t('ui.client-wizard.details.name'),
      }),
      NAME
    );
    await userEvent.fill(
      page.getByRole('textbox', {
        name: en.t('ui.client-wizard.details.redirect-uris'),
      }),
      'https://invoices.example.com/callback'
    );
    await press(en.t('ui.client-wizard.continue'));
  }
  await expect.element(heading(WIZARD.review)).toBeVisible();
}

const steps = {
  events: {
    ...shared.events,
    CREATE: async () => {
      await toWizardReview();
      await press(WIZARD.create);
    },
    BACK: () => press(WIZARD_BACK),
    'FAIL.unanswered': () =>
      unread === undefined
        ? shared.events['FAIL.unanswered']()
        : opened.answer({ kind: 'refused', ...unread }),
    ADVANCED: async () => {
      await userEvent.click(link(en.t('ui.client-wizard.type.advanced')));
      given = { ...given, form: 'advanced' };
      await opened.load('/clients/new?form=advanced');
    },
    WIZARD: async () => {
      await userEvent.click(link(en.t('admin.clients.advanced.wizard')));
      given = { ...given, form: 'wizard' };
      await opened.load('/clients/new');
    },
    SUBMIT: () => press(REVIEW_CHANGE),
    TYPE: () => userEvent.fill(nameOfForm, NAME),
    DONE: () => {
      const { id, client_id, name } = { ...CLIENT, name: NAME };
      opened.answer({
        kind: 'done',
        status: 201,
        data:
          given['answerRead'] === false
            ? {}
            : {
                id,
                client_id,
                name,
                tokenEndpointAuthMethod: 'client_secret_basic',
                ...(given['secret'] === 'returned'
                  ? { clientSecret: SECRET }
                  : {}),
              },
      });
    },
    CLOSE: async () => {
      await userEvent.keyboard('{Escape}');
      await expect.element(reveal).toBeVisible();
      await userEvent.click(
        reveal.getByRole('button', { name: en.t('ui.secret-reveal.done') })
      );
    },
  },
  states: {
    ...shared.states,
    wizardShown: async () => {
      await shared.noReview();
      await expect
        .poll(() =>
          [WIZARD.first, WIZARD.details].some(
            (name) => heading(name).query() !== null
          )
        )
        .toBe(true);
      await expect.element(button(REVIEW_CHANGE)).not.toBeInTheDocument();
    },
    advancedShown: async () => {
      await shared.noReview();
      await expect
        .element(heading(en.t('admin.clients.advanced.heading')))
        .toBeVisible();
      await expect.element(button(REVIEW_CHANGE)).toBeEnabled();
      await saysNot(en.t('admin.clients.problem.summary'));
    },
    advancedRefused: async () => {
      await shared.noReview();
      await says(en.t('admin.clients.problem.summary'));
      await expect
        .element(nameOfForm)
        .toHaveAccessibleDescription(
          expect.stringContaining(
            en.t('admin.clients.problem.required')
          ) as unknown as string
        );
      expect(opened.posted).toEqual([]);
    },
    reviewing: async () => {
      await shared.reviews(en.t('admin.clients.create.review'));
      await says(en.t('admin.clients.create.effect'));
      await expect
        .element(
          button(
            isAdvanced()
              ? REVIEW_CHANGE
              : en.t('ui.client-wizard.review.creating')
          )
        )
        .toBeDisabled();
    },
    steppingUp: async () => {
      await shared.states.steppingUp();
      expect(opened.posted.at(-1)).toMatchObject({
        operation: 'clients.create',
        request: { body: { name: NAME } },
      });
    },
    wizardLeft: async () => {
      await shared.noReview();
      await expect.element(heading(WIZARD.review)).toBeVisible();
      await alertSays(FAILED_TITLE, en.t('admin.clients.create.left'));
      await expect.element(button(WIZARD.create)).toBeEnabled();
    },
    revealing: async () => {
      await shared.noReview();
      await expect.element(reveal).toBeVisible();
      await expect.element(reveal.getByText(CLIENT.client_id)).toBeVisible();
      await expect.element(reveal.getByText(SECRET)).toBeVisible();
    },
    wizardCreated: async () => {
      await shared.noReview();
      await expect
        .element(
          heading(en.t('ui.client-wizard.created.heading', { app: NAME }))
        )
        .toBeVisible();
      await says(SECRET);
      await expect
        .element(link(en.t('ui.client-wizard.created.open', { app: NAME })))
        .toHaveAttribute('href', `/clients/${CLIENT.id}?done=created`);
    },
    clientOpened: async () => {
      await expect.poll(opened.went).toBe(`/clients/${CLIENT.id}?done=created`);
      await expect.element(reveal).not.toBeInTheDocument();
    },
    notAnswered: async () => {
      await expect
        .poll(() => document.querySelector('[data-change]')?.textContent)
        .toContain(en.t('admin.step-up.lost'));
      expect(document.querySelector('[data-change] table')).not.toBeNull();
    },
    createUnread: () => mayExist(en.t('admin.clients.create.unread')),
    leftUnanswered: () => mayExist(en.t('ui.client-wizard.review.unanswered')),
  },
};

const ADVANCED = { form: 'advanced', draft: 'complete' };
const MISSING = { form: 'advanced', draft: 'missing' };

const WAYS: readonly (Way & { readonly unread?: typeof unread })[] = [
  {
    what: 'the wizard, its review left twice, its details again, then a client',
    events: [
      'CREATE',
      'CANCEL',
      'CREATE',
      'SAVE',
      'FAIL.notRun',
      'SAVE',
      'FAIL.notRun',
      'CANCEL',
      'BACK',
      'CREATE',
      'SAVE',
      'DONE',
    ],
    ends: 'wizardCreated',
  },
  {
    what: 'the wizard, whose client’s answer cannot be read',
    given: { answerRead: false },
    events: ['CREATE', 'SAVE', 'DONE'],
    ends: 'createUnread',
  },
  {
    what: 'the wizard, whose review is left after a save that got no answer',
    events: ['CREATE', 'SAVE', 'FAIL.unanswered', 'CANCEL'],
    ends: 'leftUnanswered',
  },
  {
    what: 'the wizard, whose create is refused only once it may have run',
    events: [
      'CREATE',
      'SAVE',
      'FAIL.unanswered',
      'SAVE',
      'FAIL.notRun',
      'CANCEL',
    ],
    ends: 'leftUnanswered',
  },
  ...[
    { status: 502, code: 'admin_api_unavailable' },
    { status: 504, code: 'unknown' },
  ].map((refusal) => ({
    what: `the wizard, whose create the console got no answer of its own to (${refusal.code})`,
    unread: refusal,
    events: ['CREATE', 'SAVE', 'FAIL.unanswered', 'CANCEL'],
    ends: 'leftUnanswered',
  })),
  { what: 'Back to the clients', events: ['NAVIGATE'], ends: 'left' },
  {
    what: 'the full form, back to the wizard, and the full form again',
    given: MISSING,
    events: ['WIZARD', 'ADVANCED', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'the full form sent empty twice, filled in, its review left, then a secret stored',
    given: MISSING,
    events: [
      'SUBMIT',
      'SUBMIT',
      'TYPE',
      'SUBMIT',
      'CANCEL',
      'SUBMIT',
      'SAVE',
      'FAIL.notRun',
      'CANCEL',
      'SUBMIT',
      'SAVE',
      'DONE',
      'CLOSE',
    ],
    ends: 'clientOpened',
  },
  {
    what: 'the full form refused, then the guided setup',
    given: MISSING,
    events: ['SUBMIT', 'WIZARD', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'the full form refused, then Back to the clients',
    given: MISSING,
    events: ['SUBMIT', 'NAVIGATE'],
    ends: 'left',
  },
  {
    what: 'the full form, for a client with no secret',
    given: { ...ADVANCED, secret: 'absent' },
    events: ['SUBMIT', 'SAVE', 'DONE'],
    ends: 'clientOpened',
  },
  {
    what: 'the full form, whose client’s answer cannot be read',
    given: { ...ADVANCED, answerRead: false },
    events: ['SUBMIT', 'SAVE', 'DONE'],
    ends: 'createUnread',
  },
  {
    what: 'the full form, whose review is left after a save that got no answer',
    given: ADVANCED,
    events: ['SUBMIT', 'SAVE', 'FAIL.unanswered', 'CANCEL'],
    ends: 'leftUnanswered',
  },
];

const OUTCOMES: Readonly<Record<string, string>> = {
  wizardCreated:
    'created: the wizard shows the client, its secret once, and links to its page',
  clientOpened:
    "created: the client's page loads with ?done=created and says the client was created",
  createUnread:
    'unread: the page says the client may already exist, as the change was made but its answer could not be read, and leads to the client list alone',
  leftUnanswered:
    'unanswered: the page says the client may already exist, as no answer came back, and leads to the client list alone',
  left: 'left: the browser goes to the client list; nothing was created',
};

// outside replay: a create that does not run, an answer nobody can read, and the ways back
describe('a new client, step by step', () => {
  it.each(WAYS)('$what', ({ given: start, events, ends, unread: refusal }) =>
    walk(
      { given: { draft: 'complete', ...start }, events, ends },
      async (path) => {
        given = path.given;
        unread = refusal;
        opened = await openNewClient(
          isAdvanced() ? '/clients/new?form=advanced' : '/clients/new'
        );
        await (isAdvanced()
          ? steps.states.advancedShown()
          : steps.states.wizardShown());
        if (isAdvanced() && path.given['draft'] === 'complete')
          await userEvent.fill(nameOfForm, NAME);
        await walkPage(path, steps);
        return { body: { outcome: OUTCOMES[ends] } };
      }
    )
  );
});
