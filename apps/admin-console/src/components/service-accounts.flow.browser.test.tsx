import type { AdminSchemas } from '@qauth-labs/admin';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Route } from '../routes/_signed-in/service-accounts';
import {
  securityOf,
  SERVICE_ACCOUNTS_OPERATIONS,
  type ServiceAccountRow,
  type ServiceAccountsView,
  type WorkloadIssuer,
} from '../server/administration';
import { CONSOLE_VIEW } from '../testing/console-view';
import {
  button,
  changeSteps,
  heading,
  type HeldCalls,
  holdCalls,
  press,
  says,
  saysNot,
} from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH THE SERVICE ACCOUNTS PAGE (graphs/flows/admin/service-accounts), in Chromium. What the
 * step-up function answers, a preview among it, is the test's.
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

const { walk } = flowWalks('admin/service-accounts', commands);

const ACCOUNT: ServiceAccountRow = {
  id: 'd4000000-0000-4000-8000-000000000001',
  name: 'ci-deployer',
  userId: 'c3000000-0000-4000-8000-0000000000a1',
  client_id: 'ci-deployer',
  enabled: true,
  createdAt: '2026-11-01T00:00:00.000Z',
  grants: [],
};
const NEW_ACCOUNT: AdminSchemas.AdminServiceAccount = {
  id: 'd4000000-0000-4000-8000-000000000002',
  name: 'release-bot',
  userId: 'c3000000-0000-4000-8000-0000000000a2',
  client_id: 'release-bot',
  enabled: true,
  createdAt: '2026-11-02T00:00:00.000Z',
};
const ISSUER: WorkloadIssuer = {
  issuer: 'https://token.actions.githubusercontent.com',
  audience: 'qauth-admin',
  subject: 'repo:acme/infra:ref:refs/heads/main',
  serviceAccount: ACCOUNT.name,
};
const NEW_ISSUER: WorkloadIssuer = {
  issuer: 'https://gitlab.example.com',
  audience: 'qauth-admin',
  subject: 'project_path:acme/infra:*',
  serviceAccount: ACCOUNT.name,
};
/** One that another admin adds after the page loaded. */
const OTHER_ISSUER: WorkloadIssuer = {
  issuer: 'https://ci.example.com',
  audience: 'qauth-admin',
  subject: 'pipeline:acme/release',
  serviceAccount: ACCOUNT.name,
};
const PUBLIC_KEY = { kty: 'OKP', crv: 'Ed25519', x: 'public', kid: 'key-1' };
const PREVIEWED = '"policies-7"';

const Page = Route.options.component as NonNullable<
  typeof Route.options.component
>;

type Change =
  | 'create'
  | 'grant'
  | 'toggle'
  | 'delete'
  | 'addIssuer'
  | 'removeIssuer';

/** One opening of the page, and the change chosen on it. */
interface Opened extends HeldCalls {
  readonly given: Readonly<Record<string, unknown>>;
  readonly account: ServiceAccountRow;
  change?: Change;
}

let opened: Opened;
const shared = changeSteps(() => opened);

const name = ACCOUNT.name;
const LABEL = {
  create: en.t('admin.service-accounts.create.open'),
  grant: en.t('admin.service-accounts.grant.label', { serviceAccount: name }),
  delete: en.t('admin.service-accounts.delete.label', { serviceAccount: name }),
  addIssuer: en.t('admin.service-accounts.issuers.add-open'),
  removeIssuer: en.t('admin.service-accounts.issuers.remove-label', {
    issuerUrl: ISSUER.issuer,
    subject: ISSUER.subject,
  }),
};
const FORM = {
  account: en.t('admin.service-accounts.create.heading'),
  grant: en.t('admin.service-accounts.grant.heading', { serviceAccount: name }),
  issuer: en.t('admin.service-accounts.issuers.add-heading'),
};
const toggleLabel = (enabled: boolean) =>
  en.t(
    enabled
      ? 'admin.service-accounts.disable.label'
      : 'admin.service-accounts.enable.label',
    { serviceAccount: name }
  );
const REVIEW = en.t('admin.administration.review');
const REFUSED_ISSUERS = en.t('admin.service-accounts.issuers.refused');
const MOVED_ISSUERS = en.t('admin.service-accounts.issuers.moved');

const field = (label: string) =>
  page.getByRole('textbox', { name: label, exact: true });
const NAME = field(en.t('admin.service-accounts.field.name'));
const CLIENT_ID = field(en.t('admin.service-accounts.field.client-id'));
const KEYS = field(en.t('admin.service-accounts.field.keys'));
const ISSUER_FIELDS = {
  issuer: field(en.t('admin.service-accounts.issuers.issuer')),
  audience: field(en.t('admin.service-accounts.issuers.audience')),
  subject: field(en.t('admin.service-accounts.issuers.subject')),
};

/** What an account's or an issuer's card says; nothing where the list has none. */
const cardOf = (account: string) =>
  document.querySelector(`[data-service-account="${account}"]`)?.textContent;
const issuersShown = () =>
  [...document.querySelectorAll('[data-workload-issuer]')].map((card) =>
    card.getAttribute('data-workload-issuer')
  );

/** The issuers a change of them asks for. */
const nextIssuers = () =>
  opened.change === 'addIssuer' ? [ISSUER, NEW_ISSUER] : [];

/** What the review of each change is called, and what its save sends. */
const CHANGES: Readonly<
  Record<
    Change,
    {
      readonly review: () => string;
      readonly sends: () => Record<string, unknown>;
    }
  >
> = {
  create: {
    review: () => en.t('admin.service-accounts.create.review'),
    sends: () => ({
      operation: 'serviceAccounts.create',
      request: {
        body: {
          name: NEW_ACCOUNT.name,
          client_id: NEW_ACCOUNT.client_id,
          jwks: { keys: [PUBLIC_KEY] },
        },
      },
    }),
  },
  grant: {
    review: () =>
      en.t('admin.service-accounts.grant.review', { serviceAccount: name }),
    sends: () => ({
      operation: 'adminGrants.create',
      request: {
        path: { accountId: ACCOUNT.userId },
        body: { role: { builtIn: 'viewer' } },
      },
    }),
  },
  toggle: {
    review: () =>
      en.t(
        opened.account.enabled
          ? 'admin.service-accounts.disable.review'
          : 'admin.service-accounts.enable.review',
        { serviceAccount: name }
      ),
    sends: () => ({
      operation: opened.account.enabled
        ? 'serviceAccounts.disable'
        : 'serviceAccounts.enable',
      request: { path: { serviceAccountId: ACCOUNT.id } },
    }),
  },
  delete: {
    review: () =>
      en.t('admin.service-accounts.delete.review', { serviceAccount: name }),
    sends: () => ({
      operation: 'serviceAccounts.delete',
      request: { path: { serviceAccountId: ACCOUNT.id } },
    }),
  },
  addIssuer: {
    review: () => en.t('admin.service-accounts.issuers.add-review'),
    sends: () => sendsIssuers(),
  },
  removeIssuer: {
    review: () => en.t('admin.service-accounts.issuers.remove-review'),
    sends: () => sendsIssuers(),
  },
};
/** The save names the ETag that the preview read. */
const sendsIssuers = () => ({
  operation: 'realms.policies.update',
  request: {
    headers: { 'if-match': PREVIEWED },
    body: { admin: { workloadIssuers: nextIssuers() } },
  },
});

const chosen = () => {
  if (opened.change === undefined) throw new Error('no change was chosen');
  return CHANGES[opened.change];
};

/** What the admin API answers the change with. */
function answered(): unknown {
  switch (opened.change) {
    case 'create':
      return NEW_ACCOUNT;
    case 'grant':
      return {
        id: ACCOUNT.userId,
        grants: [
          {
            id: 'a1000000-0000-4000-8000-000000000009',
            role: { builtIn: 'viewer' },
            targetRealmId: CONSOLE_VIEW.selected.id,
            createdAt: '2026-11-02T00:00:00.000Z',
          },
        ],
      };
    case 'toggle': {
      const { grants: _grants, ...account } = opened.account;
      return { ...account, enabled: !account.enabled };
    }
    default:
      return null;
  }
}

const keysOf = (issuers: readonly WorkloadIssuer[]) =>
  issuers.map((issuer) => JSON.stringify(issuer)).sort();

/**
 * The admin API's own diff of the workload issuers, from the list as it is stored: no change where that
 * holds the same entries as the one asked for.
 */
const preview = (
  stored: readonly WorkloadIssuer[] = [ISSUER]
): AdminSchemas.AdminChangePreview => ({
  etag: PREVIEWED,
  class: 'security',
  effects: [],
  permissions: ['realms.policies.security'],
  scopes: [],
  approvalRequired: true,
  twoAdmin: 'recommended',
  eligibleApprovers: 1,
  changes:
    keysOf(stored).join() === keysOf(nextIssuers()).join()
      ? []
      : [
          {
            path: 'admin.workloadIssuers',
            before: [...stored],
            after: nextIssuers(),
            class: 'security',
            direction:
              opened.change === 'addIssuer' ? 'loosening' : 'tightening',
            effects: [],
            permissions: [],
            scopes: [],
            secret: false,
            environmentBound: false,
          },
        ],
});
/** Answers the preview of a list that another admin changed since the page loaded. */
const answerMoved = (stored: readonly WorkloadIssuer[]) =>
  shared.answerSaying(MOVED_ISSUERS, {
    kind: 'preview',
    preview: preview(stored),
  });

const chooses = (change: Change, label: string) => () => {
  opened.change = change;
  return press(label);
};

/** Fills in the form that is open, as the walk's entry is. */
async function fill() {
  const { entry } = opened.given;
  if (opened.change === 'create') {
    await userEvent.fill(
      NAME,
      entry === 'invalid' ? 'Release Bot' : NEW_ACCOUNT.name
    );
    await userEvent.fill(
      CLIENT_ID,
      entry === 'invalid' ? ' ' : NEW_ACCOUNT.client_id
    );
    const key =
      entry === 'privateKey' ? { ...PUBLIC_KEY, d: 'private' } : PUBLIC_KEY;
    await userEvent.fill(
      KEYS,
      JSON.stringify({ keys: entry === 'invalid' ? [] : [key] })
    );
  }
  if (opened.change === 'addIssuer') {
    await userEvent.fill(ISSUER_FIELDS.issuer, NEW_ISSUER.issuer);
    await userEvent.fill(ISSUER_FIELDS.audience, NEW_ISSUER.audience);
    await userEvent.fill(
      ISSUER_FIELDS.subject,
      entry === 'invalid' ? '' : NEW_ISSUER.subject
    );
  }
}

const card = {
  /** The lists are there, and a change may start. */
  free: async () => {
    await shared.noReview();
    for (const form of Object.values(FORM))
      await expect.element(heading(form)).not.toBeInTheDocument();
    await expect.element(button(LABEL.create)).toBeEnabled();
    await expect.element(button(LABEL.grant)).toBeEnabled();
    if (opened.given['issuers'] === 'refused') {
      await says(REFUSED_ISSUERS);
      await expect.element(button(LABEL.addIssuer)).not.toBeInTheDocument();
    } else {
      await saysNot(REFUSED_ISSUERS);
      await expect.element(button(LABEL.addIssuer)).toBeEnabled();
      await expect.element(button(LABEL.removeIssuer)).toBeEnabled();
    }
  },
  /** A form is open, and no other change may start. */
  form: async (title: string) => {
    await shared.noReview();
    await expect.element(heading(title)).toBeVisible();
    await expect.element(button(LABEL.create)).not.toBeInTheDocument();
    await expect.element(button(LABEL.grant)).toBeDisabled();
    if (opened.given['issuers'] !== 'refused')
      await expect.element(button(LABEL.removeIssuer)).toBeDisabled();
  },
};

/** The outcome of a change, which has the focus, over the lists. */
const outcome = async (words: string) => {
  await shared.noReview();
  await expect
    .poll(() => document.querySelector('[data-outcome]')?.textContent)
    .toBe(words);
  // The outcome takes the focus in an effect, which may run after its text is on the page.
  await expect
    .poll(() => document.activeElement?.matches('[data-outcome]'))
    .toBe(true);
};

const steps = {
  events: {
    ...shared.events,
    CREATE: chooses('create', LABEL.create),
    GRANT: chooses('grant', LABEL.grant),
    TOGGLE: () => chooses('toggle', toggleLabel(opened.account.enabled))(),
    DELETE: chooses('delete', LABEL.delete),
    ADD_ISSUER: chooses('addIssuer', LABEL.addIssuer),
    REMOVE_ISSUER: chooses('removeIssuer', LABEL.removeIssuer),
    REVIEW: async () => {
      await fill();
      await press(REVIEW);
    },
    CANCEL: (from: string) =>
      from === 'reviewing' || from === 'notMade'
        ? shared.events.CANCEL()
        : press(en.t('admin.administration.cancel')),
    DONE: (from: string) =>
      opened.answer(
        from === 'previewing'
          ? { kind: 'preview', preview: preview() }
          : { kind: 'done', status: 200, data: answered() }
      ),
    'FAIL.moved': () => answerMoved([ISSUER, OTHER_ISSUER]),
    'FAIL.freshSignIn': () =>
      opened.answer({
        kind: 'signInAgain',
        url: '/auth/login?fresh&returnTo=%2Fservice-accounts',
      }),
  },
  states: {
    ...shared.states,
    listing: async () => {
      await card.free();
      await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
    },
    editingAccount: () => card.form(FORM.account),
    checkingAccount: null,
    entryRefused: async () => {
      await card.form(FORM.account);
      const wrong: readonly [typeof NAME, string][] =
        opened.given['entry'] === 'privateKey'
          ? [[KEYS, en.t('admin.service-accounts.keys.private')]]
          : [
              [NAME, en.t('admin.service-accounts.name-invalid')],
              [CLIENT_ID, en.t('admin.service-accounts.client-id-invalid')],
              [KEYS, en.t('admin.service-accounts.keys.empty')],
            ];
      for (const [input, problem] of wrong) {
        await expect.element(input).toHaveAttribute('aria-invalid', 'true');
        await expect.element(input).toHaveAccessibleDescription(problem);
      }
      expect(opened.posted).toEqual([]);
    },
    choosingGrant: () => card.form(FORM.grant),
    editingIssuer: () => card.form(FORM.issuer),
    checkingIssuer: null,
    issuerRefused: async () => {
      await card.form(FORM.issuer);
      await expect
        .element(page.getByRole('alert'))
        .toHaveTextContent(en.t('admin.service-accounts.issuers.incomplete'));
      expect(opened.posted).toEqual([]);
    },
    previewing: async () => {
      await expect
        .poll(() => opened.posted.at(-1))
        .toMatchObject({
          action: 'preview',
          operation: 'realms.policies.update',
          request: { body: { admin: { workloadIssuers: nextIssuers() } } },
        });
      await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
      await expect.element(button(LABEL.grant)).toBeDisabled();
      await expect.element(button(LABEL.removeIssuer)).toBeDisabled();
      if (opened.change === 'addIssuer')
        await expect
          .element(button(en.t('admin.administration.cancel')))
          .toBeDisabled();
    },
    choosingPreviewFailure: null,
    issuerPreviewFailed: async () => {
      await card.form(FORM.issuer);
      await expect
        .element(page.getByRole('alert'))
        .toHaveTextContent(shared.reason());
      for (const [name, input] of Object.entries(ISSUER_FIELDS))
        await expect
          .element(input)
          .toHaveValue(NEW_ISSUER[name as keyof typeof ISSUER_FIELDS]);
    },
    removalPreviewFailed: async () => {
      await card.free();
      await expect
        .element(page.getByRole('alert'))
        .toHaveTextContent(shared.reason());
      expect(issuersShown()).toEqual([ISSUER.issuer]);
    },
    reviewing: async () => {
      await shared.reviews(chosen().review());
      await expect.element(button(LABEL.grant)).toBeDisabled();
    },
    steppingUp: async () => {
      await shared.states.steppingUp();
      expect(opened.posted.at(-1)).toMatchObject(chosen().sends());
    },
    choosingOutcome: null,
    created: async () => {
      await outcome(
        en.t('admin.service-accounts.created', {
          serviceAccount: NEW_ACCOUNT.name,
        })
      );
      expect(cardOf(NEW_ACCOUNT.name)).toContain(
        en.t('admin.service-accounts.no-grants')
      );
    },
    granted: async () => {
      await outcome(
        en.t('admin.service-accounts.granted', { serviceAccount: name })
      );
      expect(cardOf(name)).toContain(
        en.t('admin.admins.grant-text', {
          role: 'viewer',
          target: CONSOLE_VIEW.selected.name,
        })
      );
    },
    toggled: async () => {
      const { enabled } = opened.account;
      await outcome(
        en.t(
          enabled
            ? 'admin.service-accounts.disabled-done'
            : 'admin.service-accounts.enabled-done',
          { serviceAccount: name }
        )
      );
      expect(cardOf(name)).toContain(
        en.t(
          enabled
            ? 'admin.service-accounts.disabled'
            : 'admin.service-accounts.enabled'
        )
      );
      await expect.element(button(toggleLabel(!enabled))).toBeEnabled();
    },
    deleted: async () => {
      await outcome(
        en.t('admin.service-accounts.deleted', { serviceAccount: name })
      );
      expect(cardOf(name)).toBeUndefined();
    },
    issuersSaved: async () => {
      await outcome(en.t('admin.service-accounts.issuers.saved'));
      expect(issuersShown()).toEqual(nextIssuers().map(({ issuer }) => issuer));
    },
    signInAgain: () =>
      expect
        .poll(opened.went)
        .toBe('/auth/login?fresh&returnTo=%2Fservice-accounts'),
  },
};

interface AccountsWay extends Way {
  /** The one account of the list is disabled. */
  readonly disabled?: boolean;
}

const NOT_PREVIEWED = ['REMOVE_ISSUER', 'FAIL.refused'] as const;

const WAYS: readonly AccountsWay[] = [
  {
    what: 'each form left, then a deletion that takes three tries',
    events: [
      ...['CREATE', 'CANCEL', 'GRANT', 'CANCEL', 'ADD_ISSUER', 'CANCEL'],
      ...['DELETE', 'CANCEL', 'DELETE', 'SAVE', 'FAIL.notRun', 'SAVE'],
      ...['FAIL.notRun', 'CANCEL', 'DELETE', 'SAVE', 'DONE'],
    ],
    ends: 'deleted',
  },
  {
    what: 'a new service account',
    events: ['CREATE', 'REVIEW', 'SAVE', 'DONE'],
    ends: 'created',
  },
  {
    what: 'a private key, refused twice, then an account disabled',
    given: { entry: 'privateKey' },
    events: [
      ...['CREATE', 'REVIEW', 'REVIEW', 'CANCEL'],
      ...['TOGGLE', 'SAVE', 'DONE'],
    ],
    ends: 'toggled',
  },
  {
    what: 'a disabled account enabled',
    disabled: true,
    events: ['TOGGLE', 'SAVE', 'DONE'],
    ends: 'toggled',
  },
  {
    what: 'an account that lacks every field, then a role, where the issuers may not be read',
    given: { entry: 'invalid', issuers: 'refused' },
    events: [
      ...['CREATE', 'REVIEW', 'CANCEL'],
      ...['GRANT', 'REVIEW', 'SAVE', 'DONE'],
    ],
    ends: 'granted',
  },
  {
    what: 'a workload issuer with no subject, refused twice, then one removed',
    given: { entry: 'invalid' },
    events: [
      ...['ADD_ISSUER', 'REVIEW', 'REVIEW', 'CANCEL'],
      ...['REMOVE_ISSUER', 'DONE', 'SAVE', 'DONE'],
    ],
    ends: 'issuersSaved',
  },
  {
    what: 'a new workload issuer whose preview fails in each way, then asks for a new sign-in',
    events: [
      ...['ADD_ISSUER', 'REVIEW', 'FAIL.refused', 'REVIEW', 'FAIL.session'],
      ...['REVIEW', 'FAIL.unanswered', 'REVIEW', 'FAIL.moved'],
      ...['REVIEW', 'FAIL.freshSignIn'],
    ],
    ends: 'signInAgain',
  },
  {
    what: 'a new workload issuer given up after its preview failed, then given again',
    events: [
      ...['ADD_ISSUER', 'REVIEW', 'FAIL.refused', 'CANCEL'],
      ...['ADD_ISSUER', 'REVIEW', 'DONE', 'SAVE', 'DONE'],
    ],
    ends: 'issuersSaved',
  },
  {
    what: 'a removal whose preview fails, and every other change begun under its alert',
    events: [
      ...[...NOT_PREVIEWED, 'CREATE', 'CANCEL'],
      ...[...NOT_PREVIEWED, 'GRANT', 'CANCEL'],
      ...[...NOT_PREVIEWED, 'TOGGLE', 'CANCEL'],
      ...[...NOT_PREVIEWED, 'DELETE', 'CANCEL'],
      ...[...NOT_PREVIEWED, 'ADD_ISSUER', 'CANCEL'],
      ...[...NOT_PREVIEWED, 'REMOVE_ISSUER', 'DONE', 'SAVE', 'DONE'],
    ],
    ends: 'issuersSaved',
  },
];

const OUTCOMES: Readonly<Record<string, string>> = {
  created:
    'created: the list shows the account, with no role yet; the outcome says to grant it one',
  granted: "granted: the account's card shows the role",
  toggled: "toggled: the account's card shows its new state",
  deleted: 'deleted: the list no longer shows the account',
  issuersSaved: 'saved: the workload issuers show the list as saved',
  signInAgain:
    'not previewed: the browser goes to the sign-in, and nothing changed',
};

/** Opens the page with one account and, where the admin may read them, one workload issuer. */
async function openPage(
  given: Opened['given'],
  account: ServiceAccountRow = ACCOUNT
) {
  const calls = holdCalls();
  vi.spyOn(Route, 'useLoaderData').mockReturnValue({
    kind: 'shown',
    realm: CONSOLE_VIEW.selected,
    serviceAccounts: [account],
    nextCursor: null,
    workloadIssuers: given['issuers'] === 'refused' ? null : [ISSUER],
    customRoles: [],
    security: securityOf(SERVICE_ACCOUNTS_OPERATIONS),
  } satisfies ServiceAccountsView as never);
  await render(
    <I18nProvider locale="en">
      <Page />
    </I18nProvider>
  );
  opened = { ...calls, given, account };
  await steps.states.listing();
}

// outside replay: an entry that does not pass, a preview or a change that fails, and the ways back
describe('the service accounts page, step by step', () => {
  it.each(WAYS)('$what', ({ given, disabled = false, events, ends }) =>
    walk(
      {
        from: 'listing',
        given: { issuers: 'readable', ...given },
        events,
        ends,
      },
      async (path) => {
        await openPage(path.given, { ...ACCOUNT, enabled: !disabled });
        await walkPage(path, steps);
        return { body: { outcome: OUTCOMES[ends] } };
      }
    )
  );
});

describe('a workload issuer changed after another admin changed the list', () => {
  it.each([
    {
      what: 'one added, where the listed one was removed',
      change: 'addIssuer',
      stored: [],
    },
    {
      what: 'one added, where another admin added the same one',
      change: 'addIssuer',
      stored: [ISSUER, NEW_ISSUER],
    },
    {
      what: 'one removed, where another one was added',
      change: 'removeIssuer',
      stored: [ISSUER, OTHER_ISSUER],
    },
    {
      what: 'one removed, where another admin removed the same one',
      change: 'removeIssuer',
      stored: [],
    },
  ] as const)(
    '$what: no review, and nothing saved',
    async ({ change, stored }) => {
      await openPage({ entry: 'valid', issuers: 'readable' });
      if (change === 'addIssuer') {
        await steps.events.ADD_ISSUER();
        await steps.events.REVIEW();
      } else await steps.events.REMOVE_ISSUER();
      await steps.states.previewing();
      answerMoved(stored);
      // The alert says so, over the form as it was filled in, or over the list as it was.
      await (change === 'addIssuer'
        ? steps.states.issuerPreviewFailed()
        : steps.states.removalPreviewFailed());
      expect(opened.posted.map(({ action }) => action)).toEqual(['preview']);
    }
  );

  it('says no more that the last change was saved', async () => {
    await openPage({ entry: 'valid', issuers: 'readable' });
    await steps.events.ADD_ISSUER();
    await steps.events.REVIEW();
    await steps.states.previewing();
    steps.events.DONE('previewing');
    await steps.events.SAVE();
    await steps.states.steppingUp();
    steps.events.DONE('steppingUp');
    await steps.states.issuersSaved();
    await steps.events.REMOVE_ISSUER();
    await expect
      .poll(() => opened.posted.at(-1))
      .toMatchObject({
        action: 'preview',
        request: { body: { admin: { workloadIssuers: [NEW_ISSUER] } } },
      });
    await saysNot(en.t('admin.service-accounts.issuers.saved'));
    answerMoved([OTHER_ISSUER]);
    await says(MOVED_ISSUERS);
    await saysNot(en.t('admin.service-accounts.issuers.saved'));
    await shared.noReview();
  });
});
