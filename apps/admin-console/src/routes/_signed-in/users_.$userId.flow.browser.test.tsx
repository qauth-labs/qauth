import { type AdminSchemas, isSecurityOperation } from '@qauth-labs/admin';
import type {
  WalkEvent,
  WalkPath,
} from '@qauth-labs/shared-testing/flow-walk-browser';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import type { UserTab, UserView } from '../../server/users';
import {
  ask,
  button,
  heading,
  leavesBy,
  link,
  REVIEW_EVENTS,
  REVIEW_STATES,
  type Steps,
  textbox,
  VIEW,
  walkWays,
  type Way,
} from '../../testing/page-walk';

/**
 * THE WAYS THROUGH AN ACCOUNT'S PAGE that end where they began: a change cancelled in its dialog or in
 * its review, refused, tried again, or overtaken by another admin's. The replay walks each change that
 * runs, on the real console (graphs/flows/admin/user-*\/binding.yaml); a change that runs loads the page
 * again, which a test's page cannot. The step-up function's answers are the test's.
 */

vi.mock('../../server/users', () => ({
  loadUser: vi.fn(),
  USER_TABS: [
    'overview',
    'credentials',
    'required-actions',
    'sessions',
    'consents',
    'linked-accounts',
    'roles',
    'groups',
  ] satisfies UserTab[],
}));
// The page's loader runs on the server alone: the browser loads no server runtime.
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (fn: unknown) => fn,
}));
vi.mock('../_signed-in', () => ({ useConsoleView: () => VIEW }));

import { Route } from './users_.$userId';

const AccountPage = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const GRACE = 'e1000000-0000-4000-8000-000000000001';
const AT = '2026-11-10T08:00:00.000Z';
const LINK = 'https://auth.example.com/auth/pass?pass=shown-once';

type ShownUser = Extract<UserView, { readonly kind: 'shown' }>;

const credential = (
  type: string,
  identifier: string | null = null
): AdminSchemas.AdminUserCredential => ({
  id: `credential-${type}`,
  type,
  primary: type === 'password',
  disabled: false,
  identifier,
  importedHashFormat: null,
  createdAt: AT,
});
const PASSWORD = credential('password', 'grace@example.com');

const profileField = (
  field: Partial<AdminSchemas.AdminUserProfileField>
): AdminSchemas.AdminUserProfileField => ({
  name: 'department',
  label: 'Department',
  help: null,
  type: 'text',
  required: false,
  editor: 'admin',
  validators: [{ kind: 'length', min: 2, max: 32 }],
  value: null,
  source: null,
  ...field,
});

/** Grace Hopper's page on `tab`, with what a flow needs of her. */
const graceOn = (
  tab: UserTab,
  over: Partial<ShownUser> = {},
  user: Partial<AdminSchemas.AdminUserDetail> = {}
): ShownUser => ({
  kind: 'shown',
  realm: VIEW.selected,
  user: {
    id: GRACE,
    enabled: true,
    firstName: 'Grace',
    lastName: 'Hopper',
    serviceAccount: false,
    operatorVerifiedAt: null,
    createdAt: AT,
    updatedAt: AT,
    lastSignInAt: null,
    credentials: [PASSWORD],
    invitation: null,
    recoveryCodes: null,
    attributes: [],
    profile: [],
    ...user,
  },
  etag: '"user-1"',
  tab,
  access: null,
  sessions: null,
  consents: null,
  linkedAccounts: null,
  requiredActions: null,
  done: null,
  security: SECURITY,
  ...over,
});

/** Whether each operation of the page asks for an approval, as the admin API's document says. */
const SECURITY = Object.fromEntries(
  [
    'users.update',
    'users.delete',
    'users.links.send',
    'users.links.copy',
    'users.identifiers.update',
    'users.passkeys.delete',
    'users.totp.delete',
    'users.recoveryCodes.delete',
    'users.linkedAccounts.delete',
    'users.idJagSubjects.create',
    'users.idJagSubjects.delete',
    'users.sessions.delete',
    'users.sessions.revokeAll',
    'users.consents.delete',
    'users.requiredActions.add',
    'users.requiredActions.delete',
    'users.roles.assign',
    'users.roles.remove',
    'groups.members.add',
    'groups.members.remove',
  ].map((operation) => [operation, isSecurityOperation(operation)])
);

const listOf = <T,>(items: readonly T[]) => ({
  kind: 'shown' as const,
  items,
  nextCursor: null,
  firstPage: true,
});

const LEAVE = leavesBy('All users', '/users');
const EVENTS: Steps = { ...REVIEW_EVENTS, NAVIGATE: LEAVE.NAVIGATE };

/** Walks each way through one flow, on the page `data` opens. */
const walks = (
  flow: string,
  data: (given: WalkPath['given']) => ShownUser,
  events: Steps,
  states: Steps,
  ways: readonly Way[]
) =>
  walkWays({
    flow,
    content: (given) => {
      vi.spyOn(Route, 'useLoaderData').mockReturnValue(data(given) as never);
      return <AccountPage />;
    },
    events: { ...EVENTS, ...events },
    states: { left: LEAVE.left, ...states },
    ways,
  });

const fillIn = (name: string, value: string) =>
  userEvent.fill(textbox(name), value);
const shows = (name: string) => () =>
  expect.element(heading(name)).toBeVisible();

// outside replay: a replay takes the shortest way to each end, and none back
describe('an account to delete', () => {
  const TO_REVIEW = ['DELETE', 'TYPE', 'CONFIRM'] as const;
  walks(
    'user-delete',
    () => graceOn('overview'),
    {
      DELETE: ask('Delete the account'),
      TYPE: () => fillIn('Type Grace Hopper to confirm', 'Grace Hopper'),
    },
    {
      accountShown: async () => {
        await expect.element(button('Delete the account')).toBeEnabled();
        await expect
          .element(page.getByRole('alertdialog'))
          .not.toBeInTheDocument();
      },
    },
    [
      {
        what: 'is kept: in the dialog, in the review, and once the deletion was refused twice',
        events: [
          'DELETE',
          'CANCEL',
          ...TO_REVIEW,
          'CANCEL',
          ...TO_REVIEW,
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'changed meanwhile: the page is read again, and the deletion asked again',
        events: [
          ...TO_REVIEW,
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          ...TO_REVIEW,
          'SAVE',
          'FAIL.moved',
          'DELETE',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'changed meanwhile, and is left',
        events: [...TO_REVIEW, 'SAVE', 'FAIL.moved', 'NAVIGATE'],
      },
    ]
  );
});

const ADDRESSES: Readonly<Record<string, string>> = {
  new: 'grace.hopper@example.com',
  malformed: 'not an address',
  same: 'GRACE@example.com',
};

// outside replay: a replay takes the shortest way to each end, and none back
describe("an account's new address", () => {
  const REFUSALS: Readonly<Record<string, RegExp>> = {
    malformed: /^Enter an email address/,
    same: /already/,
  };
  walks(
    'user-address',
    () => graceOn('credentials'),
    {
      REVIEW: () => userEvent.click(button('Review the change').first()),
      TYPE: () => fillIn('New address', ADDRESSES['new'] ?? ''),
    },
    {
      tabShown: async (_at, given) => {
        const field = textbox('New address');
        await expect.element(field).toBeVisible();
        // What the form holds as the walk starts; a review that is left keeps it.
        if ((field.element() as HTMLInputElement).value === '')
          await userEvent.fill(
            field,
            ADDRESSES[String(given['address'])] ?? ''
          );
      },
      addressRefused: async (_at, given) => {
        await expect
          .element(page.getByText(REFUSALS[String(given['address'])] ?? /^$/))
          .toBeVisible();
        await expect.element(button('Save changes')).not.toBeInTheDocument();
      },
    },
    [
      {
        what: 'is none, is corrected, refused by the admin API, and overtaken',
        given: { address: 'malformed' },
        events: [
          'REVIEW',
          'REVIEW',
          'TYPE',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'NAVIGATE',
        ],
      },
      {
        what: 'is the one the account has',
        given: { address: 'same' },
        events: ['REVIEW', 'REVIEW', 'NAVIGATE'],
      },
      {
        what: 'is taken back from the review, and from the refusal',
        events: [
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
      },
    ]
  );
});

const ISSUER = 'https://idp.acme.example';

// outside replay: a replay takes the shortest way to each end, and none back
describe('a credential to remove', () => {
  walks(
    'user-credential-remove',
    () =>
      graceOn(
        'credentials',
        {},
        {
          credentials: [
            PASSWORD,
            credential('webauthn'),
            credential('totp'),
            credential('oidc_acme-sso', 'grace@acme.example'),
            credential(`oidc_${ISSUER}`, '00u1a2b3c4d5e6f7'),
          ],
          recoveryCodes: { issuedAt: AT, unused: 8 },
        }
      ),
    {
      REMOVE_PASSKEY: ask(/^Remove the passkey added /),
      REMOVE_TOTP: ask('Remove the authenticator app'),
      REMOVE_CODES: ask('Remove the recovery codes'),
      UNLINK_ACCOUNT: ask('Unlink the account linked through oidc_acme-sso'),
      UNLINK_SUBJECT: ask(
        `Unlink the enterprise subject 00u1a2b3c4d5e6f7 of ${ISSUER}`
      ),
    },
    { tabShown: shows('Sign-in methods') },
    [
      {
        what: 'is kept in the dialog, whichever it is',
        events: [
          'REMOVE_PASSKEY',
          'REMOVE_TOTP',
          'REMOVE_CODES',
          'UNLINK_ACCOUNT',
          'UNLINK_SUBJECT',
        ].flatMap((event) => [event, 'CANCEL']),
        ends: 'tabShown',
      },
      {
        what: 'is kept in the review, and once its removal was refused twice',
        events: [
          'REMOVE_PASSKEY',
          'CONFIRM',
          'CANCEL',
          'REMOVE_CODES',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'is of an account changed meanwhile',
        events: [
          'UNLINK_ACCOUNT',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'UNLINK_SUBJECT',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
      },
    ]
  );
});

// outside replay: a replay takes the shortest way to each end, and none back
describe('an enterprise subject to link', () => {
  const ISSUERS: Readonly<Record<string, string>> = {
    valid: ISSUER,
    invalid: 'acme',
  };
  const SUBJECTS: Readonly<Record<string, string>> = {
    valid: '00u9z8y7x6w5',
    invalid: '00u9\tz8y7',
  };
  walks(
    'user-enterprise-subject-link',
    () => graceOn('credentials'),
    {
      REVIEW: () => userEvent.click(button('Review the change').last()),
      TYPE_ISSUER: () => fillIn('Issuer', ISSUER),
      TYPE_SUBJECT: () => fillIn('Subject', SUBJECTS['valid'] ?? ''),
    },
    {
      tabShown: async (_at, given) => {
        const issuer = textbox('Issuer');
        await expect.element(issuer).toBeVisible();
        if ((issuer.element() as HTMLInputElement).value !== '') return;
        await userEvent.fill(issuer, ISSUERS[String(given['issuer'])] ?? '');
        await fillIn('Subject', SUBJECTS[String(given['subject'])] ?? '');
      },
      formRefused: async () => {
        await expect
          .poll(() => document.querySelectorAll('[aria-invalid="true"]').length)
          .toBeGreaterThan(0);
        await expect.element(button('Save changes')).not.toBeInTheDocument();
      },
    },
    [
      {
        what: 'is corrected field by field, refused by the admin API, and overtaken',
        given: { issuer: 'invalid', subject: 'invalid' },
        events: [
          'REVIEW',
          'REVIEW',
          'TYPE_ISSUER',
          'REVIEW',
          'TYPE_SUBJECT',
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'NAVIGATE',
        ],
      },
      {
        what: 'has a control character, and is left',
        given: { subject: 'invalid' },
        events: ['REVIEW', 'NAVIGATE'],
      },
      {
        what: 'is of an account changed meanwhile, and is left',
        events: ['REVIEW', 'SAVE', 'FAIL.moved', 'NAVIGATE'],
      },
    ]
  );
});

const minutes = () =>
  page.getByRole('spinbutton', { name: 'Copied link valid for (minutes)' });

// outside replay: a replay takes the shortest way to each end, and none back
describe('a set-up or reset link', () => {
  walks(
    'user-sign-in-link',
    () => graceOn('credentials'),
    {
      SEND: () => userEvent.click(button('Mail a link')),
      COPY: () => userEvent.click(button('Copy a one-time link')),
      TYPE: () => userEvent.fill(minutes(), '30'),
      DONE: (at, given) =>
        at.answer({
          kind: 'done',
          status: 200,
          data:
            given['answer'] === 'link'
              ? { link: { url: LINK, expiresAt: '2026-11-10T09:00:00.000Z' } }
              : {},
        }),
      NAVIGATE: async () => {
        await userEvent.click(link('All users'));
        // The test's page stays, so it is told what a page that is left is told.
        window.dispatchEvent(new PageTransitionEvent('pagehide'));
      },
    },
    {
      tabShown: async (_at, given) => {
        await expect.element(button('Mail a link')).toBeEnabled();
        if (given['minutes'] === 'invalid')
          await userEvent.fill(minutes(), '4');
      },
      minutesRefused: () =>
        expect
          .element(
            page.getByText('Enter a whole number of minutes from 5 to 1440.')
          )
          .toBeVisible(),
      reviewingSend: async (at, given) => {
        await REVIEW_STATES['reviewing']?.(at, given);
        await expect.element(heading('Mail a link')).toBeVisible();
      },
      reviewingCopy: async (at, given) => {
        await REVIEW_STATES['reviewing']?.(at, given);
        await expect.element(heading('Copy a one-time link')).toBeVisible();
      },
      sendNotMade: REVIEW_STATES['notMade'] ?? (() => undefined),
      copyNotMade: REVIEW_STATES['notMade'] ?? (() => undefined),
      linkShown: async () => {
        await expect.element(page.getByText(LINK)).toBeVisible();
        await expect.element(button('Copy a one-time link')).toBeDisabled();
      },
      // The page loads its tab again and says so there.
      linkCopied: async (at) => {
        await expect
          .poll(() => at.wentTo())
          .toBe(`/users/${GRACE}?tab=credentials&done=link-copied`);
        vi.spyOn(Route, 'useLoaderData').mockReturnValue(
          graceOn('credentials', { done: 'link-copied' }) as never
        );
        await at.reload();
        await expect
          .element(
            page.getByText('The link was copied. It is not shown again.')
          )
          .toBeVisible();
        await expect.element(page.getByText(LINK)).not.toBeInTheDocument();
      },
      left: async (at) => {
        await LEAVE.left(at);
        await expect.element(page.getByText(LINK)).not.toBeInTheDocument();
      },
    },
    [
      {
        what: 'is not mailed, then not copied, then overtaken, and is mailed no more',
        events: [
          'SEND',
          'CANCEL',
          'SEND',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'COPY',
          'CANCEL',
          'COPY',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'COPY',
          'SAVE',
          'FAIL.moved',
          'SEND',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'is copied once the page was read again, and is gone with the page',
        events: [
          'COPY',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'COPY',
          'SAVE',
          'DONE',
          'NAVIGATE',
        ],
      },
      {
        what: 'is copied, but the answer holds none the page can show',
        given: { answer: 'noLink' },
        events: ['COPY', 'SAVE', 'DONE'],
        ends: 'linkCopied',
      },
      {
        what: 'is asked for too few minutes, corrected, and overtaken',
        given: { minutes: 'invalid' },
        events: [
          'COPY',
          'COPY',
          'TYPE',
          'COPY',
          'SAVE',
          'FAIL.moved',
          'NAVIGATE',
        ],
      },
      {
        what: 'is mailed instead, after minutes no link takes',
        given: { minutes: 'invalid' },
        events: ['COPY', 'SEND'],
        ends: 'reviewingSend',
      },
      {
        what: 'is left after minutes no link takes',
        given: { minutes: 'invalid' },
        events: ['COPY', 'NAVIGATE'],
      },
    ]
  );
});

// outside replay: a replay takes the shortest way to each end, and none back
describe("an account's roles and groups", () => {
  const role = (name: string) => ({
    id: `role-${name}`,
    name,
    client_id: null,
  });
  const group = (name: string): AdminSchemas.AdminGroup => ({
    id: `group-${name}`,
    name,
    description: null,
    attributes: {},
    default: false,
    roles: [role('auditor')],
    version: 1,
    createdAt: AT,
    updatedAt: AT,
  });
  const support = group('Support');
  walks(
    'user-access',
    (given) =>
      graceOn(given['tab'] as UserTab, {
        access: {
          kind: 'shown',
          access: {
            roles: [
              { ...role('support'), direct: true, groups: [] },
              { ...role('auditor'), direct: false, groups: [support.id] },
            ],
            groups: [{ id: support.id, name: support.name, attributes: {} }],
          },
          roles: [
            {
              ...role('billing'),
              description: null,
              version: 1,
              createdAt: AT,
              updatedAt: AT,
            },
          ],
          groups: [support, group('Finance')],
        },
      }),
    {
      REMOVE_ROLE: () => userEvent.click(button('Remove support')),
      ASSIGN_ROLE: () => userEvent.click(button('Review the change')),
      LEAVE_GROUP: () => userEvent.click(button('Leave Support')),
      JOIN_GROUP: () => userEvent.click(button('Review the change')),
    },
    {
      rolesShown: shows('Roles it holds'),
      groupsShown: shows('Groups it belongs to'),
    },
    [
      {
        what: 'a role is kept, refused, and overtaken by another change',
        given: { tab: 'roles', held: 'direct', roleOffer: 'some' },
        events: [
          'ASSIGN_ROLE',
          'CANCEL',
          'REMOVE_ROLE',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'ASSIGN_ROLE',
          'SAVE',
          'FAIL.moved',
          'ASSIGN_ROLE',
          'CANCEL',
          'REMOVE_ROLE',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'RELOAD',
          'NAVIGATE',
        ],
      },
      {
        what: 'a group is kept, refused, and overtaken by another change',
        given: { tab: 'groups', memberOf: 'some', groupOffer: 'some' },
        events: [
          'JOIN_GROUP',
          'CANCEL',
          'LEAVE_GROUP',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'JOIN_GROUP',
          'SAVE',
          'FAIL.moved',
          'LEAVE_GROUP',
          'CANCEL',
          'JOIN_GROUP',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'the groups are left',
        given: { tab: 'groups' },
        events: ['NAVIGATE'],
      },
    ]
  );
});

// outside replay: a replay takes the shortest way to each end, and none back
describe("an account's sessions, consents, linked accounts and export", () => {
  const TABS: Readonly<Record<string, UserTab>> = {
    sessions: 'sessions',
    consents: 'consents',
    linkedAccounts: 'linked-accounts',
    overview: 'overview',
  };
  walks(
    'user-data',
    (given) =>
      graceOn(TABS[String(given['tab'])] ?? 'overview', {
        sessions: listOf([
          {
            sessionId: '6c1f3e52-8a4b-4d0e-9b7a-2f5d1c8e3a90',
            kind: 'browser' as const,
            signedInAt: AT,
            createdAt: AT,
            lastSeenAt: AT,
            expiresAt: '2026-12-10T08:00:00.000Z',
            methods: ['pwd'],
            assuranceLevel: null,
            ipAddress: null,
            userAgent: null,
            clients: [],
          },
        ]),
        consents: listOf([
          {
            id: 'consent-1',
            client: {
              kind: 'unverified' as const,
              declaredName: 'Notes',
              newClient: false,
              client_id: 'notes',
            },
            scopes: ['openid'],
            resourceScopes: {},
            grantedAt: AT,
          },
        ]),
        linkedAccounts: listOf([]),
      }),
    {
      END_SESSION: ask(/^End session signed in /),
      SIGN_OUT: ask('Sign out everywhere'),
      REVOKE_CONSENT: ask(/^Revoke the consent to /),
    },
    {
      sessionsShown: shows('Sessions'),
      consentsShown: shows('Consents'),
      linkedShown: shows('Linked accounts'),
      sendNotMade: REVIEW_STATES['notMade'] ?? (() => undefined),
      overviewShown: () =>
        expect.element(link('Download the data (JSON)')).toBeVisible(),
    },
    [
      {
        what: 'a session is kept, and the account stays signed in',
        given: { tab: 'sessions', sessions: 'some', version: 'held' },
        events: [
          'END_SESSION',
          'CANCEL',
          'END_SESSION',
          'CONFIRM',
          'CANCEL',
          'END_SESSION',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'SIGN_OUT',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      {
        what: 'the sign-out is overtaken by another change',
        given: { tab: 'sessions', sessions: 'some', version: 'held' },
        events: [
          'SIGN_OUT',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'SIGN_OUT',
          'CONFIRM',
          'SAVE',
          'FAIL.moved',
          'END_SESSION',
        ],
        ends: 'confirming',
      },
      {
        what: 'the sign-out is overtaken by another change, and the tab is left',
        given: { tab: 'sessions', version: 'held' },
        events: ['SIGN_OUT', 'CONFIRM', 'SAVE', 'FAIL.moved', 'NAVIGATE'],
      },
      {
        what: 'a consent is kept',
        given: { tab: 'consents', consents: 'some' },
        events: [
          'REVOKE_CONSENT',
          'CANCEL',
          'REVOKE_CONSENT',
          'CONFIRM',
          'CANCEL',
          'REVOKE_CONSENT',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
      ...['linkedAccounts', 'overview'].map((tab) => ({
        what: `the ${tab} tab is left`,
        given: { tab },
        events: ['NAVIGATE'],
      })),
    ]
  );
});

// outside replay: a replay takes the shortest way to each end, and none back
describe("the actions an account's next sign-in asks for", () => {
  walks(
    'user-required-actions',
    () =>
      graceOn('required-actions', {
        requiredActions: listOf([
          {
            action: 'update_password' as const,
            source: 'admin' as const,
            requestedBy: null,
            requestedAt: AT,
          },
        ]),
      }),
    {
      ADD: () => userEvent.click(button('Review the change')),
      CLEAR: ask('Clear the required action Choose a new password'),
    },
    { tabShown: shows('Require an action') },
    [
      {
        what: 'one is not asked, and another not cleared',
        given: {
          place: 'account',
          account: 'person',
          owed: 'some',
          source: 'admin',
          offered: 'some',
          answer: 'changed',
        },
        events: [
          'ADD',
          'CANCEL',
          'CLEAR',
          'CANCEL',
          'CLEAR',
          'CONFIRM',
          'SAVE',
          'FAIL.notRun',
          'SAVE',
          'FAIL.notRun',
          'CANCEL',
          'NAVIGATE',
        ],
      },
    ]
  );
});

// outside replay: a replay takes the shortest way to each end, and none back
describe("an account's name and profile values", () => {
  const REFUSE: WalkEvent = { event: 'TYPE', then: { change: 'refused' } };
  const TAKE: WalkEvent = { event: 'TYPE', then: { change: 'taken' } };
  let typed = 0;
  walks(
    'user-profile-values',
    () => {
      typed = 0;
      return graceOn(
        'overview',
        {},
        {
          profile: [
            profileField({}),
            profileField({
              name: 'pronouns',
              label: 'Pronouns',
              editor: 'user',
              value: 'she/her',
            }),
          ],
        }
      );
    },
    {
      // One letter first, which is shorter than the field takes.
      TYPE: () =>
        fillIn('Department', ['R', 'Research'][typed++] ?? 'Research'),
      REVIEW: () => userEvent.click(button('Review the change')),
    },
    {
      accountShown: async () => {
        await expect.element(textbox('Department')).toBeEnabled();
        await expect.element(button('Save changes')).not.toBeInTheDocument();
        const value = (textbox('Department').element() as HTMLInputElement)
          .value;
        const review = expect.element(button('Review the change'));
        await (value === 'Research'
          ? review.toBeEnabled()
          : review.toBeDisabled());
        if (value === 'R')
          await expect
            .element(page.getByText('The value is too short.'))
            .toBeVisible();
      },
    },
    [
      {
        what: 'are refused, corrected, not saved twice, and overtaken',
        events: [
          REFUSE,
          TAKE,
          'REVIEW',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.refused',
          'SAVE',
          // The review comes back without a word on it.
          'FAIL.unanswered',
          'SAVE',
          'FAIL.refused',
          'CANCEL',
          'REVIEW',
          'SAVE',
          'FAIL.moved',
          'RELOAD',
          'NAVIGATE',
        ],
      },
      {
        what: 'are overtaken, and are left',
        events: [REFUSE, TAKE, 'REVIEW', 'SAVE', 'FAIL.moved', 'NAVIGATE'],
      },
    ]
  );
});
