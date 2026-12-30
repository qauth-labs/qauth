/**
 * TEST SUPPORT: a realm's accounts (#1322) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's users screens (#681): `users.list` with its search and
 * filters, `users.get` with the account's ETag, `users.create` (which mails
 * one set-up link to the contact address, and records the mail), and the
 * writes `users.update` and `users.disable`, and the security operations
 * `users.enable` and `users.delete`; the role filter reads which account holds
 * which role from the realm's roles (`fake-roles-groups.ts`, #683), and a new
 * account joins the realm's default groups there. For the credentials tab (#682, #1323), the write
 * `users.links.send` (which mails a set-up or reset link to the account's
 * own contact address, and records the mail) and the security operations
 * `users.links.copy` (which answers a link once and keeps it nowhere),
 * `users.identifiers.update`, `users.passkeys.delete`, `users.totp.delete`,
 * `users.recoveryCodes.delete`, `users.linkedAccounts.delete` and
 * `users.idJagSubjects.create` and `.delete` (#432). For the Sessions, Consents
 * and Linked accounts tabs and the export (#699), `users.sessions.list`, the
 * write `users.sessions.delete`, the security operation
 * `users.sessions.revokeAll`, `users.consents.list`, the write
 * `users.consents.delete`, `users.linkedAccounts.list` and `users.export`,
 * each client named as the admin API's display rules name it. For the Required actions tab
 * (#700), `users.requiredActions.list` and the writes `users.requiredActions.add` and
 * `.delete`, and {@link FakeUsers.requireAction}, which a group's required-action job
 * (`fake-roles-groups.ts`) asks of each member. It holds a few accounts
 * per realm, with fixed dates, so a screen reads the same on every run; the
 * third realm holds none.
 *
 * The rules are the admin API's, kept to what a screen shows: If-Match is
 * required where the admin API requires it (428) and must name the account's
 * version or `*` (412); a service account's account, and an admin's, are
 * refused a switch, a deletion and a change of its credentials (409); a
 * disablement answers no ETag. A refusal names the code the API answers.
 * Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';
import type { FakeRolesGroups } from './fake-roles-groups.ts';

export { SUPPORT_ROLE_ID } from './fake-roles-groups.ts';

interface FakeCredential {
  readonly id: string;
  readonly type: string;
  readonly primary: boolean;
  readonly disabled: boolean;
  readonly identifier: string | null;
  readonly createdAt: string;
}

interface FakeInvitation {
  readonly address: string | null;
  readonly delivery: 'mail' | 'copy';
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly usedAt: string | null;
}

interface FakeUser {
  readonly id: string;
  readonly realmId: string;
  enabled: boolean;
  firstName: string | null;
  lastName: string | null;
  readonly serviceAccount: boolean;
  /** Whether it holds an admin grant: no admin switches or deletes it here. */
  readonly admin: boolean;
  readonly createdAt: string;
  updatedAt: string;
  readonly lastSignInAt: string | null;
  readonly credentials: FakeCredential[];
  invitation: FakeInvitation | null;
  readonly attributes: {
    readonly key: string;
    readonly value: string;
    readonly source: string;
    readonly verified: boolean;
    readonly expiresAt: string | null;
  }[];
  recoveryCodes: { readonly issuedAt: string; readonly unused: number } | null;
  /**
   * Whether a mailbox proved its password's address (`email_verified`), which no answer of the
   * admin API holds: a mailed link and an enterprise subject's link read it.
   */
  addressProved: boolean;
  /** Raised by one with every change: the account's ETag names it. */
  version: number;
}

/** A set-up mail the fake sent: to whom, for which account. The link itself is never kept. */
export interface FakeInvitationMail {
  readonly realmId: string;
  readonly userId: string;
  readonly to: string;
}

export interface FakeUsers {
  /** The account request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** The accounts of a realm, as `users.get` answers them. */
  accounts(realmId: string): readonly Record<string, unknown>[];
  /** The set-up mails sent, oldest first. */
  mails(): readonly FakeInvitationMail[];
  /** Whether the realm holds the account. */
  exists(realmId: string, userId: string): boolean;
  /** The account's attributes, by key, as a token mapper reads them (#704); `undefined` for none. */
  attributesOf(
    realmId: string,
    userId: string
  ): Readonly<Record<string, string>> | undefined;
  /**
   * Require `action` of the account, as a group's required-action job asks it of one member
   * (#700): `added`, `pending` when it owed the action already, or `skipped` for a service
   * account's account, an admin's, or one the realm does not hold.
   */
  requireAction(
    realmId: string,
    userId: string,
    action: string,
    requestedBy: FakeRequester
  ): 'added' | 'pending' | 'skipped';
  /** Every live session of the realm, newest first (#1510). */
  liveSessions(realmId: string): readonly FakeLiveSession[];
  /** End the realm's live sessions used since `since`, or every one: those that ended (#1510). */
  endSessions(
    realmId: string,
    since: string | null
  ): readonly FakeLiveSession[];
}

/** Who asked for a required action, as the admin API names an admin (#700). */
export type FakeRequester =
  | { readonly type: 'user'; readonly userId: string }
  | { readonly type: 'client'; readonly client_id: string };

/** A required action an account owes, as `users.requiredActions.list` answers it (#700). */
interface FakeRequiredAction {
  readonly action: string;
  readonly source: 'admin' | 'user_report';
  readonly requestedBy: FakeRequester | null;
  readonly requestedAt: string;
}

/** The actions the admin API names; `complete_profile` needs a profile field the person edits (#1506). */
const REQUIRED_ACTIONS: ReadonlySet<string> = new Set([
  'update_password',
  'setup_mfa',
  'setup_passkey',
  'complete_profile',
]);

export interface FakeUsersOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The signed-in admin's account, in the operator realm: an admin's, refused a switch. */
  readonly adminSubject: string;
  /** The realm's issuer, which a copied link is under. */
  readonly issuer: string;
  /**
   * The realm's roles and groups (#683), read lazily: which role an account holds directly, as the
   * role filter reads it; the default groups a new account joins; and an account deleted.
   */
  readonly rolesGroups: () => Pick<
    FakeRolesGroups,
    'holdsDirectly' | 'joinDefaultGroups' | 'forget'
  >;
  /** The fields of the realm's profile schema (`userProfile.fields`, #697), as its policies store them. */
  readonly profileFields: (realmId: string) => readonly FakeProfileField[];
  /** A service account asks each required action of an account a moment before the admin does. */
  readonly askedMeanwhile?: boolean;
}

/** A field of a realm's profile schema (#697), the members the fake reads. */
export interface FakeProfileField {
  readonly name: string;
  readonly label: string;
  readonly help: string | null;
  readonly type: string;
  readonly required: boolean;
  readonly editor: 'user' | 'admin';
  readonly validators: readonly Record<string, unknown>[];
}

/** The sources of a profile value (#697): the person's, and an admin's. */
const PROFILE_SOURCES = {
  user: 'self_reported',
  admin: 'admin_reported',
} as const;
/** The source of a profile value a user import brought (#1343). */
const IMPORTED_SOURCE = 'imported';

/** Grace Hopper: the operator realm's account a screen opens, with a password, a passkey and an attribute. */
export const GRACE_USER_ID = 'e1000000-0000-4000-8000-000000000001';
/** Alan Turing, disabled. */
export const ALAN_USER_ID = 'e1000000-0000-4000-8000-000000000002';
/** Katherine Johnson, invited: no credential, a set-up link waiting. */
export const KATHERINE_USER_ID = 'e1000000-0000-4000-8000-000000000003';
/** An account with a passkey alone, and no name or address. */
export const PASSKEY_USER_ID = 'e1000000-0000-4000-8000-000000000004';
/** Ci-deployer's account: a service account's. */
export const SERVICE_ACCOUNT_USER_ID = 'c3000000-0000-4000-8000-0000000000a1';
/** Acme's account. */
export const MARY_USER_ID = 'e1000000-0000-4000-8000-000000000011';
/**
 * Annie Easley, Acme's account that holds one credential of each kind (#682): a password, a
 * passkey, an authenticator app, recovery codes, a linked upstream account and an enterprise
 * subject. The credentials tab's checks open it, and change nothing of it.
 */
export const ANNIE_USER_ID = 'e1000000-0000-4000-8000-000000000012';
/** Annie's passkey, authenticator app, linked account and enterprise subject. */
export const ANNIE_PASSKEY_ID = 'e2000000-0000-4000-8000-000000000013';
export const ANNIE_TOTP_ID = 'e2000000-0000-4000-8000-000000000014';
export const ANNIE_LINKED_ID = 'e2000000-0000-4000-8000-000000000015';
export const ANNIE_SUBJECT_ID = 'e2000000-0000-4000-8000-000000000016';
/**
 * Christine Darden, Acme's account with a password, an authenticator app and recovery codes,
 * whose authenticator app the end-to-end check removes (#682): no registered page shows her.
 */
export const CHRISTINE_USER_ID = 'e1000000-0000-4000-8000-000000000013';
/** Grace's two sessions (#699): one signed in to two apps, one a registration left. */
export const GRACE_SESSION_ID = 'e3000000-0000-4000-8000-000000000001';
export const GRACE_LOGOUT_SESSION_ID = 'e3000000-0000-4000-8000-000000000002';
/** Grace's consents (#699): to an app an admin registered, and to one nothing verified. */
export const GRACE_CONSENT_ID = 'e4000000-0000-4000-8000-000000000001';
export const GRACE_UNVERIFIED_CONSENT_ID =
  'e4000000-0000-4000-8000-000000000002';
/** Christine's session and consents (#699): the end-to-end check revokes the first consent. */
export const CHRISTINE_SESSION_ID = 'e3000000-0000-4000-8000-000000000013';
export const CHRISTINE_CONSENT_ID = 'e4000000-0000-4000-8000-000000000013';
export const CHRISTINE_OTHER_CONSENT_ID =
  'e4000000-0000-4000-8000-000000000014';
/** Annie's session and consent (#699). */
export const ANNIE_SESSION_ID = 'e3000000-0000-4000-8000-000000000012';
export const ANNIE_CONSENT_ID = 'e4000000-0000-4000-8000-000000000012';
/** The enterprise identity provider the fake's ID_JAG_TRUSTED_ISSUERS lists. */
export const TRUSTED_ID_JAG_ISSUER = 'https://idp.acme.example';

/** How long a set-up link lives: 72 hours, as the admin API sets it. */
const INVITATION_MS = 72 * 3600 * 1000;

/** A copied link's life in minutes: 60 by default, 5 to 1440 (`users.links.copy`). */
const COPIED_LINK_MINUTES = { default: 60, min: 5, max: 1440 } as const;

/** The provider types that are no linked account: the rest are upstream or wallet links. */
const NOT_LINKED_TYPES: ReadonlySet<string> = new Set([
  'password',
  'webauthn',
  'totp',
]);

/** An enterprise ID-JAG subject's link type: `oidc_` and the issuer's URL. */
const ID_JAG_TYPE = /^oidc_https?:\/\//;

/** What the approval page calls each security operation of an account. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'users.enable': 'Enable an account',
  'users.delete': 'Delete an account',
  'users.links.copy': 'Copy a set-up or reset link',
  'users.identifiers.update': "Change an account's email address",
  'users.passkeys.delete': 'Remove a passkey',
  'users.totp.delete': 'Remove an authenticator app',
  'users.recoveryCodes.delete': "Remove an account's recovery codes",
  'users.linkedAccounts.delete': 'Unlink an upstream or wallet account',
  'users.idJagSubjects.create': 'Link an enterprise subject',
  'users.idJagSubjects.delete': 'Unlink an enterprise subject',
  'users.sessions.revokeAll': 'Sign an account out everywhere',
};

/** A client as the admin API's display rules name it (#699). */
export interface FakeClient {
  readonly client_id: string;
  readonly kind: 'cimd' | 'admin_registered' | 'federation' | 'unverified';
  readonly verifiedDomain?: {
    readonly host: string;
    readonly registrableDomain: string;
    readonly sharedHosting: boolean;
  };
  readonly declaredName?: string;
  readonly newClient: boolean;
}

/** An account's live session, as `users.sessions.list` answers it (#699). */
interface FakeSession {
  readonly sessionId: string;
  readonly kind: 'browser' | 'registration' | 'reset' | 'app_sign_in';
  readonly signedInAt: string;
  readonly createdAt: string;
  readonly lastSeenAt: string;
  readonly expiresAt: string;
  readonly methods: readonly string[];
  readonly assuranceLevel: 'substantial' | 'high' | null;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly clients: readonly (FakeClient & { readonly firstSeenAt: string })[];
}

/** A live session with the account it is of, as the realm's session list reads it (#1510). */
export interface FakeLiveSession {
  readonly kind: FakeSession['kind'];
  readonly user: { readonly id: string; readonly displayName: string | null };
  readonly session: FakeSession;
}

/** An account's active consent, as `users.consents.list` answers it (#699). */
interface FakeConsent {
  readonly id: string;
  readonly client: FakeClient;
  readonly scopes: readonly string[];
  readonly resourceScopes: Readonly<Record<string, readonly string[]>>;
  readonly grantedAt: string;
}

/** The notes app an admin registered, with the domain it set. */
const NOTES_CLIENT: FakeClient = {
  client_id: 'notes',
  kind: 'admin_registered',
  verifiedDomain: {
    host: 'notes.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  declaredName: 'Notes',
  newClient: false,
};

/** An app whose metadata document the server fetched, on a shared hosting service. */
const PAGES_CLIENT: FakeClient = {
  client_id: 'https://tools.pages.example/client.json',
  kind: 'cimd',
  verifiedDomain: {
    host: 'tools.pages.example',
    registrableDomain: 'tools.pages.example',
    sharedHosting: true,
  },
  declaredName: 'Team Tools',
  newClient: false,
};

/** An app that registered itself, which nothing verified: its name is only declared. */
const DECLARED_CLIENT: FakeClient = {
  client_id: '0190f0a0-0000-7000-8000-0000000000d9',
  kind: 'unverified',
  declaredName: 'Bank of Example',
  newClient: true,
};

/** The upstream providers' button names the fake's realms set. */
const PROVIDER_NAMES: Readonly<Record<string, string>> = {
  'oidc_acme-sso': 'Acme SSO',
};

/** An address as the fake takes one: one `@`, something on each side. */
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0003',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

/** The accounts, seeded with fixed dates. */
export function createFakeUsers(options: FakeUsersOptions): FakeUsers {
  const { operatorRealmId, tenantRealmId } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const person = (
    fields: Partial<FakeUser> & Pick<FakeUser, 'id' | 'realmId'>
  ): FakeUser => ({
    enabled: true,
    firstName: null,
    lastName: null,
    serviceAccount: false,
    admin: false,
    createdAt: SEEDED,
    updatedAt: SEEDED,
    lastSignInAt: null,
    credentials: [],
    invitation: null,
    attributes: [],
    recoveryCodes: null,
    addressProved: true,
    version: 1,
    ...fields,
  });
  const users: FakeUser[] = [
    person({
      id: GRACE_USER_ID,
      realmId: operatorRealmId,
      firstName: 'Grace',
      lastName: 'Hopper',
      createdAt: '2026-11-10T08:00:00.000Z',
      updatedAt: '2026-11-10T08:00:00.000Z',
      lastSignInAt: '2026-11-20T09:30:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000001',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'grace@example.com',
          createdAt: '2026-11-10T08:00:00.000Z',
        },
        {
          id: 'e2000000-0000-4000-8000-000000000002',
          type: 'webauthn',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-11T08:00:00.000Z',
        },
      ],
      attributes: [
        {
          key: 'department',
          value: 'Engineering',
          source: 'upstream:acme-sso',
          verified: true,
          expiresAt: null,
        },
      ],
      recoveryCodes: { issuedAt: '2026-11-11T08:05:00.000Z', unused: 8 },
    }),
    person({
      id: ALAN_USER_ID,
      realmId: operatorRealmId,
      enabled: false,
      // His password created the account, and no mailbox proved its address.
      addressProved: false,
      firstName: 'Alan',
      lastName: 'Turing',
      createdAt: '2026-11-05T08:00:00.000Z',
      updatedAt: '2026-11-15T08:00:00.000Z',
      lastSignInAt: '2026-11-14T17:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000003',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'alan@example.com',
          createdAt: '2026-11-05T08:00:00.000Z',
        },
      ],
    }),
    person({
      id: KATHERINE_USER_ID,
      realmId: operatorRealmId,
      firstName: 'Katherine',
      lastName: 'Johnson',
      createdAt: '2026-11-12T08:00:00.000Z',
      updatedAt: '2026-11-12T08:00:00.000Z',
      invitation: {
        address: 'katherine@example.com',
        delivery: 'mail',
        createdAt: '2026-11-12T08:00:00.000Z',
        // Far ahead, so the screen says the same on every run.
        expiresAt: '2099-01-01T00:00:00.000Z',
        usedAt: null,
      },
    }),
    person({
      id: PASSKEY_USER_ID,
      realmId: operatorRealmId,
      createdAt: '2026-11-08T08:00:00.000Z',
      updatedAt: '2026-11-08T08:00:00.000Z',
      lastSignInAt: '2026-11-18T12:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000004',
          type: 'webauthn',
          primary: true,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-08T08:00:00.000Z',
        },
      ],
    }),
    person({
      id: options.adminSubject,
      realmId: operatorRealmId,
      firstName: 'Ada',
      lastName: 'Operator',
      admin: true,
      lastSignInAt: '2026-11-21T08:00:00.000Z',
      credentials: [
        {
          id: '3f1e2d3c-4b5a-4968-8776-655443322110',
          type: 'webauthn',
          primary: true,
          disabled: false,
          identifier: null,
          createdAt: SEEDED,
        },
      ],
    }),
    person({
      id: SERVICE_ACCOUNT_USER_ID,
      realmId: operatorRealmId,
      serviceAccount: true,
    }),
    person({
      id: MARY_USER_ID,
      realmId: tenantRealmId,
      firstName: 'Mary',
      lastName: 'Jackson',
      createdAt: '2026-11-09T08:00:00.000Z',
      updatedAt: '2026-11-09T08:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000011',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'mary@acme.example',
          createdAt: '2026-11-09T08:00:00.000Z',
        },
      ],
    }),
    person({
      id: ANNIE_USER_ID,
      realmId: tenantRealmId,
      firstName: 'Annie',
      lastName: 'Easley',
      createdAt: '2026-11-06T08:00:00.000Z',
      updatedAt: '2026-11-07T08:10:00.000Z',
      lastSignInAt: '2026-11-19T10:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000012',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'annie@acme.example',
          createdAt: '2026-11-06T08:00:00.000Z',
        },
        {
          id: ANNIE_PASSKEY_ID,
          type: 'webauthn',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-07T08:00:00.000Z',
        },
        {
          id: ANNIE_TOTP_ID,
          type: 'totp',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-07T08:05:00.000Z',
        },
        {
          id: ANNIE_LINKED_ID,
          type: 'oidc_acme-sso',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-08T08:00:00.000Z',
        },
        {
          id: ANNIE_SUBJECT_ID,
          type: `oidc_${TRUSTED_ID_JAG_ISSUER}`,
          primary: false,
          disabled: false,
          identifier: '00u1a2b3c4d5e6f7',
          createdAt: '2026-11-08T09:00:00.000Z',
        },
      ],
      recoveryCodes: { issuedAt: '2026-11-07T08:10:00.000Z', unused: 10 },
      // Her own value of the tenant realm's profile field the person edits (#697).
      attributes: [
        {
          key: 'pronouns',
          value: 'she/her',
          source: 'self_reported',
          verified: false,
          expiresAt: null,
        },
      ],
    }),
    person({
      id: CHRISTINE_USER_ID,
      realmId: tenantRealmId,
      firstName: 'Christine',
      lastName: 'Darden',
      createdAt: '2026-11-04T08:00:00.000Z',
      updatedAt: '2026-11-04T08:10:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000017',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'christine@acme.example',
          createdAt: '2026-11-04T08:00:00.000Z',
        },
        {
          id: 'e2000000-0000-4000-8000-000000000018',
          type: 'totp',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-04T08:05:00.000Z',
        },
      ],
      recoveryCodes: { issuedAt: '2026-11-04T08:10:00.000Z', unused: 10 },
    }),
  ];
  const mails: FakeInvitationMail[] = [];

  const session = (
    sessionId: string,
    fields: Partial<FakeSession> & Pick<FakeSession, 'signedInAt'>
  ): FakeSession => ({
    sessionId,
    kind: 'browser',
    createdAt: fields.signedInAt,
    lastSeenAt: fields.signedInAt,
    expiresAt: '2026-12-31T00:00:00.000Z',
    methods: ['pwd'],
    assuranceLevel: null,
    ipAddress: '192.0.2.10',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/146.0',
    clients: [],
    ...fields,
  });
  /** Each account's live sessions, most recently used first (#699). */
  const sessions = new Map<string, FakeSession[]>([
    [
      GRACE_USER_ID,
      [
        session(GRACE_SESSION_ID, {
          signedInAt: '2026-11-20T09:30:00.000Z',
          lastSeenAt: '2026-11-20T11:45:00.000Z',
          methods: ['pwd', 'otp'],
          clients: [
            { ...NOTES_CLIENT, firstSeenAt: '2026-11-20T09:31:00.000Z' },
            { ...DECLARED_CLIENT, firstSeenAt: '2026-11-20T10:02:00.000Z' },
          ],
        }),
        session(GRACE_LOGOUT_SESSION_ID, {
          kind: 'registration',
          signedInAt: '2026-11-10T08:00:00.000Z',
          expiresAt: '2026-11-24T08:00:00.000Z',
          methods: [],
          ipAddress: null,
          userAgent: null,
        }),
      ],
    ],
    [
      ANNIE_USER_ID,
      [
        session(ANNIE_SESSION_ID, {
          signedInAt: '2026-11-21T07:00:00.000Z',
          methods: ['hwk', 'user'],
          assuranceLevel: 'substantial',
          clients: [
            { ...PAGES_CLIENT, firstSeenAt: '2026-11-21T07:01:00.000Z' },
          ],
        }),
      ],
    ],
    [
      CHRISTINE_USER_ID,
      [
        session(CHRISTINE_SESSION_ID, {
          signedInAt: '2026-11-22T13:00:00.000Z',
          clients: [
            { ...NOTES_CLIENT, firstSeenAt: '2026-11-22T13:01:00.000Z' },
          ],
        }),
      ],
    ],
  ]);
  /**
   * Each account's required actions, oldest first (#700): Grace reported a sign-in that was not
   * hers, and the signed-in admin asked her for a passkey; a service account asked Annie for a new
   * password.
   */
  const requiredActions = new Map<string, FakeRequiredAction[]>([
    [
      GRACE_USER_ID,
      [
        {
          action: 'update_password',
          source: 'user_report',
          requestedBy: null,
          requestedAt: '2026-11-23T08:15:00.000Z',
        },
        {
          action: 'setup_passkey',
          source: 'admin',
          requestedBy: { type: 'user', userId: options.adminSubject },
          requestedAt: '2026-11-24T10:00:00.000Z',
        },
      ],
    ],
    [
      ANNIE_USER_ID,
      [
        {
          action: 'update_password',
          source: 'admin',
          requestedBy: { type: 'client', client_id: 'acme-provisioner' },
          requestedAt: '2026-11-25T09:00:00.000Z',
        },
      ],
    ],
  ]);
  /** Each account's active consents, newest first (#699). */
  const consents = new Map<string, FakeConsent[]>([
    [
      GRACE_USER_ID,
      [
        {
          id: GRACE_CONSENT_ID,
          client: NOTES_CLIENT,
          scopes: ['openid', 'profile', 'email'],
          resourceScopes: { 'https://api.notes.example.com': ['notes:read'] },
          grantedAt: '2026-11-20T09:31:00.000Z',
        },
        {
          id: GRACE_UNVERIFIED_CONSENT_ID,
          client: DECLARED_CLIENT,
          scopes: ['openid'],
          resourceScopes: {},
          grantedAt: '2026-11-20T10:02:00.000Z',
        },
      ],
    ],
    [
      ANNIE_USER_ID,
      [
        {
          id: ANNIE_CONSENT_ID,
          client: PAGES_CLIENT,
          scopes: ['openid', 'profile'],
          resourceScopes: {},
          grantedAt: '2026-11-21T07:01:00.000Z',
        },
      ],
    ],
    [
      CHRISTINE_USER_ID,
      [
        {
          id: CHRISTINE_CONSENT_ID,
          client: NOTES_CLIENT,
          scopes: ['openid', 'profile'],
          resourceScopes: {},
          grantedAt: '2026-11-22T13:01:00.000Z',
        },
        {
          id: CHRISTINE_OTHER_CONSENT_ID,
          client: DECLARED_CLIENT,
          scopes: ['openid'],
          resourceScopes: {},
          grantedAt: '2026-11-22T12:00:00.000Z',
        },
      ],
    ],
  ]);

  /** The account's upstream and wallet accounts, by id, as `users.linkedAccounts.list` answers them. */
  function linkedAccountsOf(user: FakeUser): Record<string, unknown>[] {
    return user.credentials
      .filter(
        (credential) =>
          !NOT_LINKED_TYPES.has(credential.type) &&
          !ID_JAG_TYPE.test(credential.type)
      )
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .map((credential) => ({
        id: credential.id,
        kind: credential.type === 'wallet' ? 'wallet' : 'upstream',
        provider: credential.type,
        providerName: PROVIDER_NAMES[credential.type] ?? null,
        primary: credential.primary,
        disabled: credential.disabled,
        createdAt: credential.createdAt,
      }));
  }

  /** One page of `items`, at the offset `cursor` names, as the admin API pages a list. */
  function pageOf(items: readonly unknown[], query: URLSearchParams): Response {
    const limit = Number(query.get('limit') ?? '50');
    const offset = Number(
      /^o:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0'
    );
    return json(200, {
      items: items.slice(offset, offset + limit),
      nextCursor: offset + limit < items.length ? `o:${offset + limit}` : null,
    });
  }

  /** Whether a body is absent or an empty object, as the admin API's empty bodies take it. */
  const emptyBody = (body: unknown) =>
    body === undefined ||
    body === null ||
    (typeof body === 'object' &&
      !Array.isArray(body) &&
      Object.keys(body).length === 0);

  const etagOf = (user: FakeUser) => `"user-${user.id}-${user.version}"`;

  /** The account as the list answers it. */
  function summary(user: FakeUser): Record<string, unknown> {
    return {
      id: user.id,
      enabled: user.enabled,
      firstName: user.firstName,
      lastName: user.lastName,
      serviceAccount: user.serviceAccount,
      operatorVerifiedAt: null,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
      lastSignInAt: user.lastSignInAt,
      // Nobody was imported into the fake realm, so no password holds an imported hash.
      credentials: user.credentials.map((credential) => ({
        ...credential,
        importedHashFormat: null,
      })),
      invitation: user.invitation,
    };
  }

  /** The account's profile (#697): each field of the realm's schema, with its value and who wrote it. */
  function profileOf(user: FakeUser): Record<string, unknown>[] {
    return options.profileFields(user.realmId).map((field) => {
      const held = (source: string) =>
        user.attributes.find(
          (attribute) =>
            attribute.key === field.name && attribute.source === source
        );
      const row =
        held(PROFILE_SOURCES[field.editor]) ??
        held(PROFILE_SOURCES[field.editor === 'user' ? 'admin' : 'user']) ??
        held(IMPORTED_SOURCE);
      return {
        ...field,
        value: row?.value ?? null,
        source: row?.source ?? null,
      };
    });
  }

  /** The account as `users.get` answers it. */
  function detail(user: FakeUser): Record<string, unknown> {
    return {
      ...summary(user),
      recoveryCodes: user.recoveryCodes,
      attributes: user.attributes,
      profile: profileOf(user),
    };
  }

  /**
   * Why the admin API refuses an admin's change of the account's profile values (#697), or
   * `undefined`: a field the schema does not hold, one the person edits, a value over 255
   * characters, or a required field emptied is refused 422, and the change is all or nothing. The
   * fake keeps to those rules: a screen checks the rest first.
   */
  function profileRefusal(
    user: FakeUser,
    change: unknown
  ): Response | undefined {
    if (
      typeof change !== 'object' ||
      change === null ||
      Array.isArray(change)
    ) {
      return problem(400, 'invalid_request', 'Bad Request');
    }
    const fields = options.profileFields(user.realmId);
    for (const [name, value] of Object.entries(change)) {
      const field = fields.find((candidate) => candidate.name === name);
      const refused =
        field === undefined ||
        field.editor !== 'admin' ||
        (value !== null && (typeof value !== 'string' || value.length > 255)) ||
        (value === null && field.required);
      if (refused)
        return problem(422, 'unprocessable_content', 'Unprocessable Content');
    }
    return undefined;
  }

  /** Store the profile values of a change {@link profileRefusal} took, each under an admin's source. */
  function changeProfile(
    user: FakeUser,
    change: Readonly<Record<string, string | null>>
  ): void {
    for (const [name, value] of Object.entries(change)) {
      const others = user.attributes.filter(
        (attribute) =>
          attribute.key !== name ||
          (attribute.source !== PROFILE_SOURCES.user &&
            attribute.source !== PROFILE_SOURCES.admin &&
            attribute.source !== IMPORTED_SOURCE)
      );
      user.attributes.splice(0, user.attributes.length, ...others);
      if (value !== null && value !== '') {
        user.attributes.push({
          key: name,
          value: value as string,
          source: PROFILE_SOURCES.admin,
          verified: false,
          expiresAt: null,
        });
      }
    }
  }

  /** Whether `user` matches the list's query, as the admin API filters. */
  function matches(user: FakeUser, query: URLSearchParams): boolean {
    const q = query.get('q')?.toLowerCase();
    if (q !== undefined) {
      const texts = [
        user.firstName,
        user.lastName,
        ...user.credentials.map((credential) =>
          credential.type === 'password' ? credential.identifier : null
        ),
        user.invitation?.address ?? null,
      ];
      const found =
        user.id === q ||
        texts.some((text) => text !== null && text.toLowerCase().includes(q));
      if (!found) return false;
    }
    const enabled = query.get('enabled');
    if (enabled !== null && String(user.enabled) !== enabled) return false;
    const type = query.get('credentialType');
    if (
      type !== null &&
      !user.credentials.some((credential) => credential.type === type)
    ) {
      return false;
    }
    const role = query.get('role');
    if (role !== null && !options.rolesGroups().holdsDirectly(user.id, role))
      return false;
    const attribute = query.get('attribute');
    const attributeValue = query.get('attributeValue');
    if (
      attribute !== null &&
      !user.attributes.some(
        (held) =>
          held.key === attribute &&
          (attributeValue === null || held.value === attributeValue)
      )
    ) {
      return false;
    }
    const at = (name: string) => {
      const value = query.get(name);
      return value === null ? null : Date.parse(value);
    };
    const created = Date.parse(user.createdAt);
    const createdAfter = at('createdAfter');
    const createdBefore = at('createdBefore');
    if (createdAfter !== null && created < createdAfter) return false;
    if (createdBefore !== null && created >= createdBefore) return false;
    const signedIn =
      user.lastSignInAt === null ? null : Date.parse(user.lastSignInAt);
    const signedInAfter = at('lastSignInAfter');
    const signedInBefore = at('lastSignInBefore');
    if (
      signedInAfter !== null &&
      (signedIn === null || signedIn < signedInAfter)
    )
      return false;
    if (
      signedInBefore !== null &&
      (signedIn === null || signedIn >= signedInBefore)
    ) {
      return false;
    }
    return true;
  }

  /** The account's contact address: its password's, else the one its link went to. */
  const contactOf = (user: FakeUser): string | null =>
    user.credentials.find((credential) => credential.type === 'password')
      ?.identifier ??
    user.invitation?.address ??
    null;

  /** A new link of `user`'s, replacing any earlier one; a mailed one recorded, never its token. */
  function newLink(
    user: FakeUser,
    delivery: 'mail' | 'copy',
    minutes: number
  ): void {
    const now = Date.now();
    const address = contactOf(user);
    const password = user.credentials.some(
      (credential) => credential.type === 'password'
    );
    user.invitation = {
      // The contact address of an account with no password; a password's is its own.
      address: password ? null : address,
      delivery,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + minutes * 60_000).toISOString(),
      usedAt: null,
    };
    if (delivery === 'mail' && address !== null) {
      mails.push({ realmId: user.realmId, userId: user.id, to: address });
    }
  }

  /** A change of `user` made: its version raised. */
  function changed(user: FakeUser): void {
    user.version += 1;
    user.updatedAt = new Date().toISOString();
  }

  /** Whether `If-Match` names the account as it stands: its ETag, or `*`. */
  function ifMatch(headers: Headers, user: FakeUser): Response | undefined {
    const value = headers.get('if-match');
    if (value === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== '*' && value !== etagOf(user)) {
      return problem(412, 'precondition_failed', 'Precondition Failed');
    }
    return undefined;
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id, sub, subId] = rest;
    const write = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    const security = (
      operation: string,
      userId: string,
      run: () => Response,
      credentialId?: string
    ): AdministrationRoute => ({
      operation,
      security: true,
      params:
        credentialId === undefined ? { userId } : { userId, credentialId },
      title: SECURITY_TITLES[operation] ?? operation,
      run,
    });

    if (resource !== 'users') return undefined;
    if (id === undefined && method === 'GET') {
      return write('users.list', () => {
        const limit = Number(query.get('limit') ?? '50');
        const offset = Number(
          /^o:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0'
        );
        const found = users
          .filter((user) => user.realmId === realmId && matches(user, query))
          .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
        const page = found.slice(offset, offset + limit);
        return json(200, {
          items: page.map(summary),
          nextCursor:
            offset + limit < found.length ? `o:${offset + limit}` : null,
        });
      });
    }
    if (id === undefined && method === 'POST') {
      return write('users.create', () => {
        const request = (body ?? {}) as Record<string, unknown>;
        const { firstName, lastName, email } = request;
        const name = (value: unknown) =>
          value === undefined ||
          (typeof value === 'string' && value.length <= 255);
        if (!name(firstName) || !name(lastName)) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        if (
          email !== undefined &&
          (typeof email !== 'string' || !EMAIL.test(email))
        ) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        const now = new Date();
        const address = typeof email === 'string' ? email.toLowerCase() : null;
        const user: FakeUser = {
          id: crypto.randomUUID(),
          realmId,
          enabled: true,
          firstName: (firstName as string | undefined) ?? null,
          lastName: (lastName as string | undefined) ?? null,
          serviceAccount: false,
          admin: false,
          createdAt: now.toISOString(),
          updatedAt: now.toISOString(),
          lastSignInAt: null,
          credentials: [],
          invitation:
            address === null
              ? null
              : {
                  address,
                  delivery: 'mail',
                  createdAt: now.toISOString(),
                  expiresAt: new Date(
                    now.getTime() + INVITATION_MS
                  ).toISOString(),
                  usedAt: null,
                },
          attributes: [],
          recoveryCodes: null,
          addressProved: false,
          version: 1,
        };
        users.push(user);
        // A new account joins the realm's default groups, as the admin API adds it.
        options.rolesGroups().joinDefaultGroups(realmId, user.id);
        if (address !== null)
          mails.push({ realmId, userId: user.id, to: address });
        return json(201, summary(user), { etag: etagOf(user) });
      });
    }
    if (id === undefined) return undefined;
    const user = users.find(
      (candidate) => candidate.id === id && candidate.realmId === realmId
    );
    const missing = () => problem(404, 'not_found', 'Not Found');
    if (sub === undefined && method === 'GET') {
      return write('users.get', () =>
        user === undefined || !UUID.test(id)
          ? missing()
          : json(200, detail(user), { etag: etagOf(user) })
      );
    }
    if (sub === undefined && method === 'PATCH') {
      return write('users.update', () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount)
          return problem(409, 'service_account', 'Conflict');
        const patch = (body ?? {}) as Record<string, unknown>;
        const refusedProfile = Object.hasOwn(patch, 'profile')
          ? profileRefusal(user, patch['profile'])
          : undefined;
        if (refusedProfile !== undefined) return refusedProfile;
        for (const member of ['firstName', 'lastName'] as const) {
          if (!Object.hasOwn(patch, member)) continue;
          const value = patch[member];
          if (
            value !== null &&
            (typeof value !== 'string' || value.length > 255)
          ) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          user[member] = value as string | null;
        }
        if (Object.hasOwn(patch, 'profile')) {
          changeProfile(
            user,
            patch['profile'] as Record<string, string | null>
          );
        }
        user.version += 1;
        user.updatedAt = new Date().toISOString();
        return json(200, summary(user), { etag: etagOf(user) });
      });
    }
    if (sub === 'disable' && method === 'POST') {
      return write('users.disable', () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount)
          return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        if (!user.enabled)
          return json(200, summary(user), { etag: etagOf(user) });
        user.enabled = false;
        user.version += 1;
        user.updatedAt = new Date().toISOString();
        // Its time is stamped when the transaction commits: no ETag, as the admin API answers.
        return json(200, summary(user));
      });
    }
    if (sub === 'enable' && method === 'POST') {
      return security('users.enable', id, () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount)
          return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        if (!user.enabled) {
          user.enabled = true;
          user.version += 1;
          user.updatedAt = new Date().toISOString();
        }
        return json(200, summary(user), { etag: etagOf(user) });
      });
    }
    if (sub === undefined && method === 'DELETE') {
      return security('users.delete', id, () => {
        if (user === undefined) return new Response(null, { status: 204 });
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount)
          return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        users.splice(users.indexOf(user), 1);
        options.rolesGroups().forget(user.id);
        return new Response(null, { status: 204 });
      });
    }
    return (
      dataRoute(
        method,
        sub,
        subId,
        id,
        user,
        body,
        headers,
        query,
        write,
        security
      ) ??
      credentialRoute(method, sub, subId, id, user, body, headers, security)
    );
  }

  /**
   * A request on the account's sessions, consents, linked accounts or export (#699), or
   * `undefined`. An account the realm does not hold is 404, as is a session or a consent that is
   * not the account's; an admin's session or consent is not ended by a write (409). The sign-out everywhere refuses its classification (the account's version,
   * 428 or 412) before it asks an approval, as the admin API does.
   */
  function dataRoute(
    method: string,
    sub: string | undefined,
    subId: string | undefined,
    id: string,
    user: FakeUser | undefined,
    body: unknown,
    headers: Headers,
    query: URLSearchParams,
    write: (operation: string, run: () => Response) => AdministrationRoute,
    security: (
      operation: string,
      userId: string,
      run: () => Response
    ) => AdministrationRoute
  ): AdministrationRoute | undefined {
    const missing = () => problem(404, 'not_found', 'Not Found');
    const held = <T>(map: Map<string, T[]>): T[] => {
      const found = map.get(id);
      if (found !== undefined) return found;
      const fresh: T[] = [];
      map.set(id, fresh);
      return fresh;
    };
    if (sub === 'sessions' && subId === undefined && method === 'GET') {
      return write('users.sessions.list', () =>
        user === undefined ? missing() : pageOf(held(sessions), query)
      );
    }
    if (sub === 'sessions' && subId === 'revoke-all' && method === 'POST') {
      const check = () => {
        if (user === undefined) return missing();
        if (!emptyBody(body))
          return problem(400, 'invalid_request', 'Bad Request');
        return ifMatch(headers, user);
      };
      return {
        ...security('users.sessions.revokeAll', id, () => {
          const refused = check();
          if (refused !== undefined) return refused;
          const live = held(sessions);
          const endedSessions = live.length;
          live.length = 0;
          return json(200, { endedSessions });
        }),
        check,
      };
    }
    if (sub === 'sessions' && subId !== undefined && method === 'DELETE') {
      return write('users.sessions.delete', () => {
        if (user === undefined) return missing();
        if (!emptyBody(body))
          return problem(400, 'invalid_request', 'Bad Request');
        // An admin is signed out by the security operation alone.
        if (user.admin)
          return problem(409, 'administrator_sessions', 'Conflict');
        const live = held(sessions);
        const index = live.findIndex((entry) => entry.sessionId === subId);
        if (index === -1) return missing();
        live.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (sub === 'consents' && subId === undefined && method === 'GET') {
      return write('users.consents.list', () =>
        user === undefined ? missing() : pageOf(held(consents), query)
      );
    }
    if (sub === 'consents' && subId !== undefined && method === 'DELETE') {
      return write('users.consents.delete', () => {
        if (user === undefined) return missing();
        if (!emptyBody(body))
          return problem(400, 'invalid_request', 'Bad Request');
        if (user.admin)
          return problem(409, 'administrator_sessions', 'Conflict');
        const active = held(consents);
        const index = active.findIndex((entry) => entry.id === subId);
        if (index === -1) return missing();
        active.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (sub === 'required-actions' && subId === undefined && method === 'GET') {
      return write('users.requiredActions.list', () =>
        user === undefined ? missing() : pageOf(held(requiredActions), query)
      );
    }
    if (
      sub === 'required-actions' &&
      subId === undefined &&
      method === 'POST'
    ) {
      return write('users.requiredActions.add', () => {
        if (user === undefined) return missing();
        const request = (body ?? {}) as Record<string, unknown>;
        const action = request['action'];
        if (
          typeof body !== 'object' ||
          body === null ||
          Object.keys(request).some((member) => member !== 'action') ||
          typeof action !== 'string' ||
          !REQUIRED_ACTIONS.has(action)
        ) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        if (
          action === 'complete_profile' &&
          !options
            .profileFields(user.realmId)
            .some((field) => field.editor === 'user')
        ) {
          return problem(409, 'profile_schema_missing', 'Conflict');
        }
        const refused = requiredActionRefusal(user);
        if (refused !== undefined) return refused;
        const owed = held(requiredActions);
        if (
          options.askedMeanwhile === true &&
          !owed.some((entry) => entry.action === action)
        )
          owed.push({
            action,
            source: 'admin',
            requestedBy: { type: 'client', client_id: 'ci-deployer' },
            requestedAt: new Date().toISOString(),
          });
        const before = owed.find((entry) => entry.action === action);
        const entry = before ?? {
          action,
          source: 'admin' as const,
          requestedBy: { type: 'user' as const, userId: options.adminSubject },
          requestedAt: new Date().toISOString(),
        };
        if (before === undefined) owed.push(entry);
        return json(200, {
          ...entry,
          userId: user.id,
          changed: before === undefined,
        });
      });
    }
    if (
      sub === 'required-actions' &&
      subId !== undefined &&
      method === 'DELETE'
    ) {
      return write('users.requiredActions.delete', () => {
        if (user === undefined) return missing();
        if (!emptyBody(body))
          return problem(400, 'invalid_request', 'Bad Request');
        const refused = requiredActionRefusal(user);
        if (refused !== undefined) return refused;
        const owed = held(requiredActions);
        const index = owed.findIndex((entry) => entry.action === subId);
        if (index === -1) return missing();
        // Only a new password clears what the person reported.
        if (owed[index]?.source !== 'admin') {
          return problem(409, 'required_action_reported', 'Conflict');
        }
        owed.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (sub === 'linked-accounts' && subId === undefined && method === 'GET') {
      return write('users.linkedAccounts.list', () =>
        user === undefined ? missing() : pageOf(linkedAccountsOf(user), query)
      );
    }
    if (sub === 'export' && subId === undefined && method === 'GET') {
      return write('users.export', () =>
        user === undefined
          ? missing()
          : json(200, {
              format: 'qauth-user-export/1-rc.0',
              exportedAt: new Date().toISOString(),
              realmId: user.realmId,
              account: detail(user),
              consents: held(consents),
              linkedAccounts: linkedAccountsOf(user),
            })
      );
    }
    return undefined;
  }

  /**
   * A request on the account's credentials (#682, as the admin API serves them since #1323 and
   * #432), or `undefined`. Each refuses a service account's account and an admin's (409), as the
   * admin API does: an admin's credentials change through `admins.credentials.update`. As the
   * admin API does, a security operation refuses what its classification reads (the request's
   * body, the account's version, a service account's or an admin's account, a credential the
   * account does not hold, an enterprise subject's link the account takes none of) before it asks
   * an approval (`check`), and again once approved; what only its handler reads (a disabled
   * account, an address another account signs in with) only once approved.
   */
  function credentialRoute(
    method: string,
    sub: string | undefined,
    subId: string | undefined,
    id: string,
    user: FakeUser | undefined,
    body: unknown,
    headers: Headers,
    security: (
      operation: string,
      userId: string,
      run: () => Response,
      credentialId?: string
    ) => AdministrationRoute
  ): AdministrationRoute | undefined {
    const missing = () => problem(404, 'not_found', 'Not Found');
    /** The account, refused as a credential change refuses it, or the refusal. */
    const changeable = (versioned: boolean): FakeUser | Response => {
      if (user === undefined) return missing();
      if (versioned) {
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
      }
      if (user.serviceAccount)
        return problem(409, 'service_account', 'Conflict');
      if (user.admin)
        return problem(409, 'administrator_credentials', 'Conflict');
      return user;
    };
    /** The refusal of the account's classification, or `undefined` when it passes. */
    const classified = (): Response | undefined => {
      const account = changeable(true);
      return account instanceof Response ? account : undefined;
    };
    /**
     * A security operation whose classification `check` makes before the approval, and again
     * before `run`, which then holds the account.
     */
    const guarded = (
      operation: string,
      check: () => Response | undefined,
      run: (account: FakeUser) => Response,
      credentialId?: string
    ): AdministrationRoute => ({
      ...security(
        operation,
        id,
        () => check() ?? run(user as FakeUser),
        credentialId
      ),
      check,
    });
    /** Remove the credential `holds` picks, and answer the account. */
    const remove = (
      operation: string,
      holds: (credential: FakeCredential) => boolean,
      credentialId?: string
    ) =>
      guarded(
        operation,
        () =>
          classified() ??
          ((user as FakeUser).credentials.some(holds) ? undefined : missing()),
        (account) => {
          account.credentials.splice(account.credentials.findIndex(holds), 1);
          changed(account);
          return json(200, summary(account), { etag: etagOf(account) });
        },
        credentialId
      );
    if (sub === 'links' && subId === 'send' && method === 'POST') {
      return {
        operation: 'users.links.send',
        security: false,
        params: {},
        title: 'users.links.send',
        run: () => {
          // It takes no body but an empty object: an address in it is refused, never sent to.
          if (
            body !== undefined &&
            (typeof body !== 'object' ||
              body === null ||
              Object.keys(body).length > 0)
          ) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          const account = changeable(false);
          if (account instanceof Response) return account;
          if (!account.enabled)
            return problem(409, 'account_disabled', 'Conflict');
          if (contactOf(account) === null)
            return problem(409, 'no_contact_address', 'Conflict');
          // Mailed to the account's own address only when a mailbox proved it, or as the invitation
          // of an account that holds no credential yet (migration 0100).
          const hasPassword = account.credentials.some(
            (credential) => credential.type === 'password'
          );
          if (
            !(hasPassword && account.addressProved) &&
            !(!hasPassword && account.credentials.length === 0)
          ) {
            return problem(409, 'address_unproved', 'Conflict');
          }
          newLink(account, 'mail', INVITATION_MS / 60_000);
          changed(account);
          return json(200, summary(account), { etag: etagOf(account) });
        },
      };
    }
    if (sub === 'links' && subId === 'copy' && method === 'POST') {
      const asked = (body as { expiresInMinutes?: unknown } | null | undefined)
        ?.expiresInMinutes;
      const minutes = asked ?? COPIED_LINK_MINUTES.default;
      const valid =
        typeof minutes === 'number' &&
        Number.isInteger(minutes) &&
        minutes >= COPIED_LINK_MINUTES.min &&
        minutes <= COPIED_LINK_MINUTES.max;
      const check = () =>
        valid ? classified() : problem(400, 'invalid_request', 'Bad Request');
      return guarded('users.links.copy', check, (account) => {
        if (!account.enabled)
          return problem(409, 'account_disabled', 'Conflict');
        newLink(account, 'copy', minutes as number);
        changed(account);
        // The link's one copy: the fake keeps no token, as the admin API keeps only its hash.
        const token = crypto.randomUUID().replaceAll('-', '');
        return json(
          200,
          {
            user: summary(account),
            link: {
              url: `${options.issuer}/auth/pass?pass=${token}`,
              expiresAt: account.invitation?.expiresAt,
            },
          },
          { etag: etagOf(account) }
        );
      });
    }
    if (sub === 'identifiers' && subId === undefined && method === 'PUT') {
      const email = (body as { email?: unknown } | null | undefined)?.email;
      const check = () =>
        typeof email === 'string' && EMAIL.test(email.trim())
          ? classified()
          : problem(400, 'invalid_request', 'Bad Request');
      return guarded('users.identifiers.update', check, (account) => {
        const address = (email as string).trim().toLowerCase();
        const taken = users.some(
          (other) =>
            other !== account &&
            other.realmId === account.realmId &&
            other.credentials.some(
              (credential) =>
                credential.type === 'password' &&
                credential.identifier === address
            )
        );
        if (taken) return problem(409, 'identifier_taken', 'Conflict');
        const password = account.credentials.findIndex(
          (credential) => credential.type === 'password'
        );
        if (password === -1) {
          if (!account.enabled)
            return problem(409, 'account_disabled', 'Conflict');
          // An account with no password: its contact address, and a new set-up link mailed there.
          account.invitation = {
            address,
            delivery: 'mail',
            createdAt: new Date().toISOString(),
            expiresAt: new Date(Date.now() + INVITATION_MS).toISOString(),
            usedAt: null,
          };
          mails.push({
            realmId: account.realmId,
            userId: account.id,
            to: address,
          });
        } else {
          const held = account.credentials[password] as FakeCredential;
          if (held.identifier === address) {
            return json(200, summary(account), { etag: etagOf(account) });
          }
          account.credentials[password] = { ...held, identifier: address };
          // The new address is unconfirmed until its mailbox proves it.
          account.addressProved = false;
          // Any set-up or reset link stops working.
          account.invitation = null;
        }
        changed(account);
        return json(200, summary(account), { etag: etagOf(account) });
      });
    }
    if (sub === 'passkeys' && subId !== undefined && method === 'DELETE') {
      return remove(
        'users.passkeys.delete',
        (credential) =>
          credential.id === subId && credential.type === 'webauthn',
        subId
      );
    }
    if (sub === 'totp' && subId === undefined && method === 'DELETE') {
      return remove(
        'users.totp.delete',
        (credential) => credential.type === 'totp'
      );
    }
    if (
      sub === 'recovery-codes' &&
      subId === undefined &&
      method === 'DELETE'
    ) {
      const check = () =>
        classified() ??
        ((user as FakeUser).recoveryCodes === null ? missing() : undefined);
      return guarded('users.recoveryCodes.delete', check, (account) => {
        account.recoveryCodes = null;
        changed(account);
        return json(200, summary(account), { etag: etagOf(account) });
      });
    }
    if (
      sub === 'linked-accounts' &&
      subId !== undefined &&
      method === 'DELETE'
    ) {
      return remove(
        'users.linkedAccounts.delete',
        (credential) =>
          credential.id === subId &&
          !NOT_LINKED_TYPES.has(credential.type) &&
          !ID_JAG_TYPE.test(credential.type),
        subId
      );
    }
    if (sub === 'id-jag-subjects' && subId === undefined && method === 'POST') {
      const link = (body ?? {}) as { issuer?: unknown; subject?: unknown };
      const issuer =
        typeof link.issuer === 'string' ? link.issuer.replace(/\/$/, '') : '';
      const subject = typeof link.subject === 'string' ? link.subject : '';
      const check = () => {
        const refused = classified() ?? linkRefusal(user as FakeUser);
        if (refused !== undefined) return refused;
        // The issuer must be one ID_JAG_TRUSTED_ISSUERS lists; the subject, one line of text.
        if (
          issuer !== TRUSTED_ID_JAG_ISSUER ||
          subject === '' ||
          /\p{Cc}/u.test(subject)
        ) {
          return problem(422, 'unprocessable_content', 'Unprocessable Content');
        }
        return undefined;
      };
      return guarded('users.idJagSubjects.create', check, (account) => {
        const type = `oidc_${issuer}`;
        const holder = users.find(
          (other) =>
            other.realmId === account.realmId &&
            other.credentials.some(
              (credential) =>
                credential.type === type && credential.identifier === subject
            )
        );
        if (holder === account)
          return json(200, summary(account), { etag: etagOf(account) });
        if (holder !== undefined)
          return problem(409, 'id_jag_subject_taken', 'Conflict');
        account.credentials.push({
          id: crypto.randomUUID(),
          type,
          primary: false,
          disabled: false,
          identifier: subject,
          createdAt: new Date().toISOString(),
        });
        changed(account);
        return json(200, summary(account), { etag: etagOf(account) });
      });
    }
    if (
      sub === 'id-jag-subjects' &&
      subId !== undefined &&
      method === 'DELETE'
    ) {
      return remove(
        'users.idJagSubjects.delete',
        (credential) =>
          credential.id === subId && ID_JAG_TYPE.test(credential.type),
        subId
      );
    }
    return undefined;
  }

  /** Why no admin requires or clears an action of `user` (#700), or `undefined`. */
  function requiredActionRefusal(user: FakeUser): Response | undefined {
    if (user.serviceAccount) return problem(409, 'service_account', 'Conflict');
    if (user.admin)
      return problem(409, 'administrator_required_actions', 'Conflict');
    return undefined;
  }

  /**
   * Why no enterprise subject is linked to `account` as it stands, as the admin API's
   * `linkRefusalOf` says it, or `undefined`: its mailed invitation is open, or its password created
   * it and no mailbox proved its address (#641).
   */
  function linkRefusal(account: FakeUser): Response | undefined {
    const invitation = account.invitation;
    if (
      invitation !== null &&
      invitation.delivery === 'mail' &&
      invitation.usedAt === null &&
      Date.parse(invitation.expiresAt) > Date.now()
    ) {
      return problem(409, 'invitation_open', 'Conflict');
    }
    const createdByPassword = account.credentials.some(
      (credential) => credential.type === 'password' && credential.primary
    );
    return createdByPassword && !account.addressProved
      ? problem(409, 'account_unclaimed', 'Conflict')
      : undefined;
  }

  /** Every live session of the realm, newest first (#1510). */
  function liveSessions(realmId: string): FakeLiveSession[] {
    return users
      .filter((user) => user.realmId === realmId)
      .flatMap((user) => {
        const name = [user.firstName, user.lastName]
          .filter((part) => part !== null)
          .join(' ');
        return (sessions.get(user.id) ?? []).map((live) => ({
          kind: live.kind,
          user: { id: user.id, displayName: name === '' ? null : name },
          session: live,
        }));
      })
      .sort((a, b) => b.session.createdAt.localeCompare(a.session.createdAt));
  }

  return {
    route,
    liveSessions,
    endSessions(realmId, since) {
      const gone = liveSessions(realmId).filter(
        ({ session: live }) => since === null || live.lastSeenAt >= since
      );
      for (const { user, session: live } of gone) {
        const held = sessions.get(user.id) ?? [];
        sessions.set(
          user.id,
          held.filter((entry) => entry.sessionId !== live.sessionId)
        );
      }
      return gone;
    },
    accounts: (realmId) =>
      users.filter((user) => user.realmId === realmId).map(detail),
    mails: () => [...mails],
    exists: (realmId, userId) =>
      users.some((user) => user.id === userId && user.realmId === realmId),
    attributesOf(realmId, userId) {
      const user = users.find(
        (entry) => entry.id === userId && entry.realmId === realmId
      );
      return user === undefined
        ? undefined
        : Object.fromEntries(
            user.attributes.map((attribute) => [attribute.key, attribute.value])
          );
    },
    requireAction(realmId, userId, action, requestedBy) {
      const user = users.find(
        (entry) => entry.id === userId && entry.realmId === realmId
      );
      if (user === undefined || requiredActionRefusal(user) !== undefined)
        return 'skipped';
      const owed = requiredActions.get(userId) ?? [];
      requiredActions.set(userId, owed);
      if (owed.some((entry) => entry.action === action)) return 'pending';
      owed.push({
        action,
        source: 'admin',
        requestedBy,
        requestedAt: new Date().toISOString(),
      });
      return 'added';
    },
  };
}
