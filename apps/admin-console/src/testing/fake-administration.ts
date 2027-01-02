/**
 * TEST SUPPORT: the administration of admins (#1320) as the fake operator
 * realm (`fake-operator-realm.ts`) answers it, for the console's
 * administration screens (#679): `admins.*`, `adminGrants.*`,
 * `adminRoles.*`, `serviceAccounts.*`, every realm's policies with their
 * preview and their update (`fake-realm-policies.ts`, #695): the operator
 * realm's `admin.workloadIssuers` and every realm's mandatory two-admin set
 * (`admin.twoAdminMandatoryOperations`, #680) among them, a secret's sealed
 * value (`secrets.seal`), the security operations a set may name (`securityOperations.list`)
 * and a passkey's removal (`users.passkeys.delete`), the realm's brand logos
 * (`realms.brand.logos.*`, #695: `fake-brand-logos.ts`), the operation an
 * approval request of the approvals screen is for, a realm's accounts
 * (`users.*`, #681: `fake-users.ts`), and its roles and groups (`roles.*`,
 * `users.roles.*` and `groups.*`, #683: `fake-roles-groups.ts`), and its scope catalog
 * with the clients its picker lists (`scopes.*` and `clients.list`, #702: `fake-scopes.ts`), its
 * token mappers with their dry run (`mappers.*`, #704: `fake-mappers.ts`), and its events, their types and its retention (`events.list`, `eventTypes.list` and
 * `eventRetention.get`, #706: `fake-events.ts`), its webhooks with their delivery history
 * (`webhooks.*`, #1509: `fake-webhooks.ts`), and its realm file, exported, planned and
 * imported, a promotion from its paired sandbox among them (`realms.export` and
 * `realms.imports.*`, #707: `fake-realm-files.ts`). It holds a few accounts,
 * roles and service accounts per realm, with fixed dates, so a screen reads
 * the same on every run.
 *
 * {@link FakeAdministration.route} names the operation a request is, and
 * whether it is a security operation: the fake realm then runs it only with
 * an approved approval, as it does `clients.create`. The rules are the admin
 * API's, kept to what a screen shows: a refusal names the code the API
 * answers. Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

import { agentsTitleOf, createFakeAgents } from './fake-agents.ts';
import { createFakeBrandLogos, type FakePicture } from './fake-brand-logos.ts';
import { clientsTitleOf, createFakeClients } from './fake-clients.ts';
import { createFakeEvents, EVENT_TYPES } from './fake-events.ts';
import {
  COMPROMISED_KEY_ID,
  createFakeKeys,
  keysTitleOf,
} from './fake-keys.ts';
import { createFakeMappers, mappersTitleOf } from './fake-mappers.ts';
import { createFakeRealmFiles, realmFilesTitleOf } from './fake-realm-files.ts';
import { createFakeRealmPolicies } from './fake-realm-policies.ts';
import {
  createFakeRealmSessions,
  realmSessionsTitleOf,
} from './fake-realm-sessions.ts';
import {
  createFakeResourceServers,
  type FakeReviewNotice,
  resourceServersTitleOf,
} from './fake-resource-servers.ts';
import {
  createFakeRolesGroups,
  rolesGroupsTitleOf,
} from './fake-roles-groups.ts';
import { createFakeScopes, scopesTitleOf } from './fake-scopes.ts';
import {
  createFakeUpstreamProviders,
  upstreamProvidersTitleOf,
} from './fake-upstream-providers.ts';
import {
  ALAN_USER_ID,
  createFakeUsers,
  type FakeInvitationMail,
  type FakeProfileField,
  type FakeUsers,
  GRACE_USER_ID,
  MARY_USER_ID,
} from './fake-users.ts';
import { createFakeWebhooks, webhooksTitleOf } from './fake-webhooks.ts';

/** A role, as a grant names it. */
type FakeRoleReference =
  | { readonly builtIn: string }
  | { readonly customRoleId: string };

interface FakeGrant {
  readonly id: string;
  readonly role: FakeRoleReference;
  readonly targetRealmId: string | null;
  readonly createdAt: string;
}

interface FakeAccount {
  readonly id: string;
  readonly realmId: string;
  readonly kind: 'person' | 'service_account';
  enabled: boolean;
  readonly createdAt: string;
  readonly credentials: { readonly id: string; readonly type: string }[];
  grants: FakeGrant[];
  /** From when it approves, set as the admin API sets it; `null` when it approves nothing. */
  approvesFrom: string | null;
}

interface FakeRole {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  permissions: string[];
  disabled: boolean;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeServiceAccount {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  readonly userId: string;
  readonly client_id: string;
  enabled: boolean;
  readonly createdAt: string;
}

/** One request of the administration, as the fake realm runs it. */
export interface AdministrationRoute {
  /** The admin API operation, such as `admins.create`. */
  readonly operation: string;
  /** Whether it runs only with an approved approval. */
  readonly security: boolean;
  /** Its path parameters other than the realm, which an approval of it names. */
  readonly params: Readonly<Record<string, string>>;
  /** What its approval page calls it. */
  readonly title: string;
  /**
   * What the admin API refuses of a security operation before it asks an approval: its
   * classification (a body it refuses, the account's version, what the operation may not change).
   * `undefined` when it passes, or when there is no such check.
   */
  readonly check?: () => Response | undefined;
  /** Run it: the admin API's answer. */
  run(): Response;
}

export interface FakeAdministration {
  /** The administration request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query?: URLSearchParams
  ): AdministrationRoute | undefined;
  /** The realm's policies, as `realms.get` answers them. */
  policiesOf(realmId: string): Record<string, unknown>;
  /** Register a client from `clients.create`'s body (#701): its representation, its secret once. */
  createClient(realmId: string, body: unknown): Record<string, unknown>;
  /** The realm's stored brand logo of `scheme`, as `realms.brand.logos.list` shows it, or `null`. */
  brandLogoOf(
    realmId: string,
    scheme: 'light' | 'dark'
  ): Record<string, unknown> | null;
  /** The same logo with its bytes (#1599). */
  brandPictureOf(
    realmId: string,
    scheme: 'light' | 'dark'
  ): FakePicture | undefined;
  /** The realm's ETag, which a policy update names in `If-Match`. */
  etagOf(realmId: string): string;
  /** Raise the realm's version, as a change of the realm itself does (#1505). */
  raiseVersion(realmId: string): void;
  /** The admin accounts of a realm, as the admin API holds them. */
  accounts(realmId: string): readonly unknown[];
  /** The accounts of a realm (`users.*`, #681), as `users.get` answers them. */
  userAccounts(realmId: string): readonly Record<string, unknown>[];
  /** The set-up mails `users.create` sent, oldest first. */
  invitationMails(): readonly FakeInvitationMail[];
  /** The mails the admin API sent developers on an approval or a rejection (#705), oldest first. */
  reviewNotices(): readonly FakeReviewNotice[];
  /** The realm file `realmId` holds now (#707), as `realms.export` answers it. */
  realmFileOf(realmId: string): Record<string, unknown> | undefined;
  /** The bodies of the realm-file imports that ran (#707), oldest first. */
  appliedImports(): readonly Record<string, unknown>[];
  /** What an approval page calls `operation`, or `undefined` for one of no administration. */
  titleOf(operation: string): string | undefined;
  /**
   * How many approvals one request of `operation` on `realmId` needs, by the
   * two-admin rule as the admin API applies it (#521): 2 for an operation the
   * realm's mandatory set lists, and for a change of the set that does more
   * than add to it while it is not empty; 1 otherwise.
   */
  approvalsRequired(realmId: string, operation: string, body: unknown): 1 | 2;
  /**
   * Where the admin `accountId` stands towards approving on `realmId`: whether a live grant of
   * theirs lets them approve there, and from when (`approvesFrom`), or `undefined` for no admin.
   */
  approverOf(
    accountId: string,
    realmId: string
  ):
    | { readonly approves: boolean; readonly approvesFrom: string | null }
    | undefined;
  /** The approval page's lines of a request of `operation` with these path parameters. */
  fieldsOf(
    operation: string,
    params: Readonly<Record<string, string>>
  ): { readonly label: string; readonly value: string }[];
}

/** What the administration holds besides its seeds, each off by default. */
export interface FakeAdministrationSeeds {
  /** The tenant realm's own admin holds a second role, `editor`. */
  readonly tenantSecondRole?: boolean;
  /** The tenant realm has a second admin of its own, after the first in the list. */
  readonly tenantSecondAdmin?: boolean;
  /** The tenant realm has two custom roles, `auditor` and `log-reader`, which no admin holds. */
  readonly tenantCustomRoles?: boolean;
  /** The operator realm's second security admin may approve now: two admins can. */
  readonly secondAdminApproves?: boolean;
}

export interface FakeAdministrationOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The realm with no account (Globex), whose paired sandbox the end-to-end test promotes. */
  readonly emptyRealmId: string;
  /** The signed-in admin's account, in the operator realm. */
  readonly adminSubject: string;
  /** An operator-realm account whose grant names the tenant realm alone. */
  readonly acmeAdminSubject: string;
  /** The realm's issuer, which an enrolment link is under. */
  readonly issuer: string;
  readonly seeds: FakeAdministrationSeeds;
  /**
   * The operator realm has a second service account, and trusts a second workload issuer that acts as
   * it: a list still shows one once the first is gone. Default `false`.
   */
  readonly twoServiceAccounts?: boolean;
  /** See {@link FakeUsersOptions.askedMeanwhile}. */
  readonly askedMeanwhile?: boolean;
  /** Whether the server's Authority Tree is on, and serves the agents of a user (#1730). Default `true`. */
  readonly authorityTree?: boolean;
  /** The signed-in admin holds the role `viewer` alone: they may end no agent's sessions. Default `false`. */
  readonly viewer?: boolean;
}

/** The operator realm's second security admin, who approves once a week has passed. */
const SECOND_ADMIN_ACCOUNT = '6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f';

/** The built-in roles, and whether each lets its holder approve (`approvals.approve`). */
export const BUILT_IN_ROLES: Readonly<Record<string, boolean>> = {
  viewer: false,
  editor: false,
  'security-admin': true,
  'account-closer': false,
};

/** The permission that lets an admin approve another's request. */
const APPROVE_PERMISSION = 'approvals.approve';

/** The two-admin rule's wait before a new or changed admin approves: 7 days. */
const APPROVAL_WAIT_MS = 7 * 24 * 60 * 60 * 1000;

/** A custom role or service account name, as the admin API takes it. */
const NAME_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;

/** The JWK members a public key never has. */
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'];

/** An entry as the admin API shows it: without the realm, which its path names. */
function withoutRealm<T extends { readonly realmId: string }>(
  entry: T
): Omit<T, 'realmId'> {
  return Object.fromEntries(
    Object.entries(entry).filter(([member]) => member !== 'realmId')
  ) as Omit<T, 'realmId'>;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0002',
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
    headers: { 'content-type': 'application/json', ...headers },
  });

/** The approval page's title of each operation. */
const TITLES: Readonly<Record<string, string>> = {
  'admins.create': 'Add an admin',
  'admins.delete': 'Delete an admin account',
  'adminGrants.create': 'Grant an admin role',
  'adminGrants.delete': 'Remove an admin role',
  'adminRoles.create': 'Create an admin role',
  'adminRoles.update': 'Change an admin role',
  'adminRoles.delete': 'Delete an admin role',
  'serviceAccounts.create': 'Create a service account',
  'serviceAccounts.delete': 'Delete a service account',
  'serviceAccounts.disable': 'Disable a service account',
  'serviceAccounts.enable': 'Enable a service account',
  'realms.policies.update': 'Change the realm policies',
  'users.passkeys.delete': 'Remove a passkey',
  'users.enable': 'Enable an account',
  'users.delete': 'Delete an account',
  'users.totp.delete': 'Remove an authenticator app',
  'users.links.copy': 'Copy a set-up or reset link',
  'users.identifiers.update': "Change an account's email address",
  'users.recoveryCodes.delete': "Remove an account's recovery codes",
  'users.linkedAccounts.delete': 'Unlink an upstream or wallet account',
  'users.idJagSubjects.create': 'Link an enterprise subject',
  'users.idJagSubjects.delete': 'Unlink an enterprise subject',
  'users.sessions.revokeAll': 'Sign an account out everywhere',
};

/**
 * The security operations the fake lists (`securityOperations.list`): a few of
 * the admin API's, each with its description and effects, in its order.
 */
const SECURITY_OPERATIONS: readonly {
  readonly operation: string;
  readonly description: string;
  readonly effects: readonly string[];
}[] = [
  {
    operation: 'realms.policies.update',
    description: "Change a realm's policies.",
    effects: [
      'credential-path',
      'token-content',
      'posture-loosening',
      'administration',
    ],
  },
  {
    operation: 'realms.delete',
    description: 'Delete a realm.',
    effects: ['realm-lifecycle'],
  },
  {
    operation: 'users.delete',
    description: 'Delete an account.',
    effects: ['credential-path'],
  },
  {
    operation: 'users.passkeys.delete',
    description: 'Remove a passkey from an account.',
    effects: ['credential-path'],
  },
  {
    operation: 'users.totp.delete',
    description: "Remove an account's authenticator app.",
    effects: ['credential-path'],
  },
  {
    operation: 'clients.create',
    description: 'Register a client.',
    effects: ['token-content'],
  },
  {
    operation: 'clients.secrets.create',
    description: 'Add a secret to a client.',
    effects: ['token-content'],
  },
  {
    operation: 'admins.create',
    description: 'Add an admin.',
    effects: ['administration'],
  },
  {
    operation: 'adminGrants.create',
    description: 'Grant an admin a role.',
    effects: ['administration'],
  },
  {
    operation: 'adminGrants.delete',
    description: "Remove an admin's role.",
    effects: ['administration'],
  },
];

/** The labels of the approval page's lines, by path parameter. */
const FIELD_LABELS: Readonly<Record<string, string>> = {
  userId: 'Account',
  credentialId: 'Passkey',
  accountId: 'Admin',
  grantId: 'Role grant',
  roleId: 'Role',
  groupId: 'Group',
  scopeId: 'Scope',
  serviceAccountId: 'Service account',
  resourceServerId: 'Resource server',
  mapperId: 'Token mapper',
  provider: 'Identity provider',
  subscriptionId: 'Webhook',
  deliveryId: 'Delivery',
  kid: 'Key ID',
};

/** The administration's state, seeded with fixed dates. */
export function createFakeAdministration(
  options: FakeAdministrationOptions
): FakeAdministration {
  const {
    operatorRealmId,
    tenantRealmId,
    emptyRealmId,
    adminSubject,
    issuer,
    seeds,
  } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const accounts: FakeAccount[] = [
    {
      id: adminSubject,
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [
        { id: '3f1e2d3c-4b5a-4968-8776-655443322110', type: 'passkey' },
      ],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000001',
          role: { builtIn: 'security-admin' },
          targetRealmId: null,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: '2026-11-08T00:00:00.000Z',
    },
    {
      id: SECOND_ADMIN_ACCOUNT,
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [
        { id: '4a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d', type: 'passkey' },
      ],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000002',
          role: { builtIn: 'security-admin' },
          targetRealmId: operatorRealmId,
          createdAt: '2029-12-25T09:00:00.000Z',
        },
      ],
      // Granted a week before: it approves once the week is over.
      approvesFrom:
        seeds.secondAdminApproves === true
          ? '2026-11-08T00:00:00.000Z'
          : '2030-01-01T09:00:00.000Z',
    },
    {
      // A security admin of Acme alone, from the operator realm: the requester of the approvals
      // screen's end-to-end test, whose request on Acme no page of the operator realm shows.
      id: options.acmeAdminSubject,
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [
        { id: '6c4d5e6f-7a8b-4c9d-8e0f-2a3b4c5d6e7f', type: 'passkey' },
      ],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000006',
          role: { builtIn: 'security-admin' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: '2026-11-08T00:00:00.000Z',
    },
    {
      id: '8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b',
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000003',
          role: { customRoleId: 'b2000000-0000-4000-8000-000000000001' },
          targetRealmId: operatorRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    },
    {
      id: '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c',
      realmId: tenantRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [
        { id: '5b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e', type: 'passkey' },
      ],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000004',
          role: { builtIn: 'viewer' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
        ...(seeds.tenantSecondRole === true
          ? [
              {
                id: 'a1000000-0000-4000-8000-000000000007',
                role: { builtIn: 'editor' },
                targetRealmId: tenantRealmId,
                createdAt: SEEDED,
              },
            ]
          : []),
      ],
      approvesFrom: null,
    },
    ...(seeds.tenantSecondAdmin === true
      ? [
          {
            id: '0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d',
            realmId: tenantRealmId,
            kind: 'person' as const,
            enabled: true,
            createdAt: SEEDED,
            credentials: [],
            grants: [
              {
                id: 'a1000000-0000-4000-8000-000000000008',
                role: { builtIn: 'viewer' },
                targetRealmId: tenantRealmId,
                createdAt: SEEDED,
              },
            ],
            approvesFrom: null,
          },
        ]
      : []),
    {
      id: 'c3000000-0000-4000-8000-0000000000a1',
      realmId: operatorRealmId,
      kind: 'service_account',
      enabled: true,
      createdAt: SEEDED,
      credentials: [],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000005',
          role: { builtIn: 'editor' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    },
  ];
  const roles: FakeRole[] = [
    {
      id: 'b2000000-0000-4000-8000-000000000001',
      realmId: operatorRealmId,
      name: 'auditor',
      permissions: [
        'realms.read',
        'admins.read',
        'events.read',
        'approvals.read',
      ],
      disabled: false,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
    {
      id: 'b2000000-0000-4000-8000-000000000002',
      realmId: operatorRealmId,
      name: 'user-support',
      permissions: ['users.read', 'users.write'],
      disabled: true,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
    ...(seeds.tenantCustomRoles === true
      ? ['auditor', 'log-reader'].map((name, index) => ({
          id: `b2000000-0000-4000-8000-00000000001${index}`,
          realmId: tenantRealmId,
          name,
          permissions: ['admins.read', 'events.read'],
          disabled: false,
          createdAt: SEEDED,
          updatedAt: SEEDED,
        }))
      : []),
  ];
  const serviceAccounts: FakeServiceAccount[] = [
    {
      id: 'd4000000-0000-4000-8000-000000000001',
      realmId: operatorRealmId,
      name: 'ci-deployer',
      userId: 'c3000000-0000-4000-8000-0000000000a1',
      client_id: 'ci-deployer',
      enabled: true,
      createdAt: SEEDED,
    },
  ];
  if (options.twoServiceAccounts === true) {
    const userId = 'c3000000-0000-4000-8000-0000000000a2';
    serviceAccounts.push({
      id: 'd4000000-0000-4000-8000-000000000002',
      realmId: operatorRealmId,
      name: 'nightly-backup',
      userId,
      client_id: 'nightly-backup',
      enabled: true,
      createdAt: SEEDED,
    });
    accounts.push({
      id: userId,
      realmId: operatorRealmId,
      kind: 'service_account',
      enabled: true,
      createdAt: SEEDED,
      credentials: [],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000021',
          role: { builtIn: 'viewer' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    });
  }
  // Every realm's policies (#695), from the settings metadata's defaults. The operator realm
  // trusts one CI issuer, and makes deleting an account's passkey or authenticator app two-admin:
  // ADR-019's first examples of an operation a realm makes two-admin.
  const policies = createFakeRealmPolicies({
    realmIds: [operatorRealmId, tenantRealmId],
    securityOperations: SECURITY_OPERATIONS.map((entry) => entry.operation),
  });
  // The tenant realm's user profile schema (#697): a choice an admin edits, a date and a text the
  // person edits. The operator realm has no field, as a realm from before the default, the person's
  // display name (#1094).
  policies.seed(operatorRealmId, 'userProfile.fields', []);
  policies.seed(tenantRealmId, 'userProfile.fields', [
    {
      name: 'department',
      label: 'Department',
      help: 'The team the account works in.',
      type: 'choice',
      required: true,
      editor: 'admin',
      validators: [
        {
          kind: 'options',
          options: [
            { value: 'eng', label: 'Engineering' },
            { value: 'ops', label: 'Operations' },
          ],
        },
      ],
    },
    {
      name: 'startDate',
      label: 'Start date',
      help: null,
      type: 'date',
      required: false,
      editor: 'admin',
      validators: [{ kind: 'dateRange', min: '2000-01-01', max: null }],
    },
    {
      name: 'pronouns',
      label: 'Pronouns',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [{ kind: 'length', min: 1, max: 32 }],
    },
  ]);
  policies.seed(operatorRealmId, 'admin.workloadIssuers', [
    {
      issuer: 'https://token.actions.githubusercontent.com',
      audience: 'qauth-admin',
      subject: 'repo:acme/infra:ref:refs/heads/main',
      serviceAccount: 'ci-deployer',
    },
    ...(options.twoServiceAccounts === true
      ? [
          {
            issuer: 'https://gitlab.example.com',
            audience: 'qauth-backup',
            subject: 'project_path:acme/backup:*',
            serviceAccount: 'nightly-backup',
          },
        ]
      : []),
  ]);
  // Acme's environment ceiling is laxer than production (#696), so a check can tighten it.
  policies.seed(tenantRealmId, 'posture.maxEnvironmentLaxity', 'development');
  policies.seed(operatorRealmId, 'admin.twoAdminMandatoryOperations', [
    'users.passkeys.delete',
    'users.totp.delete',
  ]);
  /** The operations the realm's two-admin set names. */
  const mandatoryOf = (realmId: string): string[] => {
    const value = policies.valueOf(
      realmId,
      'admin.twoAdminMandatoryOperations'
    );
    return Array.isArray(value) ? (value as string[]) : [];
  };
  const etags = new Map<string, number>();
  // Every realm's brand logos (#695): none until a test uploads one.
  const brandLogos = createFakeBrandLogos();
  // The realm's profile schema (#697), as its policies store it.
  const profileFields = (realmId: string): FakeProfileField[] => {
    const fields = policies.valueOf(realmId, 'userProfile.fields');
    return Array.isArray(fields) ? (fields as FakeProfileField[]) : [];
  };
  // The roles and groups read the accounts, and the accounts them: each reads the other lazily.
  const rolesGroups = createFakeRolesGroups({
    asksProfileOfPeople: (realmId) =>
      profileFields(realmId).some((field) => field.editor === 'user'),
    operatorRealmId,
    tenantRealmId,
    accountExists: (realmId, userId) => users.exists(realmId, userId),
    adminSubject,
    requireAction: (realmId, userId, action, requestedBy) =>
      users.requireAction(realmId, userId, action, requestedBy),
  });
  // Every realm's scope catalog (#702).
  const scopes = createFakeScopes({ operatorRealmId, tenantRealmId });
  // Every realm's resource servers (#705): Grace's and Alan's in the operator realm, Mary's in Acme.
  const resourceServers = createFakeResourceServers({
    operatorRealmId,
    tenantRealmId,
    operatorDevelopers: [GRACE_USER_ID, ALAN_USER_ID],
    tenantDeveloper: MARY_USER_ID,
  });
  // Every realm's clients (#701), which the scope catalog's client picker lists too (#702).
  const clients = createFakeClients({
    operatorRealmId,
    tenantRealmId,
    policiesOf: (realmId) => policies.representation(realmId),
    roleOf: (realmId, roleId) => rolesGroups.referenceOf(realmId, roleId),
  });
  // Every realm's token mappers (#704), attached to its clients and scopes, run on its accounts.
  const mappers = createFakeMappers({
    operatorRealmId,
    clientExists: (realmId, clientId) => clients.has(realmId, clientId),
    scopeExists: (realmId, scope) => scopes.has(realmId, scope),
    approvedResources: (realmId) => resourceServers.approved(realmId),
    attributesOf: (realmId, userId) => users.attributesOf(realmId, userId),
    groupsOf: (realmId, userId) => rolesGroups.groupsOf(realmId, userId),
    rolesOf: (realmId, userId, clientId) =>
      rolesGroups.rolesOf(realmId, userId, clientId),
  });
  // Every realm's realm file, with the paired sandboxes of Acme and Globex (#707).
  const realmFiles = createFakeRealmFiles({
    operatorRealmId,
    tenantRealmId,
    emptyRealmId,
  });
  // Every realm's events, read only (#706): the second approver is the second security admin.
  const events = createFakeEvents({
    operatorRealmId,
    adminSubject,
    secondAdminSubject: SECOND_ADMIN_ACCOUNT,
  });
  // Every realm's identity providers, with their mappers, and the installed plugins (#714).
  const upstreamProviders = createFakeUpstreamProviders({
    operatorRealmId,
    tenantRealmId,
    issuerOf: (realmId) =>
      realmId === operatorRealmId
        ? issuer
        : realmId === tenantRealmId
          ? 'https://acme.example'
          : 'https://globex.example',
    profileFields: (realmId) => {
      const fields = policies.valueOf(realmId, 'userProfile.fields');
      return Array.isArray(fields)
        ? (fields as FakeProfileField[]).map((field) => field.name)
        : [];
    },
  });
  // Every realm's webhooks, with what each one sent (#1509).
  const webhooks = createFakeWebhooks({
    operatorRealmId,
    adminSubject,
    catalog: EVENT_TYPES,
  });
  const users: FakeUsers = createFakeUsers({
    operatorRealmId,
    tenantRealmId,
    adminSubject,
    issuer,
    rolesGroups: () => rolesGroups,
    profileFields,
    askedMeanwhile: options.askedMeanwhile === true,
  });
  // The users' agents, while the Authority Tree is on (#1730).
  const agents =
    options.authorityTree === false
      ? undefined
      : createFakeAgents({
          operatorRealmId,
          tenantRealmId,
          hasUser: (realmId, userId) =>
            users.accounts(realmId).some((user) => user['id'] === userId),
          mayRevoke: options.viewer !== true,
        });
  // Every realm's sessions, the accounts' own while they are live, and its sign-outs (#1510).
  const realmSessions = createFakeRealmSessions({
    operatorRealmId,
    adminSubject,
    retiredKid: COMPROMISED_KEY_ID,
    live: (realmId) => users.liveSessions(realmId),
    end: (realmId, since) => users.endSessions(realmId, since),
  });
  // Every realm's keys, whose retirement signs out the sessions they served (#1510).
  const keys = createFakeKeys({
    operatorRealmId,
    tenantRealmId,
    sessionsSince: (realmId, since) =>
      users
        .liveSessions(realmId)
        .filter(({ session }) => session.lastSeenAt >= since).length,
    signOut: (realmId, kid, since) => ({
      ...realmSessions.retired(realmId, kid, since),
    }),
  });

  const etagOf = (realmId: string): string =>
    `"realm-${realmId}-${etags.get(realmId) ?? 0}"`;
  const raiseVersion = (realmId: string): void => {
    etags.set(realmId, (etags.get(realmId) ?? 0) + 1);
  };

  /** Whether the role a grant names lets its holder approve. */
  function approves(role: FakeRoleReference): boolean {
    if ('builtIn' in role) return BUILT_IN_ROLES[role.builtIn] === true;
    const custom = roles.find(
      (candidate) => candidate.id === role.customRoleId
    );
    return (
      custom !== undefined &&
      !custom.disabled &&
      custom.permissions.includes(APPROVE_PERMISSION)
    );
  }

  /** A grant's role as the admin API represents it: a custom role with its name and state. */
  function roleRepresentation(
    role: FakeRoleReference
  ): Record<string, unknown> {
    if ('builtIn' in role) return { builtIn: role.builtIn };
    const custom = roles.find(
      (candidate) => candidate.id === role.customRoleId
    );
    return {
      customRoleId: role.customRoleId,
      name: custom?.name ?? null,
      disabled: custom?.disabled ?? false,
    };
  }

  /**
   * The account as the admin API represents it on the realm of the path: its `approvesFrom`
   * only where a grant of it that approves covers that realm.
   */
  function representation(
    account: FakeAccount,
    pathRealmId: string
  ): Record<string, unknown> {
    return {
      id: account.id,
      realmId: account.realmId,
      kind: account.kind,
      enabled: account.enabled,
      createdAt: account.createdAt,
      credentials: account.credentials,
      grants: account.grants.map((grant) => ({
        id: grant.id,
        role: roleRepresentation(grant.role),
        targetRealmId: grant.targetRealmId,
        createdAt: grant.createdAt,
      })),
      approvesFrom:
        approverOf(account.id, pathRealmId)?.approves === true
          ? account.approvesFrom
          : null,
    };
  }

  /** The role a request names, checked as the admin API does: `undefined` when it is refused. */
  function roleOf(
    realmId: string,
    body: Record<string, unknown>
  ): FakeRoleReference | undefined {
    const role = body['role'] as Record<string, unknown> | undefined;
    if (role === undefined || role === null) return undefined;
    if (
      typeof role['builtIn'] === 'string' &&
      Object.hasOwn(BUILT_IN_ROLES, role['builtIn'])
    ) {
      return { builtIn: role['builtIn'] };
    }
    const custom = roles.find(
      (candidate) => candidate.id === role['customRoleId']
    );
    if (custom === undefined || custom.realmId !== realmId) return undefined;
    return { customRoleId: custom.id };
  }

  /** The grant a request asks for, or a refusal. */
  function grantOf(realmId: string, body: unknown): FakeGrant | Response {
    if (typeof body !== 'object' || body === null)
      return problem(400, 'invalid_request', 'Bad Request');
    const request = body as Record<string, unknown>;
    const role = roleOf(realmId, request);
    if (role === undefined)
      return problem(422, 'unknown_role', 'Unprocessable Content');
    const everyRealm = request['everyRealm'] === true;
    const target =
      typeof request['targetRealmId'] === 'string'
        ? request['targetRealmId']
        : realmId;
    if (everyRealm && (realmId !== operatorRealmId || !('builtIn' in role))) {
      return problem(422, 'grant_target_refused', 'Unprocessable Content');
    }
    if (!everyRealm && realmId !== operatorRealmId && target !== realmId) {
      return problem(422, 'grant_target_refused', 'Unprocessable Content');
    }
    return {
      id: crypto.randomUUID(),
      role,
      targetRealmId: everyRealm ? null : target,
      createdAt: new Date().toISOString(),
    };
  }

  function listed<T>(items: readonly T[]): Response {
    return json(200, { items, nextCursor: null });
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams = new URLSearchParams()
  ): AdministrationRoute | undefined {
    const [resource, id, sub, subId] = rest;
    const security = (
      operation: string,
      params: Record<string, string>,
      run: () => Response
    ) => ({
      operation,
      security: true,
      params,
      title: TITLES[operation] ?? operation,
      run,
    });
    const read = (operation: string, run: () => Response) => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    const operatorOnly = () => problem(404, 'not_found', 'Not Found');

    if (resource === 'admins' && id === undefined && method === 'GET') {
      return read('admins.list', () =>
        listed(
          accounts
            .filter(
              (account) =>
                account.realmId === realmId && account.grants.length > 0
            )
            .map((account) => representation(account, realmId))
        )
      );
    }
    if (resource === 'admins' && id === undefined && method === 'POST') {
      return security('admins.create', {}, () => {
        const grant = grantOf(realmId, body);
        if (grant instanceof Response) return grant;
        const minutes =
          (body as { expiresInMinutes?: number }).expiresInMinutes ?? 60;
        const now = Date.now();
        const account: FakeAccount = {
          id: crypto.randomUUID(),
          realmId,
          kind: 'person',
          enabled: true,
          createdAt: new Date(now).toISOString(),
          credentials: [],
          grants: [grant],
          approvesFrom: approves(grant.role)
            ? new Date(now + APPROVAL_WAIT_MS).toISOString()
            : null,
        };
        accounts.push(account);
        return json(201, {
          admin: representation(account, realmId),
          enrolment: {
            url: `${issuer}/enrol#token=fake-enrolment-${account.id}`,
            expiresAt: new Date(now + minutes * 60_000).toISOString(),
          },
        });
      });
    }
    if (
      resource === 'admins' &&
      id !== undefined &&
      sub === undefined &&
      method === 'DELETE'
    ) {
      return security('admins.delete', { accountId: id }, () => {
        const index = accounts.findIndex(
          (account) => account.id === id && account.realmId === realmId
        );
        if (index === -1) return new Response(null, { status: 204 });
        const account = accounts[index] as FakeAccount;
        if (account.grants.length > 0 || account.kind === 'service_account') {
          return problem(409, 'admin_has_grants', 'Conflict');
        }
        accounts.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (resource === 'admins' && id !== undefined && sub === 'grants') {
      const account = accounts.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (subId === undefined && method === 'POST') {
        return security('adminGrants.create', { accountId: id }, () => {
          if (account === undefined)
            return problem(404, 'not_found', 'Not Found');
          const grant = grantOf(realmId, body);
          if (grant instanceof Response) return grant;
          if (
            account.grants.some(
              (held) =>
                JSON.stringify(held.role) === JSON.stringify(grant.role) &&
                held.targetRealmId === grant.targetRealmId
            )
          ) {
            return problem(409, 'grant_exists', 'Conflict');
          }
          account.grants.push(grant);
          if (account.kind === 'person' && approves(grant.role)) {
            account.approvesFrom = new Date(
              Date.now() + APPROVAL_WAIT_MS
            ).toISOString();
          }
          return json(201, representation(account, realmId));
        });
      }
      if (subId !== undefined && method === 'DELETE') {
        return security(
          'adminGrants.delete',
          { accountId: id, grantId: subId },
          () => {
            if (account !== undefined) {
              account.grants = account.grants.filter(
                (grant) => grant.id !== subId
              );
              if (!account.grants.some((grant) => approves(grant.role)))
                account.approvesFrom = null;
            }
            return new Response(null, { status: 204 });
          }
        );
      }
    }
    if (resource === 'admin-roles') {
      if (id === undefined && method === 'GET') {
        return read('adminRoles.list', () =>
          listed(
            roles.filter((role) => role.realmId === realmId).map(withoutRealm)
          )
        );
      }
      if (id === undefined && method === 'POST') {
        return security('adminRoles.create', {}, () => {
          const { name, permissions } = (body ?? {}) as {
            name?: unknown;
            permissions?: unknown;
          };
          if (
            typeof name !== 'string' ||
            !NAME_PATTERN.test(name) ||
            !Array.isArray(permissions)
          ) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          if (
            roles.some((role) => role.realmId === realmId && role.name === name)
          ) {
            return problem(409, 'role_exists', 'Conflict');
          }
          const now = new Date().toISOString();
          const role: FakeRole = {
            id: crypto.randomUUID(),
            realmId,
            name,
            permissions: permissions as string[],
            disabled: false,
            createdAt: now,
            updatedAt: now,
          };
          roles.push(role);
          return json(201, withoutRealm(role), {
            etag: `"role-${role.id}-${role.updatedAt}"`,
          });
        });
      }
      const role = roles.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (id !== undefined && method === 'PATCH') {
        return security('adminRoles.update', { roleId: id }, () => {
          if (role === undefined) return problem(404, 'not_found', 'Not Found');
          const patch = (body ?? {}) as {
            permissions?: string[];
            disabled?: boolean;
          };
          if (patch.permissions !== undefined)
            role.permissions = [...patch.permissions];
          if (patch.disabled !== undefined) role.disabled = patch.disabled;
          role.updatedAt = new Date().toISOString();
          return json(200, withoutRealm(role));
        });
      }
      if (id !== undefined && method === 'DELETE') {
        return security('adminRoles.delete', { roleId: id }, () => {
          if (role === undefined) return new Response(null, { status: 204 });
          const granted = accounts.some((account) =>
            account.grants.some(
              (grant) =>
                'customRoleId' in grant.role &&
                grant.role.customRoleId === role.id
            )
          );
          if (granted) return problem(409, 'role_in_use', 'Conflict');
          roles.splice(roles.indexOf(role), 1);
          return new Response(null, { status: 204 });
        });
      }
    }
    if (resource === 'service-accounts') {
      if (id === undefined && method === 'GET') {
        return read('serviceAccounts.list', () =>
          realmId !== operatorRealmId
            ? operatorOnly()
            : listed(
                serviceAccounts
                  .filter((account) => account.realmId === realmId)
                  .map(withoutRealm)
              )
        );
      }
      if (id === undefined && method === 'POST') {
        return security('serviceAccounts.create', {}, () => {
          if (realmId !== operatorRealmId) return operatorOnly();
          const request = (body ?? {}) as Record<string, unknown>;
          const { name, client_id: clientId, jwks, jwksUri } = request;
          if (
            typeof name !== 'string' ||
            !NAME_PATTERN.test(name) ||
            typeof clientId !== 'string'
          ) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          if ((jwks === undefined) === (jwksUri === undefined)) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          const keys = (jwks as { keys?: unknown } | undefined)?.keys;
          if (
            jwks !== undefined &&
            (!Array.isArray(keys) ||
              keys.some(
                (key) =>
                  typeof key !== 'object' ||
                  key === null ||
                  PRIVATE_MEMBERS.some((member) => Object.hasOwn(key, member))
              ))
          ) {
            return problem(400, 'invalid_jwks', 'Bad Request');
          }
          if (
            serviceAccounts.some(
              (account) =>
                account.name === name || account.client_id === clientId
            )
          ) {
            return problem(409, 'service_account_exists', 'Conflict');
          }
          const now = new Date().toISOString();
          const account: FakeServiceAccount = {
            id: crypto.randomUUID(),
            realmId,
            name,
            userId: crypto.randomUUID(),
            client_id: clientId,
            enabled: true,
            createdAt: now,
          };
          serviceAccounts.push(account);
          accounts.push({
            id: account.userId,
            realmId,
            kind: 'service_account',
            enabled: true,
            createdAt: now,
            credentials: [],
            grants: [],
            approvesFrom: null,
          });
          return json(201, withoutRealm(account));
        });
      }
      const account = serviceAccounts.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (id !== undefined && sub === undefined && method === 'DELETE') {
        return security(
          'serviceAccounts.delete',
          { serviceAccountId: id },
          () => {
            if (account === undefined)
              return new Response(null, { status: 204 });
            serviceAccounts.splice(serviceAccounts.indexOf(account), 1);
            const index = accounts.findIndex(
              (candidate) => candidate.id === account.userId
            );
            if (index !== -1) accounts.splice(index, 1);
            return new Response(null, { status: 204 });
          }
        );
      }
      if (
        id !== undefined &&
        (sub === 'disable' || sub === 'enable') &&
        method === 'POST'
      ) {
        const operation =
          sub === 'disable'
            ? 'serviceAccounts.disable'
            : 'serviceAccounts.enable';
        return security(operation, { serviceAccountId: id }, () => {
          if (account === undefined)
            return problem(404, 'not_found', 'Not Found');
          account.enabled = sub === 'enable';
          const held = accounts.find(
            (candidate) => candidate.id === account.userId
          );
          if (held !== undefined) held.enabled = account.enabled;
          return json(200, withoutRealm(account));
        });
      }
    }
    if (resource === 'policies') {
      const diff = policies.diff(realmId, body ?? {});
      const refusal = () =>
        diff.kind === 'refused'
          ? problem(
              diff.status,
              diff.code,
              diff.status === 400 ? 'Bad Request' : 'Unprocessable Content'
            )
          : undefined;
      const changes = diff.kind === 'diff' ? diff.changes : [];
      const securityChange =
        diff.kind === 'refused' || diff.class === 'security';
      if (id === 'preview' && method === 'POST') {
        return read('realms.policies.preview', () => {
          const refused = refusal();
          if (refused !== undefined) return refused;
          const required = approvalsRequired(
            realmId,
            'realms.policies.update',
            body
          );
          return json(200, {
            etag: etagOf(realmId),
            class: securityChange ? 'security' : 'write',
            effects: [...new Set(changes.flatMap((change) => change.effects))],
            permissions: securityChange
              ? ['realms.policies.security']
              : ['realms.policies.write'],
            scopes: securityChange
              ? ['qauth:admin:security']
              : ['qauth:admin:write'],
            approvalRequired: securityChange,
            twoAdmin: securityChange
              ? required === 2
                ? 'mandatory'
                : 'recommended'
              : null,
            eligibleApprovers: securityChange ? 1 : null,
            changes,
          });
        });
      }
      if (id === undefined && method === 'PATCH') {
        // A patch whose every change is a write runs at once, as the admin API runs it: only a
        // security change asks for an approval.
        const update = () => {
          const ifMatch = headers.get('if-match');
          if (ifMatch !== '*' && ifMatch !== etagOf(realmId)) {
            return problem(412, 'precondition_failed', 'Precondition Failed');
          }
          const refused = refusal();
          if (refused !== undefined) return refused;
          if (diff.kind === 'diff') diff.apply();
          raiseVersion(realmId);
          return json(
            200,
            { id: realmId, policies: policiesOf(realmId) },
            { etag: etagOf(realmId) }
          );
        };
        return {
          ...(securityChange
            ? security('realms.policies.update', {}, update)
            : {
                ...read('realms.policies.update', update),
                title: TITLES['realms.policies.update'] ?? '',
              }),
          check: refusal,
        };
      }
    }
    if (resource === 'secrets' && id === 'seal' && method === 'POST') {
      return read('secrets.seal', () => {
        const request = (body ?? {}) as Record<string, unknown>;
        const { operation, member, params, value } = request;
        if (
          typeof operation !== 'string' ||
          typeof member !== 'string' ||
          typeof value !== 'string' ||
          value === ''
        ) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        // An identity provider's client secret (#714), sealed for its own operation.
        const clientSecret = upstreamProviders.seal(
          realmId,
          operation,
          member,
          params
        );
        if (clientSecret !== undefined) {
          return json(200, { operation, member, sealed: clientSecret });
        }
        if (
          operation !== 'realms.policies.update' ||
          member !== '/mail/smtp/password'
        ) {
          return problem(422, 'not_a_secret_member', 'Unprocessable Content');
        }
        // The value is never kept: the fake keeps only that it sealed one.
        return json(200, {
          operation,
          member,
          sealed: policies.seal(realmId, operation, member),
        });
      });
    }
    if (
      resource === 'security-operations' &&
      id === undefined &&
      method === 'GET'
    ) {
      return read('securityOperations.list', () => listed(SECURITY_OPERATIONS));
    }
    // An admin's passkey, as the approvals screen's requests remove it (#680); any other account's
    // passkey is the users screens' (#682, `fake-users.ts`).
    const adminAccount = accounts.some(
      (candidate) => candidate.id === id && candidate.realmId === realmId
    );
    if (
      resource === 'users' &&
      id !== undefined &&
      sub === 'passkeys' &&
      subId !== undefined &&
      adminAccount
    ) {
      if (method === 'DELETE') {
        return security(
          'users.passkeys.delete',
          { userId: id, credentialId: subId },
          () => {
            const account = accounts.find(
              (candidate) =>
                candidate.id === id && candidate.realmId === realmId
            );
            if (account === undefined)
              return problem(404, 'not_found', 'Not Found');
            const index = account.credentials.findIndex(
              (credential) => credential.id === subId
            );
            if (index === -1) return problem(404, 'not_found', 'Not Found');
            account.credentials.splice(index, 1);
            return json(200, {
              id: account.id,
              credentials: account.credentials,
            });
          }
        );
      }
    }
    // A realm's brand logos (#695): writes, which run at once.
    const logo = brandLogos.route(method, rest, realmId, body, headers);
    if (logo !== undefined) return read(logo.operation, logo.run);
    // A realm's keys and its sessions (#1510), its realm file (#707), its events (#706), its
    // clients (#701), its scope catalog (#702), its token mappers (#704), its identity providers
    // (#714), its webhooks (#1509), its resource servers (#705), its roles and groups (#683), its
    // users' agents (#1730), then its accounts (#681).
    return (
      keys.route(method, rest, realmId, body, headers) ??
      realmSessions.route(
        method,
        rest,
        realmId,
        body,
        query ?? new URLSearchParams()
      ) ??
      realmFiles.route(method, rest, realmId, body, headers) ??
      events.route(method, rest, realmId, query ?? new URLSearchParams()) ??
      clients.route(
        method,
        rest,
        realmId,
        body,
        headers,
        query ?? new URLSearchParams()
      ) ??
      scopes.route(method, rest, realmId, body, headers) ??
      mappers.route(
        method,
        rest,
        realmId,
        body,
        headers,
        query ?? new URLSearchParams()
      ) ??
      upstreamProviders.route(method, rest, realmId, body, headers) ??
      webhooks.route(
        method,
        rest,
        realmId,
        body,
        headers,
        query ?? new URLSearchParams()
      ) ??
      resourceServers.route(
        method,
        rest,
        realmId,
        body,
        headers,
        query ?? new URLSearchParams()
      ) ??
      rolesGroups.route(method, rest, realmId, body, headers, query) ??
      agents?.route(
        method,
        rest,
        realmId,
        headers,
        query ?? new URLSearchParams()
      ) ??
      users.route(method, rest, realmId, body, headers, query)
    );
  }

  function policiesOf(realmId: string): Record<string, unknown> {
    return policies.representation(realmId);
  }

  function approvalsRequired(
    realmId: string,
    operation: string,
    body: unknown
  ): 1 | 2 {
    const mandatory = mandatoryOf(realmId);
    if (operation === 'realms.policies.update') {
      const admin = (
        body as { admin?: Record<string, unknown> } | null | undefined
      )?.admin;
      if (
        admin !== undefined &&
        Object.hasOwn(admin, 'twoAdminMandatoryOperations')
      ) {
        const value = admin['twoAdminMandatoryOperations'];
        const after = new Set(Array.isArray(value) ? (value as string[]) : []);
        if (mandatory.some((entry) => !after.has(entry))) return 2;
        if (
          Object.keys(admin).length === 1 &&
          Object.keys(body as object).length === 1
        )
          return 1;
      }
    }
    return mandatory.includes(operation) ? 2 : 1;
  }

  function approverOf(
    accountId: string,
    realmId: string
  ):
    | { readonly approves: boolean; readonly approvesFrom: string | null }
    | undefined {
    const account = accounts.find((candidate) => candidate.id === accountId);
    if (account === undefined) return undefined;
    const covers = (grant: FakeGrant) =>
      grant.targetRealmId === null ||
      grant.targetRealmId === realmId ||
      (grant.targetRealmId === account.realmId && account.realmId === realmId);
    return {
      approves:
        account.kind === 'person' &&
        account.enabled &&
        account.approvesFrom !== null &&
        account.grants.some((grant) => covers(grant) && approves(grant.role)),
      approvesFrom: account.approvesFrom,
    };
  }

  return {
    route,
    policiesOf,
    createClient: clients.create,
    brandLogoOf: brandLogos.logoOf,
    brandPictureOf: brandLogos.pictureOf,
    etagOf,
    raiseVersion,
    accounts: (realmId) =>
      accounts
        .filter((account) => account.realmId === realmId)
        .map((account) => representation(account, realmId)),
    userAccounts: (realmId) => users.accounts(realmId),
    realmFileOf: (realmId) => realmFiles.fileOf(realmId),
    appliedImports: () => realmFiles.applied(),
    invitationMails: () => users.mails(),
    reviewNotices: () => resourceServers.notices(),
    titleOf: (operation) =>
      Object.hasOwn(TITLES, operation)
        ? TITLES[operation]
        : (rolesGroupsTitleOf(operation) ??
          scopesTitleOf(operation) ??
          mappersTitleOf(operation) ??
          upstreamProvidersTitleOf(operation) ??
          webhooksTitleOf(operation) ??
          resourceServersTitleOf(operation) ??
          clientsTitleOf(operation) ??
          keysTitleOf(operation) ??
          realmSessionsTitleOf(operation) ??
          realmFilesTitleOf(operation) ??
          agentsTitleOf(operation)),
    approvalsRequired,
    approverOf,
    fieldsOf: (operation, params) => {
      if (operation === 'agents.revoke')
        return agents?.fieldsOf(params['agentId'] ?? '') ?? [];
      return Object.entries(params).map(([name, value]) => ({
        // The credential a removal names: a passkey's, or another's (#682).
        label:
          name === 'credentialId' && operation !== 'users.passkeys.delete'
            ? 'Credential'
            : (FIELD_LABELS[name] ?? name),
        value,
      }));
    },
  };
}
