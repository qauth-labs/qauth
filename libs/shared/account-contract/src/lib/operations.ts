import type {
  ActChainRule,
  ApprovalRule,
  FreshAuthenticationRule,
} from './identifiers';
import { NOTICE_NAMES, NOTICES } from './notices';
import { ACCOUNT_PROBLEM_CODES, type AccountProblemCodeName } from './problems';
import {
  AGENT_LIMITS,
  AGENT_NODE_NEWEST_TOKENS,
  DELETION_CONFIRMATION,
} from './schemas';

/**
 * Every operation of the account API v1 contract (#588), with what ADR-019
 * Decision 7 and ADR-017 Decision 8 say about each: the permission it
 * needs, whether it needs fresh authentication, whether it refuses an
 * act-chain token, and one example request and response. `openapi.ts` turns
 * the table into the document; the tests read it to check the examples and the
 * rules.
 */

export const ACCOUNT_TAGS = {
  Profile: 'The person’s profile fields and groups.',
  'Sign-in methods':
    'Password, passkeys, the authenticator app (TOTP) and recovery codes.',
  Sessions: 'Where the person is signed in, and "sign out everywhere".',
  'Security log':
    'The last 90 days of sign-ins, new devices and security changes, and "this wasn’t me".',
  Addresses: 'The address the account signs in with, and its contact address.',
  'Linked accounts':
    'The upstream accounts the person can sign in through, and their removal.',
  Wallets: 'The wallets the person can sign in with, and their removal.',
  'Connected apps': 'The apps the person consented to, and their revocation.',
  Agents: 'The agents the person owns.',
  'Agent sessions':
    'What agents do for the person: every session, its nodes and their tokens, and ending one.',
  Approvals:
    'The person’s passkey approval of one operation on their account, filed before the operation runs.',
  Account: 'Deleting the account.',
  Notifications: 'The security notices the account receives.',
  Texts: 'The realm’s own texts for the account console.',
} as const;

export type AccountTag = keyof typeof ACCOUNT_TAGS;

export type HttpMethod = 'get' | 'post' | 'patch' | 'delete';

/** A request body: its media type and the component that describes it. */
export interface OperationBody {
  readonly mediaType: 'application/json' | 'application/merge-patch+json';
  readonly schema: string;
  readonly required: boolean;
}

/** The success response: its status, and the component of its body when it has one. */
export interface OperationSuccess {
  readonly status: 200 | 201 | 202 | 204;
  readonly description: string;
  readonly schema?: string;
  /** Whether it carries the resource's `ETag` (a read of one resource, or its update). */
  readonly etag?: boolean;
}

/** One example exchange: the request's parameters and body, and the success response. */
export interface OperationExample {
  readonly summary: string;
  readonly pathParams?: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, string | number>>;
  readonly ifMatch?: string;
  readonly body?: unknown;
  readonly response?: unknown;
  readonly etag?: string;
}

export interface AccountOperation {
  /** `account.<resource>.<verb>`: the account and developer families share the server's document. */
  readonly id: string;
  readonly method: HttpMethod;
  /** The path after the prefix, with OpenAPI `{name}` parameters. */
  readonly path: string;
  readonly tag: AccountTag;
  readonly summary: string;
  readonly description: string;
  /**
   * `experimental` for an operation that only a switch registers (ADR-018 §5).
   * Left out, the operation is `stable`: every deployment serves it
   * ({@link operationStability}).
   */
  readonly stability?: 'experimental';
  /** Its class: the token needs the account scope of this class (`ACCOUNT_API_SCOPES`, #933). */
  readonly class: 'read' | 'write';
  /** The permission the operation needs, a permission of its class. */
  readonly permission: string;
  readonly freshAuthentication: FreshAuthenticationRule;
  readonly actChain: ActChainRule;
  /**
   * `passkey` for an operation that runs only with a passkey approval of the call
   * (#1665). Left out, it asks for none ({@link operationApproval}).
   */
  readonly approval?: Exclude<ApprovalRule, 'none'>;
  /** Path parameters, each an id: `{ name: description }`. */
  readonly pathParameters?: Readonly<Record<string, string>>;
  /** A list: cursor paging, the list's own filters, and how many items a page holds by itself when not 50. */
  readonly list?: {
    readonly filters?: readonly 'kind'[];
    readonly defaultLimit?: number;
  };
  /** An update: `If-Match` required, `ETag` back. */
  readonly conditional?: boolean;
  readonly body?: OperationBody;
  readonly success: OperationSuccess;
  /** Codes beyond the ones every operation of its shape answers ({@link operationCodes}). */
  readonly codes?: readonly AccountProblemCodeName[];
  readonly example: OperationExample;
}

// ---------------------------------------------------------------------------
// Example values
// ---------------------------------------------------------------------------

export const EXAMPLE_TRACE_ID = '0b9e2c4f-6a1d-4c3e-9f2a-7d5b8e1c3a60';
const PASSKEY_ID = '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b';
const SESSION_ID = '019a2b3c-5e6f-7a8b-9c0d-1e2f3a4b5c6d';
const OTHER_SESSION_ID = '019a2a10-77b2-7c31-a4d5-e6f708192a3b';
const ENTRY_ID = '019a3f0e-1b2c-7d3e-8f4a-5b6c7d8e9f01';
const CONSENT_ID = '019a1e5d-2c3b-7a49-b8c7-d6e5f4a3b2c1';
const LINKED_ACCOUNT_ID = '019a4c2d-3e4f-7a5b-8c6d-7e8f9a0b1c2d';
const WALLET_ID = '019a6e1f-5a6b-7c7d-9e8f-0a1b2c3d4e5f';
const AGENT_ID = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e';
const TREE_ID = '3b1f0c52-8d1e-4a7c-9f24-6c5d7e8f9a01';
const ROOT_NODE_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
const CHILD_NODE_ID = '1e2d3c4b-5a69-4788-9706-f5e4d3c2b1a0';
const AGENT_TOKEN_ID = '2b3c4d5e-6f70-4819-a2b3-c4d5e6f70819';
const CHILD_TOKEN_ID = '9f8e7d6c-5b4a-4938-8271-605f4e3d2c1b';
const APPROVAL_ID = '5f0d3c1a-7b2e-4d69-8c14-9a6e2b7f3d05';
const GROUP_ID = '0193d6a2-8f41-7b2c-9d3e-4f5a6b7c8d9e';
const ETAG = '"5d41402abc4b2a76"';
const NEXT_ETAG = '"7d793037a0760186"';
const LAPTOP = { label: 'Firefox on Linux' };
const PHONE = { label: 'Safari on iPhone' };
const BERLIN = { country: 'DE', region: 'Berlin', city: 'Berlin' };

const PROFILE = {
  fields: [
    {
      name: 'givenName',
      label: 'Given name',
      type: 'text',
      required: true,
      editable: true,
      minLength: 2,
      maxLength: 64,
      value: 'Ada',
    },
    {
      name: 'familyName',
      label: 'Family name',
      type: 'text',
      required: false,
      editable: true,
      maxLength: 64,
      value: 'Lovelace',
    },
    {
      name: 'department',
      label: 'Department',
      help: 'Set by your organisation.',
      type: 'choice',
      required: false,
      editable: false,
      maxLength: 32,
      options: [
        { value: 'research', label: 'Research' },
        { value: 'operations', label: 'Operations' },
      ],
      value: 'research',
    },
  ],
  groups: [{ id: GROUP_ID, name: 'Research' }],
};

const RECOVERY_CODES = {
  codes: [
    'ZSOB-UHWE-YYKG-ZBBD',
    'QCE2-MSJG-H6QW-P7E5',
    '2YWI-YW62-RZGJ-DGNL',
    'NBZ6-4WV3-G3L6-7EBC',
    'EEO7-XCGT-SKJS-YHYE',
    'QXTK-K2JM-PDOI-RJCN',
    'CDAM-JSJF-TOPX-44IZ',
    'VXQJ-TGZN-76DU-DCWD',
    '6GY4-3WSQ-7IJV-6KL2',
    'K7CR-KYXS-WQIW-W3HZ',
  ],
  issuedAt: '2026-11-02T09:31:12Z',
};

const ADDRESSES = {
  signInAddress: 'ada@example.com',
  contactAddress: 'ada@example.com',
  signInAddressChange: 'allowed',
};

const AGENT = {
  id: AGENT_ID,
  handle: 'release-bot',
  handleFixed: false,
  displayName: 'Release bot',
  description: 'Prepares the releases of the widgets.',
  profileVisibility: 'public',
  active: true,
  rootCeiling: {
    scopes: ['openid'],
    rights: {
      'code-host': {
        locations: ['https://git.example.com/acme/widgets'],
        actions: ['contents:read', 'pull_requests:write'],
      },
    },
  },
  createdAt: '2027-01-04T10:12:00Z',
  updatedAt: '2027-01-04T10:12:00Z',
};

const AGENT_SESSION = {
  treeId: TREE_ID,
  agentType: {
    client_id: 'release-lead',
    client: {
      kind: 'unverified',
      declaredName: 'Release lead',
      newClient: false,
    },
  },
  agent: {
    id: AGENT_ID,
    handle: AGENT.handle,
    displayName: AGENT.displayName,
  },
  sessionRef: 'release 1.4',
  state: 'live',
  liveNodes: 2,
  startedAt: '2027-01-05T08:00:00Z',
  endedAt: null,
  refreshFamily: { endsAt: '2027-02-04T08:00:00Z' },
};

const APPROVAL = {
  id: APPROVAL_ID,
  operation: 'account.agents.update',
  status: 'pending',
  approvalUrl: `https://auth.example.com/approvals/account/${APPROVAL_ID}`,
  createdAt: '2027-01-05T08:30:00Z',
  expiresAt: '2027-01-05T08:35:00Z',
  usedAt: null,
};

const AGENT_TOKEN = {
  jti: AGENT_TOKEN_ID,
  kind: 'root',
  audience: ['release-lead', 'https://api.example.com/widgets'],
  issuedAt: '2027-01-05T08:00:00Z',
  expiresAt: '2027-01-05T08:05:00Z',
};

const AGENT_NODES = [
  {
    nodeId: ROOT_NODE_ID,
    parentNodeId: null,
    agentType: AGENT_SESSION.agentType,
    keyThumbprint: '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I',
    depth: 0,
    state: 'live',
    scopes: ['openid', 'widgets:read'],
    authorizationDetails: [
      {
        type: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
        purpose: 'Open the release PR',
        task: 'pr-open',
        locations: ['https://git.example.com/acme/widgets'],
        actions: ['contents:read', 'pull_requests:write'],
      },
    ],
    startedAt: '2027-01-05T08:00:00Z',
    endedAt: null,
    endedBy: null,
    endReason: null,
    tokens: [AGENT_TOKEN],
    tokenCount: 1,
  },
  {
    nodeId: CHILD_NODE_ID,
    parentNodeId: ROOT_NODE_ID,
    agentType: { client_id: 'release-reviewer' },
    keyThumbprint: 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
    depth: 1,
    state: 'live',
    scopes: ['widgets:read'],
    authorizationDetails: [
      {
        type: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
        caused_by: AGENT_TOKEN_ID,
        locations: ['https://git.example.com/acme/widgets'],
        actions: ['contents:read'],
      },
    ],
    startedAt: '2027-01-05T08:01:00Z',
    endedAt: null,
    endedBy: null,
    endReason: null,
    tokens: [
      {
        jti: CHILD_TOKEN_ID,
        kind: 'spawn',
        audience: ['https://api.example.com/widgets'],
        issuedAt: '2027-01-05T08:01:00Z',
        expiresAt: '2027-01-05T08:05:00Z',
      },
    ],
    tokenCount: 1,
  },
];

// ---------------------------------------------------------------------------
// The operations
// ---------------------------------------------------------------------------

const NO_CONTENT = (description: string): OperationSuccess => ({
  status: 204,
  description,
});

export const ACCOUNT_OPERATIONS: readonly AccountOperation[] = [
  // Profile ----------------------------------------------------------------
  {
    id: 'account.profile.get',
    method: 'get',
    path: '/profile',
    tag: 'Profile',
    summary: 'Read the profile',
    description:
      'The profile fields the realm’s profile schema lets the person read, with their values and rules, and the groups the person belongs to.',
    class: 'read',
    permission: 'profile.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'Profile',
      description: 'The profile.',
      etag: true,
    },
    example: {
      summary: 'A profile with two editable fields',
      response: PROFILE,
      etag: ETAG,
    },
  },
  {
    id: 'account.profile.update',
    method: 'patch',
    path: '/profile',
    tag: 'Profile',
    summary: 'Update the profile',
    description:
      'Change the values of fields the person may edit, validated by the realm’s profile schema. It never changes an identifier, the contact address, a verified value or a claim the server sets itself: those fields are refused with `unprocessable_content`.',
    class: 'write',
    permission: 'profile.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
    conditional: true,
    body: {
      mediaType: 'application/merge-patch+json',
      schema: 'ProfilePatch',
      required: true,
    },
    success: {
      status: 200,
      schema: 'Profile',
      description: 'The updated profile.',
      etag: true,
    },
    example: {
      summary: 'Change the family name',
      ifMatch: ETAG,
      body: { fields: { familyName: 'King' } },
      response: {
        ...PROFILE,
        fields: PROFILE.fields.map((field) =>
          field.name === 'familyName' ? { ...field, value: 'King' } : field
        ),
      },
      etag: NEXT_ETAG,
    },
  },

  // Sign-in methods ----------------------------------------------------------
  {
    id: 'account.signInMethods.get',
    method: 'get',
    path: '/sign-in-methods',
    tag: 'Sign-in methods',
    summary: 'Read the sign-in methods',
    description:
      'Every way the person can sign in: whether a password is set and the length a new one must have, how many passkeys and whether the realm offers them, whether TOTP is on, how many recovery codes are left, how many accounts are linked, whether there is a contact address, and the factor a fresh authentication must hold.',
    class: 'read',
    permission: 'signInMethods.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'SignInMethods',
      description: 'The sign-in methods.',
    },
    example: {
      summary: 'A password account with a passkey',
      response: {
        password: {
          set: true,
          changedAt: '2026-08-14T17:02:45Z',
          minLength: 15,
          maxLength: 256,
        },
        passkeys: { count: 1, available: true },
        totp: { enabled: false },
        recoveryCodes: { remaining: 10 },
        linkedAccounts: {
          count: 0,
          providers: [{ provider: 'oidc_corp', providerName: 'Example Corp' }],
        },
        wallets: { count: 0, available: false },
        hasContactAddress: true,
        freshAuthenticationFactor: 'pop',
      },
    },
  },
  {
    id: 'account.password.change',
    method: 'post',
    path: '/password/change',
    tag: 'Sign-in methods',
    summary: 'Change the password',
    description:
      'Replace the password, with the current one. The realm’s password policy and breach list apply to the new one. A wrong current password counts on the account’s failure ladder. Afterwards the account’s other sessions and refresh-token families end, this session stays, and the "password changed" notice goes out. An account without a password gets `not_found`: setting a first password is not an account API operation.',
    class: 'write',
    permission: 'password.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'PasswordChangeRequest',
      required: true,
    },
    success: NO_CONTENT('The password was changed.'),
    codes: ['invalid_current_password', 'not_found', 'weak_password'],
    example: {
      summary: 'Change the password',
      body: {
        currentPassword: 'correct horse battery staple',
        newPassword: 'quiet lantern under a violet harbour',
      },
    },
  },
  {
    id: 'account.passkeys.list',
    method: 'get',
    path: '/passkeys',
    tag: 'Sign-in methods',
    summary: 'List the passkeys',
    description:
      'The passkeys bound to the account, newest first. Adding one is not an account API operation: it runs in the ceremony app on the realm host, whose name is the passkey’s relying-party ID (ADR-020 §1).',
    class: 'read',
    permission: 'passkeys.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: {},
    success: {
      status: 200,
      schema: 'PasskeyPage',
      description: 'A page of passkeys.',
    },
    example: {
      summary: 'The first page',
      query: { limit: 20 },
      response: {
        items: [
          {
            id: PASSKEY_ID,
            nickname: 'Work laptop',
            provider: 'Example Passkey Manager',
            backedUp: true,
            createdAt: '2026-09-30T08:12:00Z',
            lastUsedAt: '2026-11-02T09:20:41Z',
          },
        ],
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.passkeys.get',
    method: 'get',
    path: '/passkeys/{passkeyId}',
    tag: 'Sign-in methods',
    summary: 'Read a passkey',
    description: 'One passkey, with the `ETag` a rename names.',
    class: 'read',
    permission: 'passkeys.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    pathParameters: { passkeyId: 'The passkey’s id.' },
    success: {
      status: 200,
      schema: 'Passkey',
      description: 'The passkey.',
      etag: true,
    },
    codes: ['not_found'],
    example: {
      summary: 'A synced passkey',
      pathParams: { passkeyId: PASSKEY_ID },
      response: {
        id: PASSKEY_ID,
        nickname: 'Work laptop',
        provider: 'Example Passkey Manager',
        backedUp: true,
        createdAt: '2026-09-30T08:12:00Z',
        lastUsedAt: '2026-11-02T09:20:41Z',
      },
      etag: ETAG,
    },
  },
  {
    id: 'account.passkeys.update',
    method: 'patch',
    path: '/passkeys/{passkeyId}',
    tag: 'Sign-in methods',
    summary: 'Rename a passkey',
    description:
      'Change the name the person gave a passkey. A name is no credential, so it needs no fresh authentication (ADR-020 §3); an act-chain token is still refused, as on every change to a credential’s record.',
    class: 'write',
    permission: 'passkeys.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { passkeyId: 'The passkey’s id.' },
    conditional: true,
    body: {
      mediaType: 'application/merge-patch+json',
      schema: 'PasskeyPatch',
      required: true,
    },
    success: {
      status: 200,
      schema: 'Passkey',
      description: 'The renamed passkey.',
      etag: true,
    },
    codes: ['not_found'],
    example: {
      summary: 'Rename it',
      pathParams: { passkeyId: PASSKEY_ID },
      ifMatch: ETAG,
      body: { nickname: 'Laptop (work)' },
      response: {
        id: PASSKEY_ID,
        nickname: 'Laptop (work)',
        provider: 'Example Passkey Manager',
        backedUp: true,
        createdAt: '2026-09-30T08:12:00Z',
        lastUsedAt: '2026-11-02T09:20:41Z',
      },
      etag: NEXT_ETAG,
    },
  },
  {
    id: 'account.passkeys.delete',
    method: 'delete',
    path: '/passkeys/{passkeyId}',
    tag: 'Sign-in methods',
    summary: 'Remove a passkey',
    description:
      'Unbind a passkey. The last credential that can sign in, such as the only passkey of a passkey-only account, is refused with `last_credential`; the last second factor the realm requires, with `second_factor_required`. A sign-in that used a recovery code in place of a lost passkey may remove it, the first half of a rebind (ADR-017 Decision 8). The "passkey removed" notice goes out.',
    class: 'write',
    permission: 'passkeys.write',
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    pathParameters: { passkeyId: 'The passkey’s id.' },
    success: NO_CONTENT('The passkey was removed.'),
    codes: ['not_found', 'last_credential', 'second_factor_required'],
    example: {
      summary: 'Remove a passkey',
      pathParams: { passkeyId: PASSKEY_ID },
    },
  },
  {
    id: 'account.totp.enrollment.create',
    method: 'post',
    path: '/totp/enrollment',
    tag: 'Sign-in methods',
    summary: 'Start an authenticator-app enrolment',
    description:
      'Draw a new TOTP secret and return it once, as text and as an `otpauth://` URI. Nothing is bound until the enrolment is confirmed within ten minutes; a new enrolment replaces one not yet confirmed. No code is mailed: a verified account binds its first second factor after the fresh sign-in alone (ADR-017 Decision 8). An account that has TOTP gets `conflict`, as do an unclaimed account, which binds no factor, and one with no address for the app to show. A sign-in that used a recovery code in place of a lost second factor may enrol a new one, which replaces a bound authenticator app once confirmed.',
    class: 'write',
    permission: 'totp.write',
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    success: {
      status: 201,
      schema: 'TotpEnrollment',
      description: 'The started enrolment.',
    },
    codes: ['conflict'],
    example: {
      summary: 'Start an enrolment',
      response: {
        secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
        otpauthUri:
          'otpauth://totp/Example:ada%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        expiresAt: '2026-11-02T09:40:00Z',
        emailCode: 'not_required',
      },
    },
  },
  {
    id: 'account.totp.enrollment.confirm',
    method: 'post',
    path: '/totp/enrollment/confirm',
    tag: 'Sign-in methods',
    summary: 'Confirm an authenticator-app enrolment',
    description:
      'Bind the started enrolment’s secret with a first valid code; a wrong code is `invalid_code`, binds nothing, and leaves the enrolment for another. The first second factor of the account also issues the first set of recovery codes, returned once. The "authenticator app added" notice goes out. Without a started enrolment, or after it lapsed, the answer is `not_found`.',
    class: 'write',
    permission: 'totp.write',
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'TotpConfirmRequest',
      required: true,
    },
    success: {
      status: 200,
      schema: 'TotpConfirmResult',
      description: 'The bound authenticator app.',
    },
    codes: ['invalid_code', 'not_found'],
    example: {
      summary: 'Confirm the first second factor',
      body: { code: '492039' },
      response: {
        enabledAt: '2026-11-02T09:31:12Z',
        recoveryCodes: RECOVERY_CODES,
      },
    },
  },
  {
    id: 'account.totp.delete',
    method: 'delete',
    path: '/totp',
    tag: 'Sign-in methods',
    summary: 'Remove the authenticator app',
    description:
      'Unbind TOTP. The last second factor the realm’s policy requires for the account is refused with `second_factor_required`. A sign-in that used a recovery code in place of a lost authenticator app may remove it, the first half of a rebind (ADR-017 Decision 8). The "authenticator app removed" notice goes out. An account without TOTP gets `not_found`.',
    class: 'write',
    permission: 'totp.write',
    freshAuthentication: 'strongest-factor-or-recovery-code',
    actChain: 'refused',
    success: NO_CONTENT('The authenticator app was removed.'),
    codes: ['not_found', 'second_factor_required'],
    example: { summary: 'Remove TOTP' },
  },
  {
    id: 'account.recoveryCodes.get',
    method: 'get',
    path: '/recovery-codes',
    tag: 'Sign-in methods',
    summary: 'Read the recovery codes’ status',
    description:
      'How many recovery codes are left, and when the set was issued. Never the codes.',
    class: 'read',
    permission: 'recoveryCodes.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'RecoveryCodeStatus',
      description: 'The status.',
    },
    example: {
      summary: 'Eight codes left',
      response: { remaining: 8, issuedAt: '2026-09-30T08:12:05Z' },
    },
  },
  {
    id: 'account.recoveryCodes.regenerate',
    method: 'post',
    path: '/recovery-codes/regenerate',
    tag: 'Sign-in methods',
    summary: 'Regenerate the recovery codes',
    description:
      'Issue a new set of ten recovery codes, returned once; the old set stops working. An account without a second factor or a passkey has no recovery codes and gets `conflict`. The "recovery codes regenerated" notice goes out.',
    class: 'write',
    permission: 'recoveryCodes.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    success: {
      status: 200,
      schema: 'RecoveryCodeSet',
      description: 'The new set.',
    },
    codes: ['conflict'],
    example: { summary: 'A new set', response: RECOVERY_CODES },
  },

  // Linked accounts ----------------------------------------------------------
  {
    id: 'account.linkedAccounts.list',
    method: 'get',
    path: '/linked-accounts',
    tag: 'Linked accounts',
    summary: 'List the linked upstream accounts',
    description:
      'The upstream accounts linked to the account, newest first: the provider, what the person knows their account there by, and when it was linked, never the identity’s subject at the provider. Linking one is not an account API operation: it runs on the realm host, as an authorization request with `qauth_link` that signs the person in to the account again in the same interaction (ADR-020 §1 and §3).',
    class: 'read',
    permission: 'linkedAccounts.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: {},
    success: {
      status: 200,
      schema: 'LinkedAccountPage',
      description: 'A page of linked accounts.',
    },
    example: {
      summary: 'The first page',
      query: { limit: 20 },
      response: {
        items: [
          {
            id: LINKED_ACCOUNT_ID,
            provider: 'oidc_corp',
            providerName: 'Example Corp',
            label: 'ada@corp.example',
            createdAt: '2026-10-12T14:03:27Z',
          },
        ],
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.linkedAccounts.delete',
    method: 'delete',
    path: '/linked-accounts/{linkedAccountId}',
    tag: 'Linked accounts',
    summary: 'Unlink an upstream account',
    description:
      'Remove a linked upstream account: the account no longer signs in through its provider, and the attributes the provider gave stay. The last way the account can sign in is refused with `last_credential`. Needs a fresh sign-in with the strongest factor the account holds, as every change to the ways into the account does; an act-chain token is refused (ADR-019 Decision 7). The "account unlinked" notice goes out, and the security log records it.',
    class: 'write',
    permission: 'linkedAccounts.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    pathParameters: { linkedAccountId: 'The linked account’s id.' },
    success: NO_CONTENT('The upstream account was unlinked.'),
    codes: ['not_found', 'last_credential'],
    example: {
      summary: 'Unlink an upstream account',
      pathParams: { linkedAccountId: LINKED_ACCOUNT_ID },
    },
  },

  // Wallets ------------------------------------------------------------------
  {
    id: 'account.wallets.list',
    method: 'get',
    path: '/wallets',
    tag: 'Wallets',
    summary: 'List the linked wallets',
    description:
      'The wallets linked to the account, newest first: the type and the issuer of the credential each presented, and when it was linked. Never a claim of the credential, nor anything it is recognised by. Linking one is not an account API operation: it runs on the realm host, as an authorization request with `qauth_action=link_wallet` that signs the person in again first. The list answers whether or not the realm offers wallet sign-in now; `account.signInMethods.get` says that in `wallets.available`.',
    class: 'read',
    permission: 'wallets.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: {},
    success: {
      status: 200,
      schema: 'WalletPage',
      description: 'A page of linked wallets.',
    },
    example: {
      summary: 'The first page',
      query: { limit: 20 },
      response: {
        items: [
          {
            id: WALLET_ID,
            credentialType: 'urn:eudi:pid:1',
            issuer: 'https://pid-issuer.example',
            linkedAt: '2026-11-20T08:41:12Z',
          },
        ],
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.wallets.delete',
    method: 'delete',
    path: '/wallets/{walletId}',
    tag: 'Wallets',
    summary: 'Unlink a wallet',
    description:
      'Remove a linked wallet: its credential no longer signs in to the account. The last way the account can sign in is refused with `last_credential`. Needs a fresh sign-in with the strongest factor the account holds, as every change to the ways into the account does; an act-chain token is refused (ADR-019 Decision 7). The security log records it.',
    class: 'write',
    permission: 'wallets.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    pathParameters: { walletId: 'The linked wallet’s id.' },
    success: NO_CONTENT('The wallet was unlinked.'),
    codes: ['not_found', 'last_credential'],
    example: {
      summary: 'Unlink a wallet',
      pathParams: { walletId: WALLET_ID },
    },
  },

  // Sessions -----------------------------------------------------------------
  {
    id: 'account.sessions.list',
    method: 'get',
    path: '/sessions',
    tag: 'Sessions',
    summary: 'List the sessions',
    description:
      'The account’s browser sessions, most recently used first, each with a device label, an approximate location, when it started and when it was last used. `current` marks the one this request’s token came through.',
    class: 'read',
    permission: 'sessions.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: {},
    success: {
      status: 200,
      schema: 'SessionPage',
      description: 'A page of sessions.',
    },
    example: {
      summary: 'Two sessions',
      response: {
        items: [
          {
            id: SESSION_ID,
            current: true,
            createdAt: '2026-11-02T09:20:41Z',
            lastSeenAt: '2026-11-02T09:31:00Z',
            device: LAPTOP,
            location: BERLIN,
          },
          {
            id: OTHER_SESSION_ID,
            current: false,
            createdAt: '2026-10-28T19:44:10Z',
            lastSeenAt: '2026-11-01T21:05:33Z',
            device: PHONE,
          },
        ],
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.sessions.delete',
    method: 'delete',
    path: '/sessions/{sessionId}',
    tag: 'Sessions',
    summary: 'End a session',
    description:
      'End one session: its cookie stops working, its refresh-token families end, and every app it signed in to gets a back-channel logout. It needs no fresh authentication: ending a session only takes access away. While `AUTHORITY_TREE_ENABLED` is on, the sessions of agents the person allowed in it go on, and `account.agentSessions.revoke` ends one. One whose client no longer declares that it is an agent ends with it, and every one of them does when an admin acting for the person makes the call.',
    class: 'write',
    permission: 'sessions.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
    pathParameters: { sessionId: 'The session’s id.' },
    success: NO_CONTENT('The session ended.'),
    codes: ['not_found'],
    example: {
      summary: 'End the phone’s session',
      pathParams: { sessionId: OTHER_SESSION_ID },
    },
  },
  {
    id: 'account.sessions.endAll',
    method: 'post',
    path: '/sessions/end-all',
    tag: 'Sessions',
    summary: 'Sign out everywhere',
    description:
      'End every session of the account, revoke every refresh-token family, and send a back-channel logout to every app with a session (ADR-017 Decision 8). The session this request’s token came through stays only when `keepCurrent` asks for it. While `AUTHORITY_TREE_ENABLED` is on, the sessions of agents the person allowed go on, and `account.agentSessions.revoke` ends one. One whose client no longer declares that it is an agent ends too, and every one of them does when an admin acting for the person makes the call.',
    class: 'write',
    permission: 'sessions.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
    body: {
      mediaType: 'application/json',
      schema: 'EndAllSessionsRequest',
      required: false,
    },
    success: NO_CONTENT('Every session ended.'),
    example: {
      summary: 'Sign out everywhere else',
      body: { keepCurrent: true },
    },
  },

  // Security log ---------------------------------------------------------------
  {
    id: 'account.securityLog.list',
    method: 'get',
    path: '/security-log',
    tag: 'Security log',
    summary: 'List the security log',
    description:
      'The account’s security log, newest first: the last 90 days by default, a realm setting. Only the caller’s own entries, and never a raw IP address. A failed sign-in is listed only when its password was right (`second_factor_failed`). `kind` filters by one kind.',
    class: 'read',
    permission: 'securityLog.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: { filters: ['kind'] },
    success: {
      status: 200,
      schema: 'SecurityLogPage',
      description: 'A page of the log.',
    },
    example: {
      summary: 'A sign-in from a new device, and a passkey added',
      query: { limit: 2 },
      response: {
        items: [
          {
            id: ENTRY_ID,
            kind: 'new_device',
            occurredAt: '2026-11-02T09:20:41Z',
            initiator: 'user',
            delegated: false,
            device: LAPTOP,
            location: BERLIN,
            reportable: true,
          },
          {
            id: '019a3e11-4c5d-7e6f-8091-a2b3c4d5e6f7',
            kind: 'credential_added',
            occurredAt: '2026-09-30T08:12:00Z',
            initiator: 'user',
            delegated: false,
            device: LAPTOP,
            credentialType: 'passkey',
            reportable: false,
          },
        ],
        nextCursor: 'eyJ0IjoxNzkxOTcxOTIwMDAwLCJpZCI6IjAxOWEzZTExIn0',
      },
    },
  },
  {
    id: 'account.securityLog.report',
    method: 'post',
    path: '/security-log/{entryId}/report',
    tag: 'Security log',
    summary: 'Report "this wasn’t me"',
    description:
      'Report a sign-in the person does not recognise: the session it started ends with its refresh-token families, those of agents the person allowed in it too, and the account’s next sign-in asks for a new password (the `update_password` required action). An entry that is not `reportable` gets `conflict`. It refuses an act-chain token: only the person may say a sign-in was not theirs, and the report changes what the next sign-in asks for.',
    class: 'write',
    permission: 'securityLog.report',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { entryId: 'The entry’s id.' },
    success: NO_CONTENT('The report was recorded and the session ended.'),
    codes: ['not_found', 'conflict'],
    example: {
      summary: 'Report the sign-in from a new device',
      pathParams: { entryId: ENTRY_ID },
    },
  },

  // Addresses ----------------------------------------------------------------
  {
    id: 'account.addresses.get',
    method: 'get',
    path: '/addresses',
    tag: 'Addresses',
    summary: 'Read the addresses',
    description:
      'The address the account signs in with, its contact address, and whether the realm lets the person change the sign-in address.',
    class: 'read',
    permission: 'addresses.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'Addresses',
      description: 'The addresses.',
    },
    example: { summary: 'A password account', response: ADDRESSES },
  },
  {
    id: 'account.addressChange.create',
    method: 'post',
    path: '/address-change',
    tag: 'Addresses',
    summary: 'Start an address change',
    description:
      'Start changing the sign-in address, or adding a contact address to an account that signs in without one. An account with a password changes the address it signs in with (`use: sign_in`); an account without one adds or changes its contact address (`use: contact`), which is no identifier. The other `use`, and the address the account has already, get `conflict`. An 8-digit code goes to the new address through the capped sender, valid ten minutes. The answer is the same, in body and timing, whether or not the address belongs to another account; that account’s owner gets the "account already exists" notice, at most once a day, and no code goes out. A realm that blocks sign-in address changes answers `use: sign_in` with `disabled_by_realm`. A new start replaces one not yet confirmed. An account that has used up its answers for the day gets `too_many_requests` until they return.',
    class: 'write',
    permission: 'addresses.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'AddressChangeRequest',
      required: true,
    },
    success: {
      status: 202,
      schema: 'AddressChange',
      description: 'The code was sent.',
    },
    codes: ['disabled_by_realm', 'conflict'],
    example: {
      summary: 'Change the sign-in address',
      body: { use: 'sign_in', address: 'ada.lovelace@example.org' },
      response: { use: 'sign_in', expiresAt: '2026-11-02T09:41:12Z' },
    },
  },
  {
    id: 'account.addressChange.confirm',
    method: 'post',
    path: '/address-change/confirm',
    tag: 'Addresses',
    summary: 'Confirm an address change',
    description:
      'Complete the change with the code mailed to the new address. A new sign-in address replaces the old one, as a verified address, in one transaction, and the account’s other sessions and refresh-token families end; a contact address is added or replaced, verified, and ends nothing. The old address, if any, gets the "address changed" notice, which no realm switches off. Accounts are never matched or linked by address. A wrong code is `invalid_code`, and the fifth ends the started change. An account has 15 answers in 24 hours over all its changes, right or wrong; past them it gets `too_many_requests`, and nothing is compared. Without a started change, or after it lapsed or ended, the answer is `not_found`. A realm that blocked sign-in address changes since the start answers `disabled_by_realm`, and an address another account’s password took since the start `conflict`.',
    class: 'write',
    permission: 'addresses.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'AddressChangeConfirmRequest',
      required: true,
    },
    success: {
      status: 200,
      schema: 'Addresses',
      description: 'The addresses after the change.',
    },
    codes: ['invalid_code', 'not_found', 'disabled_by_realm', 'conflict'],
    example: {
      summary: 'Confirm with the mailed code',
      body: { code: '40718263' },
      response: {
        ...ADDRESSES,
        signInAddress: 'ada.lovelace@example.org',
        contactAddress: 'ada.lovelace@example.org',
      },
    },
  },

  // Connected apps -------------------------------------------------------------
  {
    id: 'account.consents.list',
    method: 'get',
    path: '/consents',
    tag: 'Connected apps',
    summary: 'List the connected apps',
    description:
      'The person’s active consents, one per app, by when each was first given, newest first, each with who the app is by the client display rules. A new grant to the same app keeps its place in the list.',
    class: 'read',
    permission: 'consents.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    list: {},
    success: {
      status: 200,
      schema: 'ConsentPage',
      description: 'A page of consents.',
    },
    example: {
      summary: 'One connected app',
      response: {
        items: [
          {
            id: CONSENT_ID,
            client_id: 'https://app.example.com/oauth/client.json',
            client_name: 'Example Notes',
            client: {
              kind: 'cimd',
              verifiedDomain: {
                host: 'app.example.com',
                registrableDomain: 'example.com',
                sharedHosting: false,
              },
              declaredName: 'Example Notes',
              newClient: false,
            },
            scopes: ['openid', 'profile', 'notes:read'],
            grantedAt: '2026-10-12T15:03:27Z',
          },
        ],
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.consents.delete',
    method: 'delete',
    path: '/consents/{consentId}',
    tag: 'Connected apps',
    summary: 'Disconnect an app',
    description:
      'Revoke one consent, with every refresh token and unredeemed authorization code issued under it. The Authority Tree of an agent ends with its refresh token; that of an agent that was given none goes on until its access tokens expire. A consent of another account is `not_found`, as one that does not exist. `service_unavailable` may come after the consent was revoked, while the tokens of its tree are not on the revocation denylist yet: the server puts them there by itself, and the same request again is `not_found`. It only takes access away, so it takes an act-chain token: the event names the actor.',
    class: 'write',
    permission: 'consents.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
    pathParameters: { consentId: 'The consent’s id.' },
    success: NO_CONTENT('The consent was revoked.'),
    codes: ['not_found'],
    example: {
      summary: 'Disconnect an app',
      pathParams: { consentId: CONSENT_ID },
    },
  },

  // Agents -----------------------------------------------------------------------
  {
    id: 'account.agents.list',
    method: 'get',
    path: '/agents',
    tag: 'Agents',
    summary: 'List the agents',
    description:
      'The agents the person owns, active or not, newest first. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'read',
    permission: 'agents.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    list: {},
    success: {
      status: 200,
      schema: 'AgentPage',
      description: 'A page of agents.',
    },
    example: {
      summary: 'The first page',
      query: { limit: 20 },
      response: { items: [AGENT], nextCursor: null },
    },
  },
  {
    id: 'account.agents.create',
    method: 'post',
    path: '/agents',
    tag: 'Agents',
    summary: 'Create an agent',
    description: `Create an agent the person owns. It starts active. Only a verified account owns one (ADR-015 Decision 8): an account whose primary identity, the credential that created it, is not proved gets \`forbidden\`, whatever the realm asks for at sign-in. A person owns at most ${AGENT_LIMITS.perPerson} agents, the inactive ones included, and one more is \`forbidden\` too. The handle of another agent of the realm, also of one that is gone, is \`conflict\`. A first \`rootCeiling\` needs no more than the fresh sign-in: until the agent exists, no tree can name it. Served while \`AUTHORITY_TREE_ENABLED\` is on.`,
    stability: 'experimental',
    class: 'write',
    permission: 'agents.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'AgentCreateRequest',
      required: true,
    },
    success: {
      status: 201,
      schema: 'Agent',
      description: 'The new agent.',
      etag: true,
    },
    codes: ['conflict'],
    example: {
      summary: 'An agent that may work on one repository',
      body: {
        handle: AGENT.handle,
        displayName: AGENT.displayName,
        description: AGENT.description,
        rootCeiling: AGENT.rootCeiling,
      },
      response: AGENT,
      etag: ETAG,
    },
  },
  {
    id: 'account.agents.get',
    method: 'get',
    path: '/agents/{agentId}',
    tag: 'Agents',
    summary: 'Read an agent',
    description:
      'One agent of the person, with the `ETag` a change names. Another person’s agent is `not_found`, as one that does not exist. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'read',
    permission: 'agents.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { agentId: 'The agent’s id.' },
    success: {
      status: 200,
      schema: 'Agent',
      description: 'The agent.',
      etag: true,
    },
    codes: ['not_found'],
    example: {
      summary: 'An active agent',
      pathParams: { agentId: AGENT_ID },
      response: AGENT,
      etag: ETAG,
    },
  },
  {
    id: 'account.agents.update',
    method: 'patch',
    path: '/agents/{agentId}',
    tag: 'Agents',
    summary: 'Change an agent',
    description:
      'Change the handle, the texts, who sees the profile, or the root ceiling. The handle changes until the agent is bound to a platform for the first time; after that a change of it is `conflict`, as is the handle of another agent of the realm, also of one that is gone. A handle it gave up is free for others at once. The root ceiling only shrinks here: one that adds a scope, an adapter, a location or an action is `unprocessable_content`, and nothing of the patch is stored. A list in it replaces the stored one, and `null` takes an adapter away. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agents.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { agentId: 'The agent’s id.' },
    conditional: true,
    body: {
      mediaType: 'application/merge-patch+json',
      schema: 'AgentPatch',
      required: true,
    },
    success: {
      status: 200,
      schema: 'Agent',
      description: 'The changed agent.',
      etag: true,
    },
    codes: ['not_found', 'conflict'],
    example: {
      summary: 'Take an action away, and rename it',
      pathParams: { agentId: AGENT_ID },
      ifMatch: ETAG,
      body: {
        displayName: 'Release reader',
        rootCeiling: {
          rights: { 'code-host': { actions: ['contents:read'] } },
        },
      },
      response: {
        ...AGENT,
        displayName: 'Release reader',
        rootCeiling: {
          scopes: ['openid'],
          rights: {
            'code-host': {
              locations: ['https://git.example.com/acme/widgets'],
              actions: ['contents:read'],
            },
          },
        },
        updatedAt: '2027-01-05T08:30:00Z',
      },
      etag: NEXT_ETAG,
    },
  },
  {
    id: 'account.agents.deactivate',
    method: 'post',
    path: '/agents/{agentId}/deactivate',
    tag: 'Agents',
    summary: 'Deactivate an agent',
    description:
      'Make an agent inactive: no new Authority Tree roots in it. It stays in the list, and its handle stays taken. One that is inactive stays as it is. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agents.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { agentId: 'The agent’s id.' },
    success: {
      status: 200,
      schema: 'Agent',
      description: 'The inactive agent.',
      etag: true,
    },
    codes: ['not_found'],
    example: {
      summary: 'Deactivate it',
      pathParams: { agentId: AGENT_ID },
      response: {
        ...AGENT,
        active: false,
        updatedAt: '2027-01-05T08:30:00Z',
      },
      etag: NEXT_ETAG,
    },
  },
  {
    id: 'account.agents.reactivate',
    method: 'post',
    path: '/agents/{agentId}/reactivate',
    tag: 'Agents',
    summary: 'Reactivate an agent',
    description:
      'Make an inactive agent active again: a new Authority Tree may root in it. One that is active stays as it is. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agents.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { agentId: 'The agent’s id.' },
    success: {
      status: 200,
      schema: 'Agent',
      description: 'The active agent.',
      etag: true,
    },
    codes: ['not_found'],
    example: {
      summary: 'Reactivate it',
      pathParams: { agentId: AGENT_ID },
      response: { ...AGENT, updatedAt: '2027-01-05T08:30:00Z' },
      etag: NEXT_ETAG,
    },
  },

  // Agent sessions ---------------------------------------------------------------
  {
    id: 'account.agentSessions.list',
    method: 'get',
    path: '/agent-sessions',
    tag: 'Agent sessions',
    summary: 'List the agent sessions',
    description:
      'The sessions of agents that act for the person, or did: the live ones first, then the newest first. A session starts when the person approves an agent, and holds every agent that one starts. One that ended or ran out stays for 90 days after its last token expired, unless the operator set another time. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'read',
    permission: 'agentSessions.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    list: {},
    success: {
      status: 200,
      schema: 'AgentSessionPage',
      description: 'A page of agent sessions.',
    },
    example: {
      summary: 'The first page',
      query: { limit: 20 },
      response: { items: [AGENT_SESSION], nextCursor: null },
    },
  },
  {
    id: 'account.agentSessions.get',
    method: 'get',
    path: '/agent-sessions/{treeId}',
    tag: 'Agent sessions',
    summary: 'Look into an agent session',
    description: `One session of the person with its nodes, by depth and then by start, a page at a time: 200 nodes unless \`limit\` says less. Each node has its ${AGENT_NODE_NEWEST_TOKENS} newest tokens and how many there are. Another person’s session is \`not_found\`, as one that does not exist. Served while \`AUTHORITY_TREE_ENABLED\` is on.`,
    stability: 'experimental',
    class: 'read',
    permission: 'agentSessions.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { treeId: 'The session’s id.' },
    list: { defaultLimit: 200 },
    success: {
      status: 200,
      schema: 'AgentSessionDetail',
      description: 'The session, with a page of its nodes.',
    },
    codes: ['not_found'],
    example: {
      summary: 'An agent that started another',
      pathParams: { treeId: TREE_ID },
      response: {
        session: AGENT_SESSION,
        nodes: AGENT_NODES,
        nodeCount: 2,
        nextCursor: null,
      },
    },
  },
  {
    id: 'account.agentSessions.nodeTokens.list',
    method: 'get',
    path: '/agent-sessions/{treeId}/nodes/{nodeId}/tokens',
    tag: 'Agent sessions',
    summary: 'List the tokens of a node',
    description: `Every token of one node of a session, newest first, ${AGENT_NODE_NEWEST_TOKENS} a page unless \`limit\` says otherwise. Another person’s session, and a node the session does not have, is \`not_found\`. Served while \`AUTHORITY_TREE_ENABLED\` is on.`,
    stability: 'experimental',
    class: 'read',
    permission: 'agentSessions.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: {
      treeId: 'The session’s id.',
      nodeId: 'The node’s id.',
    },
    list: { defaultLimit: AGENT_NODE_NEWEST_TOKENS },
    success: {
      status: 200,
      schema: 'AgentTokenPage',
      description: 'A page of tokens.',
    },
    codes: ['not_found'],
    example: {
      summary: 'The tokens of the root',
      pathParams: { treeId: TREE_ID, nodeId: ROOT_NODE_ID },
      response: { items: [AGENT_TOKEN], nextCursor: null },
    },
  },
  {
    id: 'account.agentSessions.revoke',
    method: 'post',
    path: '/agent-sessions/{treeId}/revoke',
    tag: 'Agent sessions',
    summary: 'End an agent session',
    description:
      'End a whole session: every node of it, and its refresh token. From then on introspection has each of its tokens inactive, and none gets a new one. Another person’s session, one that does not exist and one that has ended are answered alike: `endedNodes` is 0. `service_unavailable`, with `Retry-After`, when the session has ended but the list of revoked tokens could not be written: QAuth writes it by itself as soon as it can, and the same call sent again answers 0. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agentSessions.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { treeId: 'The session’s id.' },
    success: {
      status: 200,
      schema: 'AgentSessionEnd',
      description: 'What ended.',
    },
    example: {
      summary: 'End a session of two nodes',
      pathParams: { treeId: TREE_ID },
      response: { endedNodes: 2, lastTokenExpiresAt: '2027-01-05T08:05:00Z' },
    },
  },
  {
    id: 'account.agentSessions.revokeAll',
    method: 'post',
    path: '/agent-sessions/revoke-all',
    tag: 'Agent sessions',
    summary: 'End every agent session',
    description:
      'End every live session of the person at once, for somebody who no longer trusts their agents: every node of each and its refresh token, and every refresh token of an agent that is in no session. What an agent was given before then starts no session afterwards, neither a code nor an access token: the person approves it anew. An access token of an agent in no session works until it expires. The person’s browser sessions and their other apps go on. It must not wait, so it asks for no fresh sign-in, and no rate limit counts or refuses a person’s call. `too_many_requests` is for calls without a token it takes. `service_unavailable` with `Retry-After` does not say that everything has ended: send the same call again until it answers 200. It answers counts of 0 when all had ended and only the cache could not be told. Calls of one person that come together share one end and its answer. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agentSessions.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    success: {
      status: 200,
      schema: 'AgentSessionsEnd',
      description: 'What ended.',
    },
    example: {
      summary: 'End three sessions of five nodes',
      response: {
        endedSessions: 3,
        endedNodes: 5,
        lastTokenExpiresAt: '2027-01-05T08:05:00Z',
      },
    },
  },
  {
    id: 'account.agentTokens.revoke',
    method: 'post',
    path: '/agent-tokens/{jti}/revoke',
    tag: 'Agent sessions',
    summary: 'End a node by one of its tokens',
    description:
      'End the node that holds the token `jti`, whichever of its tokens that is, with every node below it. A token of the root ends the whole session. The rest of the session goes on. Another person’s token, one that does not exist and one whose node has ended are answered alike: `endedNodes` is 0. `service_unavailable` as for a whole session. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'agentSessions.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { jti: 'The token’s id, its `jti`.' },
    success: {
      status: 200,
      schema: 'AgentSessionEnd',
      description: 'What ended.',
    },
    example: {
      summary: 'End one agent, and leave the one that started it',
      pathParams: { jti: CHILD_TOKEN_ID },
      response: { endedNodes: 1, lastTokenExpiresAt: '2027-01-05T08:05:00Z' },
    },
  },

  // Approvals ------------------------------------------------------------------
  {
    id: 'account.approvals.create',
    method: 'post',
    path: '/approvals',
    tag: 'Approvals',
    summary: 'File an approval',
    description:
      'Ask the person to approve one call of an operation whose `x-qauth-approval` is `passkey`, with the path parameters, the query and the body it will be called with. Nothing runs. `approvalUrl` in the answer is QAuth’s page for it: only the person who filed it can approve it there, with a passkey, or decline it. The request is neither stored nor logged: the approval keeps a hash of it, and the text the page shows. Only a verified account files one (ADR-015 Decision 8): any other gets `account_not_verified`. An account with no passkey that can approve gets `passkey_required`: it holds none, or only ones added after a sign-in with the password alone, which cannot approve until their waiting time is over. An operation that asks for no approval, a request the operation would refuse, and one too long for the page to show whole are `bad_request`. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'approvals.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'ApprovalRequest',
      required: true,
    },
    success: {
      status: 201,
      schema: 'Approval',
      description: 'The approval, which waits for the person.',
    },
    codes: ['account_not_verified', 'not_found', 'passkey_required'],
    example: {
      summary: 'Ask to approve a change of an agent',
      body: {
        operation: 'account.agents.update',
        params: { agentId: AGENT_ID },
        body: { displayName: 'Release reader' },
      },
      response: APPROVAL,
    },
  },
  {
    id: 'account.approvals.get',
    method: 'get',
    path: '/approvals/{approvalId}',
    tag: 'Approvals',
    summary: 'Read where an approval stands',
    description:
      'One approval of the person. It is `pending` until the person answers it, then `approved` or `declined`; `used` once the operation ran on it. Another person’s approval is `not_found`, as one that does not exist. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'read',
    permission: 'approvals.read',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { approvalId: 'The approval’s id.' },
    success: {
      status: 200,
      schema: 'Approval',
      description: 'The approval.',
    },
    codes: ['not_found'],
    example: {
      summary: 'One the person approved',
      pathParams: { approvalId: APPROVAL_ID },
      response: { ...APPROVAL, status: 'approved' },
    },
  },
  {
    id: 'account.approvals.withdraw',
    method: 'delete',
    path: '/approvals/{approvalId}',
    tag: 'Approvals',
    summary: 'Withdraw an approval',
    description:
      'Take an approval back before it is used, answered or not: the operation never runs with it. One that is used, declined, withdrawn or expired is `conflict`. Served while `AUTHORITY_TREE_ENABLED` is on.',
    stability: 'experimental',
    class: 'write',
    permission: 'approvals.write',
    freshAuthentication: 'none',
    actChain: 'refused',
    pathParameters: { approvalId: 'The approval’s id.' },
    success: NO_CONTENT('The approval was withdrawn.'),
    codes: ['not_found', 'conflict'],
    example: {
      summary: 'Withdraw it',
      pathParams: { approvalId: APPROVAL_ID },
    },
  },

  // Account --------------------------------------------------------------------
  {
    id: 'account.deletion.get',
    method: 'get',
    path: '/deletion',
    tag: 'Account',
    summary: 'Preview the deletion',
    description:
      'Whether the person can delete the account themselves, and what a deletion removes: sessions, consents, sign-in methods, and the developer clients and API keys the account owns. A preview, read when it is asked for: the deletion removes what the account holds then.',
    class: 'read',
    permission: 'account.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'DeletionPreview',
      description: 'The preview.',
    },
    example: {
      summary: 'A deletion the realm allows',
      response: {
        allowed: true,
        sessions: 2,
        consents: 1,
        credentials: 3,
        clients: 0,
        apiKeys: 0,
      },
    },
  },
  {
    id: 'account.deletion.create',
    method: 'post',
    path: '/deletion',
    tag: 'Account',
    summary: 'Delete the account',
    description:
      'Delete the account at once: every row keyed to it, its sessions and refresh-token families, with a back-channel logout to every app for its `sub`, and the developer clients and API keys it owns. Audit records stay, detached from the account. The "account deleted" notice goes to its address, if any. A realm that turned self-deletion off answers `disabled_by_realm`; then only an admin deletes. An account that holds an admin role, or owns the client of a service account, is `conflict`: only an admin deletes it. So is one that owns an agent, which nobody deletes. The browser session the token names in `sid` must still be live: a token whose session has ended, or a refreshed one, which names none, gets the step-up challenge.',
    class: 'write',
    permission: 'account.delete',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
    body: {
      mediaType: 'application/json',
      schema: 'DeletionRequest',
      required: true,
    },
    success: NO_CONTENT(
      'The account is deleted. The token no longer names an account.'
    ),
    codes: ['disabled_by_realm', 'conflict'],
    example: {
      summary: 'Delete the account',
      body: { confirmation: DELETION_CONFIRMATION },
    },
  },

  // Notifications --------------------------------------------------------------
  {
    id: 'account.notificationPreferences.get',
    method: 'get',
    path: '/notification-preferences',
    tag: 'Notifications',
    summary: 'Read the notification preferences',
    description:
      'Every security notice, whether it is mandatory and whether the account receives it, and where notices go. A realm may switch off the notices that are not mandatory (ADR-020 §3).',
    class: 'read',
    permission: 'notificationPreferences.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'NotificationPreferences',
      description: 'The notification preferences.',
    },
    example: {
      summary: 'A realm that kept every notice',
      response: {
        delivery: 'email',
        notices: NOTICE_NAMES.map((notice) => ({
          notice,
          mandatory: NOTICES[notice].mandatory,
          enabled: true,
        })),
      },
    },
  },

  // Texts ----------------------------------------------------------------------
  {
    id: 'account.textOverrides.get',
    method: 'get',
    path: '/text-overrides',
    tag: 'Texts',
    summary: 'Read the realm’s texts for the console',
    description:
      'The realm’s own texts for messages of QAuth’s account console, by locale and message key (ADR-020 fork F). They are display data of the realm, not of the account: a console that shows QAuth’s messages shows these in their place, and one with messages of its own needs no call.',
    class: 'read',
    permission: 'textOverrides.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
    success: {
      status: 200,
      schema: 'TextOverrides',
      description: 'The realm’s texts, empty when it overrides none.',
    },
    example: {
      summary: 'A realm that calls the account its own name',
      response: {
        overrides: {
          en: {
            'account.name': 'Example ID',
            'account.connected-apps.list.heading':
              'Apps that use your Example ID',
          },
        },
      },
    },
  },
];

/** Whether every deployment serves the operation, or only one with its switch on. */
export function operationStability(
  operation: Pick<AccountOperation, 'stability'>
): 'stable' | 'experimental' {
  return operation.stability ?? 'stable';
}

/** Whether the operation runs only with a passkey approval of the call. */
export function operationApproval(
  operation: Pick<AccountOperation, 'approval'>
): ApprovalRule {
  return operation.approval ?? 'none';
}

/** The operation of `id`. */
export function operationNamed(id: string): AccountOperation {
  const operation = ACCOUNT_OPERATIONS.find((candidate) => candidate.id === id);
  if (operation === undefined) throw new Error(`no operation ${id}`);
  return operation;
}

/**
 * Every code an operation may answer, in the registry's order: the ones every
 * operation of its shape answers, and its own.
 *
 * - every operation: `bad_request`, the token guard's 401s (`invalid_dpop_proof`
 *   for a DPoP-bound token's proof) and `forbidden`
 *   (the scope of its class, #933), `misdirected_request`, `too_many_requests`,
 *   `internal_error` and `service_unavailable`;
 * - with parameters or a body: `validation_error`; a list: `invalid_cursor`;
 * - with a body: `content_too_large` and `unsupported_media_type`;
 * - an update: `precondition_failed`, `precondition_required` and
 *   `unprocessable_content`;
 * - fresh authentication: `insufficient_user_authentication`;
 * - an act-chain refusal: `delegated_token_refused`;
 * - a passkey approval: `approval_required`.
 */
export function operationCodes(
  operation: AccountOperation
): AccountProblemCodeName[] {
  const codes = new Set<AccountProblemCodeName>([
    'bad_request',
    'unauthorized',
    'invalid_access_token',
    'access_token_expired',
    'invalid_dpop_proof',
    'forbidden',
    'misdirected_request',
    'too_many_requests',
    'internal_error',
    'service_unavailable',
    ...(operation.codes ?? []),
  ]);
  if (operation.pathParameters || operation.list || operation.body)
    codes.add('validation_error');
  if (operation.list) codes.add('invalid_cursor');
  if (operation.body) {
    codes.add('content_too_large');
    codes.add('unsupported_media_type');
  }
  if (operation.conditional) {
    codes.add('precondition_failed');
    codes.add('precondition_required');
    codes.add('unprocessable_content');
  }
  if (operation.freshAuthentication !== 'none')
    codes.add('insufficient_user_authentication');
  if (operation.actChain === 'refused') codes.add('delegated_token_refused');
  if (operationApproval(operation) === 'passkey')
    codes.add('approval_required');
  return (
    Object.keys(ACCOUNT_PROBLEM_CODES) as AccountProblemCodeName[]
  ).filter((code) => codes.has(code));
}

/** The error statuses of an operation, ascending, each with its codes. */
export function operationErrors(
  operation: AccountOperation
): Array<[status: number, codes: AccountProblemCodeName[]]> {
  const byStatus = new Map<number, AccountProblemCodeName[]>();
  for (const code of operationCodes(operation)) {
    const { status } = ACCOUNT_PROBLEM_CODES[code];
    byStatus.set(status, [...(byStatus.get(status) ?? []), code]);
  }
  return [...byStatus.entries()].sort(([a], [b]) => a - b);
}
