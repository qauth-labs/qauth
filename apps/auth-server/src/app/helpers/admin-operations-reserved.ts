import {
  defaultsFromEnv,
  toRealmPoliciesRepresentation,
} from '@qauth-labs/fastify-plugin-realm-policy';
import type { SecurityEffect } from '@qauth-labs/shared-validation';

/**
 * The reserved operation ids (issue #508): for each effect of ADR-019
 * Decision 7, the admin operations other areas register later, with the
 * effects each must carry.
 *
 * The admin API has no such operation yet. When one is registered
 * (`createOperationRegistry` in `admin-operations.ts`), the registry refuses
 * it unless it is a security operation whose effects include every effect
 * listed here, so no later change files one of them under
 * `qauth:admin:write`, and an id that differs from one only in case is
 * refused. An operation may carry more effects than its entry. Only an entry
 * marked `requestDependent` (a policy patch, a client update, an import) may
 * `classify`: such an operation declares every effect and lets `classify`
 * pick per request. Every other reserved operation needs its declaration on
 * every request. An entry marked `selfProtecting` guards the two-admin rule
 * (#521) and must register with the same flag.
 *
 * A request-dependent entry lists security cases (`vectors`): a request and
 * the state it meets, with the effects the request needs at least. The
 * registry runs the operation's `classify` on each at boot and refuses it
 * when it gives a case less, or fails closed on it, so the entry cannot be
 * taken by a `classify` that answers `write`. A merge-patch operation MUST
 * derive the fields a request changes with `mergePatchLeafPaths(body)`, which
 * walks the body's own keys (an array is one field, a `null` member is a
 * change), and classify them with `classifyByField`, which throws on a field
 * its table does not hold: only then does an unknown field fail closed. A
 * `classify` that reads only the fields it expects never sees the others. By effect (ADR-019 Decision 7), lengthening an access-token,
 * refresh-token or session lifetime or the key rotation interval, and
 * shortening or switching off audit-event retention, are `posture-loosening`;
 * shortening a lifetime or lengthening retention is a write.
 *
 * An entry names what the operation does and where the requirement comes
 * from. The ids follow the API conventions (`<resource>.<verb>`). The issue
 * that adds an operation may rename its entry before 1.0.0, in the same pull
 * request and visibly; it may not weaken it. It writes its entry's vectors in
 * the representation it ships (their field names are this table's guess), in
 * the same way, and may add cases but not drop one or lower its effects. The docs page
 * `reference/security-operations.md` lists the table, grouped by effect.
 *
 * Not reserved, on purpose: sending a set-up or reset link to the contact
 * address already on the account (it reaches only whom a self-service reset
 * reaches), brand strings and links (display data under `qauth:admin:write`),
 * and the developer and account APIs, which keep their own rules (ADR-012,
 * ADR-017). The realm-file import's dry run (#518) is a read; its apply step
 * is reserved below.
 */
export interface ReservedOperation {
  /** The operation id the operation registers under. */
  readonly id: string;
  /** The effects it must carry, at least. */
  readonly effects: readonly SecurityEffect[];
  /**
   * `true` when the request decides what the operation needs, so it may
   * `classify` (a policy patch that only shortens a token lifetime is a
   * write). Absent: every request needs the declaration.
   */
  readonly requestDependent?: true;
  /**
   * `true` when the operation guards the two-admin rule itself (ADR-019
   * Decision 7, #521): it must register with `selfProtecting`, and needs a
   * second admin wherever the realm makes any operation mandatory. Absent
   * otherwise.
   */
  readonly selfProtecting?: true;
  /**
   * With `requestDependent`, the security cases its `classify` must meet;
   * one or more. Absent otherwise.
   */
  readonly vectors?: readonly ReservedVector[];
  /** Where the requirement comes from: a record's section or an issue. */
  readonly source: string;
  /** What the operation does, in one sentence. */
  readonly description: string;
}

/**
 * A security case of a request-dependent entry: a request, the state it
 * meets, and the effects it needs at least. Its classification must be
 * `security` with every one of `effects`.
 */
export interface ReservedVector {
  /** What the request does, in a few words. */
  readonly name: string;
  /** The request as `classify` sees it. */
  readonly request: {
    readonly method: string;
    readonly params: unknown;
    readonly query: unknown;
    readonly body: unknown;
  };
  /** The state `loadState` returns, in the admin API's representation of the resource. */
  readonly state: unknown;
  /** The effects the request needs at least: some of its entry's. */
  readonly effects: readonly SecurityEffect[];
}

/** `value`, frozen with everything it holds. */
function frozen<T>(value: T): T {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) {
      frozen((value as Record<PropertyKey, unknown>)[key]);
    }
  }
  return value;
}

const reserve = (
  id: string,
  effects: readonly SecurityEffect[],
  source: string,
  description: string
): ReservedOperation =>
  Object.freeze({
    id,
    effects: Object.freeze([...effects]),
    source,
    description,
  });

/** An entry whose request decides what the operation needs: it may `classify`, and must meet `vectors`. */
const reserveRequestDependent = (
  id: string,
  effects: readonly SecurityEffect[],
  source: string,
  description: string,
  vectors: readonly ReservedVector[],
  options: { readonly selfProtecting?: true } = {}
): ReservedOperation =>
  Object.freeze({
    ...reserve(id, effects, source, description),
    requestDependent: true as const,
    vectors: frozen([...vectors]),
    ...(options.selfProtecting === true
      ? { selfProtecting: true as const }
      : {}),
  });

/**
 * An entry that guards the two-admin rule (#521): it must register as
 * self-protecting, so a realm that makes any operation mandatory needs a
 * second admin for it too.
 */
const reserveSelfProtecting = (
  id: string,
  effects: readonly SecurityEffect[],
  source: string,
  description: string
): ReservedOperation =>
  Object.freeze({
    ...reserve(id, effects, source, description),
    selfProtecting: true as const,
  });

/** A merge patch of the resource at `params`, as `classify` sees it. */
const patch = (
  params: Record<string, string>,
  body: Record<string, unknown>
) => ({
  method: 'PATCH',
  params,
  query: {},
  body,
});

const REALM = { realmId: '00000000-0000-4000-8000-000000000001' };
const CLIENT = { ...REALM, clientId: '00000000-0000-4000-8000-000000000002' };

/**
 * A realm's policies, as the policy cases meet them: the state
 * `realms.policies.update` reads (#517), its policies in the realm
 * representation's view (each secret as `<name>Set`), with values a loosening
 * can be measured against. Built from the defaults, so the cases follow the
 * schema the release ships.
 */
const REALM_POLICIES = (() => {
  const document = defaultsFromEnv({}) as unknown as Record<
    string,
    Record<string, unknown>
  >;
  document['password'] = {
    ...document['password'],
    minLength: 15,
    minScore: 3,
  };
  document['bruteForce'] = { maxAttempts: 3, lockoutSeconds: 3_600 };
  document['tokens'] = {
    ...document['tokens'],
    accessTokenLifespanSeconds: 900,
    refreshTokenLifespanSeconds: 604800,
  };
  document['posture'] = {
    ...document['posture'],
    maxEnvironmentLaxity: 'production',
  };
  document['registration'] = {
    ...document['registration'],
    dynamicRegistrationAllowedScopes: ['openid'],
    cimd: {
      ...(document['registration']?.['cimd'] as Record<string, unknown>),
      trustPolicy: 'allowlist',
      trustedDomains: ['clients.example'],
    },
  };
  document['registration'] = {
    ...document['registration'],
    dynamicRegistrationEnabled: false,
    cimd: {
      ...(document['registration']?.['cimd'] as Record<string, unknown>),
      deniedDomains: ['bad.example'],
    },
  };
  document['signIn'] = {
    ...document['signIn'],
    methods: ['passkey'],
    mfa: 'required',
    passkeyFirst: true,
    stepUp: { freshSignInSeconds: 60 },
  };
  document['admin'] = {
    ...document['admin'],
    twoAdminMandatoryOperations: ['keys.rotate'],
  };
  return {
    version: 7,
    policies: toRealmPoliciesRepresentation(document, ['mail.smtp.password']),
  };
})();

/**
 * A client, as the client cases meet it: the state `clients.update` reads
 * (#632), in the admin API's client representation
 * (`admin/clients/representation.ts`), a first-party candidate no developer
 * owns, so every case can be measured against it.
 */
const CLIENT_STATE = {
  id: CLIENT.clientId,
  client_id: 'app',
  name: 'App',
  description: null,
  developerId: null,
  provisionedByOperator: true,
  dynamicallyRegistered: false,
  metadataDocument: null,
  enabled: true,
  suspended: false,
  suspendedAt: null,
  redirectUris: ['https://app.example/callback'],
  postLogoutRedirectUris: ['https://app.example/signed-out'],
  backchannelLogoutUri: null,
  backchannelLogoutUriSource: null,
  backchannelLogoutSessionRequired: false,
  scopes: ['openid', 'notes:read'],
  clientCredentialsScopes: null,
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: {
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
      },
    ],
  },
  jwksUri: null,
  requirePkce: true,
  dpopBoundAccessTokens: true,
  environment: 'production',
  isAgent: false,
  maxAgentMode: null,
  verifiedDomain: null,
  firstPartyProfile: null,
  firstPartyPolicy: null,
  firstPartyReason: null,
  accessTokenLifespanSeconds: 300,
  refreshTokenLifespanSeconds: 86400,
  introspectionRateLimit: 600,
  signInPolicy: null,
  createdAt: '2026-11-01T00:00:00.000Z',
  updatedAt: '2026-11-01T00:00:00.000Z',
  lastUsedAt: null,
};

/** A client's own sign-in policy (#1511), stricter than its realm's. */
const OWN_SIGN_IN_POLICY = {
  methods: ['passkey'],
  mfa: 'optional',
  passkeyFirst: null,
  stepUp: { freshSignInSeconds: 60 },
};

/** A client that obtains admin tokens: one holding a `qauth:admin:*` scope. */
const ADMIN_CLIENT_STATE = {
  ...CLIENT_STATE,
  client_id: 'console',
  scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
};

const policyCase = (
  name: string,
  body: Record<string, unknown>,
  effects: readonly SecurityEffect[]
): ReservedVector => ({
  name,
  request: patch(REALM, body),
  state: REALM_POLICIES,
  effects,
});

const clientCase = (
  name: string,
  body: Record<string, unknown>,
  effects: readonly SecurityEffect[]
): ReservedVector => ({
  name,
  request: patch(CLIENT, body),
  state: CLIENT_STATE,
  effects,
});

/** The digest each import case's request names, and its plan carries. */
const IMPORT_DIGEST = 'reservedImportCaseDigest0000000000000000000';

/** One change of an import plan, as `realms.imports.apply`'s state holds it (#531). */
const importChange = (change: {
  readonly section: 'policies' | 'clients';
  readonly key: string | null;
  readonly path: string;
  readonly op: 'create' | 'update' | 'delete';
  readonly before: unknown;
  readonly after: unknown;
  readonly effects: readonly SecurityEffect[];
}) => ({
  ...change,
  effects: [...change.effects],
  direction: 'loosening',
  class: 'security',
  permissions: [
    change.section === 'policies'
      ? 'realms.policies.security'
      : 'clients.security',
  ],
  scopes: ['qauth:admin:security'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
});

/**
 * A realm file applied as `realms.imports.apply` takes it (#531): the file,
 * whether it prunes and the digest of its dry-run plan, with the state the
 * operation reads, which is the plan of that file against the realm: here
 * the one change the file makes.
 */
const importCase = (
  name: string,
  file: Record<string, unknown>,
  change: ReturnType<typeof importChange>
): ReservedVector => ({
  name,
  request: {
    method: 'POST',
    params: REALM,
    query: {},
    body: {
      mode: 'apply',
      file: { realm: 'example', ...file },
      planDigest: IMPORT_DIGEST,
    },
  },
  state: {
    realmId: REALM.realmId,
    baseVersion: 1,
    prune: false,
    digest: IMPORT_DIGEST,
    class: 'security',
    effects: change.effects,
    permissions: change.permissions,
    scopes: change.scopes,
    approvalRequired: true,
    secretsToSet: [],
    warnings: [],
    changes: [change],
  },
  effects: ['import'],
});

/** A client of the import cases, as a realm file lists it. */
const IMPORT_CLIENT = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://app.example/callback'],
};

const ADR_019 = 'ADR-019 Decision 7';
const ADR_020 = 'ADR-020 §3';

/**
 * The two-admin rule protects itself (#521, ADR-019 Decision 7): an admin's
 * credentials, identifier and contact address change only through
 * `admins.credentials.update`, which is self-protecting. The `users.*`
 * operations that would change them say so, and must refuse an admin.
 */
const NOT_AN_ADMIN =
  " It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).";

/** The table, grouped by the effect each entry exists for. */
export const RESERVED_OPERATIONS: readonly ReservedOperation[] = Object.freeze([
  // credential-path: which credentials, links or addresses can authenticate or
  // recover an account.
  reserve(
    'users.links.copy',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #1323`,
    `Copy a one-time set-up or reset link, returned once to the admin who copies it.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.identifiers.update',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #1323`,
    `Change an account's identifier or contact address.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.password.set',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}`,
    `Set an account's password.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.passkeys.create',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}`,
    `Add a passkey to an account.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.credentials.create',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}`,
    `Add any other credential to an account, such as a TOTP secret or an upstream identity.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.passkeys.delete',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #1323`,
    `Remove a passkey from an account.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.totp.delete',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #1323`,
    `Remove an account's TOTP.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.recoveryCodes.delete',
    ['credential-path'],
    `${ADR_019}, #1323`,
    `Remove an account's recovery codes.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.linkedAccounts.delete',
    ['credential-path'],
    `${ADR_019}, #1323`,
    `Unlink an upstream or wallet account from an account.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.idJagSubjects.create',
    ['credential-path'],
    `${ADR_019}, ADR-011 gate 14`,
    `Link an enterprise ID-JAG subject to an account, the one link an admin may make.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.idJagSubjects.delete',
    ['credential-path'],
    `${ADR_019}, ADR-011 gate 14, #432`,
    `Unlink an enterprise ID-JAG subject from an account, whatever its issuer.${NOT_AN_ADMIN}`
  ),
  reserve(
    'idJagSubjects.imports.apply',
    ['credential-path'],
    `${ADR_019} and its import rule (Decision 11), ADR-011 gate 14, #432`,
    `Link many enterprise ID-JAG subjects to accounts as one diff, under one approval bound to the whole diff and, where the realm's mandatory set lists users.idJagSubjects.create, a second admin's.${NOT_AN_ADMIN}`
  ),
  reserve(
    'users.verify',
    ['credential-path'],
    `${ADR_019}, ADR-015 Decision 8, #1052, #682`,
    "Verify an account as the operator: it counts as verified for sign-in and for owning an agent, and an unclaimed account is claimed, so another person's mailbox proof no longer ends it."
  ),
  reserve(
    'users.enable',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #1322`,
    "Enable a disabled account: its credentials authenticate it again. It refuses a service account's account, and an account that holds an admin grant: an admin is switched through the admin operations, under the two-admin rule (#521)."
  ),
  reserve(
    'users.delete',
    ['credential-path'],
    `${ADR_019}, ${ADR_020}, #681`,
    "Delete an account at once, with every credential, link and address that authenticates or recovers it; each of its sessions ends with its back-channel logouts. It refuses a service account's account, and an account that holds an admin grant: an admin is removed through the admin operations, under the two-admin rule (#521)."
  ),
  reserve(
    'upstreamProviders.create',
    ['credential-path'],
    `${ADR_019}, #714`,
    'Add an upstream identity provider.'
  ),
  reserve(
    'upstreamProviders.update',
    ['credential-path'],
    `${ADR_019}, #714`,
    'Change an upstream identity provider.'
  ),
  reserve(
    'upstreamProviders.disable',
    ['credential-path'],
    `${ADR_019}, #714`,
    'Disable an upstream identity provider.'
  ),
  reserveSelfProtecting(
    'upstreamProviders.delete',
    ['credential-path'],
    `${ADR_019}, #714`,
    'Remove an upstream identity provider.'
  ),
  reserve(
    'upstreamProviders.mappers.create',
    ['credential-path'],
    `${ADR_019}, #713`,
    "Add a mapper to an upstream provider's claims."
  ),
  reserve(
    'upstreamProviders.mappers.update',
    ['credential-path'],
    `${ADR_019}, #713`,
    "Change a mapper of an upstream provider's claims."
  ),
  reserve(
    'upstreamProviders.mappers.delete',
    ['credential-path'],
    `${ADR_019}, #713`,
    "Remove a mapper of an upstream provider's claims."
  ),
  reserve(
    'trustedIssuers.create',
    ['credential-path'],
    ADR_019,
    'Trust a credential issuer for wallet sign-in.'
  ),
  reserve(
    'trustedIssuers.update',
    ['credential-path'],
    ADR_019,
    'Change a trusted credential issuer.'
  ),
  reserve(
    'trustedIssuers.delete',
    ['credential-path'],
    ADR_019,
    'Stop trusting a credential issuer.'
  ),
  reserve(
    'plugins.enable',
    ['credential-path'],
    `${ADR_019}, #600`,
    'Enable an AuthMethod plugin in a realm.'
  ),
  reserve(
    'plugins.update',
    ['credential-path'],
    `${ADR_019}, #600`,
    "Change an AuthMethod plugin's configuration in a realm."
  ),
  reserveRequestDependent(
    'realms.policies.update',
    ['credential-path', 'token-content', 'posture-loosening', 'administration'],
    `${ADR_019}, #514, #517`,
    'Change realm policies: the mail transport and sender, the sign-in, password and brute-force policy, the registration policy, the environment ceiling, token and session lifetimes, the key rotation interval, event retention and the two-admin set; lengthening a lifetime or the rotation interval, or shortening retention, is posture-loosening.',
    [
      // The cases of this entry, in the representation #517 ships. One case
      // of the first guess names a field no policy group has yet, the key
      // rotation interval; the issue that registers it adds its case back
      // here. #695 registered the session lifetimes and event retention:
      // retention cannot be switched off (admin events keep at least 90
      // days), and the session cap is off by default, so "removes the cap"
      // has no case against the default policies.
      policyCase(
        'lowers the password minimum length',
        { password: { minLength: 8 } },
        ['credential-path']
      ),
      policyCase('lowers the password score', { password: { minScore: 1 } }, [
        'credential-path',
      ]),
      policyCase(
        'allows more wrong passwords before the wait',
        { bruteForce: { maxAttempts: 5 } },
        ['credential-path']
      ),
      policyCase(
        'shortens the longest wait',
        { bruteForce: { lockoutSeconds: 900 } },
        ['credential-path']
      ),
      policyCase('lets anyone sign up', { accounts: { allowSignUp: true } }, [
        'credential-path',
      ]),
      // #696 registered the sign-in policy.
      policyCase('lowers the MFA policy', { signIn: { mfa: 'optional' } }, [
        'credential-path',
      ]),
      policyCase(
        'allows another sign-in method',
        { signIn: { methods: ['passkey', 'password'] } },
        ['credential-path']
      ),
      policyCase(
        'switches passkey-first off',
        { signIn: { passkeyFirst: false } },
        ['credential-path']
      ),
      policyCase(
        'lengthens the step-up window',
        { signIn: { stepUp: { freshSignInSeconds: 600 } } },
        ['credential-path']
      ),
      policyCase(
        'lengthens the new-factor window',
        { accounts: { newFactorWindowDays: 30 } },
        ['credential-path']
      ),
      policyCase(
        'shortens the new-factor window',
        { accounts: { newFactorWindowDays: 1 } },
        ['credential-path']
      ),
      policyCase(
        'raises the environment ceiling',
        { posture: { maxEnvironmentLaxity: 'development' } },
        ['posture-loosening']
      ),
      policyCase(
        'lengthens the access-token lifetime',
        { tokens: { accessTokenLifespanSeconds: 3600 } },
        ['posture-loosening']
      ),
      policyCase(
        'lengthens the refresh-token lifetime',
        { tokens: { refreshTokenLifespanSeconds: 2592000 } },
        ['posture-loosening']
      ),
      policyCase(
        'lengthens the session lifetime',
        { sessions: { maxLifespanSeconds: 604800 } },
        ['posture-loosening']
      ),
      policyCase(
        'shortens user-event retention',
        { retention: { userEventDays: 30 } },
        ['posture-loosening']
      ),
      policyCase(
        'shortens audit-event retention',
        { retention: { adminEventDays: 90 } },
        ['posture-loosening']
      ),
      policyCase(
        'gives a field its looser default',
        { registration: { cimd: { trustPolicy: null } } },
        ['token-content']
      ),
      policyCase(
        'widens the scopes dynamic registration allows',
        {
          registration: {
            dynamicRegistrationAllowedScopes: ['openid', 'offline_access'],
          },
        },
        ['token-content']
      ),
      policyCase(
        'switches dynamic registration on',
        { registration: { dynamicRegistrationEnabled: true } },
        ['token-content']
      ),
      policyCase(
        'takes a host off the CIMD denylist',
        { registration: { cimd: { deniedDomains: [] } } },
        ['token-content']
      ),
      policyCase(
        'changes the mail transport',
        { mail: { provider: 'resend' } },
        ['credential-path']
      ),
      policyCase(
        'sets the SMTP password',
        { mail: { smtp: { password: { sealed: 'v1.k.aXY.Y2lwaGVydGV4dA' } } } },
        ['credential-path']
      ),
      policyCase(
        'clears the SMTP password',
        { mail: { smtp: { password: null } } },
        ['credential-path']
      ),
      policyCase(
        'changes the two-admin set',
        { admin: { twoAdminMandatoryOperations: [] } },
        ['administration']
      ),
    ]
  ),

  // token-content: what a token asserts or who receives it.
  reserve(
    'clients.create',
    ['token-content'],
    `${ADR_019}, #518, #632`,
    'Register a client, with its redirect URIs, authentication method and trust.'
  ),
  reserveRequestDependent(
    'clients.update',
    ['token-content', 'posture-loosening', 'credential-path', 'administration'],
    `${ADR_019}, #518, #632, #1511`,
    "Change a client: its redirect URIs, post-logout redirect URIs, back-channel logout URI, authentication method and keys, grant types, first-party trust, verified domain, PKCE or DPoP, client_credentials scopes, qauth: scopes, environment, token lifetimes or agent-type fields; lengthening a client's token lifetime or switching PKCE or DPoP off is posture-loosening; loosening its own sign-in policy is credential-path; any change of a client that obtains admin tokens is administration.",
    [
      clientCase(
        'adds a redirect URI',
        {
          redirectUris: [
            'https://app.example/callback',
            'https://other.example/callback',
          ],
        },
        ['token-content']
      ),
      // OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675): no token goes
      // there, but a new entry widens where the end-session route sends the
      // browser.
      clientCase(
        'adds a post-logout redirect URI',
        {
          postLogoutRedirectUris: [
            'https://app.example/signed-out',
            'https://other.example/signed-out',
          ],
        },
        ['posture-loosening']
      ),
      // OpenID Connect Back-Channel Logout 1.0 §2.2 (#624): a logout token
      // naming the user and the session goes there, and a URI an admin sets
      // may reach a destination the egress allowlist opens.
      clientCase(
        'sets a back-channel logout URI',
        { backchannelLogoutUri: 'https://app.example/backchannel' },
        ['token-content']
      ),
      clientCase(
        'sets the token endpoint authentication method to none',
        {
          tokenEndpointAuthMethod: 'none',
        },
        ['token-content']
      ),
      clientCase('replaces the JWKS', { jwks: { keys: [] } }, [
        'token-content',
      ]),
      clientCase(
        'moves the keys to a JWKS URI',
        { jwks: null, jwksUri: 'https://keys.example/jwks.json' },
        ['token-content']
      ),
      clientCase('switches PKCE off', { requirePkce: false }, [
        'posture-loosening',
      ]),
      clientCase(
        'switches DPoP binding off',
        { dpopBoundAccessTokens: false },
        ['posture-loosening']
      ),
      // ADR-017 Decision 2 (#631): the first guess's `firstParty: true`, as
      // the representation #632 ships names first-party trust.
      clientCase(
        'makes the client first-party',
        {
          firstPartyProfile: 'web_redirect',
          firstPartyReason: 'The operator runs the app.',
        },
        ['token-content']
      ),
      {
        name: 'removes first-party trust',
        request: patch(CLIENT, { firstPartyProfile: null }),
        state: {
          ...CLIENT_STATE,
          firstPartyProfile: 'web_redirect',
          firstPartyReason: 'The operator runs the app.',
        },
        effects: ['token-content'],
      },
      // ADR-019 Decision 6 (#593): the domain every screen shows first for the
      // client, above the name it declares.
      clientCase(
        'sets the verified domain',
        { verifiedDomain: 'app.example' },
        ['token-content']
      ),
      {
        name: 'changes the verified domain',
        request: patch(CLIENT, { verifiedDomain: 'other.example' }),
        state: { ...CLIENT_STATE, verifiedDomain: 'app.example' },
        effects: ['token-content'],
      },
      // #891: the scopes a token that names no user may carry.
      {
        name: 'lifts the client_credentials scope list',
        request: patch(CLIENT, { clientCredentialsScopes: null }),
        state: { ...CLIENT_STATE, clientCredentialsScopes: ['ssf:stream'] },
        effects: ['token-content'],
      },
      {
        name: 'widens the client_credentials scope list',
        request: patch(CLIENT, {
          clientCredentialsScopes: ['ssf:stream', 'notes:read'],
        }),
        state: { ...CLIENT_STATE, clientCredentialsScopes: ['ssf:stream'] },
        effects: ['token-content'],
      },
      clientCase('loosens the environment', { environment: 'development' }, [
        'posture-loosening',
      ]),
      // Cases #632 adds, in the representation it ships.
      clientCase(
        'adds a grant type',
        {
          grantTypes: [
            'authorization_code',
            'refresh_token',
            'client_credentials',
          ],
        },
        ['token-content']
      ),
      clientCase('makes the client an agent', { isAgent: true }, [
        'token-content',
      ]),
      clientCase('gives an agent a mode', { maxAgentMode: 'exec' }, [
        'token-content',
      ]),
      clientCase(
        'adds a scope of the qauth: namespace',
        { scopes: ['openid', 'notes:read', 'qauth:admin:read'] },
        ['token-content']
      ),
      clientCase(
        'lengthens the access-token lifetime',
        { accessTokenLifespanSeconds: 600 },
        ['posture-loosening']
      ),
      clientCase(
        "gives the refresh-token lifetime back to the realm's",
        { refreshTokenLifespanSeconds: null },
        ['posture-loosening']
      ),
      clientCase(
        'raises the introspection budget',
        { introspectionRateLimit: 6000 },
        ['posture-loosening']
      ),
      clientCase(
        "gives the introspection budget back to the deployment's",
        { introspectionRateLimit: null },
        ['posture-loosening']
      ),
      // ADR-020 §2 B (#1511): a client's own sign-in policy, member by member.
      {
        name: "removes the client's own sign-in policy",
        request: patch(CLIENT, { signInPolicy: null }),
        state: { ...CLIENT_STATE, signInPolicy: OWN_SIGN_IN_POLICY },
        effects: ['credential-path'],
      },
      {
        name: 'allows a client another sign-in method',
        request: patch(CLIENT, {
          signInPolicy: { methods: ['passkey', 'password'] },
        }),
        state: { ...CLIENT_STATE, signInPolicy: OWN_SIGN_IN_POLICY },
        effects: ['credential-path'],
      },
      {
        name: 'asks for MFA on a client while lengthening its step-up window',
        request: patch(CLIENT, {
          signInPolicy: {
            mfa: 'required',
            stepUp: { freshSignInSeconds: 300 },
          },
        }),
        state: { ...CLIENT_STATE, signInPolicy: OWN_SIGN_IN_POLICY },
        effects: ['credential-path'],
      },
      // A client_credentials client with no list of its own is issued any
      // scope it holds (#891): a scope added is a scope its tokens carry.
      {
        name: 'adds a scope to a client_credentials client without a list',
        request: patch(CLIENT, { scopes: ['notes:read', 'notes:write'] }),
        state: {
          ...CLIENT_STATE,
          grantTypes: ['client_credentials'],
          responseTypes: [],
          redirectUris: [],
          postLogoutRedirectUris: [],
          scopes: ['notes:read'],
        },
        effects: ['token-content'],
      },
      // A client that obtains admin tokens administers the realm: renaming
      // it, as any other change, is shown to a second admin.
      {
        name: 'renames a client that obtains admin tokens',
        request: patch(CLIENT, { name: 'Console' }),
        state: ADMIN_CLIENT_STATE,
        effects: ['administration'],
      },
    ]
  ),
  // Renamed from `clients.secret.rotate` by #606, which registers it: a
  // client holds two secrets, so a rotation is an add, then a retirement
  // (`clients.secrets.delete`, a write, which only takes a credential away,
  // unless the client obtains admin tokens: reserved below).
  reserve(
    'clients.secrets.create',
    ['token-content'],
    `${ADR_019}, #518, #606`,
    'Add a secret to a client, returned once to the admin who adds it: it authenticates the client beside the one it holds.'
  ),
  reserve(
    'clients.registrationToken.rotate',
    ['token-content'],
    `${ADR_019}, #518`,
    "Rotate a client's registration access token (RFC 7592), returned once to the admin who rotates it."
  ),
  reserve(
    'clients.delete',
    ['token-content'],
    `${ADR_019}, #518, #632`,
    'Delete a client.'
  ),
  reserve(
    'scopes.create',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #702`,
    'Add a scope to the catalog: its consent texts, whether it is sensitive, and the clients it is open to.'
  ),
  reserve(
    'scopes.update',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #702`,
    'Change a scope of the catalog: its consent texts, whether it is sensitive, or the clients it is open to; a narrowing too.'
  ),
  reserve(
    'scopes.delete',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #702`,
    'Remove a scope from the catalog.'
  ),
  reserve(
    'mappers.create',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #704`,
    'Add a token mapper to a client or a catalog scope: a claim or an audience its tokens get.'
  ),
  reserve(
    'mappers.update',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #704`,
    'Change a token mapper: its name, or what it writes and where.'
  ),
  reserve(
    'mappers.delete',
    ['token-content'],
    `${ADR_019}, ${ADR_020}, #704`,
    'Remove a token mapper.'
  ),
  reserve(
    'resourceServers.create',
    ['token-content'],
    `${ADR_019}, #1087`,
    'Register a resource server and its audience: its resource indicator, the scopes it defines with their consent texts and sensitive flags, and who may ask for them, any client of the realm or the listed clients.'
  ),
  reserve(
    'resourceServers.update',
    ['token-content'],
    `${ADR_019}, #1087`,
    'Change a resource server: its scopes, their consent texts and sensitive flags, or who may ask for them; a narrowing too.'
  ),
  reserve(
    'resourceServers.delete',
    ['token-content'],
    `${ADR_019}, #1087`,
    'Remove a resource server and its audience, so its scopes are no longer bound to it.'
  ),
  // `roles.create` is a write (#1324): a role no account holds asserts
  // nothing in a token. Its changes, its deletion and its assignment are not.
  reserve(
    'roles.update',
    ['token-content'],
    `${ADR_019}, #683, #1324`,
    'Change a role, realm or client role: its name, which a mapper carries into tokens.'
  ),
  reserve(
    'roles.delete',
    ['token-content'],
    `${ADR_019}, #683, #1324`,
    'Delete a role, realm or client role, with every assignment of it.'
  ),
  reserve(
    'groups.create',
    ['token-content'],
    `${ADR_019}, #683`,
    'Define a group.'
  ),
  reserve(
    'groups.update',
    ['token-content'],
    `${ADR_019}, #683`,
    'Change a group.'
  ),
  reserve(
    'groups.delete',
    ['token-content'],
    `${ADR_019}, #683`,
    'Delete a group.'
  ),
  reserve(
    'groups.roles.assign',
    ['token-content'],
    `${ADR_019}, #683`,
    "Make a group carry a role, realm or client role, so the group's members hold it."
  ),
  reserve(
    'groups.roles.remove',
    ['token-content'],
    `${ADR_019}, #683`,
    'Make a group stop carrying a role.'
  ),
  reserve(
    'users.roles.assign',
    ['token-content'],
    `${ADR_019}, #683`,
    'Assign a role to an account.'
  ),
  reserve(
    'users.roles.remove',
    ['token-content'],
    `${ADR_019}, #683`,
    'Remove a role from an account.'
  ),
  reserve(
    'clients.serviceAccountRoles.assign',
    ['token-content'],
    `${ADR_019}, #1511`,
    "Assign a role to a client's service account, whose client_credentials tokens then carry it."
  ),
  reserve(
    'clients.serviceAccountRoles.remove',
    ['token-content'],
    `${ADR_019}, #1511`,
    "Remove a role from a client's service account."
  ),
  reserve(
    'groups.members.add',
    ['token-content'],
    `${ADR_019}, #683`,
    'Add an account to a group.'
  ),
  reserve(
    'groups.members.remove',
    ['token-content'],
    `${ADR_019}, #683`,
    'Remove an account from a group.'
  ),
  reserve(
    'webhooks.create',
    ['token-content'],
    `${ADR_019}, #537`,
    "Add a webhook subscription: the https destination the realm's events are sent to, which of them, and its signing secret, returned once."
  ),
  reserve(
    'webhooks.update',
    ['token-content'],
    `${ADR_019}, #537`,
    'Change a webhook subscription: its destination, the events it receives, its description, or whether it is enabled; a narrowing too.'
  ),
  reserve(
    'webhooks.delete',
    ['token-content'],
    `${ADR_019}, #537`,
    'Remove a webhook subscription and its signing secrets.'
  ),
  reserve(
    'webhooks.rotateSecret',
    ['token-content'],
    `${ADR_019}, #537`,
    "Rotate a webhook subscription's signing secret, returned once; the old one signs beside it until the overlap ends."
  ),
  reserve(
    'webhooks.test',
    ['token-content'],
    `${ADR_019}, #537`,
    "Send a test event to a webhook subscription's destination, and to no other."
  ),
  reserve(
    'webhooks.deliveries.redeliver',
    ['token-content'],
    `${ADR_019}, #538`,
    "Send a finished delivery of a webhook subscription's event to its destination again, and to no other."
  ),
  reserve(
    'ssfStreams.create',
    ['token-content'],
    '#537',
    'Add a Shared Signals stream.'
  ),
  reserve(
    'ssfStreams.update',
    ['token-content'],
    '#537',
    "Change a Shared Signals stream's destination."
  ),
  reserve(
    'ssfStreams.delete',
    ['token-content'],
    '#537',
    'Remove a Shared Signals stream.'
  ),

  // issue-for-other: a token or session for someone other than the caller.
  reserve(
    'users.actChainTokens.create',
    ['issue-for-other'],
    `${ADR_019}, #523`,
    'Issue an act-chain token to an admin who acts for an account.'
  ),

  // administration: who administers. The self-protecting entries guard the
  // two-admin rule (#521).
  reserveSelfProtecting(
    'admins.create',
    ['administration'],
    `${ADR_019}, #679, #521`,
    'Create an admin account.'
  ),
  reserve(
    'admins.delete',
    ['administration'],
    `${ADR_019}, #679`,
    'Remove an admin account.'
  ),
  reserveSelfProtecting(
    'admins.credentials.update',
    ['administration', 'credential-path'],
    `${ADR_019}, #521`,
    "Change an admin account's credentials, identifier or contact address."
  ),
  reserveSelfProtecting(
    'adminGrants.create',
    ['administration'],
    `${ADR_019}, #679, #521`,
    'Grant an admin role to an account in a realm.'
  ),
  reserveSelfProtecting(
    'adminGrants.delete',
    ['administration'],
    `${ADR_019}, #679, #521`,
    'Remove an admin role from an account.'
  ),
  reserve(
    'adminRoles.create',
    ['administration'],
    `${ADR_019}, #679`,
    'Create a custom admin role.'
  ),
  reserveSelfProtecting(
    'adminRoles.update',
    ['administration'],
    `${ADR_019}, #679, #521`,
    'Change the permissions of a custom admin role.'
  ),
  reserveSelfProtecting(
    'adminRoles.delete',
    ['administration'],
    `${ADR_019}, #679, #521`,
    'Delete a custom admin role.'
  ),
  reserve(
    'serviceAccounts.create',
    ['administration'],
    `${ADR_019}, #679`,
    'Create a service account for the admin API.'
  ),
  reserve(
    'serviceAccounts.delete',
    ['administration'],
    `${ADR_019}, #679`,
    'Remove a service account.'
  ),
  reserve(
    'serviceAccounts.disable',
    ['administration'],
    `${ADR_019}, #522, #679`,
    'Disable a service account: it gets no token, and its tokens make no admin call.'
  ),
  reserve(
    'serviceAccounts.enable',
    ['administration'],
    `${ADR_019}, #522, #679`,
    'Enable a disabled service account again.'
  ),
  reserveRequestDependent(
    'clients.disable',
    ['administration'],
    `${ADR_019}, #632`,
    'Suspend a client. Suspending one that obtains admin tokens takes the admin API from whoever signs in through it.',
    [
      {
        name: 'suspends a client that obtains admin tokens',
        request: { method: 'POST', params: CLIENT, query: {}, body: {} },
        state: ADMIN_CLIENT_STATE,
        effects: ['administration'],
      },
    ]
  ),
  reserveRequestDependent(
    'clients.secrets.delete',
    ['administration'],
    `${ADR_019}, #606`,
    "Retire one of a client's secrets. Retiring the secret a client that obtains admin tokens still uses takes the admin API from whoever signs in through it.",
    [
      {
        name: 'retires a secret of a client that obtains admin tokens',
        request: {
          method: 'DELETE',
          params: {
            ...CLIENT,
            secretId: '00000000-0000-4000-8000-000000000003',
          },
          query: {},
          body: {},
        },
        state: ADMIN_CLIENT_STATE,
        effects: ['administration'],
      },
    ]
  ),

  // import: a realm file, or a sandbox promotion, whose diff holds any other effect.
  reserveRequestDependent(
    'realms.imports.apply',
    ['import'],
    'ADR-019 Decisions 7 and 11, #531, #555, #521',
    "Apply a realm-file import or a sandbox promotion, which can rewrite the realm's mandatory two-admin set.",
    [
      importCase(
        'lowers the password policy',
        { policies: { password: { minLength: 10 } } },
        importChange({
          section: 'policies',
          key: null,
          path: 'password.minLength',
          op: 'update',
          before: 12,
          after: 10,
          effects: ['credential-path'],
        })
      ),
      importCase(
        'adds a redirect URI to a client',
        {
          clients: [
            {
              ...IMPORT_CLIENT,
              redirect_uris: [
                'https://app.example/callback',
                'https://other.example/callback',
              ],
            },
          ],
        },
        importChange({
          section: 'clients',
          key: 'app',
          path: 'redirect_uris',
          op: 'update',
          before: ['https://app.example/callback'],
          after: [
            'https://app.example/callback',
            'https://other.example/callback',
          ],
          effects: ['token-content'],
        })
      ),
      importCase(
        'creates a client',
        { clients: [IMPORT_CLIENT] },
        importChange({
          section: 'clients',
          key: 'app',
          path: '',
          op: 'create',
          before: null,
          after: { ...IMPORT_CLIENT },
          effects: ['token-content'],
        })
      ),
      importCase(
        "changes the realm's mandatory two-admin set",
        { policies: { admin: { twoAdminMandatoryOperations: [] } } },
        importChange({
          section: 'policies',
          key: null,
          path: 'admin.twoAdminMandatoryOperations',
          op: 'update',
          before: ['clients.delete'],
          after: [],
          effects: ['administration'],
        })
      ),
    ],
    { selfProtecting: true }
  ),

  // federation-operator.
  reserve(
    'federation.entityConfiguration.update',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    "Change the realm's federation entity configuration and authority hints."
  ),
  reserve(
    'federation.subordinates.create',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Add a federation subordinate.'
  ),
  reserve(
    'federation.subordinates.update',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Change a federation subordinate.'
  ),
  reserve(
    'federation.subordinates.delete',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Remove a federation subordinate.'
  ),
  reserve(
    'federation.metadataPolicy.update',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Change the federation metadata policy and its constraints.'
  ),
  reserve(
    'federation.trustMarks.create',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Issue a trust mark.'
  ),
  reserve(
    'federation.trustMarks.delete',
    ['federation-operator'],
    `${ADR_019}, ADR-020 §3`,
    'Revoke a trust mark.'
  ),
  reserve(
    'federation.registrations.approve',
    ['federation-operator'],
    `${ADR_019}, #731`,
    'Approve an explicit federation registration.'
  ),
  reserve(
    'federation.keys.rotate',
    ['federation-operator', 'key-custody'],
    `${ADR_019}, ADR-020 §3`,
    'Rotate the federation keys.'
  ),

  // key-custody.
  reserve(
    'keys.create',
    ['key-custody'],
    'ADR-019 Decision 9, #1842',
    'Create a key for a realm, on a host that holds the KEK.'
  ),
  reserve(
    'keys.rotate',
    ['key-custody'],
    'ADR-019 Decision 9, #544',
    "Rotate a realm's key before its rotation is due."
  ),
  reserve(
    'keys.retire',
    ['key-custody'],
    'ADR-019 Decision 9',
    'Retire a key, which leaves the JWKS at once.'
  ),
  reserve(
    'kek.rotate',
    ['key-custody'],
    'ADR-019 Decision 9, #545',
    'Rotate the KEK and re-wrap every stored key.'
  ),

  // realm-lifecycle.
  reserve('realms.delete', ['realm-lifecycle'], ADR_019, 'Delete a realm.'),
  reserve(
    'realms.ownership.transfer',
    ['realm-lifecycle'],
    ADR_019,
    "Transfer a realm's ownership."
  ),

  // authority-tree-power.
  reserve(
    'agents.revoke',
    ['authority-tree-power'],
    `${ADR_019}, ADR-014, #1704`,
    "Revoke by agent: end every grant and token of an agent's authority tree."
  ),
  reserve(
    'transmitters.disable',
    ['authority-tree-power'],
    `${ADR_019}, ADR-014`,
    'Disable a registered transmitter.'
  ),

  // posture-loosening: carried by realms.policies.update (the realm's
  // environment ceiling) and clients.update (a client's environment) above.

  // bulk-revocation.
  reserve(
    'clients.sessions.revokeAll',
    ['bulk-revocation'],
    `${ADR_020}, #625`,
    'Revoke every session and refresh-token family of a client.'
  ),
  reserve(
    'users.sessions.revokeAll',
    ['bulk-revocation'],
    `${ADR_020}, #699`,
    'Sign an account out everywhere: end every session of the account and revoke its refresh tokens.'
  ),
  reserve(
    'realms.sessions.revokeAll',
    ['bulk-revocation'],
    `${ADR_020}, #550`,
    'Revoke sessions of a realm in bulk.'
  ),
]);
