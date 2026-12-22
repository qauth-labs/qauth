import type { RepositoryName } from '@qauth-labs/fastify-plugin-db';
import { SERVICE_ROLE_NAMES, type ServiceRole } from '@qauth-labs/server-config';
import type { FastifyPluginAsync } from 'fastify';

/**
 * THE ROUTE MANIFEST (ADR-019 Decision 8, issue #495).
 *
 * Every route module of the auth server, with the service roles that register
 * it, the plugins its routes call and the repositories they read or write. It
 * replaces the folder autoload: a module that is not listed here is never
 * registered, and a module without a role cannot be listed.
 *
 * - `web` registers the browser-session endpoints, the `browser` routes of
 *   #486: authorize, the ceremony pages (the email verification page
 *   `GET /auth/verify` among them), `/consents` and wallet linking.
 * - `api` registers the routes a client or a server calls with its own
 *   credentials, and the documents about the realm: token, introspection,
 *   revocation, userinfo, registration, discovery, JWKS, the stylesheet and
 *   fonts of the server-rendered pages (`/assets/ui/*`), the OID4VP endpoints
 *   a wallet calls, the account and developer APIs, the SSF transmitter and
 *   the legacy `/auth/*` routes (the `api` and `meta` surfaces).
 * - Every role registers `/health` and `/ready` (#500): each process answers
 *   for itself, whatever else it serves. Its metrics are on the internal
 *   listener (`internal/route-manifest.ts`).
 * - `admin`, `signer` and `delivery` have no route here. The admin API runs
 *   on its own listener (#511, `admin/listener.ts`), the signer service
 *   (#497) on the internal listener, whose routes have a manifest of their
 *   own (#496, `internal/route-manifest.ts`), and delivery serves no inbound
 *   request.
 *
 * `route-manifest.test.ts` checks each entry against its module: the plugins
 * and repositories its code reaches, its prefix (the directory's name, or the
 * module's `autoPrefix`, as the autoload gave it), and that every module under
 * `routes/` is listed. The process builds its repository list and its plugin
 * set from the entries of its roles (`service-roles.ts`).
 *
 * Every module that records a user event reaches `adminGrants`: an event of a
 * changed credential, identifier or contact address records the change for
 * the two-admin rule too (#521, `helpers/admin-security-change.ts`).
 */

/**
 * A plugin a process registers only when a role it holds needs it. The others
 * (database, Redis, metrics, readiness, rate limits, realm resolution, error handling)
 * every process registers.
 *
 * - `dpop`: `fastify.dpop`; `jwt` needs it too.
 * - `jwt`: `fastify.jwtUtils` and `fastify.requireJwt`.
 * - `password`: `fastify.passwordHasher` and `fastify.passwordValidators`.
 * - `pkce`: `fastify.pkceUtils`.
 * - `federation`: `fastify.providerRegistry`, with the wallet configuration's
 *   boot checks.
 * - `email`: `fastify.emailService` and `fastify.emailVerificationTokenUtils`.
 * - `sessions`: `fastify.sessionService`.
 * - `ssf`: `fastify.ssf`, the SSF transmitter.
 * - `eventDelivery`: the delivery role's reader.
 * - `egress`: `fastify.egress`, the SSRF-safe client of the outbound calls a
 *   route makes for a configuration value or a request (CIMD documents,
 *   client and issuer JWKS, ID-JAG discovery; ADR-019 Decision 8, #481).
 * - `failureLadder`: `fastify.passwordAttempts`, the per-account failure
 *   ladder the legacy login routes reserve on before a password is read
 *   (#615, ADR-017 Decision 7).
 * - `breachedPasswords`: `fastify.breachedPasswords`, the breach list new and
 *   presented passwords are checked against (#635): the local list, loaded
 *   once per process, and the range lookup through the egress client.
 */
export const ROLE_PLUGINS = [
  'dpop',
  'jwt',
  'password',
  'pkce',
  'federation',
  'email',
  'sessions',
  'ssf',
  'eventDelivery',
  'egress',
  'failureLadder',
  'breachedPasswords',
] as const;

/** One of {@link ROLE_PLUGINS}. */
export type RolePlugin = (typeof ROLE_PLUGINS)[number];

/** One route module and where it runs. */
export interface RouteModule {
  /** The module's path under `routes/`, without its extension. */
  readonly module: string;
  /** The URL prefix its routes are registered under. */
  readonly prefix?: string;
  /** The roles whose processes register it. Never empty. */
  readonly roles: readonly ServiceRole[];
  /** The plugins its routes call, beyond those every process registers. */
  readonly plugins: readonly RolePlugin[];
  /** The repositories its routes read or write. */
  readonly repositories: readonly RepositoryName[];
  /**
   * Import the module. Only a process that registers it imports it, so a role
   * never loads the code of another role's routes.
   */
  readonly load: () => Promise<{ readonly default: FastifyPluginAsync }>;
}

/** `/health` and `/ready`: every process answers for itself. */
const EVERY_ROLE: readonly ServiceRole[] = SERVICE_ROLE_NAMES;

/** The signed-in user's wallet linking. */
const WALLET_FLOW_REPOSITORIES: readonly RepositoryName[] = [
  'adminGrants',
  'events',
  'oid4vpRequestStates',
  'realms',
  'userAttributes',
  'userCredentials',
  'users',
];

/**
 * Every route module of the auth server, in the order the folder autoload
 * registered them: the files of `routes/` and then its directories, each
 * alphabetically. The order reaches the OpenAPI document's paths.
 */
export const ROUTE_MANIFEST: readonly RouteModule[] = [
  {
    module: 'app-association',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/app-association'),
  },
  {
    module: 'approvals',
    roles: ['web'],
    plugins: ['egress', 'jwt', 'sessions'],
    repositories: [
      'adminApprovals',
      'adminAuditLog',
      'adminGrants',
      'adminRoles',
      'events',
      'groups',
      'oauthClients',
      'protectedResources',
      'realmBrandLogos',
      'realmScopes',
      'realms',
      'roles',
      'serviceAccounts',
      // The state of a token mapper change and of a realm-file import that
      // reads the realm's mappers (#704).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      'userRecoveryCodes',
      'users',
      'webhookSubscriptions',
    ],
    load: () => import('./routes/approvals'),
  },
  {
    // The device code-entry page and its end (#660): the person's side of
    // the device authorization grant, with the sign-in it may need first.
    module: 'device',
    roles: ['web'],
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/device'),
  },
  {
    // The account and developer APIs' own OpenAPI documents (#525), served
    // beside their operations, by the role that serves them.
    module: 'family-documents',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/family-documents'),
  },
  {
    module: 'health',
    roles: EVERY_ROLE,
    plugins: [],
    repositories: [],
    load: () => import('./routes/health'),
  },
  {
    module: 'interaction-api',
    roles: ['web'],
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'jwt', 'password', 'sessions'],
    repositories: [
      'adminApprovals',
      'adminAuditLog',
      'adminEnrolments',
      'adminGrants',
      'adminRoles',
      'authorizationCodes',
      'events',
      'groups',
      'oauthClients',
      'oauthConsents',
      // The presentation a wallet step starts (#620).
      'oid4vpRequestStates',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmBrandLogos',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'roles',
      'serviceAccounts',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
      'webhookSubscriptions',
    ],
    load: () => import('./routes/interaction-api'),
  },
  {
    module: 'interaction-document',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/interaction-document'),
  },
  {
    module: 'interaction-wallet',
    roles: ['web'],
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'oid4vpRequestStates',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/interaction-wallet'),
  },
  {
    module: 'ready',
    roles: EVERY_ROLE,
    plugins: [],
    repositories: [],
    load: () => import('./routes/ready'),
  },
  {
    module: 'root',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/root'),
  },
  {
    module: 'upstream',
    roles: ['web'],
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'federation', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/upstream'),
  },
  {
    module: 'well-known',
    roles: ['api'],
    plugins: ['dpop', 'jwt', 'ssf'],
    repositories: ['oauthClients', 'realmScopes', 'realms'],
    load: () => import('./routes/well-known'),
  },
  {
    module: 'account',
    prefix: '/account/v1-rc.1',
    roles: ['api'],
    // The linked accounts (#670): the provider catalog's discovery reads
    // through the egress client, and the unlink notice goes out by email.
    // The password change (#1107): the current password on the failure
    // ladder, the new one under the password policy and the breach list, and
    // the account's other browser sessions ended.
    plugins: [
      'breachedPasswords',
      'egress',
      'email',
      'failureLadder',
      'jwt',
      'password',
      'sessions',
    ],
    repositories: [
      // An admin's act-chain token (#523) is held to its row on every call,
      // with the admin's live grants, and each call is audited.
      'adminActSessions',
      'adminAuditLog',
      // A passkey removal (#1108) reads whether the account holds an admin
      // grant, where the realm's MFA policy requires a second factor of admins.
      'adminGrants',
      // The deletion preview (#692) counts the keys the account owns.
      'apiKeys',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      // The linked accounts (#670): the realm's upstream provider catalog,
      // and the realm's mail settings for the unlink notice.
      'realmAuthMethodPlugins',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      // The operation guard (#663): the account's bound factors, and the
      // browser session behind a token for a recovery-code sign-in.
      'sessions',
      'userCredentials',
      // The sign-in methods' read counts the unused recovery codes, and the
      // password change clears the account's `update_password` (#1107); a
      // passkey removed while new deletes the set (#1108).
      'userRecoveryCodes',
      'userRequiredActions',
      'users',
    ],
    load: () => import('./routes/account'),
  },
  {
    module: 'assets/ui',
    prefix: '/assets',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/assets/ui'),
  },
  {
    module: 'auth/admin-enrolment',
    prefix: '/auth',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: [
      'adminEnrolments',
      'adminGrants',
      'events',
      'oauthClients',
      'realms',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/auth/admin-enrolment'),
  },
  {
    module: 'auth/link-wallet',
    prefix: '/auth',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: WALLET_FLOW_REPOSITORIES,
    load: () => import('./routes/auth/link-wallet'),
  },
  {
    module: 'auth/login',
    prefix: '/auth',
    roles: ['api'],
    plugins: ['egress', 'failureLadder', 'federation', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      'protectedResources',
      'refreshTokens',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/auth/login'),
  },
  {
    module: 'auth/logout',
    prefix: '/auth',
    roles: ['api'],
    plugins: ['jwt', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'refreshTokens',
      'users',
    ],
    load: () => import('./routes/auth/logout'),
  },
  {
    module: 'auth/mail-pass',
    prefix: '/auth',
    roles: ['web'],
    plugins: ['breachedPasswords', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      'realms',
      'userAttributes',
      'userCredentials',
      'userRequiredActions',
      'users',
    ],
    load: () => import('./routes/auth/mail-pass'),
  },
  {
    module: 'auth/register',
    prefix: '/auth',
    roles: ['api'],
    plugins: ['breachedPasswords', 'email', 'federation', 'password'],
    repositories: [
      'adminGrants',
      'emailVerificationTokens',
      'events',
      'userAttributes',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/auth/register'),
  },
  {
    module: 'auth/resend-verification',
    prefix: '/auth',
    roles: ['api'],
    plugins: ['email'],
    repositories: ['emailVerificationTokens', 'userCredentials', 'users'],
    load: () => import('./routes/auth/resend-verification'),
  },
  {
    module: 'auth/verify-page',
    prefix: '/auth',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/auth/verify-page'),
  },
  {
    module: 'auth/verify',
    prefix: '/auth',
    roles: ['api'],
    plugins: ['email', 'failureLadder', 'password'],
    repositories: ['emailVerificationTokens', 'userAttributes', 'userCredentials', 'users'],
    load: () => import('./routes/auth/verify'),
  },
  {
    module: 'clients',
    prefix: '/api/clients',
    roles: ['api'],
    plugins: ['jwt', 'password'],
    repositories: [
      'adminGrants',
      'apiKeys',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'realms',
      'users',
    ],
    load: () => import('./routes/clients'),
  },
  {
    // The deprecated list, kept for the CSRF token wallet linking takes from
    // it (#691). It revokes nothing; the helper file it reads the list with
    // also holds the revocation, whose repositories are named with it.
    module: 'consents',
    prefix: '/consents',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthConsents',
      'refreshTokens',
      'users',
    ],
    load: () => import('./routes/consents'),
  },
  {
    module: 'developer',
    prefix: '/developer/v1-rc.0',
    roles: ['api'],
    // The egress client fetches the document a CIMD validation names (#604).
    plugins: ['egress', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      'apiKeys',
      'authorizationCodes',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'oauthConsents',
      // The resources a CIMD client_id must not name (#604, CIMD -03 §10.1),
      // and the resource servers a developer registers (#605).
      'protectedResources',
      // The realm's public keys, which the token inspector verifies a pasted
      // token against (#607).
      'realmPublicKeys',
      // The scope catalog, whose scopes a developer's resource server may
      // not define (#605).
      'realmScopes',
      'realms',
      'refreshTokens',
      // A client's sessions (#625), which its developer lists and ends.
      'sessions',
      // Reached through the search helper the admin API shares (#607); the
      // developer's search reads no account.
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/developer'),
  },
  {
    // The experimental authorization challenge endpoint (ADR-017, #646):
    // registers nothing while FIRST_PARTY_LOGIN_ENABLED is off.
    module: 'oauth/authorize-challenge',
    prefix: '/oauth',
    roles: ['api'],
    // Its rounds run the sign-in engine (#665), so the module needs what the
    // engines read, as the Interaction API does, and mints codes.
    plugins: ['breachedPasswords', 'egress', 'email', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      'userAttributes',
      'userCredentials',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/oauth/authorize-challenge'),
  },
  {
    module: 'oauth/authorize',
    prefix: '/oauth',
    roles: ['web'],
    // The passkey-first start (#651) runs the sign-in engine's first round,
    // so the module needs what the engines read, as the Interaction API does.
    // `jwt` verifies an `id_token_hint` (#548).
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'jwt', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/oauth/authorize'),
  },
  {
    module: 'oauth/device-authorization',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['egress', 'password'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'protectedResources',
      'realmScopes',
      'refreshTokens',
    ],
    load: () => import('./routes/oauth/device-authorization'),
  },
  {
    module: 'oauth/end-session',
    prefix: '/oauth',
    roles: ['web'],
    plugins: ['egress', 'jwt', 'sessions'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      'protectedResources',
      'realms',
      'refreshTokens',
      'sessions',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/oauth/end-session'),
  },
  {
    module: 'oauth/introspect',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['egress', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'protectedResources',
      'refreshTokens',
      'users',
    ],
    load: () => import('./routes/oauth/introspect'),
  },
  {
    module: 'oauth/register',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['egress', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      'realmAuthMethodPlugins',
      'realmUpstreamProviders',
      'realms',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/oauth/register'),
  },
  {
    module: 'oauth/revoke',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['egress', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'protectedResources',
      'refreshTokens',
      'users',
    ],
    load: () => import('./routes/oauth/revoke'),
  },
  {
    module: 'oauth/token',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['dpop', 'egress', 'jwt', 'password', 'pkce'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmScopes',
      'realms',
      'refreshTokens',
      // The roles and groups an account holds, for the role and group
      // mappers of the claim step (#703).
      'roles',
      // A `client_credentials` request reads the client's service account
      // (#522), whose token names its account.
      'serviceAccounts',
      // A code the administrative consent let through starts a refresh family
      // only while the browser session behind it is live (#958).
      'sessions',
      // The token mappers of the client and of the granted scopes (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/oauth/token'),
  },
  {
    module: 'oauth/userinfo',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['jwt'],
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      // The claim step (#703): the resources an audience mapper may name,
      // the roles and groups of the role and group mappers, and the token
      // mappers of the token's client and scopes.
      'protectedResources',
      'realms',
      'roles',
      'tokenMappers',
      'userAttributes',
      'users',
    ],
    load: () => import('./routes/oauth/userinfo'),
  },
  {
    module: 'oid4vp/request-object',
    prefix: '/oid4vp',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/oid4vp/request-object'),
  },
  {
    module: 'oid4vp/response',
    prefix: '/oid4vp',
    roles: ['api'],
    plugins: [],
    repositories: ['adminGrants', 'events', 'oid4vpRequestStates'],
    load: () => import('./routes/oid4vp/response'),
  },
  {
    // The reference endpoint of a hybrid token's ML-DSA-65 signature (ADR-022
    // §2, #1232): a document about the realm's tokens, beside its JWKS. It
    // reads the signature store in Redis and nothing else.
    module: 'pqc/signature',
    prefix: '/pqc',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/pqc/signature'),
  },
  {
    module: 'ssf',
    prefix: '/ssf',
    roles: ['api'],
    plugins: ['jwt', 'ssf'],
    repositories: ['adminGrants', 'events', 'oauthClients', 'realms', 'ssfStreams'],
    load: () => import('./routes/ssf'),
  },
  {
    module: 'ui/account',
    prefix: '/ui',
    roles: ['web'],
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'failureLadder',
      'jwt',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/ui/account'),
  },
  {
    module: 'ui/consent',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['dpop', 'egress', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmScopes',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'users',
    ],
    load: () => import('./routes/ui/consent'),
  },
  {
    module: 'ui/login',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['egress', 'failureLadder', 'federation', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'events',
      'realmAuthMethodPlugins',
      'realmUpstreamProviders',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'users',
    ],
    load: () => import('./routes/ui/login'),
  },
  {
    module: 'ui/passkey',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: ['adminGrants', 'events', 'realms', 'userCredentials', 'users'],
    load: () => import('./routes/ui/passkey'),
  },
  {
    module: 'ui/recovery-codes',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: ['adminGrants', 'events', 'realms', 'userCredentials', 'users'],
    load: () => import('./routes/ui/recovery-codes'),
  },
  {
    module: 'ui/resume',
    prefix: '/ui',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/ui/resume'),
  },
  {
    module: 'ui/totp',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['sessions'],
    repositories: ['adminGrants', 'events', 'realms', 'userCredentials', 'users'],
    load: () => import('./routes/ui/totp'),
  },
  {
    module: 'ui/upstream',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['breachedPasswords', 'dpop', 'egress', 'email', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/ui/upstream'),
  },
  {
    module: 'ui/verify',
    prefix: '/ui',
    roles: ['web'],
    plugins: ['email', 'failureLadder', 'password'],
    repositories: ['emailVerificationTokens', 'userAttributes', 'userCredentials', 'users'],
    load: () => import('./routes/ui/verify'),
  },
];

/** The route modules a process with `roles` registers, in manifest order. */
export function routeModulesFor(roles: readonly ServiceRole[]): readonly RouteModule[] {
  return ROUTE_MANIFEST.filter((entry) => entry.roles.some((role) => roles.includes(role)));
}

/** The modules every process registers to answer for itself (#500). */
const PROBE_MODULES: ReadonlySet<string> = new Set(['health', 'ready']);

/**
 * Whether `role` registers a route module beyond the probes: `web` and
 * `api`. A process of none of these roles serves `/health` and `/ready`
 * alone, so it answers no CORS preflight (#498).
 */
export function servesOwnRoutes(role: ServiceRole): boolean {
  return ROUTE_MANIFEST.some(
    (entry) => entry.roles.includes(role) && !PROBE_MODULES.has(entry.module)
  );
}
