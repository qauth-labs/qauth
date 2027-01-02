import type { RepositoryName } from '@qauth-labs/fastify-plugin-db';
import {
  SERVICE_ROLE_NAMES,
  type ServiceRole,
} from '@qauth-labs/server-config';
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
 *   #486: authorize, the Interaction API and its browser legs, and the page a
 *   mailed pass opens. No module is under `/ui/`: the ceremony app serves
 *   those paths (ADR-019 Decision 5, #709), and the auth server answers `404`
 *   there.
 * - `api` registers the routes a client or a server calls with its own
 *   credentials, and the documents about the realm: token, introspection,
 *   revocation, userinfo, registration, discovery, JWKS, the stylesheet and
 *   fonts of the server-rendered pages (`/assets/ui/*`), the OID4VP endpoints
 *   a wallet calls, the account and developer APIs and the SSF transmitter
 *   (the `api` and `meta` surfaces).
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
 * - `email`: `fastify.emailService`.
 * - `sessions`: `fastify.sessionService`.
 * - `ssf`: `fastify.ssf`, the SSF transmitter.
 * - `eventDelivery`: the delivery role's reader.
 * - `egress`: `fastify.egress`, the SSRF-safe client of the outbound calls a
 *   route makes for a configuration value or a request (CIMD documents,
 *   client and issuer JWKS, ID-JAG discovery, the status lists of wallet
 *   credentials; ADR-019 Decision 8, #481).
 * - `failureLadder`: `fastify.passwordAttempts`, the per-account failure
 *   ladder the account API's password change reserves on before the current
 *   password is read (#615, #1107, ADR-017 Decision 7).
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
      // How many agents a change of a client or an import ends (#1725), and the live
      // sessions of an agent whose sessions an admin ends (#1704, #1730), which the approval
      // keeps. Nothing here reads the ledger for the second.
      'agentTokenLedger',
      // The agents that go with an account to delete (#1715).
      'agents',
      'events',
      'groups',
      'oauthClientLogos',
      'oauthClients',
      'protectedResources',
      // The state of an identity-provider mapper change: the provider, a
      // generic one or a plugin's, and its mappers (#713).
      'realmAuthMethodPlugins',
      'realmBrandLogos',
      // The state of a key rotation or retirement: the realm's keys, by their
      // metadata alone (#1510).
      'realmPublicKeys',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'roles',
      'serviceAccounts',
      // The state of a token mapper change and of a realm-file import that
      // reads the realm's mappers (#704).
      'tokenMappers',
      // An import's removal of a provider's icon (#714).
      'upstreamProviderIcons',
      'upstreamProviderMappers',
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
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      // The agent a request roots its tree in, and its picture (#1696).
      'agentAvatars',
      'agents',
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
    // The page an account ceremony with no app to go back to ends on (#709).
    module: 'interaction-account',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/interaction-account'),
  },
  {
    // The picture of the agent a tree roots in (#1696): an image, and no sign-in.
    module: 'interaction-agent-avatar',
    roles: ['web'],
    plugins: [],
    repositories: ['agentAvatars'],
    load: () => import('./routes/interaction-agent-avatar'),
  },
  {
    module: 'interaction-api',
    roles: ['web'],
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'jwt',
      'password',
      'sessions',
    ],
    repositories: [
      'adminApprovals',
      'adminAuditLog',
      'adminEnrolments',
      'adminGrants',
      'adminRoles',
      // The picture of the agent a tree roots in (#1696).
      'agentAvatars',
      // How many agents a change of a client or an import it approves ends (#1725), and
      // the live sessions of an agent, as on the approval page (#1704).
      'agentTokenLedger',
      // An approval of an account's deletion says how many agents go with it (#1715).
      'agents',
      'authorizationCodes',
      'events',
      'groups',
      'oauthClientLogos',
      'oauthClients',
      'oauthConsents',
      // The presentation a wallet step starts (#620).
      'oid4vpRequestStates',
      'protectedResources',
      'realmAuthMethodPlugins',
      'realmBrandLogos',
      // The state of a key rotation or retirement: the realm's keys, by their
      // metadata alone (#1510).
      'realmPublicKeys',
      'realmScopes',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      'roles',
      'serviceAccounts',
      'sessions',
      // The audience mappers the consent step lists (#703).
      'tokenMappers',
      // The admin operations an approval step names: an import's removal of a
      // provider's icon (#714). The sign-in itself reads no icon.
      'upstreamProviderIcons',
      // The provider's claim mappers, at an upstream callback (#713).
      'upstreamProviderMappers',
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
    // The page of an authorization error at the end of an interaction: it
    // reads the error from Redis alone.
    module: 'interaction-authorization-error',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/interaction-authorization-error'),
  },
  {
    // The logos of the realm's brand (#1599): an image, and no sign-in.
    module: 'interaction-brand-logo',
    roles: ['web'],
    plugins: [],
    repositories: ['realmBrandLogos'],
    load: () => import('./routes/interaction-brand-logo'),
  },
  {
    // The logo an admin gave a client (#1511): an image, and no sign-in.
    module: 'interaction-client-logo',
    roles: ['web'],
    plugins: [],
    repositories: ['oauthClientLogos'],
    load: () => import('./routes/interaction-client-logo'),
  },
  {
    module: 'interaction-document',
    roles: ['api'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/interaction-document'),
  },
  {
    // The icon a provider's button shows (#714): an image, and no sign-in.
    module: 'interaction-upstream-icon',
    roles: ['web'],
    plugins: [],
    repositories: ['upstreamProviderIcons'],
    load: () => import('./routes/interaction-upstream-icon'),
  },
  {
    // The start of an upstream provider an authorization request routes to
    // (#639, #709).
    module: 'interaction-upstream',
    roles: ['web'],
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      // The agent a request roots its tree in, and its picture (#1696).
      'agentAvatars',
      'agents',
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
      // The provider's claim mappers, at an upstream callback (#713).
      'upstreamProviderMappers',
      'userAttributes',
      'userCredentials',
      // The browsers that signed in to each account (#689): device recognition.
      'userDevices',
      'userRecoveryCodes',
      'userRequiredActions',
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/interaction-upstream'),
  },
  {
    module: 'interaction-wallet',
    roles: ['web'],
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      // The agent a request roots its tree in, and its picture (#1696).
      'agentAvatars',
      'agents',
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
      'upstreamProviderMappers',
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
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'federation',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      // The agent a request roots its tree in, and its picture (#1696).
      'agentAvatars',
      'agents',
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
      // The provider's claim mappers, at an upstream callback (#713).
      'upstreamProviderMappers',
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
      // What a withdrawn consent ended in an agent's tree goes on the denylist (#1711).
      // The sessions of agents that act for the person, and their end (#1713).
      'agentTokenLedger',
      // The agents the person owns (#1664), which its deletion reads as well.
      'agents',
      // The deletion preview (#692) counts the keys the account owns.
      'apiKeys',
      'authorizationCodes',
      'events',
      // The profile (#698) shows the groups the account belongs to.
      'groups',
      'oauthClients',
      'oauthConsents',
      // The linked accounts (#670): the realm's upstream provider catalog,
      // and the realm's mail settings for the unlink notice.
      'realmAuthMethodPlugins',
      'realmUpstreamProviders',
      'realms',
      'refreshTokens',
      // The operation guard (#663): the account's bound factors, and the
      // browser session behind a token.
      'sessions',
      // The profile's values (#698), and the contact address (#690).
      'userAttributes',
      'userCredentials',
      // The sign-in methods' read counts the unused recovery codes, and the
      // password change clears the account's `update_password` (#1107); a
      // passkey removed while new deletes the set (#1108).
      'userRecoveryCodes',
      'userRequiredActions',
      // The operation guard: whether a reset came after the token's session.
      'userSessionEpochs',
      'users',
    ],
    load: () => import('./routes/account'),
  },
  {
    // What a node of an Authority Tree does to its own tree (ADR-015 Decision 3,
    // #1712): registers nothing while AUTHORITY_TREE_ENABLED is off.
    module: 'agent',
    prefix: '/agent/v1-rc.0',
    roles: ['api'],
    // The `jwks_uri` of an agent type is read through the egress client.
    plugins: ['dpop', 'egress', 'jwt'],
    repositories: [
      'adminGrants',
      'agentTokenLedger',
      'events',
      'oauthClients',
      'protectedResources',
      'refreshTokens',
      'users',
    ],
    load: () => import('./routes/agent'),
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
      'userAttributes',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/auth/admin-enrolment'),
  },
  {
    // Where the link of the new-agent-grant notice leads (#1688): the
    // request's realm row alone.
    module: 'auth/agents',
    prefix: '/auth',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/auth/agents'),
  },
  {
    module: 'auth/mail-pass',
    prefix: '/auth',
    roles: ['web'],
    plugins: ['breachedPasswords', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      'authorizationCodes',
      'events',
      'oauthClients',
      'realms',
      'refreshTokens',
      'userAttributes',
      'userCredentials',
      'userRequiredActions',
      'users',
    ],
    load: () => import('./routes/auth/mail-pass'),
  },
  {
    // Where a security notice's link leads (#693): the request's realm row alone.
    module: 'auth/security-log',
    prefix: '/auth',
    roles: ['web'],
    plugins: [],
    repositories: [],
    load: () => import('./routes/auth/security-log'),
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
    module: 'developer',
    prefix: '/developer/v1-rc.1',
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
    // engines read, as the Interaction API does, and mints codes. `dpop` checks
    // the proof that binds them (#716).
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'password',
      'sessions',
    ],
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
    plugins: [
      'breachedPasswords',
      'dpop',
      'egress',
      'email',
      'jwt',
      'password',
      'sessions',
    ],
    repositories: [
      'adminGrants',
      // The agent a request roots its tree in, and its picture (#1696).
      'agentAvatars',
      'agents',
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
      'userAttributes',
      'userCredentials',
      'users',
    ],
    load: () => import('./routes/oauth/end-session'),
  },
  {
    module: 'oauth/introspect',
    prefix: '/oauth',
    roles: ['api'],
    plugins: ['dpop', 'egress', 'jwt', 'password'],
    repositories: [
      'adminGrants',
      // Where a token of an Authority Tree stands, and whether it is revoked (#1690).
      'agentTokenLedger',
      // The agent the tree roots in (#1696).
      'agents',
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
    plugins: ['egress', 'jwt', 'password', 'sessions'],
    repositories: [
      'adminGrants',
      // What a token of an Authority Tree ends with it (#1702).
      'agentTokenLedger',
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
      // One row per token of an Authority Tree, and no token without it (#1686).
      'agentTokenLedger',
      // The agent a tree roots in, locked before its first row (#1696).
      'agents',
      'authorizationCodes',
      'events',
      'oauthClientSecrets',
      'oauthClients',
      'oauthConsents',
      'protectedResources',
      // Whether the verified switch of the provider an email address came
      // from is still on (`trusted-attributes.ts`); the providers' below too.
      'realmAuthMethodPlugins',
      'realmScopes',
      // Whether a realm-wide sign-out ended the sign-in a device was approved
      // in (#1510).
      'realmSessionRevocations',
      'realmUpstreamProviders',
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
      // The verified switch of the provider an email address came from.
      'realmAuthMethodPlugins',
      'realmUpstreamProviders',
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
    repositories: [
      'adminGrants',
      'events',
      'oauthClients',
      'realms',
      'ssfPollSets',
      'ssfStreams',
    ],
    load: () => import('./routes/ssf'),
  },
];

/** The route modules a process with `roles` registers, in manifest order. */
export function routeModulesFor(
  roles: readonly ServiceRole[]
): readonly RouteModule[] {
  return ROUTE_MANIFEST.filter((entry) =>
    entry.roles.some((role) => roles.includes(role))
  );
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
