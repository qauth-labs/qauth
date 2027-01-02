import {
  type AccountApprovalsRepository,
  type AdminActSessionsRepository,
  type AdminApprovalsRepository,
  type AdminAuditLogRepository,
  type AdminEnrolmentsRepository,
  type AdminGrantsRepository,
  type AdminRolesRepository,
  type AgentActionsRepository,
  type AgentAvatarsRepository,
  type AgentBindingsRepository,
  type AgentsRepository,
  type AgentTokenLedgerRepository,
  type ApiKeysRepository,
  type AuthorizationCodesRepository,
  type BackchannelLogoutClientsRepository,
  createAccountApprovalsRepository,
  createAdminActSessionsRepository,
  createAdminApprovalsRepository,
  createAdminAuditLogRepository,
  createAdminEnrolmentsRepository,
  createAdminGrantsRepository,
  createAdminRolesRepository,
  createAgentActionsRepository,
  createAgentAvatarsRepository,
  createAgentBindingsRepository,
  createAgentsRepository,
  createAgentTokenLedgerRepository,
  createApiKeysRepository,
  createAuditLogsRepository,
  createAuthorizationCodesRepository,
  createBackchannelLogoutClientsRepository,
  createDatabase,
  createDeploymentNodesRepository,
  createEmailVerificationTokensRepository,
  createEventDeliveriesRepository,
  createEventRetentionRepository,
  createEventsRepository,
  createGroupsRepository,
  createOAuthClientLogosRepository,
  createOAuthClientSecretsRepository,
  createOAuthClientsRepository,
  createOAuthConsentsRepository,
  createOid4vpRequestStatesRepository,
  createProtectedResourcesRepository,
  createRealmAuthMethodPluginsRepository,
  createRealmBrandLogosRepository,
  createRealmPublicKeysRepository,
  createRealmScopesRepository,
  createRealmSecretsRepository,
  createRealmSessionRevocationsRepository,
  createRealmsRepository,
  createRealmUpstreamProvidersRepository,
  createRefreshTokensRepository,
  createRolesRepository,
  createServiceAccountsRepository,
  createSessionsRepository,
  createSsfPollSetsRepository,
  createSsfStreamsRepository,
  createTokenMappersRepository,
  createUpstreamProviderIconsRepository,
  createUpstreamProviderMappersRepository,
  createUserAttributesRepository,
  createUserCredentialsRepository,
  createUserDevicesRepository,
  createUserRecoveryCodesRepository,
  createUserRequiredActionsRepository,
  createUserSessionEpochsRepository,
  createUsersRepository,
  createWebhookDestinationsRepository,
  createWebhookSubscriptionsRepository,
  type Database,
  type DatabasePool,
  type DeploymentNodesRepository,
  type EmailVerificationTokensRepository,
  type EventDeliveriesRepository,
  type EventRetentionRepository,
  type EventsRepository,
  type GroupsRepository,
  type OAuthClientLogosRepository,
  type OAuthClientSecretsRepository,
  type OAuthClientsRepository,
  type OAuthConsentsRepository,
  type Oid4vpRequestStatesRepository,
  type ProtectedResourcesRepository,
  type RealmAuthMethodPluginsRepository,
  type RealmBrandLogosRepository,
  type RealmPublicKeysRepository,
  type RealmScopesRepository,
  type RealmSecretsRepository,
  type RealmSessionRevocationsRepository,
  type RealmsRepository,
  type RealmUpstreamProvidersRepository,
  type RefreshTokensRepository,
  type RolesRepository,
  type ServiceAccountsRepository,
  type SessionsRepository,
  type SsfPollSetsRepository,
  type SsfStreamsRepository,
  type TokenMappersRepository,
  type UpstreamProviderIconsRepository,
  type UpstreamProviderMappersRepository,
  type UserAttributesRepository,
  type UserCredentialsRepository,
  type UserDevicesRepository,
  type UserRecoveryCodesRepository,
  type UserRequiredActionsRepository,
  type UserSessionEpochsRepository,
  type UsersRepository,
  type WebhookDestinationsRepository,
  type WebhookSubscriptionsRepository,
} from '@qauth-labs/infra-db';
import type { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';

import packageJson from '../../package.json';
import type { DatabasePluginOptions, RepositoryName } from '../types';

declare module 'fastify' {
  interface FastifyInstance {
    db: Database;
    dbPool: DatabasePool;
    repositories: {
      users: UsersRepository;
      realms: RealmsRepository;
      emailVerificationTokens: EmailVerificationTokensRepository;
      oauthClients: OAuthClientsRepository;
      /**
       * A client's secrets (#606): at most two, so one rotates with an
       * overlap. Client authentication reads them; the developer and admin
       * APIs add and retire them.
       */
      oauthClientSecrets: OAuthClientSecretsRepository;
      /**
       * The clients' uploaded logos (#1511): the admin API stores the PNG it
       * re-encoded, and the realm's origin serves it by its SHA-256.
       */
      oauthClientLogos: OAuthClientLogosRepository;
      oauthConsents: OAuthConsentsRepository;
      refreshTokens: RefreshTokensRepository;
      authorizationCodes: AuthorizationCodesRepository;
      auditLogs: ReturnType<typeof createAuditLogsRepository>;
      apiKeys: ApiKeysRepository;
      userCredentials: UserCredentialsRepository;
      userAttributes: UserAttributesRepository;
      /**
       * The actions users must take at their next sign-in (#635): the admin
       * API and the account console's "this wasn't me" add them, and the
       * sign-in engine reads a user's pending actions and deletes each once
       * it is done.
       */
      userRequiredActions: UserRequiredActionsRepository;
      /**
       * Each user's session epoch (#642): when the password was last reset.
       * A reset advances it in its transaction; the session service's epoch
       * cache reads it, and a browser session or a sign-in in progress
       * created before it is treated as absent.
       */
      userRecoveryCodes: UserRecoveryCodesRepository;
      userSessionEpochs: UserSessionEpochsRepository;
      /**
       * The browsers that signed in to each account (#689): a browser
       * sign-in records its device, and a browser the account has no record
       * of is a new device for the security log.
       */
      userDevices: UserDevicesRepository;
      /**
       * OID4VP presentation-request states (ADR-004, #233). Decorated
       * unconditionally like every other repository — the WALLET FLOW is gated
       * (by `WALLET_FEDERATION_ENABLED` plus a resolved `VerifierProfile`), not
       * the storage layer, so a disabled deployment simply never writes a row.
       */
      oid4vpRequestStates: Oid4vpRequestStatesRepository;
      /**
       * The event store (ADR-019 Decision 8, #457): `emit(tx, event)` in the
       * transaction of the change, `emitInOwnTransaction(event)` without one,
       * and `readAfter(realmId, position, limit)` for a realm's stream.
       */
      events: EventsRepository;
      /**
       * The delivery role's queue (ADR-019 Decision 8, #460), for the readers
       * of its state: `minOffered(realmId)` for the retention job (#536) and
       * `listForEvent(eventId)` for the delivery history. The role itself
       * builds its own on the database it connects to.
       */
      eventDeliveries: EventDeliveriesRepository;
      /**
       * The retention job's access to the event store (#536): the realms
       * with events and their retention, the offered bound, the batch
       * delete that keeps the admin chain's anchor, and the oldest event of
       * each category for `/metrics`. Deleting goes through a function that
       * applies the retention itself (#1866), and needs the retention role's
       * grants (`eventRetentionGrantStatements`).
       */
      eventRetention: EventRetentionRepository;
      /**
       * Browser sessions (ADR-019 Decision 3, #468). Routes reach them through
       * `fastify.sessionService` (#469), which adds the cache, the realm's
       * lifetimes and the last-seen throttle.
       */
      sessions: SessionsRepository;
      /**
       * The streams of the Shared Signals Framework transmitter (#410): the
       * stream management routes, the status endpoint and the SSF delivery
       * route read and write them.
       */
      ssfStreams: SsfStreamsRepository;
      /**
       * The signed SETs that wait for poll streams' receivers (#1659): the SSF
       * delivery route stores them, the poll route hands them out and the
       * expiry job gives up those nobody acknowledged.
       */
      ssfPollSets: SsfPollSetsRepository;
      /**
       * The back-channel logout route's reads of the clients with a
       * `backchannel_logout_uri` (OpenID Connect Back-Channel Logout 1.0,
       * #624), as the delivery role's database user.
       */
      backchannelLogoutClients: BackchannelLogoutClientsRepository;
      /**
       * The webhook route's reads of the enabled webhook subscriptions, and
       * its count of their finished deliveries, which disables one after too
       * many failed events in a row (#538), as the delivery role's database
       * user.
       */
      webhookDestinations: WebhookDestinationsRepository;
      /**
       * Custom admin roles (ADR-019 Decision 7, #510). Built-in roles are
       * defined in the auth server's code, not stored.
       */
      adminRoles: AdminRolesRepository;
      /**
       * Admin grants (ADR-019 Decision 7, #510): which account administers
       * which realm through which role. The admin API reads them on every
       * request (`resolveAdminAuthority`), never from a token.
       */
      adminGrants: AdminGrantsRepository;
      /**
       * The admin audit log (ADR-019 Decision 7, #448): one hash chain per
       * target realm. The admin pipeline (#511) appends one row for every
       * call it lets reach a realm, in the transaction of the change.
       */
      adminAuditLog: AdminAuditLogRepository;
      /**
       * One-time admin enrolments (ADR-019 Decision 7, #602): the break-glass
       * command `enrol-admin` issues one per admin account it creates, and the
       * enrolment step of the Interaction API (#621) redeems its token once.
       * It holds token hashes only.
       */
      adminEnrolments: AdminEnrolmentsRepository;
      /**
       * Approval requests for security operations (ADR-019 Decision 7,
       * #512): the admin API files, reads and cancels them, the approval
       * engine records each approval, and the admin pipeline consumes one in
       * the transaction of the operation it approves.
       */
      adminApprovals: AdminApprovalsRepository;
      /**
       * A person's approvals of their own account operations (#1665): the
       * account API files, reads, withdraws and uses them, and the approval
       * page records the person's answer.
       */
      accountApprovals: AccountApprovalsRepository;
      /**
       * Act-chain tokens issued to admins who act for a user (ADR-019
       * Decision 7, #523): written in the transaction of the security
       * operation that mints one, read on every call made with one, and
       * listed for the user's account page.
       */
      adminActSessions: AdminActSessionsRepository;
      /**
       * The agent token ledger (ADR-014 §2, #1672): one row for every token
       * minted in an Authority Tree. The hourly purge deletes the rows past
       * `AGENT_LEDGER_RETENTION_DAYS`.
       */
      agentTokenLedger: AgentTokenLedgerRepository;
      /**
       * What agents did, as resource servers and the agents' own side report it
       * (ADR-014 §7, #1678): claims, which no decision rests on. The ledger's purge
       * deletes them with their tree, or past `AGENT_LEDGER_RETENTION_DAYS`.
       */
      agentActions: AgentActionsRepository;
      /**
       * The agents of each realm (ADR-014 §13, #1654): each a record a person
       * owns, which a tree can root in.
       */
      agents: AgentsRepository;
      /** The agents' avatars (#1654): at most one each, a re-encoded PNG. */
      agentAvatars: AgentAvatarsRepository;
      /**
       * The identities the agents act as on other platforms (ADR-014 §13,
       * #1654): at most one per agent and platform.
       */
      agentBindings: AgentBindingsRepository;
      /**
       * The published keys of each realm (`realm_public_keys`, #491): public
       * material every service role reads. A process without the signer
       * verifies a realm's tokens and serves its JWKS with them (#495).
       */
      realmPublicKeys: RealmPublicKeysRepository;
      /**
       * The values of the realms' secret policy fields (`realm_secrets`,
       * #529), as ciphertext: the realm secret store encrypts and decrypts
       * them through the signer. The mail sender, the boot's seed and the
       * policy update reach them only through that store.
       */
      realmSecrets: RealmSecretsRepository;
      /**
       * The realm-wide sign-outs (`realm_session_revocations`, #1510), asked
       * for by an admin or by an emergency key retirement, and how far each
       * one is. Only the admin role reads or writes them.
       */
      realmSessionRevocations: RealmSessionRevocationsRepository;
      /**
       * Each realm's state of each installed AuthMethod plugin (ADR-019
       * Decision 12, #600): the admin API enables, configures and disables a
       * plugin per realm, and the plugin runtime reads whether a realm has it
       * on and its config. Secrets are stored encrypted.
       */
      realmAuthMethodPlugins: RealmAuthMethodPluginsRepository;
      /**
       * Each realm's brand logos, one per colour scheme (#695): the admin API
       * stores the PNG it re-encoded from an upload, lists, reads and deletes
       * them.
       */
      realmBrandLogos: RealmBrandLogosRepository;
      /**
       * Each realm's generic upstream OpenID Connect providers (ADR-020,
       * #639): the admin API adds, changes and removes them (#714), the
       * sign-in pages list the enabled ones, and the upstream callback loads
       * the one a sign-in went out through. The client secret in a provider's
       * config is stored sealed.
       */
      realmUpstreamProviders: RealmUpstreamProvidersRepository;
      /**
       * The node list (ADR-019 Decision 8, #499): every node registers in it
       * once its boot steps succeeded, after comparing its configuration
       * digest with the nodes already running, marks itself seen every 30
       * seconds and removes itself when it closes.
       */
      deploymentNodes: DeploymentNodesRepository;
      /**
       * The protected resources each realm registered (#1087), with the
       * scopes each defines and the clients that may ask for them: the admin
       * API writes them, and every path that grants a user's scopes reads
       * them (authorize, the consent step, the code and refresh grants).
       */
      protectedResources: ProtectedResourcesRepository;
      /**
       * Each realm's scope catalog (ADR-020 §3, #702): the admin API and the
       * realm-file import write it; every path that grants scopes, the
       * discovery documents and the consent step read it.
       */
      realmScopes: RealmScopesRepository;
      /**
       * Each realm's roles, realm roles and client roles, and which account
       * holds which role directly (ADR-020 §2 D, #1324): the admin API
       * writes them; `effectiveAccessOf` reads what an account holds,
       * directly and through its groups.
       */
      roles: RolesRepository;
      /**
       * Each realm's flat groups, their accounts and the roles they carry
       * (#1324): the admin API writes them. An account joins its realm's
       * default groups through a trigger as it is created.
       */
      groups: GroupsRepository;
      /**
       * Each realm's token mappers (ADR-020 fork E, #703), attached to a
       * client or to a scope of the catalog: the claim step of the token
       * and userinfo endpoints reads the ones that apply to a token, and
       * every write checks a mapper before it stores it.
       */
      tokenMappers: TokenMappersRepository;
      /**
       * The mappers of each realm's upstream identity providers (ADR-020
       * fork E, #713): the upstream sign-in reads those of the provider a
       * person came back from, and copies the claims they name into the
       * account's attributes; the admin API writes them.
       */
      upstreamProviderMappers: UpstreamProviderMappersRepository;
      /**
       * The uploaded icons of each realm's upstream identity providers
       * (#714): the admin API stores the PNG it re-encoded, and the realm's
       * origin serves it to the sign-in page by its SHA-256.
       */
      upstreamProviderIcons: UpstreamProviderIconsRepository;
      /**
       * The service accounts of the admin API (ADR-019 Decision 7, #522):
       * the token endpoint reads a client's for every `client_credentials`
       * request, and the admin API reads a caller's on every call. No
       * service role writes it.
       */
      serviceAccounts: ServiceAccountsRepository;
      /**
       * The webhook subscriptions of each realm (#537): the admin API
       * creates, changes, rotates and deletes them, and queues a test event
       * for one; the signer role's job ends a secret rotation's overlap.
       */
      webhookSubscriptions: WebhookSubscriptionsRepository;
    };
  }
}

export const DATABASE_PLUGIN_NAME = packageJson.name;

type Repositories = FastifyInstance['repositories'];

/**
 * Every repository name, as a record so the compiler refuses a name the
 * repositories type gains and this list misses.
 */
const ALL_REPOSITORIES: Readonly<Record<RepositoryName, true>> = {
  users: true,
  realms: true,
  emailVerificationTokens: true,
  oauthClients: true,
  oauthClientSecrets: true,
  oauthClientLogos: true,
  oauthConsents: true,
  refreshTokens: true,
  authorizationCodes: true,
  auditLogs: true,
  apiKeys: true,
  userCredentials: true,
  userAttributes: true,
  userRequiredActions: true,
  userRecoveryCodes: true,
  userSessionEpochs: true,
  userDevices: true,
  oid4vpRequestStates: true,
  events: true,
  eventDeliveries: true,
  eventRetention: true,
  sessions: true,
  ssfStreams: true,
  ssfPollSets: true,
  backchannelLogoutClients: true,
  webhookDestinations: true,
  adminRoles: true,
  adminGrants: true,
  adminAuditLog: true,
  adminEnrolments: true,
  adminApprovals: true,
  accountApprovals: true,
  adminActSessions: true,
  agentTokenLedger: true,
  agentActions: true,
  agents: true,
  agentAvatars: true,
  agentBindings: true,
  realmPublicKeys: true,
  realmSecrets: true,
  realmSessionRevocations: true,
  realmAuthMethodPlugins: true,
  realmBrandLogos: true,
  realmUpstreamProviders: true,
  deploymentNodes: true,
  protectedResources: true,
  realmScopes: true,
  roles: true,
  groups: true,
  tokenMappers: true,
  upstreamProviderMappers: true,
  upstreamProviderIcons: true,
  serviceAccounts: true,
  webhookSubscriptions: true,
};

/** Every repository the plugin can build, in the order of the type above. */
export const REPOSITORY_NAMES: readonly RepositoryName[] = Object.freeze(
  Object.keys(ALL_REPOSITORIES) as RepositoryName[]
);

/**
 * Whether `fastify.repositories` holds the repository `name`: always, unless
 * the plugin was given a list that leaves it out (#495).
 */
export function hasRepository(
  repositories: Repositories,
  name: RepositoryName
): boolean {
  return name in repositories;
}

/**
 * The repositories object of {@link databasePlugin}: the `loaded` ones, and for
 * every other name a refusal that names it. A process whose service roles do
 * not use a repository never builds it, and a read of it is a wiring mistake
 * that fails where it happens instead of as `undefined` later.
 */
function repositoriesView(loaded: Partial<Repositories>): Repositories {
  return new Proxy(loaded, {
    get(target, property, receiver) {
      if (
        typeof property === 'string' &&
        (REPOSITORY_NAMES as readonly string[]).includes(property) &&
        !(property in target)
      ) {
        throw new Error(
          `The ${property} repository is not loaded in this process: its service roles (SERVICE_ROLES) do not use it`
        );
      }
      return Reflect.get(target, property, receiver);
    },
  }) as Repositories;
}

/**
 * Fastify plugin for database connection
 * Decorates fastify instance with db, dbPool, and repositories
 *
 * @example
 * ```typescript
 * await fastify.register(databasePlugin, {
 *   config: {
 *     connectionString: env.DATABASE_URL,
 *     pool: {
 *       max: env.DB_POOL_MAX,
 *       min: env.DB_POOL_MIN,
 *       idleTimeoutMillis: env.DB_POOL_IDLE_TIMEOUT,
 *       connectionTimeoutMillis: env.DB_POOL_CONNECTION_TIMEOUT,
 *     },
 *   },
 * });
 * ```
 */
export const databasePlugin = fp<DatabasePluginOptions>(
  async (fastify: FastifyInstance, options: DatabasePluginOptions) => {
    // Create database instance using factory. Inject the Fastify logger so DB
    // diagnostics flow through pino (levels + request-id correlation) instead
    // of bare `console`.
    const database = createDatabase({ ...options.config, logger: fastify.log });

    fastify.decorate('db', database.db);
    fastify.decorate('dbPool', database.pool);
    // Built lazily per name, so a process builds only the repositories its
    // service roles use (#495). Every one when no list is given.
    // One event store repository, whoever asks first: the sessions
    // repository writes its back-channel logout notices through it (#624),
    // so they reach telemetry like any other event.
    let eventsRepository: Repositories['events'] | undefined;
    const sharedEvents = (): Repositories['events'] =>
      (eventsRepository ??= createEventsRepository(database.db, {
        telemetry: options.eventTelemetry,
      }));
    const builders: { [Name in RepositoryName]: () => Repositories[Name] } = {
      users: () => createUsersRepository(database.db),
      realms: () =>
        createRealmsRepository(database.db, {
          seeds: options.realmPolicySeeds,
        }),
      emailVerificationTokens: () =>
        createEmailVerificationTokensRepository(database.db),
      oauthClients: () => createOAuthClientsRepository(database.db),
      oauthClientSecrets: () => createOAuthClientSecretsRepository(database.db),
      oauthClientLogos: () => createOAuthClientLogosRepository(database.db),
      oauthConsents: () => createOAuthConsentsRepository(database.db),
      refreshTokens: () => createRefreshTokensRepository(database.db),
      authorizationCodes: () => createAuthorizationCodesRepository(database.db),
      auditLogs: () => createAuditLogsRepository(database.db),
      apiKeys: () => createApiKeysRepository(database.db),
      userCredentials: () => createUserCredentialsRepository(database.db),
      userAttributes: () => createUserAttributesRepository(database.db),
      userRequiredActions: () =>
        createUserRequiredActionsRepository(database.db),
      userRecoveryCodes: () => createUserRecoveryCodesRepository(database.db),
      userSessionEpochs: () => createUserSessionEpochsRepository(database.db),
      userDevices: () => createUserDevicesRepository(database.db),
      oid4vpRequestStates: () =>
        createOid4vpRequestStatesRepository(database.db),
      events: sharedEvents,
      eventDeliveries: () => createEventDeliveriesRepository(database.db),
      eventRetention: () => createEventRetentionRepository(database.db),
      sessions: () =>
        createSessionsRepository(database.db, { events: sharedEvents() }),
      ssfStreams: () => createSsfStreamsRepository(database.db),
      ssfPollSets: () => createSsfPollSetsRepository(database.db),
      backchannelLogoutClients: () =>
        createBackchannelLogoutClientsRepository(database.db),
      webhookDestinations: () =>
        createWebhookDestinationsRepository(database.db, {
          events: sharedEvents(),
        }),
      adminRoles: () =>
        createAdminRolesRepository(database.db, {
          catalog: options.adminRoleCatalog,
        }),
      adminGrants: () =>
        createAdminGrantsRepository(database.db, {
          catalog: options.adminRoleCatalog,
        }),
      adminAuditLog: () => createAdminAuditLogRepository(database.db),
      adminEnrolments: () => createAdminEnrolmentsRepository(database.db),
      adminApprovals: () => createAdminApprovalsRepository(database.db),
      accountApprovals: () => createAccountApprovalsRepository(database.db),
      adminActSessions: () => createAdminActSessionsRepository(database.db),
      agentTokenLedger: () => createAgentTokenLedgerRepository(database.db),
      agentActions: () => createAgentActionsRepository(database.db),
      agents: () => createAgentsRepository(database.db),
      agentAvatars: () => createAgentAvatarsRepository(database.db),
      agentBindings: () => createAgentBindingsRepository(database.db),
      realmPublicKeys: () => createRealmPublicKeysRepository(database.db),
      realmSecrets: () => createRealmSecretsRepository(database.db),
      realmSessionRevocations: () =>
        createRealmSessionRevocationsRepository(database.db),
      realmAuthMethodPlugins: () =>
        createRealmAuthMethodPluginsRepository(database.db),
      realmBrandLogos: () => createRealmBrandLogosRepository(database.db),
      realmUpstreamProviders: () =>
        createRealmUpstreamProvidersRepository(database.db),
      deploymentNodes: () => createDeploymentNodesRepository(database.db),
      protectedResources: () => createProtectedResourcesRepository(database.db),
      realmScopes: () => createRealmScopesRepository(database.db),
      roles: () => createRolesRepository(database.db),
      groups: () => createGroupsRepository(database.db),
      tokenMappers: () => createTokenMappersRepository(database.db),
      upstreamProviderMappers: () =>
        createUpstreamProviderMappersRepository(database.db),
      upstreamProviderIcons: () =>
        createUpstreamProviderIconsRepository(database.db),
      serviceAccounts: () => createServiceAccountsRepository(database.db),
      webhookSubscriptions: () =>
        createWebhookSubscriptionsRepository(database.db),
    };
    const loaded: Partial<Record<RepositoryName, unknown>> = {};
    for (const name of options.repositories ?? REPOSITORY_NAMES) {
      loaded[name] = builders[name]();
    }
    fastify.decorate(
      'repositories',
      repositoriesView(loaded as Partial<Repositories>)
    );

    fastify.addHook('onReady', async () => {
      const isConnected = await database.testConnection();
      if (!isConnected) {
        fastify.log.warn('Database connection test failed on ready');
      } else {
        fastify.log.info('Database connection verified');
      }
    });

    fastify.addHook('onClose', async () => {
      fastify.log.info('Closing database connection...');
      await database.close();
      fastify.log.info('Database connection closed');
    });
  },
  {
    name: DATABASE_PLUGIN_NAME,
  }
);
