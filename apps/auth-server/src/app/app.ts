import { randomUUID } from 'node:crypto';

import formbody from '@fastify/formbody';
import { backchannelLogoutPlugin } from '@qauth-labs/fastify-plugin-backchannel-logout';
import { cachePlugin } from '@qauth-labs/fastify-plugin-cache';
import { databasePlugin, hasRepository } from '@qauth-labs/fastify-plugin-db';
import { dpopPlugin } from '@qauth-labs/fastify-plugin-dpop';
import {
  egressPlugin,
  type EgressPluginOptions,
} from '@qauth-labs/fastify-plugin-egress';
import { emailPlugin } from '@qauth-labs/fastify-plugin-email';
import {
  type DeliveryRoute,
  eventDeliveryPlugin,
} from '@qauth-labs/fastify-plugin-event-delivery';
import {
  assertAttestingIssuersUsable,
  assertCredentialStatusConfigUsable,
  assertEmailVerifyingIssuersUsable,
  assertTrustedIssuersUsable,
  createConfiguredProviders,
  credentialStatusProvisioningOf,
  federationPlugin,
  keyStorageAssuranceProvisioningOf,
  type VerifierCryptoCapabilities,
} from '@qauth-labs/fastify-plugin-federation';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import { passwordPlugin } from '@qauth-labs/fastify-plugin-password';
import { pkcePlugin } from '@qauth-labs/fastify-plugin-pkce';
import {
  createRealmSecretStoreOfRealms,
  defaultsFromEnv,
  REALM_POLICY_SCHEMA_VERSION,
  realmPolicyPlugin,
  type RealmSecretReader,
  secretSeedKeys,
  secretSeedsFromEnv,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { sessionServicePlugin } from '@qauth-labs/fastify-plugin-sessions';
import {
  createRepositoryPublishedKeyReader,
  type KidDenylist,
  signerPlugin,
} from '@qauth-labs/fastify-plugin-signer';
import { SSF_DELIVERY_KIND, ssfPlugin } from '@qauth-labs/fastify-plugin-ssf';
import { webhooksPlugin } from '@qauth-labs/fastify-plugin-webhooks';
import {
  AUTH_SERVER_KEYS,
  configurationDigest,
  databasePasswordWarnings,
  passwordCostWarnings,
  passwordPolicyWarnings,
  resolveStatusListTrustAnchorPems,
  resolveVerifierCertificateChainPems,
  SERVER_CONFIG_KEYS,
  signingModeWarnings,
} from '@qauth-labs/server-config';
import type { FastifyInstance, RouteOptions } from 'fastify';

import { env } from '../config/env';
import { logExperimentalFeatures } from '../config/experimental-features';
import { ACCOUNT_APPROVAL_PURPOSE } from './account-approvals/canonical-request';
import { ADMIN_APPROVAL_PURPOSE } from './admin/approvals/canonical-request';
import { type AdminApiOptions, installAdminApi } from './admin/listener';
import { publicRouteProblem } from './admin/route-placement';
import type { ApprovalFactor } from './approvals/factor';
import { createWebAuthnApprovalFactor } from './approvals/webauthn-factor';
import { deriveCryptoCapabilities } from './crypto-capabilities';
import { audiencesTakeAlgorithm } from './helpers/access-token-algorithm';
import { ADMIN_ROLE_CATALOG } from './helpers/admin-roles';
import { assertSubjectResolutionProvisioned } from './helpers/assert-subject-resolution';
import {
  type AuthMethodPluginTestSupport,
  loadDeploymentAuthMethodPlugins,
} from './helpers/auth-method-plugins';
import {
  logAuthorityTreeProblems,
  logRefusedAgentTypes,
} from './helpers/authority-tree-boot-warning';
import { createServerBreachedPasswords } from './helpers/breached-passwords';
import { databasePoolSettings } from './helpers/database-pool';
import {
  type DefaultRealmBootSettings,
  emailBaseUrlWarning,
} from './helpers/default-realm-boot';
import {
  createDeploymentNodeList,
  type DeploymentNodeList,
} from './helpers/deployment-nodes';
import { logBearerNativeBackendClients } from './helpers/dpop-binding-warning';
import { realmDpopNonces } from './helpers/dpop-nonces';
import { verifyResourceRequestProof } from './helpers/dpop-resource';
import { createEngineMailer } from './helpers/engine-mail';
import type { EventLogQueueLimits } from './helpers/event-log-queue';
import {
  createEventTelemetry,
  type EventTelemetry,
  eventTelemetrySettings,
} from './helpers/event-telemetry';
import { parseFormBody } from './helpers/form-body';
import { lookupPqcSignature } from './helpers/hybrid-token';
import {
  createAppKeyDenylist,
  type KeyDenylistTiming,
} from './helpers/key-denylist';
import {
  keyVariableSettings,
  kidlessTokenKeyIds,
} from './helpers/key-variables';
import { SYSTEM_CLIENT_AUDIENCE } from './helpers/oauth-client';
import { oid4vpResponseKeySecret } from './helpers/oid4vp-response-key';
import { createRedisWebAuthnChallenges } from './helpers/passkey-sign-in';
import { createServerPasswordAttempts } from './helpers/password-attempts';
import { logPkceWaivingClients } from './helpers/pkce-waiver-warning';
import { keepPqcSignature } from './helpers/pqc-signature-store';
import type { RealmHostLookup } from './helpers/realm-host-cache';
import { logRefusedMailTransports } from './helpers/realm-mail-transport';
import { seedKeysInEnvironment } from './helpers/realm-policy-readers';
import {
  realmMailSource,
  realmSecretCipher,
  type RealmSecretSeedSettings,
  seedRealmSecrets,
} from './helpers/realm-secrets';
import { realmIssuer, tokenRealm } from './helpers/realm-url';
import { releaseVersion } from './helpers/release-version';
import { requestRealm } from './helpers/request-realm';
import {
  type MfaPolicySource,
  realmSignInPolicyReader,
  type ServerSignInPolicyReader,
} from './helpers/sign-in-policy';
import { giveSystemClientsTheDeveloperAudience } from './helpers/system-client-boot';
import { isJtiRevoked } from './helpers/token-revocation';
import { createUnavailableSigner } from './helpers/unavailable-signer';
import { logUnshowableRedirectUris } from './helpers/unshowable-redirect-uris';
import {
  assertStoredVerifierKeyMatchesChain,
  provisionedVerifierMaterial,
  verifierSigningMaterial,
} from './helpers/verifier-identity';
import {
  installInternalApi,
  type InternalApiOptions,
} from './internal/listener';
import {
  createAppRemoteSigner,
  type RemoteSignerTls,
} from './internal/remote-signer';
import {
  enabledInternalRouteModules,
  publicInternalRouteProblem,
} from './internal/route-manifest';
import { keyRotationIntervalMs } from './jobs/key-rotation';
import { corsPlugin } from './plugins/cors';
import { defaultRealmPlugin } from './plugins/default-realm';
import errorHandler from './plugins/error-handler';
import { jobsPlugin } from './plugins/jobs';
import { metricsPlugin } from './plugins/metrics';
import { rateLimitPlugin } from './plugins/rate-limit';
import {
  readinessPlugin,
  registerRoleReadinessChecks,
  SIGNER_CERTIFICATE_CHECK_REUSE_MS,
} from './plugins/readiness';
import { realmResolverPlugin } from './plugins/realm-resolver';
import { requestIdPlugin } from './plugins/request-id';
import { securityHeadersPlugin } from './plugins/security-headers';
import { routeModulesFor, servesOwnRoutes } from './route-manifest';
import {
  bootsDefaultRealm,
  checkServiceRoles,
  describeServiceRoles,
  holdsSigner,
  pluginsFor,
  repositoriesFor,
  routeRolesProblem,
  servesAdminListener,
  servesInternalListener,
  ServiceRoleBootError,
  signerServerSan,
} from './service-roles';

/**
 * What this deployment's crypto layer can do, handed to the VerifierProfile gate
 * (#299) so a profile is checked against REALITY rather than against its own
 * declaration.
 *
 * Without this, `haip-1.0`'s `signingAlgs: ['ES256']` and
 * `responseEncryption: 'required'` (HAIP §7 / §5.1) were declared and enforced
 * nowhere: the only thing keeping that profile out was its missing certificate
 * chain, so the moment #233 provisioned one it would have booted on an
 * EdDSA-only stack and every EUDI wallet would have rejected every request.
 *
 * The answer is DERIVED from the deployment's provisioned key material rather
 * than written here, because the two questions "does the crypto library export
 * this algorithm" and "can this deployment sign with it" are not the same
 * question, and only the second one is what the gate is asking. See
 * `./crypto-capabilities` for which key material each entry is derived from,
 * and why response encryption — which needs no operator key — is the one entry
 * answered by the build rather than by the configuration (#377 Phase C).
 *
 * The token keys and the OID4VP request key are the default realm's, as its
 * key store holds them (#491, #546), never the key variables.
 * `tokenSigningAlgorithms` names the algorithms of its active `token_signing`
 * keys, and `verifierRequestSigningAlgorithms` those of its active
 * `oid4vp_request_signing` keys that the configured chain names.
 */
function cryptoCapabilities(
  tokenSigningAlgorithms: readonly string[],
  verifierRequestSigningAlgorithms: readonly string[]
): VerifierCryptoCapabilities {
  return deriveCryptoCapabilities({
    tokenSigningAlgorithms,
    verifierRequestSigningAlgorithms,
    // The OID4VP verifier's chain (#377). Read here as CONFIGURED rather than
    // as validated: validation happens inside `app()` below and is a boot
    // refusal, so a deployment that reaches a request with this descriptor has
    // already had its chain accepted.
    verifierCertificateChainPems: resolveVerifierCertificateChainPems(env),
  });
}

/**
 * The token algorithms the gate is first checked against, while the server
 * registers: the key boot step, which runs when the server is ready, leaves
 * the default realm an active classical `token_signing` key or refuses to
 * start (`provisionRealmKeys`). The first check assumes EdDSA; once the step
 * has run, the gate is checked again against the keys the store holds, which
 * for a realm that signs with P-384 are ES384 (#1245).
 */
const BOOT_TOKEN_SIGNING_ALGORITHMS: readonly string[] = Object.freeze([
  'EdDSA',
]);

/**
 * The request-key algorithms the gate is first checked against, while the
 * server registers (#546): `ES256` when a certificate chain is configured, as
 * the key store is read only once the key boot step has run. Then the gate is
 * checked again against the stored request keys, and a chain no stored key
 * matches refuses the boot (`assertStoredVerifierKeyMatchesChain`).
 */
function bootVerifierRequestSigningAlgorithms(): readonly string[] {
  return resolveVerifierCertificateChainPems(env).length > 0 ? ['ES256'] : [];
}

/**
 * The settings the default realm's boot step (#484) reads, from the
 * environment. Exported for the E2E harness, which runs the step again after
 * it empties the database.
 */
export function defaultRealmBootSettings(): DefaultRealmBootSettings {
  return {
    realmName: env.DEFAULT_REALM_NAME,
    jwtIssuer: env.JWT_ISSUER,
    endpointHosts: env.DEFAULT_REALM_ENDPOINT_HOSTS,
    // The passkey RP ID (#467): checked against the realm's lock at every
    // boot, whatever WEBAUTHN_ENABLED says.
    passkeys: {
      rpId: env.WEBAUTHN_RP_ID,
      allowParentDomainRpId: env.WEBAUTHN_RP_ID_ALLOW_PARENT_DOMAIN,
    },
    // The realm policy keys this deployment sets (#516), read from the raw
    // environment: a value the env schema filled in was not set. A realm
    // that already has its policies ignores each, and the step says so, and
    // whether the server still applies the key until its area reads the row.
    seedKeysSet: seedKeysInEnvironment(process.env),
    // What each set key seeds, compared with the stored value of a policy
    // the server reads from the row (#529): a stricter or another value is
    // logged, so a key changed in the environment does not go unseen.
    environmentSeeds: defaultsFromEnv(env),
  };
}

/**
 * The settings of the realms' secret seed (#529), from the raw environment:
 * the secret values it sets, each one's key, and the smtp server and user
 * `SMTP_PASSWORD` belongs to. Exported for the E2E harness, which seeds
 * again after it empties the database.
 */
export function realmSecretSeedSettings(): RealmSecretSeedSettings {
  const { smtp } = defaultsFromEnv(process.env).mail;
  return {
    realmName: env.DEFAULT_REALM_NAME,
    seeds: secretSeedsFromEnv(process.env),
    seedKeys: secretSeedKeys(),
    environmentSmtp: { host: smtp.host, port: smtp.port, user: smtp.user },
  };
}

/** Options for {@link app}. */
export interface AppOptions {
  /**
   * Run the boot steps that need the database when the server is ready: the
   * default realm's (#484) and its keys' (#485). On unless set to `false`,
   * which only a boot with no database does: the OpenAPI export and the
   * error-handler wiring test.
   */
  defaultRealmBoot?: boolean;
  /**
   * How the realm resolver (#486) finds the realm of a request host. The
   * database's `realm_hosts` unless set, which only a boot with no database
   * does: the error-handler wiring test and the route class test.
   */
  realmLookup?: RealmHostLookup;
  /**
   * The event telemetry queue's sizes and times (#541), for a suite that
   * fills the queue or waits for a batch. The defaults unless set.
   */
  eventTelemetryLimits?: Partial<EventLogQueueLimits>;
  /**
   * Event delivery routes beside the server's own (#460): the back-channel
   * logout route (#624), the webhook route (#538) and the SSF route while
   * SSF_TRANSMITTER_ENABLED is on (#410). A suite that watches the role
   * passes a route of its own.
   */
  eventDeliveryRoutes?: readonly DeliveryRoute[];
  /**
   * TEST SUPPORT — builds the egress client (#481) instead of the production
   * one: a suite passes `createTestEgressClient` to reach a local fixture
   * server. The egress plugin refuses it unless NODE_ENV is `test`, and
   * `main.ts` never sets it.
   */
  egressClientFactory?: EgressPluginOptions['createClient'];
  /**
   * The admin listener (ADR-019 Decision 7, #511): the Fastify instance
   * `createAdminServer` built, on which the app installs the admin API once
   * its own plugins are registered (`admin/listener.ts`), and which it closes
   * when it closes. `main.ts` passes one when the process holds the `admin`
   * role and ADMIN_API_ENABLED is on; the app refuses one otherwise. Its
   * other members are test support.
   */
  adminListener?: AdminApiOptions & { readonly server: FastifyInstance };
  /**
   * The internal listener (ADR-019 Decision 8, #496): the Fastify instance
   * `createInternalServer` built, on which the app installs the internal
   * routes of this process's roles once its own plugins are registered
   * (`internal/listener.ts`), and which it closes when it closes. `main.ts`
   * passes one when the process's roles need it (`servesInternalListener`);
   * the app refuses one otherwise. `modules` is test support.
   */
  internalListener?: Omit<InternalApiOptions, 'roles'> & {
    readonly server: FastifyInstance;
  };
  /**
   * The signer client (ADR-019 Decision 9, #497) of a process without the
   * signer role: the internal TLS files `main.ts` read at boot
   * (`signerClientTlsFiles`), with which the app calls the signer service at
   * SIGNER_URL. The app refuses it on a process that holds the signer.
   * Unset on a process without the signer, every key operation answers 503:
   * only a boot that reads no TLS file leaves it out, such as the suites
   * that check what a split process refuses.
   */
  remoteSigner?: { readonly tls: RemoteSignerTls };
  /**
   * TEST SUPPORT — replaces the `import()` of an AuthMethod plugin package,
   * the reading of its manifest and the first-party list (#600, #950), for a
   * suite that boots with fixture plugins. Refused unless NODE_ENV is `test`; `main.ts` never sets it.
   */
  authMethodPlugins?: AuthMethodPluginTestSupport;
  /**
   * TEST SUPPORT — the MFA modes the sign-in engines read (#653) in place of
   * the realm's `signIn.mfa` (#696), for a suite that sets a client's policy,
   * which no client stores yet. The rest of the sign-in policy stays the
   * realm's. Refused unless NODE_ENV is `test`; `main.ts` never sets it.
   */
  mfaPolicy?: MfaPolicySource;
  /**
   * TEST SUPPORT — shorter refresh and staleness windows of the `kid`
   * denylist (#551), for a suite that watches a node refuse every token once
   * it cannot read the list. Refused unless NODE_ENV is `test`; `main.ts`
   * never sets it.
   */
  keyDenylistTiming?: KeyDenylistTiming;
  /**
   * TEST SUPPORT — the factor the approval page (#617) verifies an approver's
   * answer with, in place of the passkey factor (#623): the test-only factor
   * (`testing/approval-factor.ts`), or a suite's delegate. Refused unless
   * NODE_ENV is `test`; `main.ts` never sets it, so a production server
   * approves only with a passkey, and only while passkeys are on.
   */
  approvalFactor?: ApprovalFactor;
  /**
   * TEST SUPPORT — routes registered in the account API's own scope, behind what
   * every route of it has (#1665): a suite's operation that asks for a passkey
   * approval. Refused unless NODE_ENV is `test`; `main.ts` never sets it.
   */
  accountFixtureRoutes?: (scope: FastifyInstance) => void;
}

declare module 'fastify' {
  interface FastifyInstance {
    /**
     * The factor the approval page (#617) verifies an approver's answer
     * with: the passkey factor (#623) while passkeys are on
     * (`WEBAUTHN_ENABLED`), `null` while they are off, and in a test the
     * factor the suite set (`AppOptions.approvalFactor`).
     */
    approvalFactor: ApprovalFactor | null;
    /** A suite's routes in the account API's scope (`AppOptions.accountFixtureRoutes`). */
    accountFixtureRoutes?: (scope: FastifyInstance) => void;
    /**
     * The passkey factor of a person's approval of their own account operation
     * (#1665), with a purpose of its own: an admin's answer serves none, nor the
     * other way round. It takes no passkey that is new. `null` while passkeys
     * are off.
     */
    accountApprovalFactor: ApprovalFactor | null;
    /**
     * The realm's sign-in policy (#696, #1504; ADR-017 Decision 4): its
     * `signIn` group, read by the sign-in engines on every round, and by the
     * wallet, upstream, set-up and step-up checks no engine runs. Absent on a
     * test's bare instance, which reads the defaults.
     */
    signInPolicy?: ServerSignInPolicyReader;
    /**
     * Whether the sign-in engines offer passkeys (#651): `webauthn_get`
     * beside the password, the downgrade rule's passkey step and the
     * enrolment offer, and the registration by passkey (#655):
     * `WEBAUTHN_ENABLED`.
     */
    passkeySignIn: boolean;
    /**
     * The OpenTelemetry log export of events (#541), present only when
     * OTEL_EVENTS_ENABLED is on.
     */
    eventTelemetry?: EventTelemetry;
    /**
     * This node's copy of the `kid` denylist of emergency key retirement
     * (ADR-019 Decision 9, #551), which every token verification, the signer
     * and the published-key reader check. `null` on a process that boots
     * without the default realm's boot step, which reads no database.
     */
    keyDenylist: KidDenylist | null;
    /**
     * This node's view of the node list (ADR-019 Decision 8, #499): its id,
     * the nodes seen in the last two minutes, and whether it is among them,
     * which the readiness check `config_digest` asks. `null` on a process
     * that boots without the database steps.
     */
    deploymentNodes: DeploymentNodeList | null;
  }
}

/**
 * This node's view of the node list (#499): a fresh id, its roles, its
 * release, and the configuration digest of the auth server's keys from the
 * parsed environment.
 */
function deploymentNodeList(fastify: FastifyInstance): DeploymentNodeList {
  const roles = env.SERVICE_ROLES;
  const { digest, keys } = configurationDigest(
    [...SERVER_CONFIG_KEYS, ...AUTH_SERVER_KEYS],
    env,
    roles
  );
  return createDeploymentNodeList({
    repository: fastify.repositories.deploymentNodes,
    log: fastify.log.child({ component: 'deployment-nodes' }),
    node: {
      nodeId: randomUUID(),
      roles: [...roles],
      version: releaseVersion(),
      configDigest: digest,
      configKeys: keys,
    },
    rollout: env.CONFIG_DIGEST_ROLLOUT,
  });
}

/**
 * The credential-provider registry and the wallet configuration's boot checks,
 * for a process whose roles sign users in (#495: `web` and `api`).
 *
 * @param defaultRealmBoot - whether the boot steps that need the database run,
 *   and with them the gate's second check against the stored token keys
 */
async function registerFederation(
  fastify: FastifyInstance,
  defaultRealmBoot: boolean
): Promise<void> {
  // The AuthMethod plugins this process loaded (#600), which join the
  // registry after the built-in providers: each is checked against the whole
  // contract again there, and a type that is taken fails the boot.
  const authMethods = fastify.authMethodPlugins.installed.map(
    (plugin) => plugin.method
  );
  // Credential-provider registry (ADR-003, #228). The bootstrap remains the
  // single registration point, but WHICH providers exist is now a pure function
  // of config (`createConfiguredProviders`) so the decision is unit-testable
  // without booting this app. Adding an upstream still means extending that
  // list, never touching routes.
  //
  // WalletProvider (ADR-004, #232) joins the set only when
  // WALLET_FEDERATION_ENABLED is on — default OFF while epic #231 (#233–#238)
  // is incomplete, and inert even when on, because the skeleton's methods fail
  // closed and nothing resolves 'wallet' yet.
  //
  // Turning the flag on additionally requires a VerifierProfile (#299): the flag
  // decides WHETHER the wallet provider exists, the profile decides WHAT POSTURE
  // it runs with. An enabled deployment carrying no profile — one whose Client
  // Identifier Prefix needs unprovisioned X.509 material, or one whose declared
  // signing/encryption mandates exceed `cryptoCapabilities` above — throws here
  // and refuses to boot, rather than serving wallet flows with an unstated or
  // unmeetable posture.
  // Issuer trust (#236), the OTHER trust direction: which credential ISSUERS a
  // realm accepts credentials from. `OID4VP_TRUSTED_ISSUERS` is validated by
  // the env schema for SHAPE, but the runtime additionally canonicalizes every
  // entry, and a per-realm allowlist is all-or-nothing — so a single entry the
  // canonicalizer refuses (userinfo, a query string, a fragment) would make
  // that realm trust NOBODY, with no boot failure and no log, and every
  // Verifiable Presentation to it rejected. This runs the runtime's own
  // reduction at startup so that configuration fails the boot instead.
  //
  // NOT gated on WALLET_FEDERATION_ENABLED: the typo is a typo whether or not
  // wallet flows are switched on today, and finding it at boot beats finding it
  // when the first presentation arrives.
  assertTrustedIssuersUsable(env.OID4VP_TRUSTED_ISSUERS);

  // `OID4VP_EMAIL_VERIFYING_ISSUERS` (ANT-2026-BGP7XCR2), the same posture: an
  // entry the canonicalizer refuses would vouch for nobody, and that issuer's
  // users would silently lose their `email` claim.
  assertEmailVerifyingIssuersUsable(env.OID4VP_EMAIL_VERIFYING_ISSUERS);

  // Credential revocation (#297/#378), the same posture as the line above and
  // for the same reason. The two OID4VP_STATUS_LIST_* variables are validated by
  // the env schema for SHAPE, but the runtime additionally PARSES every anchor
  // certificate and COMPILES every URI prefix — and a deployment that configured
  // one half and not the other would build a checker that silently refuses every
  // credential carrying a `status` claim. Running the runtime's own compilation
  // at startup is what turns both into a boot failure instead of a 100%
  // login-failure rate nobody can explain.
  //
  // NOT gated on WALLET_FEDERATION_ENABLED or on the selected profile: a typo is
  // a typo whether or not wallet flows are switched on today.
  const statusListTrustAnchorPems = resolveStatusListTrustAnchorPems(env);
  assertCredentialStatusConfigUsable({
    trustAnchorPems: statusListTrustAnchorPems,
    uriAllowlist: env.OID4VP_STATUS_LIST_URI_ALLOWLIST,
    ...(env.OID4VP_STATUS_LIST_SIGNERS === undefined
      ? {}
      : { signerDelegations: env.OID4VP_STATUS_LIST_SIGNERS }),
  });

  // The VERIFIER identity (#377), and the same posture again for the third
  // trust direction: the two calls above validate material QAuth will BELIEVE,
  // this one validates the material QAuth will PRESENT. It parses the chain and
  // checks it terminates at a configured anchor with the anchor itself
  // excluded; once the key boot step has run, the hook below confirms the
  // stored request key belongs to the leaf (#546) — every one of which is an
  // operator mistake whose only runtime symptom is a wallet rejecting 100% of
  // requests with nothing in QAuth's logs naming the cause.
  //
  // NOT gated on WALLET_FEDERATION_ENABLED, for the reason the two gates above
  // give: a mis-pasted certificate is mis-pasted whether or not wallet flows are
  // switched on today, and finding it at boot beats finding it on the first
  // presentation. A deployment that configured nothing gets `undefined` and is
  // unaffected.
  //
  // The call also produces the marker set both boot gates below read. #379
  // introduced that as a module-level `PROVISIONED_VERIFIER_MATERIAL = undefined`
  // with the note "replace `undefined` here, not at either call site" —
  // precisely so the subject-resolution gate and the provider gate could never
  // disagree about which profiles resolve. This is that replacement, widened:
  // the two request-path callers of `resolveVerifierProfile` read the SAME
  // helper, so the boot gates and the request path cannot disagree either.
  //
  // A call rather than a module-level constant because the material is now
  // VALIDATED, and validation can throw: computing it at module scope would turn
  // an operator's mis-pasted certificate into an import-time crash with no
  // plugin context around it. The helper memoises, so this parses the chain once
  // per process however many times it is asked.
  const provisioned = provisionedVerifierMaterial();

  // Attesting issuers (#308/#379), the same posture again. `server-config`
  // validates each key as a syntactically valid https:// URL; the runtime
  // additionally reduces it with `canonicalizeIssuerIdentifier`, which refuses
  // userinfo, a query string and a fragment. The resolver that would catch the
  // disagreement is built lazily at the first presentation, so without this the
  // symptom is silent: every credential from that ecosystem resolves to
  // `assurance: 'none'`, and a policy entry demanding hardware key storage
  // grants `'low'` to a wallet that satisfies it.
  //
  // NOT gated on WALLET_FEDERATION_ENABLED, for the reason given twice above.
  assertAttestingIssuersUsable(env.OID4VP_ATTESTING_ISSUERS);

  // The pre-#546 at-rest secret for the per-request `direct_post.jwt`
  // decryption key (#377 Phase C), the same posture once more. Since #546 the
  // signer seals every new key with the realm's `data_at_rest` key, and
  // `OID4VP_RESPONSE_KEY_SECRET` only opens rows the previous release wrote,
  // which expire within 15 minutes. A value that is set and does not decode to
  // exactly one AES-256 key would fail every one of them, so it still refuses
  // the boot; a valid one gets a warning to remove it.
  //
  // NOT gated on WALLET_FEDERATION_ENABLED or on the selected profile, for the
  // reason given repeatedly above: a mis-pasted secret is mis-pasted whether or
  // not the profile that would use it is selected today.
  if (oid4vpResponseKeySecret() !== undefined) {
    fastify.log.warn(
      { variable: 'OID4VP_RESPONSE_KEY_SECRET' },
      "OID4VP_RESPONSE_KEY_SECRET is read only to open OID4VP request states written before this release: the signer now seals each response key with the realm's data_at_rest key (#546). Remove it once every node runs this release and 15 minutes have passed."
    );
  }

  // Subject resolution (#300/#238/#379, ADR-010 §6), the fourth gate in this
  // group and the one that IS flag-gated. #300 and #238 each deferred it "to
  // the first consumer"; the wallet login path is now that consumer, so a
  // deployment whose `OID4VP_SUBJECT_*` configuration cannot build a strategy
  // fails here instead of refusing every presentation with an error nobody
  // reads. It runs BEFORE `createConfiguredProviders` below but yields to it on
  // a profile that cannot resolve at all, so a profile refusal keeps its own
  // message. Nothing about the request path changes — see the helper.
  assertSubjectResolutionProvisioned(env, provisioned);

  const providerSettings = {
    walletFederationEnabled: env.WALLET_FEDERATION_ENABLED,
    verifierProfileId: env.OID4VP_VERIFIER_PROFILE,
    // What the operator provisioned for revocation checking (#297). A profile
    // declaring `requireCredentialStatus: true` — `haip-1.0` does — refuses to
    // start when either half is missing, naming which one. Threaded rather
    // than defaulted: the default is the refusing value, and a bootstrap that
    // HAS the answer must state it.
    credentialStatusProvisioned: credentialStatusProvisioningOf({
      trustAnchorPems: statusListTrustAnchorPems,
      uriAllowlist: env.OID4VP_STATUS_LIST_URI_ALLOWLIST,
    }),
    // What the operator provisioned for key-storage assurance (#308/#379). A
    // profile declaring `keyStorageAssurance: 'required'` — `haip-1.0` does —
    // refuses to start unless something can establish it. Before #379 this
    // option was never passed, so `assertKeyStorageAssuranceProvisioned` sat
    // permanently in its refusing state: a constant, not a predicate.
    //
    // Only the TRANSITIVE path is provisionable today. The direct path
    // (verifying an Appendix D attestation conveyed into the presentation)
    // needs the same certificate surface #233 owes the line below.
    keyStorageAssuranceProvisioned: keyStorageAssuranceProvisioningOf(
      env.OID4VP_ATTESTING_ISSUERS
    ),
    // What the operator provisioned for the VERIFIER identity (#377) — the
    // X.509 chain a wallet establishes QAuth's identity from, which names the
    // stored ES256 key (#546). Derived from the material that VALIDATED above rather than from
    // the raw variables, so the marker set the gate reads can never claim a
    // capability the chain did not earn: a chain that failed to anchor took
    // the boot down before this line, and a deployment that configured
    // nothing yields `NO_VERIFIER_MATERIAL`, which is what makes a profile
    // requiring a WRPAC refuse.
    provisionedVerifierMaterial: provisioned,
    authMethods,
  };
  await fastify.register(federationPlugin, {
    providers: createConfiguredProviders({
      ...providerSettings,
      cryptoCapabilities: cryptoCapabilities(
        BOOT_TOKEN_SIGNING_ALGORITHMS,
        bootVerifierRequestSigningAlgorithms()
      ),
    }),
  });
  // The gate again, once the key boot step has run (its hook is earlier):
  // against the token algorithms of the default realm's stored keys (#491)
  // and its stored OID4VP request key (#546), which refuses the boot when
  // they cannot meet the profile or the configured chain names no stored key.
  // A process without the signer role reads them from the published keys
  // (#495).
  if (defaultRealmBoot) {
    fastify.addHook('onReady', async () => {
      const realm = await fastify.repositories.realms.findByName(
        env.DEFAULT_REALM_NAME
      );
      if (realm === undefined) {
        throw new Error(
          `The default realm "${env.DEFAULT_REALM_NAME}" does not exist`
        );
      }
      const keys = await fastify.signer.getVerificationKeys(
        'local',
        realm.id,
        'token_signing'
      );
      const requestKeys = await fastify.signer.getVerificationKeys(
        'local',
        realm.id,
        'oid4vp_request_signing'
      );
      const material = verifierSigningMaterial();
      if (
        material === undefined &&
        requestKeys.some((key) => key.status === 'active')
      ) {
        fastify.log.warn(
          { realm: env.DEFAULT_REALM_NAME },
          'The default realm holds an OID4VP request key, but no OID4VP verifier certificate chain is configured: request objects are not signed (#546).'
        );
      }
      createConfiguredProviders({
        ...providerSettings,
        cryptoCapabilities: cryptoCapabilities(
          keys
            .filter((key) => key.status === 'active')
            .map((key) => key.algorithm),
          assertStoredVerifierKeyMatchesChain(material, requestKeys)
        ),
      });
    });
  }
}

/** The mail service, for a process whose roles send mail (#495: `api`). */
async function registerEmail(
  fastify: FastifyInstance,
  secrets: RealmSecretReader | null,
  defaultRealmBoot: boolean
): Promise<void> {
  // EMAIL_BASE_URL is optional and no longer read (#490). Say so when it is
  // set to another base than the default realm's issuer, where the links went.
  const emailBaseUrlIgnored = emailBaseUrlWarning(
    env.EMAIL_BASE_URL,
    env.JWT_ISSUER
  );
  if (emailBaseUrlIgnored !== undefined) {
    fastify.log.warn(
      {
        variable: 'EMAIL_BASE_URL',
        value: env.EMAIL_BASE_URL,
        issuer: env.JWT_ISSUER,
      },
      emailBaseUrlIgnored
    );
  }

  // Each realm sends through its own transport, from its own sender (ADR-019
  // Decision 10, #529): `mail.*` of its policies, read anew for every mail,
  // and the SMTP password or Resend API key of its secret store. The
  // transport built for a realm is kept until its policy counter moves, so a
  // change reaches the next mail without a restart. EMAIL_PROVIDER, SMTP_*,
  // RESEND_API_KEY and EMAIL_FROM_* only seed: the policies of a new realm,
  // and the realms' secrets once (`seedRealmSecrets`). A
  // transport that lacks what it sends with no longer stops the boot: the
  // policy update refuses it, and a mail through it fails, naming the path.
  // The environment's secrets serve only a realm with no policies yet, as
  // before, during a rolling upgrade.
  await fastify.register(emailPlugin, {
    source: realmMailSource(fastify, secrets, secretSeedsFromEnv(process.env)),
    // The metrics plugin loads after this one, so the counter is read when a
    // notice goes out.
    onNotice: (notice, result) =>
      fastify.metrics.securityNotices.inc({ notice, result }),
    // The operator's switches for every realm's smtp transport (review of
    // #937): STARTTLS is required, and only a public address is dialled,
    // unless these say otherwise; no realm policy can change them.
    smtp: {
      allowPlaintext: env.SMTP_ALLOW_PLAINTEXT,
      allowedHosts: env.SMTP_ALLOWED_HOSTS,
    },
    // No link base here: a mail's links start at the issuer of the realm the
    // account belongs to, passed with each mail (ADR-019 Decision 1, #490).
    // EMAIL_BASE_URL is no longer read.
  });

  // A realm whose stored smtp transport the switches above now refuse (a
  // local or private relay not in SMTP_ALLOWED_HOSTS, one in the clear
  // without SMTP_ALLOW_PLAINTEXT) would stop sending with nothing said: each
  // boot names it as an error, with the key to set, and serves on. After the
  // default realm's boot step, whose `onReady` hook registered first.
  if (defaultRealmBoot) {
    fastify.addHook('onReady', async () => {
      await logRefusedMailTransports(
        {
          realms: fastify.repositories.realms,
          policies: fastify.policyStore,
          log: fastify.log,
        },
        {
          allowPlaintext: env.SMTP_ALLOW_PLAINTEXT,
          allowedHosts: env.SMTP_ALLOWED_HOSTS,
        },
        { warnUndelivered: env.NODE_ENV === 'production' }
      );
    });
  }
}

/**
 * The JWT plugin, for a process whose roles issue or verify tokens (#495:
 * `web` and `api`).
 */
async function registerJwt(fastify: FastifyInstance): Promise<void> {
  // Tokens (ADR-019 Decisions 1 and 9, #491). The plugin holds no key: every
  // access, ID and hybrid token is signed through the signer with the keys of
  // its realm, which names the realm's issuer as `iss` and its key as `kid`,
  // and every token is verified with the keys the signer lists for the
  // request's realm, under that realm's issuer. The key variables reach only
  // the key boot step, on a process that holds the signer.
  //
  // A process without the signer role (#495) holds no key at all: its signer
  // refuses every signature with 503, and lists the realm's verification keys
  // from the published public keys, so it still verifies tokens.
  await fastify.register(jwtPlugin, {
    signer: fastify.signer,
    requestRealm: (request) => tokenRealm(requestRealm(request)),
    accessTokenLifespan: env.ACCESS_TOKEN_LIFESPAN,
    refreshTokenLifespan: env.REFRESH_TOKEN_LIFESPAN,
    // A token issued before tokens named their key (#491) carries no `kid`:
    // it is tried only against the Ed25519 key the key variable holds, which
    // signed it, never against a key the store generated. Transitional.
    kidlessKeyIds: await kidlessTokenKeyIds(env),
    // RFC 7009 revocation: the shared `requireJwt` preHandler consults this
    // Redis-backed denylist after verification so a revoked access token is
    // rejected everywhere it is used as a bearer credential. Resolved lazily
    // via the `fastify.redis` decorator (cache plugin registered above).
    isTokenRevoked: (jti) => isJtiRevoked(fastify, jti),
    // ADR-019 Decision 9 (#551): a token whose signature verified is refused
    // when its key's `kid` is on the denylist of emergency retirement, or
    // while this node's copy of the list is not current.
    ...(fastify.keyDenylist === null
      ? {}
      : { keyDenylist: fastify.keyDenylist }),
    // RFC 9449 §7 (#480): with DPoP on, `requireJwt` also accepts
    // `Authorization: DPoP <token>` for a DPoP-bound token, and this checks the
    // request's proof. Off, a `DPoP` header is no credential, as before. A
    // DPoP-bound token sent as a Bearer token is refused either way (§7.2).
    ...(fastify.dpop
      ? {
          verifyDpopProof: (request, token, claims) =>
            verifyResourceRequestProof(fastify, request, token, claims),
        }
      : {}),
    // ADR-005: when hybrid signing is enabled, mint live hybrid access tokens
    // (#275) with the realm's hybrid pair. The key boot step refuses to start
    // a deployment whose realm holds half a pair; the plugin refuses to start
    // when SIGNING_ALGORITHM_MODE does not enable ML-DSA-65. Default OFF.
    //
    // #248 F7/F11: the plugin resolves the ML-DSA backend through
    // `getSignatureBackend`, so it must see the operator's SIGNING_ALGORITHM_MODE
    // allowlist rather than a hardcoded literal.
    hybridSigningEnabled: env.HYBRID_SIGNING_ENABLED,
    enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
    // #1187: with hybrid signing on, the server checks the ML-DSA-65 half of
    // every token of its own (introspection, revocation, logout, token
    // exchange, the admin guard and every `requireJwt` route), reading the
    // signature issuance stored under the token's digest (ADR-022 §2, #1232),
    // or under its `jti` for a token issued before. The read fails closed: an
    // outage refuses the token, never accepts it on Ed25519 alone.
    pqcSignatureLookup: (keys) => lookupPqcSignature(fastify, keys),
    // #1850: a plain ML-DSA access token has no classical signature, so the
    // server takes one only by the rule that issues it: every audience of it is
    // a registered resource in force that asks for its algorithm, never a QAuth
    // API. Asked once the signature verified, and of no other token; a failed
    // read refuses the token.
    audiencesTakeAlgorithm: (realm, audiences, algorithm) =>
      audiencesTakeAlgorithm(fastify, realm.id, audiences, algorithm),
  });
}

export async function app(fastify: FastifyInstance, opts: AppOptions) {
  const {
    defaultRealmBoot = true,
    realmLookup,
    eventTelemetryLimits,
    eventDeliveryRoutes,
    egressClientFactory,
    adminListener,
    internalListener,
    remoteSigner,
    authMethodPlugins: authMethodPluginTestSupport,
    mfaPolicy: mfaPolicyTestSupport,
    keyDenylistTiming,
    approvalFactor: approvalFactorTestSupport,
    accountFixtureRoutes,
  } = opts;

  // The service roles (ADR-019 Decision 8, #495): which routes, plugins,
  // repositories and jobs this process registers. Checked before anything
  // else, so a process that must hold no key refuses to boot before it reads
  // one, naming each variable at fault.
  const roles = env.SERVICE_ROLES;
  const roleCheck = checkServiceRoles(env, process.env);
  if (roleCheck.problems.length > 0) {
    throw new ServiceRoleBootError(roleCheck.problems);
  }
  for (const warning of roleCheck.warnings) {
    fastify.log.warn({ variable: warning.variable }, warning.message);
  }
  // A minimum password length below NIST's 15 for a password that may be the
  // only factor (#634, ADR-017 Decision 8): allowed down to 8, which the
  // environment schema enforces, and logged, since it seeds new realms.
  for (const warning of passwordPolicyWarnings(env)) {
    fastify.log.warn({ variable: warning.variable }, warning.message);
  }
  // Two weak settings a running deployment may have (#1864), logged and never
  // refused: a password hash cheaper than OWASP's minimum, and in production a
  // database password that QAuth's example files published.
  for (const warning of [
    ...passwordCostWarnings(env),
    ...databasePasswordWarnings(env),
  ]) {
    fastify.log.warn({ variable: warning.variable }, warning.message);
  }
  // A SIGNING_ALGORITHM_MODE of before #1195 (ed25519, ed25519+ml-dsa-65),
  // or a hybrid mode without the hash-based set: accepted, and logged.
  for (const warning of signingModeWarnings(env)) {
    fastify.log.warn({ variable: warning.variable }, warning.message);
  }
  const plugins = pluginsFor(roles);

  // The route modules of this process's roles, imported now, all at once and
  // while the plugins below register. avvio gives a plugin only what is left
  // of this plugin's start-up time (`pluginTimeout`), so importing them one by
  // one at the routes would spend it under load. A rejection is awaited below;
  // the catch only keeps it from counting as unhandled if the boot fails first.
  const routeModules = Promise.all(
    routeModulesFor(roles).map(async (entry) => ({
      entry,
      plugin: (await entry.load()).default,
    }))
  );
  routeModules.catch(() => undefined);

  // The roles of this process whose routes CORS answers the preflights of:
  // the ones with a route module beyond the probes (`web`, `api`). A process
  // of none of them (`admin`, `signer`, `delivery`) serves only `/health` and
  // `/ready` on this listener, so it registers no CORS and no `OPTIONS *`: a
  // preflight gets the 404 of a path no route serves, and looks no realm up,
  // which a `delivery` process's own database user may not do (#498).
  const corsRoles = roles.filter(servesOwnRoutes);

  // Every route of the app names the roles that register it (#495): the route
  // manifest tags its modules' routes below, and the check after them refuses
  // to boot when a route registered here has no role. @fastify/cors's
  // `OPTIONS *` belongs to the roles it answers the preflights of. Collected
  // from the first plugin on, so no route escapes the check.
  const registeredRoutes: RouteOptions[] = [];
  fastify.addHook('onRoute', (route) => {
    if (
      route.config?.serviceRoles === undefined &&
      route.method === 'OPTIONS' &&
      route.url === '*'
    ) {
      route.config = { ...route.config, serviceRoles: corsRoles };
    }
    registeredRoutes.push(route);
  });

  fastify.log.info(
    { serviceRoles: describeServiceRoles(roles), plugins: [...plugins] },
    'Starting the service roles'
  );

  // ADR-018 §5: an experimental feature may change in a minor release, so a
  // deployment that turns one on is told so at every boot: one `warn` line per
  // item, with its id and docs link, and one if plugins run beside the signer.
  // Logged here, not in `main.ts`, so every boot, a harness's too, says it.
  logExperimentalFeatures(fastify.log, env, roles);

  // The readiness checks (#500), which `GET /ready` runs: each role's check
  // registers below once the plugin it reads is, and a later issue's plugin
  // adds its own through `fastify.readiness`.
  await fastify.register(readinessPlugin);

  // The OpenTelemetry log export of events (ADR-018 §3, #541), before the
  // database: the event store hands each event to it once the event's
  // transaction commits. Off by default, and then no exporter exists. It
  // sends what is queued, for a few seconds at most, when the server closes.
  const eventTelemetry = createEventTelemetry(eventTelemetrySettings(env), {
    log: fastify.log,
    ...(eventTelemetryLimits === undefined
      ? {}
      : { limits: eventTelemetryLimits }),
  });
  if (eventTelemetry !== undefined) {
    fastify.decorate('eventTelemetry', eventTelemetry);
    fastify.addHook('onClose', () => eventTelemetry.shutdown());
  }

  // The realm policies the environment seeds (ADR-019 Decision 10, #516): a
  // new realm stores them, and the default realm's boot step fills a realm
  // that has none yet with them. A realm that has its policies owns them; a
  // later change of a key here changes no realm. A value the server accepts
  // but the policy schema refuses stops the boot here, naming its key.
  const realmPolicySeeds = defaultsFromEnv(env);

  await fastify.register(databasePlugin, {
    eventTelemetry,
    // Only the repositories this process's roles use (#495): reading another
    // throws, naming it.
    repositories: repositoriesFor(roles),
    // The admin permission catalog and built-in roles (#507), which every
    // admin role and grant write is checked against (#510).
    adminRoleCatalog: ADMIN_ROLE_CATALOG,
    // Realm policies the environment seeds into a new realm (ADR-019
    // Decision 10): the realm row owns them once it exists (#536, #516).
    realmPolicySeeds: {
      userEventRetentionDays: env.EVENT_RETENTION_USER_DAYS,
      adminEventRetentionDays: env.EVENT_RETENTION_ADMIN_DAYS,
      policies: {
        document: realmPolicySeeds,
        schemaVersion: REALM_POLICY_SCHEMA_VERSION,
      },
    },
    config: {
      connectionString: env.DATABASE_URL,
      pool: databasePoolSettings(env),
    },
  });

  // The configuration digest check (ADR-019 Decision 8, #499): this node's
  // fingerprint of the settings every node shares, the configuration key
  // registry's `shared` keys, compared with every node of the list seen in
  // the last two minutes. Read-only first, in an `onReady` hook registered
  // before every other boot step's, so a node of this release whose settings
  // differ from a running node's refuses before anything writes (a node with
  // another DEFAULT_REALM_NAME would create a realm); two that boot at once
  // compare when they register, under the list's lock, once their boot steps
  // ran. It names the keys, never a value. CONFIG_DIGEST_ROLLOUT makes that a warning; a node of another
  // release is only warned of. The node registers once every boot step
  // succeeded (the last `onReady` hook, below the routes), marks itself
  // seen every 30 seconds and leaves the list when it closes, before the
  // database does: `main.ts` closes the server after a failed start too. It rides the default realm boot switch, as every database
  // step at boot does.
  const deploymentNodes = defaultRealmBoot ? deploymentNodeList(fastify) : null;
  fastify.decorate('deploymentNodes', deploymentNodes);
  if (deploymentNodes !== null) {
    fastify.addHook('onReady', () => deploymentNodes.check());
    fastify.addHook('onClose', () => deploymentNodes.stop());
  }

  // The realm policy store (#516): `fastify.policyStore`, which the default
  // realm's boot step below fills realms through, and the flows read a
  // realm's policies from, off the realm row they already loaded.
  //
  // The realm secret store (#529) comes with it where this process's roles
  // read or seed a realm's secrets: values encrypted with the realm's
  // data-at-rest key through the signer, in `realm_secrets`.
  // Only `isSet` and the seed are decorated: the store itself, which reads a
  // value, stays here and goes to the mail sender alone (`registerEmail`).
  const realmSecrets = hasRepository(fastify.repositories, 'realmSecrets')
    ? createRealmSecretStoreOfRealms({
        repository: fastify.repositories.realmSecrets,
        cipher: realmSecretCipher(fastify),
      })
    : null;
  await fastify.register(realmPolicyPlugin, {
    seeds: realmPolicySeeds,
    realms: fastify.repositories.realms,
    ...(realmSecrets === null ? {} : { secrets: realmSecrets }),
    // The SMTP hosts a realm may name although they are not public: the
    // operator's alone (review of #937).
    allowedSmtpHosts: env.SMTP_ALLOWED_HOSTS,
  });

  // The default realm's boot step (ADR-019 Decision 1, #484): find or create
  // the realm named DEFAULT_REALM_NAME, give it its issuer and primary host
  // from JWT_ISSUER, mark it the operator realm when there is none, and add
  // DEFAULT_REALM_ENDPOINT_HOSTS. It runs in an `onReady` hook, so before the
  // server listens, and refuses the boot when the stored issuer differs from
  // JWT_ISSUER, or the realm's passkeys are bound to another RP ID. Registered right after the database so its hook runs before
  // the job runner starts. A process that holds only `delivery` skips it: its
  // database user may not write `realms` (ADR-019 Decision 8, #498).
  if (defaultRealmBoot && bootsDefaultRealm(roles)) {
    await fastify.register(defaultRealmPlugin, defaultRealmBootSettings());
  }

  // The developer portal's token carries the developer API's audience since
  // #524: every realm's system client gets it as the process boots, after
  // the default realm's step. A process without the token endpoint (an `api`
  // route) mints no such token, so it reads no client.
  if (defaultRealmBoot && roles.includes('api')) {
    fastify.addHook('onReady', async () => {
      const changed = await giveSystemClientsTheDeveloperAudience(fastify);
      if (changed > 0) {
        fastify.log.info(
          { changed, audience: SYSTEM_CLIENT_AUDIENCE },
          'Gave the system client the developer API audience'
        );
      }
    });
  }

  // Clients stored before #593 with a redirect URI the consent screen cannot
  // show (#914): each boot of a process that serves the screen names them,
  // with the command that lists them all. Bounded, and never refuses the
  // boot; after the default realm's step.
  if (
    defaultRealmBoot &&
    roles.includes('web') &&
    hasRepository(fastify.repositories, 'oauthClients')
  ) {
    fastify.addHook('onReady', async () => {
      await logUnshowableRedirectUris({
        clients: fastify.repositories.oauthClients,
        log: fastify.log,
      });
    });
  }

  // Clients whose operator switched PKCE off (ADR-017 Decision 2, #664): each
  // boot of a process that serves the token endpoint names them, since their
  // codes from the authorization challenge endpoint are bound to the client
  // alone. Bounded, and never refuses the boot; after the default realm's
  // step.
  if (
    defaultRealmBoot &&
    roles.includes('api') &&
    hasRepository(fastify.repositories, 'oauthClients')
  ) {
    fastify.addHook('onReady', async () => {
      await logPkceWaivingClients({
        clients: fastify.repositories.oauthClients,
        log: fastify.log,
      });
    });
    // And the `native_backend` clients whose tokens are not DPoP-bound (ADR-017
    // Decision 10, #716): those whose operator switched it off, or every one
    // while DPOP_ENABLED is off.
    fastify.addHook('onReady', async () => {
      await logBearerNativeBackendClients({
        clients: fastify.repositories.oauthClients,
        dpopEnabled: env.DPOP_ENABLED,
        log: fastify.log,
      });
    });
    // And the agent types that break the Authority Tree's rules (ADR-014):
    // each by name while it is on, since it refuses them (#1673), and how many
    // turning it on would stop while it is off (#1660).
    const logAgentTypes = env.AUTHORITY_TREE_ENABLED
      ? logRefusedAgentTypes
      : logAuthorityTreeProblems;
    fastify.addHook('onReady', async () => {
      await logAgentTypes({
        clients: fastify.repositories.oauthClients,
        log: fastify.log,
      });
    });
  }

  // The `kid` denylist (ADR-019 Decision 9, #551), before the signer: an
  // emergency retirement puts a compromised key's `kid` on it, and this
  // node's copy, read every 2 s through a Redis snapshot and the database,
  // makes every token verification refuse the key's tokens, and the signer
  // and the published-key reader drop it, within seconds rather than when
  // they next read the realm's keys. A node that cannot read it for 30 s
  // refuses every token. Read once before the node serves, then on a timer.
  if (keyDenylistTiming !== undefined && env.NODE_ENV !== 'test') {
    throw new Error(
      'the keyDenylistTiming option is test support: refused unless NODE_ENV is test'
    );
  }
  const keyDenylist = defaultRealmBoot
    ? createAppKeyDenylist(
        {
          redis: () => fastify.redis,
          listDenied: () => fastify.repositories.realmPublicKeys.listDenied(),
        },
        fastify.log.child({ component: 'key-denylist' }),
        keyDenylistTiming
      )
    : null;
  fastify.decorate('keyDenylist', keyDenylist);
  if (keyDenylist !== null) {
    fastify.addHook('onReady', async () => {
      try {
        await keyDenylist.refresh();
      } catch (error) {
        fastify.log.warn(
          { err: error },
          'The key denylist cannot be read; every token is refused until it can'
        );
      }
      keyDenylist.start();
    });
    fastify.addHook('onClose', async () => keyDenylist.stop());
  }

  // The signer's wiring (ADR-019 Decision 9, #464). The plugin loads the KEK:
  // NODE_ENV=production refuses to start without one. Every token is signed
  // through it, with the keys of the request's realm (#491), so it registers
  // on every boot of a process that holds the signer; it reads nothing until
  // the first signature.
  //
  // With the database steps on, it also runs the default realm's key boot
  // step (#485). Its `onReady` hook runs after the default realm's, which
  // creates the realm: under the realm's key lock it imports each key variable
  // the realm's encrypted store lacks, creates the standard keys still missing
  // (an RS256 signing key too on a fresh deployment), and warns about every key
  // variable still set. A signing variable that holds a new key, or a
  // SESSION_COOKIE_SECRET that differs from the stored cookie key, replaces the
  // stored key until rotation through the store ships (#544, #551); otherwise
  // nothing reads the variables: tokens and the browser cookies are signed
  // with the realm's keys (#491, #493).
  //
  // Only a process that holds the `signer` role loads it (#495). Any other
  // holds no KEK and no key: its `fastify.signer` is the remote signer
  // (#497), which calls the signer service at SIGNER_URL over mutual TLS for
  // every signature, encryption and secret, and answers 503 while the signer
  // does not answer; it reads the realm's verification keys and JWKS from
  // the published public keys, which need neither, so a signer outage stops
  // neither token verification nor the JWKS.
  if (holdsSigner(roles) && remoteSigner !== undefined) {
    throw new Error(
      `The signer client runs only on a process without the signer role (SERVICE_ROLES=${describeServiceRoles(roles)})`
    );
  }
  // KEY_ROTATION_TEST_DAY_SECONDS (#543): the rotation windows' day, and the
  // rotation job's interval with it, shortened for a test of the rotation.
  const rotationTestDayMs =
    env.KEY_ROTATION_TEST_DAY_SECONDS === undefined
      ? undefined
      : env.KEY_ROTATION_TEST_DAY_SECONDS * 1000;
  if (holdsSigner(roles)) {
    await fastify.register(signerPlugin, {
      db: fastify.db,
      kekEnv: process.env,
      enabledSignatureAlgorithms: env.enabledSignatureAlgorithms,
      hybridSigning: env.HYBRID_SIGNING_ENABLED,
      // The hash-based signatures' pool (#1248).
      hashBasedSigningThreads: env.PQC_HBS_SIGNING_THREADS,
      ...(keyDenylist === null ? {} : { keyDenylist }),
      // The scheduled key rotation's windows (#542), which the key rotation
      // job on this role runs with.
      keyRotation: {
        periodDays: env.KEY_ROTATION_PERIOD_DAYS,
        prepublishDays: env.KEY_PREPUBLISH_DAYS,
        retiredRetentionDays: env.KEY_RETIRED_RETENTION_DAYS,
        // A day of seconds, for a test of the rotation (#543); the env schema
        // refuses it unless NODE_ENV is test.
        ...(rotationTestDayMs === undefined
          ? {}
          : { dayMs: rotationTestDayMs }),
      },
      ...(defaultRealmBoot
        ? {
            realmKeysBoot: {
              realmName: env.DEFAULT_REALM_NAME,
              environmentKeys: keyVariableSettings(env, process.env),
            },
          }
        : {}),
    });
    // The realms' secrets (#529), once the key boot step above gave the
    // default realm a data-at-rest key: SMTP_PASSWORD or RESEND_API_KEY is
    // stored encrypted in the default realm, and in each realm whose stored
    // transport is the environment's and needs it, the first time a node
    // can, and never again. An `onReady` hook registered after the signer's,
    // so it runs after it.
    if (defaultRealmBoot) {
      fastify.addHook('onReady', async () => {
        const secrets = fastify.realmSecretStore;
        if (secrets === null) return;
        await seedRealmSecrets(
          {
            realms: fastify.repositories.realms,
            policies: fastify.policyStore,
            secrets,
            log: fastify.log,
          },
          realmSecretSeedSettings()
        );
      });
    }
  } else {
    const publishedKeys = createRepositoryPublishedKeyReader(
      fastify.repositories.realmPublicKeys,
      keyDenylist === null ? {} : { keyDenylist }
    );
    const serverSan = signerServerSan(env);
    if (
      remoteSigner !== undefined &&
      env.SIGNER_URL !== undefined &&
      serverSan !== undefined
    ) {
      const remote = createAppRemoteSigner(
        { url: env.SIGNER_URL, serverSan, tls: remoteSigner.tls },
        {
          publishedKeys,
          log: fastify.log.child({ component: 'signer-client' }),
        }
      );
      fastify.addHook('onClose', async () => remote.close());
      fastify.decorate('signer', remote.signer);
      if (remote.checkSignerCertificate !== undefined) {
        fastify.readiness.register({
          name: 'signer_certificate',
          run: remote.checkSignerCertificate,
          reuseSuccessMs: SIGNER_CERTIFICATE_CHECK_REUSE_MS,
          reuseFailureMs: SIGNER_CERTIFICATE_CHECK_REUSE_MS,
        });
      }
    } else {
      fastify.decorate(
        'signer',
        createUnavailableSigner(env.SIGNER_URL, publishedKeys)
      );
    }
    // No KEK here, so no provider key can be sealed: the admin API's
    // provider key operations answer 503 on this process (#1073).
    fastify.decorate('upstreamClientKeys', null);
    // Nor any key created: the key rotation job runs on the signer role (#542).
    fastify.decorate('keyRotation', null);
    // Nor a webhook subscription's secret generated: the admin API's webhook
    // operations that need one answer 503 on this process (#537).
    fastify.decorate('webhookSecrets', null);
    // Nor a realm's keys: the admin API's realm creation answers 503 on this
    // process (#694).
    fastify.decorate('realmKeyProvisioning', null);
  }

  // Request-id propagation (#128), ahead of the realm resolver below: both
  // are `onRequest` hooks of this scope and run in registration order, so a
  // 421 the resolver throws still echoes the request id an operator needs to
  // find its reason in the log.
  await fastify.register(requestIdPlugin);

  // Security headers (#113, #1854): every answer, the server-rendered pages
  // and the errors included, carries the CSP, HSTS, frame-options and related
  // hardening headers.
  //
  // @fastify/helmet sets them in an `onRequest` hook: when a request arrives,
  // not when its answer is sent. An `onRequest` hook that answers ends the
  // chain, so this position IS load-bearing: behind the realm resolver below,
  // its 421 would leave without them. It is not for the routes' sake. An
  // `onRequest` hook of this scope reaches the routes of its children
  // wherever it is registered, unlike the rate limiter's `onRoute` (#365).
  //
  // `main.ts` registers the plugin on the root server too, for the answers the
  // root gives itself: the 404 of an unknown path, the refusals of the router
  // and the Swagger UI. This scope then inherits the root's hooks and the
  // plugin adds none here, so an answer gets each header once. It stays
  // registered here so that the app never serves without the headers, on
  // whatever server it is registered.
  await fastify.register(securityHeadersPlugin);

  // Realm resolution by host (ADR-019 Decision 1, #486). Every request but a
  // `none` route's finds its realm through the host it names, or gets 421.
  // This position IS load-bearing, for the rate limiter's reason below: the
  // plugin checks each route's `config.surface` in an `onRoute` hook, which is
  // not retroactive, so it must load before any route, @fastify/cors's
  // `OPTIONS *` included. Its `onRequest` hook belongs to this scope, so it
  // runs before every route's own hooks, the rate limiter's among them,
  // wherever the limiter is registered: a refused host is never counted, and
  // a per-realm limit can read `request.realm`.
  await fastify.register(realmResolverPlugin, {
    ...(realmLookup === undefined ? {} : { lookup: realmLookup }),
  });

  await fastify.register(cachePlugin, {
    config: {
      url: env.REDIS_URL,
      host: env.REDIS_HOST,
      port: env.REDIS_PORT,
      password: env.REDIS_PASSWORD,
      db: env.REDIS_DB,
      maxRetriesPerRequest: env.REDIS_MAX_RETRIES,
      connectTimeout: env.REDIS_CONNECTION_TIMEOUT,
      commandTimeout: env.REDIS_COMMAND_TIMEOUT,
      lazyConnect: true,
    },
  });

  // The SSRF-safe egress client (ADR-019 Decision 8, #481): `fastify.egress`,
  // over the deployment allowlist that EGRESS_ALLOWLIST_PATH names, read once
  // here. Every outbound call the routes make for a configuration value or a
  // request — CIMD documents, JWKS, ID-JAG discovery, wallet status lists — goes
  // through it, naming who set the destination. The list lives only in that
  // file: not in the database, and no route reads or edits it.
  //
  // A process registers it when its routes make such a call (#495): the
  // route manifest names `egress` for each module that reaches it.
  if (plugins.has('egress')) {
    await fastify.register(egressPlugin, {
      ...(env.EGRESS_ALLOWLIST_PATH === undefined
        ? {}
        : { allowlistPath: env.EGRESS_ALLOWLIST_PATH }),
      ...(egressClientFactory === undefined
        ? {}
        : { createClient: egressClientFactory }),
    });
  }

  // The breach list of new and presented passwords (#635, ADR-020 §3):
  // `fastify.breachedPasswords`. The operator's local list
  // (BREACHED_PASSWORD_LIST_PATH) is loaded here, once per process, and again
  // when the file changes; the range lookup (BREACHED_PASSWORD_RANGE_URL) goes through
  // the egress client above. Each realm chooses its source
  // (`password.breachListSource`, `off` by default), and a check that fails
  // never blocks a sign-in or a registration.
  if (plugins.has('breachedPasswords')) {
    fastify.decorate(
      'breachedPasswords',
      await createServerBreachedPasswords(fastify, {
        ...(env.BREACHED_PASSWORD_LIST_PATH === undefined
          ? {}
          : { listPath: env.BREACHED_PASSWORD_LIST_PATH }),
        ...(env.BREACHED_PASSWORD_RANGE_URL === undefined
          ? {}
          : { rangeUrl: env.BREACHED_PASSWORD_RANGE_URL }),
      })
    );
  }

  // DPoP-bound tokens (RFC 9449; ADR-014 §3, ADR-017 phase F3, #480): the
  // shared verifier over the cache plugin's Redis, which records used proofs.
  // `fastify.dpop` is null while DPOP_ENABLED is off, and then no route reads
  // a `DPoP` header. A proof's `htu` is compared with the issuer URL (path
  // included) of the request's realm and the request path, the endpoint URL
  // that realm's discovery publishes (ADR-019 Decision 1, #490), never the
  // `Host` header. A request to one of the realm's endpoint hosts must
  // therefore name the published URL in `htu` too. The nonces a
  // `native_backend` client's proofs carry are its realm's (#716).
  if (plugins.has('dpop')) {
    await fastify.register(dpopPlugin, {
      enabled: env.DPOP_ENABLED,
      baseUrl: (request) => realmIssuer(requestRealm(request)),
      nonces: (request) => realmDpopNonces(fastify, requestRealm(request).id),
    });
  }

  if (plugins.has('password')) {
    await fastify.register(passwordPlugin, {
      hashConfig: {
        memoryCost: env.PASSWORD_MEMORY_COST,
        timeCost: env.PASSWORD_TIME_COST,
        parallelism: env.PASSWORD_PARALLELISM,
        // Client-secret checks and sign-in checks wait in queues of their own;
        // past its limit, each is refused with 503 and `Retry-After` (#751);
        // see `helpers/client-auth.ts`.
        queueLimit: env.PASSWORD_HASH_QUEUE_LIMIT,
        signInQueueLimit: env.PASSWORD_SIGN_IN_QUEUE_LIMIT,
      },
      // No password policy here: each realm sets its own minimum length and
      // lowest score (`password.minLength`, `password.minScore`, #528, #634),
      // which registration reads from the realm row; PASSWORD_MIN_LENGTH and
      // PASSWORD_MIN_SCORE only seed them in a new realm.
    });
  }

  // The per-account failure ladder (#615, ADR-017 Decision 7): the account
  // API's password change reserves each attempt on it before the current
  // password is read, over
  // the cache plugin's Redis, keyed on HMACs derived from the realm's cookie
  // key. Any error of it refuses the attempt before a credential is checked.
  // Its hard action writes `userCredentials`, and its notice to the owner
  // (#637) reads `users` and `realms`, which every route module that needs
  // the plugin reads anyway (the route manifest lists them). The notice goes
  // through the engine's mail, which reads the mail service when it sends:
  // the plugin brings the email plugin with it (`service-roles.ts`).
  if (plugins.has('failureLadder')) {
    fastify.decorate(
      'passwordAttempts',
      createServerPasswordAttempts(fastify, {
        notices: createEngineMailer(fastify).passwordDisabledNotices,
      })
    );
  }

  if (plugins.has('pkce')) {
    await fastify.register(pkcePlugin);
  }

  // The AuthMethod plugins (ADR-019 Decision 12, #600), on a process that
  // serves the sign-in pages, where their routes mount, or the admin API,
  // which enables and configures them. The admin API reads their manifests
  // alone, so only a process that serves sign-in runs their code (#950). A
  // package that cannot be used stops the boot; one the experimental switch
  // keeps out is logged and skipped.
  const authMethodPlugins = await loadDeploymentAuthMethodPlugins(
    fastify.log,
    {
      packages:
        roles.includes('web') || roles.includes('admin')
          ? env.AUTH_METHOD_PLUGINS
          : [],
      pluginApiEnabled: env.PLUGIN_API_ENABLED,
      nodeEnv: env.NODE_ENV,
      loadCode: roles.includes('web'),
    },
    authMethodPluginTestSupport
  );
  fastify.decorate('authMethodPlugins', authMethodPlugins.runtime);
  fastify.decorate(
    'authMethodPluginDescriptions',
    authMethodPlugins.descriptions
  );

  // Passkey sign-in (#651, #655): WEBAUTHN_ENABLED. Read by the sign-in
  // engines when they are built.
  fastify.decorate('passkeySignIn', env.WEBAUTHN_ENABLED);

  // The sign-in policy (#696, #1504): the realm's `signIn` group and the
  // client's own (#1511), read from their rows on every round by the sign-in
  // engines, with a suite's MFA modes in place of theirs when it sets them.
  if (mfaPolicyTestSupport !== undefined && env.NODE_ENV !== 'test') {
    throw new Error(
      'the mfaPolicy option is test support: refused unless NODE_ENV is test'
    );
  }
  fastify.decorate(
    'signInPolicy',
    realmSignInPolicyReader({
      policyStore: fastify.policyStore,
      // Read when a sign-in asks: a process that serves none loads no client.
      clients: {
        findByClientId: (...query) =>
          fastify.repositories.oauthClients.findByClientId(...query),
      },
      ...(mfaPolicyTestSupport === undefined
        ? {}
        : { mfa: mfaPolicyTestSupport }),
    })
  );

  // The approval page's factor (#617): the passkey factor (#623) while
  // passkeys are on, none while they are off, and the test factor of a suite
  // that sets one. Its ceremonies wait in Redis, as a passkey sign-in's do.
  if (approvalFactorTestSupport !== undefined && env.NODE_ENV !== 'test') {
    throw new Error(
      'the approvalFactor option is test support: refused unless NODE_ENV is test'
    );
  }
  fastify.decorate(
    'approvalFactor',
    approvalFactorTestSupport ??
      (env.WEBAUTHN_ENABLED
        ? createWebAuthnApprovalFactor(fastify, {
            purpose: ADMIN_APPROVAL_PURPOSE,
            challenges: createRedisWebAuthnChallenges(fastify),
          })
        : null)
  );
  if (accountFixtureRoutes !== undefined) {
    if (env.NODE_ENV !== 'test')
      throw new Error(
        'the accountFixtureRoutes option is test support: refused unless NODE_ENV is test'
      );
    fastify.decorate('accountFixtureRoutes', accountFixtureRoutes);
  }
  fastify.decorate(
    'accountApprovalFactor',
    env.WEBAUTHN_ENABLED
      ? createWebAuthnApprovalFactor(fastify, {
          purpose: ACCOUNT_APPROVAL_PURPOSE,
          challenges: createRedisWebAuthnChallenges(fastify),
          settledOnly: true,
        })
      : null
  );

  if (plugins.has('federation')) {
    await registerFederation(fastify, defaultRealmBoot);
  }

  if (plugins.has('email')) {
    await registerEmail(fastify, realmSecrets, defaultRealmBoot);
  }

  if (plugins.has('jwt')) {
    await registerJwt(fastify);
  }

  // Rate limiting (T3). This position IS load-bearing: it MUST stay ahead of
  // the routes of the manifest below. @fastify/rate-limit applies both the global
  // ceiling and every per-route `config.rateLimit` override through an
  // `onRoute` hook, and `onRoute` is NOT retroactive — Fastify fires it as each
  // route is added, so routes already registered by the time this plugin loads
  // are simply never seen. Moving it after the routes would not throw, warn
  // or fail a boot check; it would silently drop every per-route limit,
  // including the ceiling on /oauth/token and the
  // `config: { rateLimit: false }` exemption of /health and /ready, which
  // count in the process's memory instead (#500).
  await fastify.register(rateLimitPlugin);

  // Observability (T3): the metrics registry (#123/#126). Its position is not
  // load-bearing either (#365): it only `decorate()`s the instance — its sole
  // consumer, GET /internal/metrics on the internal listener (#500),
  // dereferences `fastify.metrics` inside the handler at request time.
  // Request-id propagation (#128) is registered above, ahead of the realm
  // resolver.
  await fastify.register(metricsPlugin);
  if (!env.METRICS_ENABLED) {
    fastify.log.warn(
      'Metrics are DISABLED via METRICS_ENABLED=false: no process serves them'
    );
  }

  // The Shared Signals Framework transmitter (ADR-018 §3, #410). Off by
  // default: `fastify.ssf` is null, no SSF route registers below, and the
  // delivery role gets no SSF route, so no SSF delivery row is ever written.
  // On, it builds the delivery route over the stream repository and the egress
  // client, and holds the polls that wait (#1659); the routes, the metadata and the deliveries then serve each realm
  // whose own switch is on.
  //
  // A process registers it when its roles serve the SSF routes (`api`) or
  // deliver (`delivery`, #495); `ssf` is the transmitter, or null.
  if (plugins.has('ssf')) {
    await fastify.register(ssfPlugin, {
      enabled: env.SSF_TRANSMITTER_ENABLED,
      pollMaxWaiting: env.SSF_POLL_MAX_WAITING,
    });
  }
  const ssf = plugins.has('ssf') ? fastify.ssf : null;
  // OpenID Connect Back-Channel Logout 1.0 (#624): a session revocation
  // queues a `user.client_session_ended` event per client with a
  // `backchannel_logout_uri`, in its own transaction, and this route POSTs
  // each client its logout token, signed by the signer role, through the
  // egress client, which checks the address again at every attempt. Only the
  // delivery role builds it; the roles that end sessions only queue.
  const deliversBackchannelLogout =
    plugins.has('eventDelivery') && plugins.has('egress');
  if (deliversBackchannelLogout) {
    await fastify.register(backchannelLogoutPlugin, {
      clients: fastify.repositories.backchannelLogoutClients,
    });
  }
  const backchannelLogout = deliversBackchannelLogout
    ? fastify.backchannelLogout.deliveryRoute
    : null;
  // Webhooks in the Standard Webhooks format (#538): the route POSTs each
  // event to the realm's subscriptions that take it, signed by the signer
  // role with each subscription's secrets, through the egress client, which
  // checks the address again at every attempt. After
  // WEBHOOK_DISABLE_AFTER_FAILURES events in a row fail for good, it
  // disables the subscription and records webhook.subscription_disabled.
  // Only the delivery role builds it; `webhooks.test` and every event writer
  // only queue or write.
  const deliversWebhooks =
    plugins.has('eventDelivery') && plugins.has('egress');
  if (deliversWebhooks) {
    await fastify.register(webhooksPlugin, {
      subscriptions: fastify.repositories.webhookDestinations,
      disableAfterFailures: env.WEBHOOK_DISABLE_AFTER_FAILURES,
    });
  }
  const webhooks = deliversWebhooks ? fastify.webhooks.deliveryRoute : null;
  const deliveryRoutes: readonly DeliveryRoute[] = [
    ...(ssf === null ? [] : [ssf.deliveryRoute]),
    ...(backchannelLogout === null ? [] : [backchannelLogout]),
    ...(webhooks === null ? [] : [webhooks]),
    ...(eventDeliveryRoutes ?? []),
  ];

  // The browser session service (ADR-019 Decision 3, #469): Postgres as the
  // source of truth, Redis as a cache. It needs the database, cache and
  // metrics plugins above it and only decorates the instance; the browser
  // sign-in and the session lookup use it (#488), and so do the session
  // expiry and purge jobs (#550), which the jobs plugin below builds.
  if (plugins.has('sessions')) {
    await fastify.register(sessionServicePlugin, {
      settings: {
        defaultMaxLifespanSeconds: env.SESSION_COOKIE_TTL,
        lastSeenIntervalSeconds: env.SESSION_LAST_SEEN_INTERVAL,
      },
      metrics: {
        cacheLookups: fastify.metrics.sessionCacheLookups,
        storeReads: fastify.metrics.sessionPostgresReads,
        lastSeenWrites: fastify.metrics.sessionLastSeenWrites,
      },
    });
  }

  // Background jobs (ADR-019 Decision 8): purge-expired, the SSF subject
  // sweep (#540), the purge of the agent token ledger (#1672) and the repair of
  // the denylist from it (#1702) on `api`, the
  // session expiry and purge (#550) on `web`,
  // which mark lapsed sessions and keep ended ones for
  // SESSION_RETENTION_DAYS, the approval expiry (#901) and purge (#903) on
  // `admin`, and event retention (#536) on `delivery`, which reads the
  // delivery routes' enabled destinations and falls back to the retention seeds for a realm whose row
  // is gone, and the key rotation (#542) on `signer`, which runs through the
  // signer plugin's `keyRotation` above. A process builds and runs only the
  // jobs of its roles (#495).
  // With the SSF transmitter off no node serves `ssf`, so an SSF position or
  // delivery left from when it was on holds no event back. The runner starts
  // on `onReady` and stops on `onClose`, so it needs the database and metrics
  // plugins above it; it registers no route, so nothing below depends on its
  // position.
  await fastify.register(jobsPlugin, {
    roles,
    deliveryRoutes,
    unservedDeliveryKinds: ssf === null ? [SSF_DELIVERY_KIND] : [],
    eventRetentionFallback: {
      userEventRetentionDays: env.EVENT_RETENTION_USER_DAYS,
      adminEventRetentionDays: env.EVENT_RETENTION_ADMIN_DAYS,
    },
    sessionRetentionDays: env.SESSION_RETENTION_DAYS,
    agentLedgerRetentionDays: env.AGENT_LEDGER_RETENTION_DAYS,
    sessionCookieTtlSeconds: env.SESSION_COOKIE_TTL,
    sessionLastSeenIntervalSeconds: env.SESSION_LAST_SEEN_INTERVAL,
    ...(rotationTestDayMs === undefined
      ? {}
      : { keyRotationIntervalMs: keyRotationIntervalMs(rotationTestDayMs) }),
  });

  // The delivery role (ADR-019 Decision 8, #460), in-process like the signer:
  // it fans every new event out to the destinations of the delivery routes
  // and delivers it to each at least once, retrying on the schedule the
  // EVENT_DELIVERY_* keys set. It starts on `onReady` and stops on `onClose`
  // once its attempts in flight end, so it needs the database, the signer
  // and the metrics above it, and it signs only through a `delivery` handle
  // of the signer. Its routes are the back-channel logout route (#624), the
  // webhook route (#538), the SSF route while the transmitter is on, and a
  // test's own; with none it does nothing but publish its metrics. It
  // rides the default realm boot switch, as every database step at boot
  // does: a boot without a database delivers nothing. Only a process
  // that holds the `delivery` role runs it (#495).
  if (defaultRealmBoot && plugins.has('eventDelivery')) {
    await fastify.register(eventDeliveryPlugin, {
      db: fastify.db,
      signer: fastify.signer,
      // Logout tokens and SETs are hybrid while hybrid signing is on
      // (ADR-022 §5, #1235): their detached signatures go to the store the
      // reference endpoint reads, through the cache plugin every role loads.
      hybridSigning: env.HYBRID_SIGNING_ENABLED,
      keepSignature: ({ realmId, token, exp, ttlSeconds }) =>
        keepPqcSignature(fastify, { id: realmId }, token, exp, ttlSeconds),
      routes: deliveryRoutes,
      registry: fastify.metrics.registry,
      settings: {
        maxAttempts: env.EVENT_DELIVERY_MAX_ATTEMPTS,
        retry: {
          initialDelayMs: env.EVENT_DELIVERY_RETRY_INITIAL_DELAY * 1000,
          maxDelayMs: env.EVENT_DELIVERY_RETRY_MAX_DELAY * 1000,
        },
      },
    });
  }

  // Global error handler (#365). This MUST precede every route registration
  // below — it used to sit after both folder autoloads (since replaced by the
  // route manifest), under a comment claiming the last position "catches all
  // unhandled errors", and that is exactly backwards. A route does not look its error handler up at request time:
  // Fastify snapshots it while closing the route's enclosing plugin
  // (`context.errorHandler = this[kErrorHandler]` in the `after()` callback of
  // `lib/route.js`). Since avvio runs queued plugins in registration order, a
  // `setErrorHandler` that runs later reaches NO route that already loaded —
  // the handler existed but was unreachable, and every error was answered by
  // Fastify's built-in `{statusCode, code, error, message}` envelope instead.
  //
  // What that silently reverted: the F-01 register-enumeration fix (PR #212),
  // which genericises `UniqueConstraintError` so the DB constraint name never
  // reaches the wire (the built-in envelope echoes `error.message`, which
  // embeds it); the RFC 6750 §3 `WWW-Authenticate: Bearer` challenge a
  // bearer-protected resource such as /oauth/userinfo MUST return on 401; the
  // RFC 6749 §5.2 OAuth error shapes; and the `error_description` sanitisation
  // that keeps that challenge header well-formed.
  //
  // It sits ahead of `cors` deliberately, not merely ahead of the routes:
  // @fastify/cors registers a route of its own — `fastify.options('*')` — so a
  // handler installed after it would leave that one route on the built-in
  // envelope. Cors answers most preflights from its `onRequest` hook before the
  // route body runs, but @fastify/rate-limit THROWS its 429 from an `onRequest`
  // hook registered earlier still, so a rate-limited OPTIONS request would
  // render the wrong shape. Registering here covers every route in this scope.
  //
  // Not covered, and never was: routes registered on the ROOT instance in
  // `main.ts` (Swagger's /docs, and the default 404 context) resolve the root's
  // error handler, not this one. Do not read this registration as "every
  // response now goes through error-handler.ts".
  await fastify.register(errorHandler);

  // CORS (F-06): fail-closed in production when CORS_ORIGIN is unset — the
  // auth-server's own browser flows (login/consent) are same-origin and do
  // not need CORS, and the JSON API is called by the same-origin developer
  // portal. Denying cross-origin by default is the safe posture; an operator
  // who needs cross-origin access sets CORS_ORIGIN explicitly. In
  // non-production the wildcard fallback is kept for local dev convenience.
  //
  // The `browser` routes, the authorization endpoint first among them, get no
  // CORS whatever CORS_ORIGIN holds (OAuth 2.1 -17 §3.1, #930). The plugin
  // marks them from an `onRoute` hook, which is not retroactive, so this
  // position before the routes is load-bearing too (`plugins/cors.ts`).
  // Only on a process with routes of its own (`corsRoles` above).
  if (corsRoles.length > 0) {
    await fastify.register(corsPlugin, {
      corsOrigin: env.CORS_ORIGIN,
      production: env.NODE_ENV === 'production',
    });
  }

  // RFC 6749 §3.2 (token endpoint) and RFC 7662 §2.1 (introspection)
  // both mandate `application/x-www-form-urlencoded` for request bodies.
  // Fastify ships with a JSON parser by default — without formbody,
  // every OAuth-spec-compliant client gets 415 Unsupported Media Type.
  // Register before routes so /oauth/* receives decoded form bodies.
  await fastify.register(formbody, { parser: parseFormBody });

  // The routes of this process's roles (ADR-019 Decision 8, #495), from the
  // route manifest that replaced the folder autoload: each module is its own
  // encapsulated plugin, under the prefix the autoload gave it. A module the
  // manifest does not list is never registered, and every process registers
  // `/health` and `/ready` (#500), whose checks register here, once every
  // plugin they read is.
  registerRoleReadinessChecks(fastify, roles);
  for (const { entry, plugin } of await routeModules) {
    await fastify.register(async (scope) => {
      scope.addHook('onRoute', (route) => {
        route.config = { ...route.config, serviceRoles: entry.roles };
      });
      await scope.register(
        plugin,
        entry.prefix === undefined ? {} : { prefix: entry.prefix }
      );
    });
  }

  // Over every route of the app, a plugin's as well as a route module's: an
  // admin route registers only on the admin listener (#511), an internal one
  // only on the internal listener (#496), and every route names its roles.
  const unplaced = registeredRoutes
    .map(
      (route) =>
        publicRouteProblem(route) ??
        publicInternalRouteProblem(route) ??
        routeRolesProblem(route, roles)
    )
    .filter((problem) => problem !== undefined);
  if (unplaced.length > 0) {
    throw new Error(unplaced.join('\n'));
  }

  // The node list (#499): this node registers, comparing its configuration
  // digest once more under the list's lock, in the last `onReady` hook of
  // this scope, so a boot that fails in an earlier step leaves no row that
  // would block the next attempt for two minutes.
  if (deploymentNodes !== null) {
    fastify.addHook('onReady', () => deploymentNodes.register());
  }

  // The admin API, on its own listener (ADR-019 Decisions 7 and 8, #511),
  // last: it shares the database, cache, signer, DPoP and JWT plugins above,
  // and closes before them.
  if (adminListener !== undefined) {
    if (
      !servesAdminListener(roles, env.ADMIN_API_ENABLED) ||
      !plugins.has('jwt')
    ) {
      throw new Error(
        `The admin listener runs only on a process that holds the admin role while ADMIN_API_ENABLED is on (SERVICE_ROLES=${describeServiceRoles(roles)}, ADMIN_API_ENABLED=${String(env.ADMIN_API_ENABLED)})`
      );
    }
    const { server: adminServer, ...adminOptions } = adminListener;
    await installAdminApi(adminServer, fastify, adminOptions);
  }

  // The internal listener (ADR-019 Decision 8, #496), on a process whose
  // roles need it: it shares the database, cache and signer plugins above,
  // registers the internal routes of this process's roles, and closes before
  // the plugins it shares.
  if (internalListener !== undefined) {
    if (
      !servesInternalListener(
        roles,
        internalListener.modules ?? enabledInternalRouteModules(env)
      )
    ) {
      throw new Error(
        `The internal listener runs only on a process that holds the signer while the roles are split, or whose roles serve an internal route (SERVICE_ROLES=${describeServiceRoles(roles)})`
      );
    }
    const { server: internalServer, ...internalOptions } = internalListener;
    await installInternalApi(internalServer, fastify, {
      ...internalOptions,
      roles,
    });
  }
}
