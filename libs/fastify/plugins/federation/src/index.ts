// The AuthMethod contract (#599): EXPERIMENTAL, the plugin API of ADR-018 §4.
// Mounting a method's routes under `/upstream/<type>` lives here, since it
// needs Fastify; the contract itself is re-exported below.
export * from './lib/auth-method-routes';
export * from './lib/configured-providers';
// Credential revocation (#297/#378): turning OID4VP_STATUS_LIST_* into a wired
// `CredentialStatusChecker`, plus the boot-time refusal for a half-configured
// one. Same boundary reason as the issuer key resolver below — `scope:app` can
// reach neither the checker nor its anchor/allowlist factories directly.
export * from './lib/credential-status';
export * from './lib/federation-plugin';
// #234 + #236 composed for the app layer: validate a presentation, then decide
// whether its issuer is worth anything to this realm. The two halves are NOT
// re-exported individually — `validatePresentations` alone produces a
// plausible-looking `ValidatedCredential` from an untrusted issuer, which is
// precisely the object a caller in a hurry would use. See the module JSDoc.
export * from './lib/wallet-credential-verification';
export type * from './types';

// The AuthMethod contract surface (#599, EXPERIMENTAL), for the plugin
// runtime (#600) and the upstream sign-in flow (#639) in `apps/auth-server`,
// which reach `scope:server` libs only through here.
export type {
  AuthMethod,
  AuthMethodBounce,
  AuthMethodBounceRoute,
  AuthMethodCallbackRequest,
  AuthMethodCallbackRoute,
  AuthMethodClientAssertionRequest,
  AuthMethodContext,
  AuthMethodContextParts,
  AuthMethodDisplay,
  AuthMethodEgress,
  AuthMethodEgressRequest,
  AuthMethodEgressResponse,
  AuthMethodHostEgress,
  AuthMethodHostSigner,
  AuthMethodIcon,
  AuthMethodLogger,
  AuthMethodParameters,
  AuthMethodPluginKind,
  AuthMethodRoute,
  AuthMethodRouteRequest,
  AuthMethodSecretPath,
  AuthMethodSigner,
  AuthMethodStepUrn,
  BuildUpstreamOidcPreset,
  DescribeAuthMethodPluginsOptions,
  DescribedAuthMethodPlugin,
  DescribedAuthMethodPlugins,
  ImportAuthMethodPlugin,
  InstalledAuthMethodPlugin,
  LoadAuthMethodPluginsOptions,
  PendingUpstreamTransaction,
  ReadAuthMethodPluginManifest,
  SkippedAuthMethodPlugin,
  UpstreamCallbackOutcome,
  UpstreamFailureReason,
  UpstreamStart,
  UpstreamStartRequest,
  UpstreamStepCompletion,
  UpstreamStepCompletionOptions,
  UpstreamStepFailureReason,
} from '@qauth-labs/server-federation';
export {
  AUTH_METHOD_CONTRACT,
  AUTH_METHOD_PLUGIN_EXPORT,
  AUTH_METHOD_ROUTE_ROOT,
  AUTH_METHOD_STABILITY,
  AuthMethodConfigError,
  AuthMethodContractError,
  AuthMethodFaultError,
  authMethodParameters,
  AuthMethodPluginError,
  authMethodRoutePrefix,
  completeUpstreamStep,
  // What the admin API does with a plugin's manifest in place of its code
  // (#950): checks a config against the JSON Schema in it.
  configJsonSchemaIssues,
  configMemberAt,
  configSpellsMemberOf,
  configWithSchemaDefaults,
  createAuthMethodContext,
  describeAuthMethodPlugins,
  isAuthMethod,
  loadAuthMethodPlugins,
  MAX_AUTH_METHOD_SECRET_LENGTH,
  parseAuthMethodConfig,
  presentedUpstreamBinding,
  repeatedSecretMembers,
  skippedAuthMethodPluginMessage,
  startUpstreamStep,
  unknownConfigMembers,
  UPSTREAM_STEP_URN,
  withConfigMembers,
  withoutConfigMembers,
} from '@qauth-labs/server-federation';

// The upstream sign-in flow (#639): an upstream provider's credential data
// (the issuer its subject is tied to, and whether the account counts as
// verified), and the generic upstream OpenID Connect client (#601), whose
// methods the flow builds per configured provider and whose stored config it
// opens with the signer. Re-exported for the same boundary reason.
export type { UpstreamCredentialData } from '@qauth-labs/server-federation';
// An enterprise ID-JAG subject's link (#432): the row the jwt-bearer grant
// resolves a subject by, which no sign-in reads or counts.
export {
  ID_JAG_SUBJECT_CREDENTIAL_DATA,
  idJagSubjectIssuer,
  idJagSubjectType,
  isIdJagSubjectType,
} from '@qauth-labs/server-federation';
export {
  isUpstreamCredentialData,
  UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH,
  UPSTREAM_CREDENTIAL_KIND,
  UPSTREAM_OIDC_TYPE_PATTERN,
  upstreamCredentialDataSchema,
} from '@qauth-labs/server-federation';
// An agent owner is a verified account (ADR-015 Decision 8, #846): the rule
// that reads an account's primary identity, for the auth server's check.
export type {
  PrimaryIdentity,
  PrimaryIdentityKind,
  UpstreamProviderSwitch,
  VerifiedOwnerAccount,
  VerifiedOwnerDecision,
  VerifiedOwnerRefusalReason,
} from '@qauth-labs/server-federation';
export {
  decideVerifiedOwner,
  PRIMARY_IDENTITY_KINDS,
  primaryIdentityKindOf,
  VERIFIED_OWNER_REFUSAL_REASONS,
} from '@qauth-labs/server-federation';
export type {
  StoredUpstreamOidcConfig,
  UpstreamAssertionClient,
  UpstreamOidcConfig,
  UpstreamOidcSettings,
  UpstreamOidcTrust,
  UpstreamProviderCheck,
  UpstreamProviderCheckTarget,
  UpstreamProviderFinding,
} from '@qauth-labs/server-upstream-oidc';
export {
  // The administration of a realm's generic providers (#714): the settings an
  // admin sets, their stored form, what a link stands on and the test.
  checkUpstreamOidcProvider,
  createUpstreamOidcMethod,
  // The loader builds a preset package's method with it (#671).
  createUpstreamOidcPresetMethod,
  // Whose client a preset's client assertions speak for (#1073), which the
  // admin API reads from the preset's manifest and stores for the signer when
  // it writes a realm's preset config.
  declaredUpstreamAssertionClient,
  DEFAULT_UPSTREAM_ID_TOKEN_ALGORITHMS,
  DEFAULT_UPSTREAM_SCOPES,
  describeUpstreamOidcConfig,
  MAX_UPSTREAM_CLIENT_ID_LENGTH,
  MAX_UPSTREAM_CLIENT_SECRET_LENGTH,
  MAX_UPSTREAM_URL_LENGTH,
  openUpstreamOidcConfig,
  sameUpstreamOidcTrust,
  sealUpstreamClientSecret,
  storeUpstreamOidcSettings,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_CLIENT_AUTHENTICATION_METHODS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  UPSTREAM_OIDC_PURPOSES,
  upstreamClientSecretDestination,
  upstreamClientSecretMissing,
  UpstreamClientSecretMissingError,
  UpstreamOidcConfigError,
  upstreamOidcRedirectUri,
  upstreamOidcSettingsOf,
  upstreamOidcSettingsSchema,
  upstreamOidcTrust,
  UpstreamProviderCheckBusyError,
} from '@qauth-labs/server-upstream-oidc';

// Re-exported provider surface: app code (scope:app) may only depend on
// fastify plugins (scope:fastify), never on server libs directly — routes and
// bootstrap reach the ADR-003 provider API through here.
export type {
  AssuranceLevel,
  CredentialProvider,
  PasswordCredentialData,
  TrustRankedAttribute,
  UserAttribute,
  VerifiedIdentity,
} from '@qauth-labs/server-federation';

// Assurance → `acr` surface (#237). The auth-server needs all three halves and
// can reach none of them directly:
//
//  - `resolveAcrValue` / `AcrValueStyle` render a level into the deployment's
//    `acr` vocabulary at ID-token mint time (`helpers/acr-claims.ts`);
//  - `parseAssuranceLevel` narrows the level back out of an authorization-code
//    column or a Redis session payload, where it is an untrusted string;
//  - `resolveAssurancePolicy` / `resolveCredentialAssurance` derive the level
//    from a validated credential and its issuer — the call `resolveWalletPresentation`
//    makes once #234/#236/#300 give it a `ValidatedCredential` to work with.
//
// `createIssuerAssurancePolicy` is deliberately NOT re-exported: like the trust
// allowlist, a policy must be obtained through the realm-scoped resolver so no
// call site can assemble a deployment-wide one by hand.
export type {
  AcrValueStyle,
  AssuranceEvidence,
  AssurancePolicy,
  AssurancePolicyEnvLike,
  AssurancePolicyRealmLike,
  AssuredKeyStorage,
} from '@qauth-labs/server-federation';
export {
  ACR_VALUE_STYLES,
  DEFAULT_ACR_VALUE_STYLE,
  LOW_ONLY_ASSURANCE_POLICY,
  parseAcrValueStyle,
  parseAssuranceLevel,
  resolveAcrValue,
  resolveAssurancePolicy,
  resolveCredentialAssurance,
  supportedAcrValues,
} from '@qauth-labs/server-federation';

// Key-storage assurance (#308) joined to the assurance policy (#237) — the #379
// seam, and the reason this block exists at all. The app layer needs three
// things and can reach none of them directly:
//
//  - `keyStorageAssuranceGateFor` builds the GATE from the resolved profile, so
//    `wallet-verification.ts` can state a posture that survives a deployment
//    having provisioned no resolver. Never assemble the gate by object literal;
//    see `WalletCredentialVerificationOptions.keyStorageAssurance`.
//  - `translateKeyStorageAssurance` is the ONE D1 rule (ADR-010 §5) turning
//    #308's evidence into `AssuranceEvidence.keyStorage`. It is exported as a
//    function rather than inlined at the call site precisely so no consumer
//    re-derives "does this attestation mean eIDAS hardware".
//  - `DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL` is the floor an entry gets when it
//    states none, exported so a test or an operator-facing message can name it
//    rather than repeating the literal.
//
// The RESOLVER factories (`createKeyStorageAssuranceResolver`,
// `createStaticAttestingIssuers`) remain deliberately absent: like the trust
// allowlist and the status checker, a resolver must be obtained through a
// configuration-driven factory in this layer, not assembled at a call site.
// That factory now exists — `createConfiguredKeyStorageAssuranceResolver` in
// `lib/attesting-issuers.ts`, exported below with the provisioning predicate the
// bootstrap threads into `createConfiguredProviders`.
export {
  assertAttestingIssuersUsable,
  type ConfiguredAttestingIssuers,
  createConfiguredKeyStorageAssuranceResolver,
  keyStorageAssuranceProvisioningOf,
} from './lib/attesting-issuers';
export type {
  AttackPotentialResistance,
  KeyStorageAssuranceEvidence,
  KeyStorageAssuranceGate,
  KeyStorageAssuranceResolver,
  // Needed by `apps/auth-server`'s `app.ts`, which owns the single
  // `PROVISIONED_VERIFIER_MATERIAL` constant both the provider path and the
  // subject-resolution boot gate read (#233/#379).
  ProvisionedVerifierMaterial,
  TranslatedKeyStorage,
} from '@qauth-labs/server-federation';
export {
  // Re-exported for the cross-lib pin in `apps/auth-server`'s
  // `src/config/env.test.ts`: `server-config` DUPLICATES this §D.2 vocabulary
  // as a Zod enum rather than importing it (it is the lowest layer and carries
  // no dependency on `server-federation`), so something has to assert the two
  // still agree. The app is the lowest layer permitted to see both, and it can
  // only see this half through this barrel — without the export, the pin those
  // schemas' TSDoc promises cannot be written at all.
  ATTACK_POTENTIAL_RESISTANCE_ORDER,
  DEFAULT_KEY_STORAGE_ATTACK_POTENTIAL,
  keyStorageAssuranceGateFor,
  translateKeyStorageAssurance,
} from '@qauth-labs/server-federation';
// Note the asymmetry with the password surface: `createWalletProvider` is
// deliberately NOT re-exported. `createConfiguredProviders` is the only
// sanctioned way for app code to put a wallet provider in the registry, so no
// bootstrap can register one while bypassing WALLET_FEDERATION_ENABLED (#232).
// The type/source constants ARE re-exported — #237/#238 route and claim code
// needs them.
// Re-exported for the bootstrap, which must run this check at startup and
// cannot import `scope:server` libs beyond `server-config` (#236). It is the
// only thing standing between an `OID4VP_TRUSTED_ISSUERS` entry the runtime
// cannot canonicalize and a realm that silently trusts nobody — see
// `assert-trusted-issuers.ts` for why that must fail the boot rather than
// surface as "every presentation is rejected".
export { assertTrustedIssuersUsable } from '@qauth-labs/server-federation';
// `OID4VP_EMAIL_VERIFYING_ISSUERS` (ANT-2026-BGP7XCR2): checked at boot like the
// allowlist above, and read on the wallet sign-in path to decide whether an
// email the presentation did not flag as verified counts as verified.
export {
  assertEmailVerifyingIssuersUsable,
  issuerVouchesForEmail,
} from '@qauth-labs/server-federation';
// The upstream sign-in writes the provenance of a preset-built method's rows,
// which the rank reads (#671).
export {
  ADDRESS_PROVED_PROVENANCE,
  buildPasswordCredentialData,
  buildReplacedPasswordHash,
  createPasswordProvider,
  EMAIL_ATTR_KEY,
  isAddressProvedProvenance,
  isUpstreamPresetProvenance,
  PASSWORD_PROVIDER_TYPE,
  passwordCredentialDataSchema,
  passwordSetAtOf,
  presentedPasswordFor,
  rankAttributeSource,
  readWalletBinding,
  selectTrustedAttribute,
  SELF_REPORTED_SOURCE,
  UPSTREAM_PRESET_PROVENANCE,
  WALLET_PROVIDER_TYPE,
  WALLET_SOURCE,
} from '@qauth-labs/server-federation';

// VC claims normalization (#235). Wallet sign-in in `apps/auth-server` writes
// the `user_attributes` rows of a credential it holds, so it needs the claim
// mapping. The ONE sanctioned constructor of the wallet `credential_data`
// shape is exported beside it for any caller that writes a wallet
// `user_credentials` row — hand-rolling that object would pass every DB
// constraint and silently break the entitlement check on every returning user
// (see `wallet.provider.ts`). Account linking builds it inside
// `prepareWalletLink`; wallet sign-in no longer writes one (ADR-009 §1,
// amended 2026-10-19).
//
// Note what is still NOT here: `createWalletProvider`, for the reason above.
export type {
  WalletAttributeSource,
  WalletCredentialData,
  WalletCredentialDataInput,
} from '@qauth-labs/server-federation';
export {
  buildWalletAttributeProvenance,
  buildWalletCredentialData,
  buildWalletVerifiedIdentity,
  extractWalletAttributes,
  isWalletAttributeIssuerTrusted,
  isWalletAttributeStatusValid,
  readWalletAttributeProvenance,
  walletCredentialDataSchema,
} from '@qauth-labs/server-federation';

// The transport of the status checker (#1860). `server-federation` makes no
// connection, and the app fetches a status list through its egress client: it
// needs the seam's types, what to ask for, and the reader that holds every rule
// about the response.
export type {
  StatusListFetch,
  StatusListFetchRequest,
  StatusListFetchResult,
} from '@qauth-labs/server-federation';
export {
  MAX_STATUS_LIST_TOKEN_BYTES,
  readStatusListResponse,
  STATUS_LIST_TOKEN_MEDIA_TYPE,
} from '@qauth-labs/server-federation';

// OID4VP 1.0 transport surface (#233), re-exported for the same boundary reason
// as the provider API above: the `direct_post` response route lives in
// `apps/auth-server` (`scope:app`), which may not depend on `scope:server` libs
// directly.
//
// The `VerifierProfile` resolution surface comes with it — the route MUST resolve
// a profile per request and refuse when none is selected (#296 fail-closed), and
// it cannot import the resolver any other way.
export type {
  ClientIdPrefix,
  CredentialFormat,
  CredentialFormatAdapter,
  CredentialRequestSpec,
  // Credential revocation (#297/#378). The app holds one checker per realm and
  // writes its audit events to the server logger,
  // so it needs both the interface and the event shape; `scope:app` can reach
  // neither directly. The FACTORY is deliberately not re-exported — a checker
  // must be obtained through `createConfiguredCredentialStatusChecker`, which is
  // the only thing that passes a real breaker and refuses a half-configured
  // deployment.
  CredentialStatusAuditEvent,
  CredentialStatusChecker,
  CredentialStatusProvisioning,
  DcqlClaimsQuery,
  DcqlCredentialQuery,
  DcqlQuery,
  IssuerKeyResolver,
  Oid4vpAuthorizationRequest,
  Oid4vpDirectPostOutcome,
  Oid4vpRequestDelivery,
  Oid4vpRequestSecrets,
  PresentedCredential,
  RedeemedOid4vpRequestState,
  RequestObjectSigningInput,
  SignRequestObject,
  ValidatedCredential,
  VerifierLeafPublicKey,
  VerifierProfile,
  VerifierProfileId,
  VerifierSigningMaterial,
} from '@qauth-labs/server-federation';
export {
  assertNoRedirectUriParameter,
  assertProfileUnchanged,
  assertResponseModeUnchanged,
  assertValidResponseUri,
  buildOid4vpAuthorizationRequest,
  buildRedirectUriClientId,
  buildX509HashClientId,
  createVerifierSigningMaterial,
  DEFAULT_OID4VP_REQUEST_TTL_MS,
  DEFAULT_REQUEST_OBJECT_LIFETIME_SECONDS,
  DIRECT_POST_JWT_RESPONSE_MODE,
  DIRECT_POST_RESPONSE_MODE,
  encodeOid4vpRequestUri,
  generateOid4vpRequestSecrets,
  hashOid4vpState,
  isSignedOid4vpRequest,
  MAX_VP_TOKEN_LENGTH,
  OID4VP_REJECTION_DESCRIPTION,
  OID4VP_REQUEST_OBJECT_MEDIA_TYPE,
  OID4VP_REQUEST_OBJECT_TYP,
  OID4VP_RESPONSE_TYPE,
  Oid4vpTransportRejection,
  parseStoredDcqlQuery,
  parseVpToken,
  resolveOid4vpExpiry,
  resolveVerifierProfile,
  SD_JWT_VC_FORMAT,
  selectOid4vpResponseMode,
  signOid4vpRequestObject,
  UNSIGNED_CLIENT_ID_PREFIX,
  verifierKeyMatchesLeaf,
  verifierMaterialProvisionedBy,
  X509_HASH_CLIENT_ID_PREFIX,
} from '@qauth-labs/server-federation';

// Subject resolution (#300, ADR-009) — which ACCOUNT a validated presentation
// belongs to. Re-exported for the same boundary reason as everything above: the
// wallet-login seam (`app/helpers/wallet-presentation.ts`) and the account
// linking flow (#238) both live in `apps/auth-server`, which may not import
// `scope:server` libs directly.
//
// `SUBJECT_RESOLUTION_STRATEGY_IDS` comes with it for the cross-lib pin in
// `apps/auth-server/src/config/env.test.ts`, exactly as `VERIFIER_PROFILE_IDS`
// does — `server-config` spells the `OID4VP_SUBJECT_RESOLUTION` enum out as
// literals and the app is the only place both lists are visible at once.
export type {
  AssertedLookupConfig,
  IssuerScopedClaimConfig,
  SubjectAccountCandidate,
  SubjectAccountLookup,
  SubjectResolutionConfig,
  SubjectResolutionContext,
  SubjectResolutionOutcome,
  SubjectResolutionStrategy,
  SubjectResolutionStrategyId,
  WalletLinkContext,
  WalletLinkOutcome,
} from '@qauth-labs/server-federation';
export {
  assertSubjectResolved,
  createSessionBindingStrategy,
  createSubjectResolutionStrategy,
  deriveEnrolmentWalletBinding,
  findInexactNumericBindingClaims,
  normalizeAssertedIdentifier,
  resolveSubjectResolution,
  SUBJECT_RESOLUTION_STRATEGY_IDS,
} from '@qauth-labs/server-federation';

// Account linking (#238, ADR-009 §5). `prepareWalletLink` produces a WRITE PLAN
// and touches no database — the app layer owns the transaction, because
// `scope:server` may not import `infra-db`.
export { prepareWalletLink } from '@qauth-labs/server-federation';

// Presentation validation (#234) and issuer trust (#236), re-exported for the
// wallet seam (#235, #238). Both are PRECONDITIONS of subject resolution, in
// that order, and the seam that runs them lives in `apps/auth-server` — so the
// app needs the `ValidatedCredential` type to accept one and the trust gate to
// apply before it is acted on. `createStaticIssuerAllowlist` is deliberately NOT
// re-exported: `resolveTrustRegistry` is the only supported way to obtain a live
// registry, and it is fail-closed where the raw constructor throws on a bad
// entry.
//
// `ValidatedIssuer` comes with them, and what it is NOT should be clear before
// anyone reads the export as a widening: the brand is a TYPE-CONFUSION defence
// inside the protocol layer — it stops a credential-asserted `iss` string from
// being mistaken for a resolved issuer identity — and it is not the trust
// decision. `assertIssuerTrusted` and the realm's allowlist are, and both still
// run over whatever is handed to them, so a hand-built instance grants nothing.
// `credential-format.mdoc-registration.test.ts` already constructs one through
// the same public factory.
export type { TrustRegistry } from '@qauth-labs/server-federation';
export {
  assertIssuerTrusted,
  resolveTrustRegistry,
  ValidatedIssuer,
} from '@qauth-labs/server-federation';

// Encrypted Authorization Responses (#377 Phase C). The auth-server mints the
// per-request ECDH-ES pair, protects the private half for the row (plain by
// default, AES-256-GCM when `OID4VP_RESPONSE_KEY_SECRET` is set), and at the
// response endpoint reads the JWE `kid` BEFORE decrypting to find that row.
// None of that reaches `apps/auth-server` except through here.
export type {
  EncryptedAuthorizationResponse,
  EphemeralKeyProtectionOptions,
  Oid4vpEphemeralKeyProtection,
  ProtectedEphemeralKey,
} from '@qauth-labs/server-federation';
export {
  assertEncryptedResponseStateMatches,
  decryptOid4vpAuthorizationResponse,
  EPHEMERAL_KEY_PROTECTION_AES_256_GCM,
  EPHEMERAL_KEY_PROTECTION_PLAIN,
  EPHEMERAL_KEY_PROTECTION_SECRET_BYTES,
  MAX_ENCRYPTED_RESPONSE_LENGTH,
  MAX_ENCRYPTION_KID_LENGTH,
  OID4VP_ENCRYPTED_RESPONSE_ENC_VALUES,
  parseEphemeralKeyProtection,
  protectEphemeralKey,
  readEncryptedResponseKid,
  unprotectEphemeralKey,
} from '@qauth-labs/server-federation';

// The same-device return leg (#405, ADR-013). The response endpoint mints a
// Response Code and writes its digest into the row's redemption `UPDATE`; the
// return route shape-checks the code the wallet's browser brought back and
// redeems it by digest BEFORE asking whose browser it landed in (OID4VP 1.0
// §8.2/§14.2, HAIP 1.0 §5.1). Both live in `apps/auth-server` and reach these
// only through here.
export {
  generateOid4vpResponseCode,
  hashOid4vpResponseCode,
  isOid4vpResponseCode,
  MAX_OID4VP_RESPONSE_CODE_LENGTH,
  OID4VP_RESPONSE_CODE_BYTES,
  OID4VP_RESPONSE_CODE_PATTERN,
} from '@qauth-labs/server-federation';

// Passkeys (ADR-017 Decision 14, ADR-019 Decision 2, #467, #553). The default
// realm's boot step resolves the RP ID with the rules the WebAuthn provider
// owns and refuses one that differs from the realm's lock; the association
// files are served only while the RP ID is the realm host; and the enrolment
// helper writes a verified registration under the provider's type. All of it
// lives in `apps/auth-server`, which reaches the rules only through here.
export type {
  ResolvedRelyingPartyId,
  WebAuthnEnrolment,
} from '@qauth-labs/server-federation';
export {
  assertRelyingPartyIdUnlockedOrSame,
  RelyingPartyIdError,
  RelyingPartyIdLockedError,
  resolveRelyingPartyId,
  WEBAUTHN_PROVIDER_TYPE,
} from '@qauth-labs/server-federation';

// The passkey sign-in steps (#651): the app's adapter starts and checks
// ceremonies through the provider, keeps their state in Redis, and updates a
// passkey's stored record after an accepted assertion. The provider comes
// only from `createPasskeyProvider`, with the verifier QAuth ships.
export { createPasskeyProvider } from './lib/passkey-provider';
export type {
  WebAuthnCeremonyState,
  WebAuthnChallengeStore,
  WebAuthnCredentialData,
  WebAuthnProvider,
  WebAuthnRawClaims,
  WebAuthnRejectionReason,
} from '@qauth-labs/server-federation';
export {
  generateWebAuthnUserHandle,
  normalisePasskeyNickname,
  WEBAUTHN_CEREMONY_TIMEOUT_MS,
  WEBAUTHN_NICKNAME_MAX_LENGTH,
  webauthnCeremonyStateSchema,
  webauthnCredentialDataAfterAssertion,
  webauthnCredentialDataSchema,
  WebAuthnRejection,
} from '@qauth-labs/server-federation';
