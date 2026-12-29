import {
  assertAuthMethod,
  assertCredentialStatusProvisioned,
  assertKeyStorageAssuranceProvisioned,
  type AuthMethod,
  authMethodSnapshot,
  createPasswordProvider,
  createWalletProvider,
  type CredentialProvider,
  type CredentialStatusProvisioning,
  type KeyStorageAssuranceProvisioning,
  NO_CREDENTIAL_STATUS_PROVISIONING,
  NO_KEY_STORAGE_ASSURANCE_PROVISIONING,
  NO_VERIFIER_MATERIAL,
  type ProvisionedVerifierMaterial,
  resolveVerifierProfile,
  VERIFIER_PROFILE_IDS,
  type VerifierProfile,
  type VerifierProfileId,
} from '@qauth-labs/server-federation';

/**
 * The shipped profile ids, re-exported for the one consumer that cannot reach
 * them any other way (#299).
 *
 * `apps/auth-server` (`scope:app`) may depend on `scope:fastify` and on
 * `server-config`, never on `scope:server` libs at large — so it can see
 * `server-config`'s `OID4VP_VERIFIER_PROFILE` enum and, through this export,
 * the profile table's ids. It is the ONLY place in the workspace that can see
 * both, which is what makes its env test the home of the cross-lib pin between
 * them: `server-config` deliberately carries no dependency on
 * `server-federation` (config is the lowest layer), so the enum duplicates
 * `VerifierProfileId` and nothing else in the workspace can compare the two
 * lists. Without this export the pin has nowhere to live.
 */
export {
  VERIFIER_PROFILE_IDS,
  VERIFIER_PROFILES,
} from '@qauth-labs/server-federation';

/**
 * What the deployment's crypto layer can ACTUALLY produce — as opposed to what a
 * `VerifierProfile` declares it needs (#299).
 *
 * Handed in by the bootstrap rather than read from `@qauth-labs/core-crypto`
 * here, for two reasons. This lib has no business knowing how signing is
 * implemented, only what the answer is; and the answer is DEPLOYMENT-shaped, not
 * library-shaped — it depends on which keys the operator provisioned and which
 * code paths exist, and an operator's `SIGNING_ALGORITHM_MODE` allowlist can
 * narrow it further. A declarative descriptor also keeps
 * {@link createConfiguredProviders} a pure function of config, which is the
 * property this whole module is built around.
 *
 * The bootstrap must answer "can this deployment DO it", never "does the crypto
 * library export it". The two diverge the moment an algorithm is implemented
 * before it is provisionable — the state ES256 and the JWE stack were in
 * between #298 and #377 — and answering the second question silently lifts the
 * gate below.
 *
 * `signingAlgs` is `readonly string[]` rather than either union in play, on
 * purpose: `VerifierSigningAlgorithm` (`'EdDSA' | 'ES256'`) is what a profile
 * may DECLARE and `JwsAlgorithm` (`'EdDSA' | 'RS256' | 'ES256'`) is what the
 * token layer can EMIT. They are different vocabularies — `RS256` is meaningless
 * to a profile, and neither says anything about provisioning — and a descriptor
 * forced to pick one would have to silently drop a member. JOSE `alg`
 * identifiers are the vocabulary they share; the comparison is by value.
 */
export interface VerifierCryptoCapabilities {
  /**
   * JOSE `alg` identifiers this deployment can sign a request with today —
   * meaning a key for that algorithm is provisioned and reachable, NOT merely
   * that the crypto layer implements it.
   */
  readonly signingAlgs: readonly string[];
  /**
   * Whether this deployment can operate an encrypted Authorization Response —
   * the JWE behind the `direct_post.jwt` response mode HAIP §5.1 mandates.
   *
   * Same standard as above: the primitives shipping in `@qauth-labs/core-crypto`
   * (#298) is not the question. The question is whether this deployment
   * publishes a per-request encryption key in `client_metadata` and has a
   * response path that decrypts — which #377 Phase C built. Unlike the signing
   * entries it needs no operator material (the pair is minted per request), so
   * a bootstrap that ships that path answers `true` unconditionally, and the
   * boot gate below keeps reading the answer rather than assuming it.
   */
  readonly responseEncryption: boolean;
}

/**
 * Feature-flag inputs that decide which {@link CredentialProvider}s the registry
 * is seeded with at bootstrap.
 *
 * Fields are REQUIRED on purpose: a bootstrap that gains a new upstream must
 * make a deliberate decision about it rather than inheriting a default from
 * this lib, and typecheck — not a code review — is what enforces that. The one
 * optional field ({@link provisionedVerifierMaterial}) is optional because it is
 * the only one whose omission is itself the fail-closed answer; see its doc.
 */
export interface ConfiguredProvidersOptions {
  /**
   * The AuthMethods to register beside the built-in providers (#599,
   * EXPERIMENTAL): the plugin runtime (#600) loads them. Each entry is held
   * to the whole contract here, before anything is registered, so a broken
   * one fails the boot: one with no `contract` member too, which the
   * registry alone would take for a plain provider (a `{ type: 'wallet',
   * verify, extractAttributes }` would then register as the wallet provider
   * while wallet federation is off). They are appended after the password
   * and wallet providers, and one whose `type` is taken fails the boot as
   * well.
   *
   * Optional, like {@link provisionedVerifierMaterial} and for the same
   * reason: leaving it out is the closed answer, no method beyond the
   * built-in ones.
   *
   * @experimental
   */
  authMethods?: readonly AuthMethod[];

  /**
   * `WALLET_FEDERATION_ENABLED` (#232). When `false` — the default posture of
   * the env schema — the wallet provider is not constructed and not registered,
   * so `providerRegistry.has('wallet')` is `false` and every existing auth flow
   * is bit-for-bit unchanged.
   */
  walletFederationEnabled: boolean;

  /**
   * `OID4VP_VERIFIER_PROFILE` (#299) — which `VerifierProfile` the deployment
   * operates under, or `undefined` when the operator selected none.
   *
   * Required-but-nullable rather than optional, for the same reason the field
   * above is required: a bootstrap must state its profile decision explicitly,
   * and typecheck — not a code review — is what enforces that. `undefined` is a
   * decision ("none selected"), and when wallet federation is ON it is the
   * decision that refuses the boot.
   *
   * Read ONLY when {@link walletFederationEnabled} is `true`: a deployment that
   * never turns wallet federation on is unaffected by profile configuration.
   */
  verifierProfileId: VerifierProfileId | undefined;

  /**
   * What the deployment's crypto layer can produce (#299).
   *
   * REQUIRED and undefaulted, because there is no honest default. A permissive
   * one would let a profile boot on a crypto layer that cannot honour it, and a
   * fail-closed empty one would refuse `oid4vp-1.0-base` — the profile that runs
   * on today's crypto — and then advertise, in the refusal, that no profile is
   * selectable at all. The bootstrap is the only layer that knows the answer, so
   * it must supply it.
   */
  cryptoCapabilities: VerifierCryptoCapabilities;

  /**
   * X.509 material the operator has provisioned for the verifier identity (#299).
   *
   * The single exception to the required-fields rule above, and only because
   * omitting it is the fail-closed answer rather than an unstated one: a
   * deployment that provisions no certificate configures nothing here, so the
   * default is `NO_VERIFIER_MATERIAL` — the value that makes `haip-1.0` refuse.
   * This mirrors `assertPrefixProvisioned`'s own defaulted parameter: a caller
   * that forgets to thread it through fails closed rather than sails past.
   *
   * #377 gave that configuration a surface (the chain and anchor variables,
   * and since #546 the request key in the key store), so `apps/auth-server` now passes real material
   * here — built with `verifierMaterialProvisionedBy` from the material that
   * VALIDATED at boot, never assembled by hand, so the marker set cannot claim
   * a capability the chain did not earn.
   */
  provisionedVerifierMaterial?: ProvisionedVerifierMaterial;

  /**
   * What the operator has provisioned for key-storage assurance (#308/#379) — an
   * attesting-issuer registry, key-attestation trust anchors, or neither.
   *
   * Optional for the same reason as the field above, and only because omitting
   * it is the fail-closed answer: the default is
   * `NO_KEY_STORAGE_ASSURANCE_PROVISIONING`, the value that makes `haip-1.0`
   * refuse. A deployment that declared the mandate and can satisfy none of it
   * would otherwise accept wallet requests and then reject every presentation,
   * which is the worst place to discover a boot-time misconfiguration.
   *
   * A record rather than a boolean — like {@link credentialStatusProvisioned}
   * below and for the same reason — because the mandate has a FLOOR. A registry
   * recording only `iso_18045_basic` issuers is provisioned and still cannot
   * satisfy `haip-1.0`'s `iso_18045_high`; a boolean said "yes" to that and the
   * deployment booted straight into a 100% presentation-failure rate. Build it
   * with `keyStorageAssuranceProvisioningOf(...)` from the parsed
   * `OID4VP_ATTESTING_ISSUERS` rather than by hand.
   */
  keyStorageAssuranceProvisioned?: KeyStorageAssuranceProvisioning;

  /**
   * What the operator has provisioned for credential revocation checking (#297)
   * — status list trust anchors, a status list URI allowlist, or neither.
   *
   * Optional for the same reason as the two fields above, and only because
   * omitting it is the fail-closed answer: the default is
   * `NO_CREDENTIAL_STATUS_PROVISIONING`, which makes any profile declaring
   * `requireCredentialStatus: true` refuse. Build it with
   * `credentialStatusProvisioningOf(...)` from the parsed
   * `OID4VP_STATUS_LIST_*` configuration rather than by hand.
   *
   * A record rather than a boolean, as {@link keyStorageAssuranceProvisioned}
   * above now is and for the same reason: the refusal must name WHICH half is
   * missing, and no anchors and no allowlist are different mistakes with
   * different fixes.
   */
  credentialStatusProvisioned?: CredentialStatusProvisioning;
}

/** Render identifiers as a quoted list, or `none` for the empty set. */
function quoteList(values: readonly string[]): string {
  return values.length === 0
    ? 'none'
    : values.map((value) => `'${value}'`).join(', ');
}

/**
 * Refuse a profile whose declared crypto mandates this deployment cannot meet
 * (#299).
 *
 * `verifier-profile.types.ts` claims that declaring `ES256` on `haip-1.0` "is
 * precisely how that gap becomes visible and fail-closed". This is the code that
 * makes the claim true; until it existed nothing read `signingAlgs` or
 * `responseEncryption` at startup and the ONLY thing keeping `haip-1.0` out was
 * its missing certificate chain. So the moment #377 provisioned a chain, a
 * `haip-1.0` deployment would have booted happily on an EdDSA-only crypto layer
 * and every EUDI wallet would have rejected every request — a boot-time
 * misconfiguration surfacing as a 100% production presentation failure, which is
 * the worst possible place to discover it.
 *
 * The two fields are read as REQUIREMENTS, and they are not the same shape:
 *   - `signingAlgs` is the set the profile ACCEPTS, so at least one member must
 *     be producible. `oid4vp-1.0-base` lists `EdDSA` and `ES256` and runs on
 *     `EdDSA` alone; `haip-1.0` lists only `ES256` (HAIP §7, where EdDSA is
 *     absent from the mandatory set) and so cannot run at all today.
 *   - `responseEncryption: 'required'` is a `CapabilityPosture`, and `required`
 *     means the JWE stack must exist outright.
 *
 * No profile is named here: adding `haip-1.1` must require editing the profile
 * table and nothing else (a #299 acceptance criterion), so this reads declared
 * capabilities and lets the data decide which deployments it excludes.
 *
 * @throws Error when the profile's mandates exceed {@link capabilities}.
 */
function assertProfileWithinCryptoCapabilities(
  profile: VerifierProfile,
  capabilities: VerifierCryptoCapabilities
): void {
  const usable = profile.signingAlgs.filter((alg) =>
    capabilities.signingAlgs.includes(alg)
  );

  if (usable.length === 0) {
    throw new Error(
      `Verifier profile '${profile.id}' accepts ${quoteList(profile.signingAlgs)} for request signing, but this deployment's crypto layer produces ${quoteList(capabilities.signingAlgs)}. Refusing to start rather than advertising the profile to wallets and then failing every presentation with a signature they will not accept (#299). ES256 signing exists in the crypto layer (#298) and a key for it is provisionable with OID4VP_VERIFIER_CERTIFICATE_CHAIN and OID4VP_VERIFIER_TRUST_ANCHORS, plus the ES256 key the chain names in the realm's key store, imported once from OID4VP_VERIFIER_SIGNING_KEY (#377, #546).`
    );
  }

  if (
    profile.responseEncryption === 'required' &&
    !capabilities.responseEncryption
  ) {
    throw new Error(
      `Verifier profile '${profile.id}' requires encrypted Authorization Responses — the 'direct_post.jwt' response mode of HAIP §5.1 — and this deployment's crypto capabilities do not claim response encryption. Refusing to start rather than asking a wallet for a response it cannot decrypt (#299). The encrypted-response path ships with #377 Phase C and needs no operator material, so a bootstrap answering false here has been built without it.`
    );
  }
}

/** One shipped profile, and whether THIS deployment could start on it. */
interface ProfileAvailability {
  readonly id: VerifierProfileId;
  /** `undefined` when the profile starts here; otherwise the refusal it hits. */
  readonly blockedBecause: string | undefined;
}

/**
 * Ask every shipped profile whether it would boot here, by RUNNING the guards
 * that would refuse it (#299).
 *
 * The "no profile selected" refusal used to advise, in prose, *"set it to
 * 'oid4vp-1.0-base' or 'haip-1.0'"*. Half of that was a trap: `haip-1.0` needs a
 * WRPAC no deployment could provision at all, so an operator who took the
 * second option restarted straight into a SECOND, different refusal. Two failed
 * restarts to learn that one of the two advertised values cannot start anything.
 *
 * Executing the guards rather than describing them is what keeps the advice
 * honest: the advertised set cannot drift from the set that actually boots,
 * because it IS that set, computed the same way at the same moment. As each
 * blocker clears, `haip-1.0` moves toward the selectable list with no edit here — which is also why the blocked entry carries the refusal
 * VERBATIM rather than a summary. The operator learns the second refusal without
 * spending a restart on it.
 */
function probeProfiles(
  provisioned: ProvisionedVerifierMaterial,
  capabilities: VerifierCryptoCapabilities,
  keyStorageAssuranceProvisioned: KeyStorageAssuranceProvisioning,
  credentialStatusProvisioned: CredentialStatusProvisioning
): readonly ProfileAvailability[] {
  return VERIFIER_PROFILE_IDS.map((id) => {
    try {
      const candidate = resolveVerifierProfile(
        null,
        { OID4VP_VERIFIER_PROFILE: id },
        provisioned
      );

      // Unreachable: `id` came from the profile table, so it always parses.
      // Reported as blocked rather than asserted away — the thing that builds an
      // error message must never become the thing that throws.
      if (candidate === undefined) {
        return {
          id,
          blockedBecause: 'the profile table does not resolve this id',
        };
      }

      assertProfileWithinCryptoCapabilities(candidate, capabilities);
      assertKeyStorageAssuranceProvisioned(
        candidate,
        keyStorageAssuranceProvisioned
      );
      assertCredentialStatusProvisioned(candidate, credentialStatusProvisioned);
      return { id, blockedBecause: undefined };
    } catch (error) {
      return {
        id,
        blockedBecause: error instanceof Error ? error.message : String(error),
      };
    }
  });
}

/**
 * Build the "wallet federation is on but no profile is selected" refusal (#299).
 *
 * Two audiences, and the text has to serve both:
 *
 *   - the operator UPGRADING an existing `WALLET_FEDERATION_ENABLED=true`
 *     deployment. They did nothing wrong and have just lost password login,
 *     `/authorize` and `/token` to a variable that did not exist in the version
 *     they were running. The message must say the requirement is NEW and name
 *     BOTH ways out, because "turn the flag back off" is the right answer for a
 *     deployment that enabled it to exercise the #232 wiring and never intended
 *     to run a wallet flow — telling them only to pick a profile would push them
 *     into an OID4VP posture decision they have no reason to make.
 *   - the operator CHOOSING a profile, who needs to know which values actually
 *     start in this deployment as configured (see {@link probeProfiles}).
 */
function buildNoProfileSelectedMessage(
  provisioned: ProvisionedVerifierMaterial,
  capabilities: VerifierCryptoCapabilities,
  keyStorageAssuranceProvisioned: KeyStorageAssuranceProvisioning,
  credentialStatusProvisioned: CredentialStatusProvisioning
): string {
  const availability = probeProfiles(
    provisioned,
    capabilities,
    keyStorageAssuranceProvisioned,
    credentialStatusProvisioned
  );
  const selectable = availability.filter(
    (entry) => entry.blockedBecause === undefined
  );
  const blocked = availability.filter(
    (entry) => entry.blockedBecause !== undefined
  );

  const selectableAdvice =
    selectable.length === 0
      ? 'No shipped profile can start in this deployment as it is configured, so setting OID4VP_VERIFIER_PROFILE will not help until the blockers listed below are resolved.'
      : `Set OID4VP_VERIFIER_PROFILE to one of ${quoteList(selectable.map((entry) => entry.id))} — verified startable in this deployment as it is configured right now.`;

  const blockedAdvice = blocked
    .map(
      (entry) =>
        `'${entry.id}' is shipped but CANNOT start here yet: ${entry.blockedBecause}`
    )
    .join(' ');

  return [
    'WALLET_FEDERATION_ENABLED is on but no VerifierProfile is selected.',
    'This is a NEW requirement introduced with the VerifierProfile layer (#299): a deployment that had wallet federation enabled before that layer existed now refuses to start until it states its posture, because a verifier with no declared profile has no defined posture and there is deliberately no default to fall back to (#299, #296).',
    'There are two ways to resolve it.',
    selectableAdvice,
    'Or set WALLET_FEDERATION_ENABLED=false to restore exactly the behaviour you had before upgrading — the flag gates ONLY wallet federation, so password login and OAuth come back with either fix.',
    blockedAdvice,
  ]
    .filter((part) => part !== '')
    .join(' ');
}

/**
 * Resolve the configured provider set from feature flags (ADR-003, #232).
 *
 * This is the single place where "which upstreams exist" is decided, and it is
 * a PURE function of config: no I/O, no Fastify, no database. That is
 * deliberate — it makes the flag→registry contract unit-testable without
 * booting the auth-server (which would need Postgres and Redis), so the #232
 * acceptance criteria are provable in CI rather than argued in review. It is
 * also why the crypto layer arrives as a descriptor
 * ({@link VerifierCryptoCapabilities}) instead of being probed from here.
 *
 * `PasswordProvider` is unconditional: it is the Phase 1 authentication method
 * every deployment depends on, never a flag-gated one.
 *
 * @param options - flag state, normally straight from the parsed env.
 * @returns the providers to seed the provider registry with, in registration
 * order. The registry rejects duplicate `type`s, so this list is a set by
 * construction.
 * @throws Error when wallet federation is enabled but the deployment cannot
 * operate the selected profile — see the fail-closed gate below.
 */
export function createConfiguredProviders(
  options: ConfiguredProvidersOptions
): readonly CredentialProvider[] {
  const providers: CredentialProvider[] = [createPasswordProvider()];

  // Strict `=== true`, not truthiness: this is a security gate, and the string
  // 'false' — what an unparsed `process.env.WALLET_FEDERATION_ENABLED` would
  // hand us — is truthy in JavaScript. The env schema returns a real boolean,
  // so this only ever fires for a caller that bypassed it; when one does, the
  // flag must read as OFF.
  //
  // WalletProvider (ADR-004) is a skeleton until #233–#238 land: registering it
  // is inert because its methods fail closed, and nothing resolves 'wallet'
  // yet. Enabling the flag today proves the wiring, it does not open a login
  // path.
  if (options.walletFederationEnabled === true) {
    const provisioned =
      options.provisionedVerifierMaterial ?? NO_VERIFIER_MATERIAL;

    // Fail-closed verifier configuration (#299), in three questions that must
    // ALL be answered before a wallet provider may exist:
    //
    //   1. Is a profile selected?          → `resolveVerifierProfile` returns
    //                                         `undefined` when nothing usable is.
    //   2. Is its verifier identity provisionable here? → the same call THROWS;
    //      the assertion is folded into the resolver, so there is no path that
    //      obtains a `VerifierProfile` without it having been checked.
    //   3. Can our crypto layer honour its mandates? → the check below, which is
    //      the only one the resolver cannot make: it is a property of this
    //      deployment's build, not of the profile.
    //   4. Can we establish the key-storage assurance it requires (#308)? → the
    //      second check below. Also a property of the deployment: it asks what
    //      the OPERATOR configured, not what the profile declares.
    //   5. Can we establish the credential STATUS it requires (#297/#378)? → the
    //      third check below, and the same shape as the fourth: a profile whose
    //      `requireCredentialStatus` is true with no status anchors and no URI
    //      allowlist would boot and then refuse every single login, which is the
    //      worst place to discover a configuration mistake.
    //
    // The realm argument is `null`: this is the deployment-wide bootstrap
    // decision. Per-realm selection is resolved at request time by the same
    // resolver once `realms.verifier_profile` exists.
    const profile = resolveVerifierProfile(
      null,
      { OID4VP_VERIFIER_PROFILE: options.verifierProfileId },
      provisioned
    );

    const keyStorageAssuranceProvisioned =
      options.keyStorageAssuranceProvisioned ??
      NO_KEY_STORAGE_ASSURANCE_PROVISIONING;
    const credentialStatusProvisioned =
      options.credentialStatusProvisioned ?? NO_CREDENTIAL_STATUS_PROVISIONING;

    if (profile === undefined) {
      throw new Error(
        buildNoProfileSelectedMessage(
          provisioned,
          options.cryptoCapabilities,
          keyStorageAssuranceProvisioned,
          credentialStatusProvisioned
        )
      );
    }

    assertProfileWithinCryptoCapabilities(profile, options.cryptoCapabilities);
    assertKeyStorageAssuranceProvisioned(
      profile,
      keyStorageAssuranceProvisioned
    );
    assertCredentialStatusProvisioned(profile, credentialStatusProvisioned);

    providers.push(createWalletProvider());
  }

  for (const method of options.authMethods ?? []) {
    // The snapshot the registry would keep, checked against the whole
    // contract whether or not the entry declares one.
    assertAuthMethod(authMethodSnapshot(method));
    providers.push(method);
  }
  return providers;
}
