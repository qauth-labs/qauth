import { AsyncLocalStorage } from 'node:async_hooks';

import {
  createConfiguredCredentialStatusChecker,
  createConfiguredIssuerKeyResolver,
  createConfiguredKeyStorageAssuranceResolver,
  type CredentialStatusAuditEvent,
  type CredentialStatusChecker,
  type IssuerKeyResolver,
  type KeyStorageAssuranceGate,
  keyStorageAssuranceGateFor,
  type KeyStorageAssuranceResolver,
  resolveSubjectResolution,
  type SubjectResolutionConfig,
  type VerifierProfile,
} from '@qauth-labs/fastify-plugin-federation';
import { resolveStatusListTrustAnchorPems } from '@qauth-labs/server-config';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import { fetchStatusList } from './status-list-fetch';
import { resolveWalletLoginCapability } from './wallet-login-request';

/**
 * The deployment's wallet VERIFICATION posture, resolved per request
 * (issue #238; composes #234, #236, #299 and #300).
 *
 * Three independent decisions have to line up before a presented credential can
 * become anything, and each one is configured separately on purpose:
 *
 * | question | source |
 * | --- | --- |
 * | what protocol posture do we run? | `VerifierProfile` (#299) |
 * | which key does an issuer sign with? | `OID4VP_ISSUER_JWKS` (#234) |
 * | which issuers does this realm accept? | `OID4VP_TRUSTED_ISSUERS` (#236) |
 * | is the credential still live? | `OID4VP_STATUS_LIST_*` (#297) |
 * | where does the holder's key live? | the profile's posture (#308/#379) |
 * | which account does a credential belong to? | `OID4VP_SUBJECT_RESOLUTION` (#300) |
 *
 * Resolving them in ONE place is what keeps the login flow and the linking flow
 * (#238) from drifting into two different postures — the drift that
 * `resolveVerifierProfile` and `resolveTrustRegistry` each exist to prevent
 * within their own question.
 *
 * ## Fail-closed, and two distinguishable ways
 *
 * `undefined` means *this deployment cannot serve wallet flows* — no profile, no
 * requested `vct`, a posture needing capabilities that are not there. Callers
 * turn it into "wallet sign-in is not available", never into a permissive
 * fallback (#296, LOCKED).
 *
 * A THROW means the deployment is half-configured: a strategy was selected and
 * its settings are missing or unusable. `resolveSubjectResolution` is explicit
 * about where that lands — a deployment that configures nothing gets
 * `asserted-lookup` from the profile and then a throw, because it named no
 * binding claims, and *"`asserted-lookup` without an entitlement check is
 * ADR-009 §1's total authentication bypass"*. Callers surface it as an operator
 * error; they must not degrade it to "no wallet login today", because that would
 * make a misconfiguration look like an intentional opt-out.
 */

/** Everything the verification path needs, resolved together. */
export interface WalletVerificationSetup {
  /** The active `VerifierProfile` (#299). */
  readonly profile: VerifierProfile;
  /** The realm's subject-resolution configuration (#300). */
  readonly subjectResolution: SubjectResolutionConfig;
  /** The configured issuer key backend (#234). */
  readonly resolveIssuerKey: IssuerKeyResolver;
  /**
   * The realm's credential-revocation checker (#297), or `undefined` when no
   * status checking is configured.
   *
   * REQUIRED-but-nullable rather than optional: a caller assembling this object
   * must state the answer, and typecheck — not a code review — is what enforces
   * that. `undefined` is a decision ("this deployment configured none"), and it
   * is safe only because a profile that MANDATES status has already been refused
   * at boot by `assertCredentialStatusProvisioned`.
   */
  readonly credentialStatus: CredentialStatusChecker | undefined;
  /**
   * The deployment's key-storage-assurance gate (#308/#379).
   *
   * NON-nullable, unlike {@link credentialStatus} one field up, and the
   * asymmetry is deliberate. A status checker either exists or does not; a
   * key-storage gate is always constructible, because half of it is the
   * PROFILE's posture and the profile is right there. `keyStorageAssuranceGateFor`
   * pairs that posture with whatever resolver this deployment provisioned — none
   * today — so an unprovisioned deployment gets a gate that keeps the posture
   * and refuses, rather than one that quietly reports "not evaluated".
   *
   * That distinction is the whole of #379's Break 1: the seam below accepts
   * `undefined` for a caller with no profile resolved, and passing it from here
   * would make a `required` profile behave exactly like a `forbidden` one.
   */
  readonly keyStorageAssurance: KeyStorageAssuranceGate;
}

/**
 * The issuer key resolver, built ONCE.
 *
 * `createStaticIssuerKeyResolver` validates every entry eagerly and throws on a
 * malformed one, which is right at bootstrap and wrong per request. Memoized
 * rather than module-initialised so importing this file cannot take the process
 * down for a deployment that never enables wallet federation — and so the tests
 * that stub `env` are not fighting an import-time side effect.
 */
let cachedIssuerKeyResolver: IssuerKeyResolver | undefined;

function issuerKeyResolver(): IssuerKeyResolver {
  cachedIssuerKeyResolver ??= createConfiguredIssuerKeyResolver(
    env.OID4VP_ISSUER_JWKS
  );
  return cachedIssuerKeyResolver;
}

/**
 * The key-storage assurance resolver, built ONCE (#308/#379).
 *
 * Memoized for the same reason as the issuer key resolver above:
 * `createStaticAttestingIssuers` validates every entry eagerly and throws on a
 * malformed one, which is right at bootstrap and wrong per request.
 *
 * `undefined` is a legitimate memoized value ("this deployment recorded no
 * attesting issuer"), so the built flag is separate from the value — `??=` would
 * re-run the factory on every call for exactly the deployments that configured
 * nothing, which is most of them.
 */
let cachedKeyStorageAssuranceResolver: KeyStorageAssuranceResolver | undefined;
let keyStorageAssuranceResolverBuilt = false;

function keyStorageAssuranceResolver():
  | KeyStorageAssuranceResolver
  | undefined {
  if (!keyStorageAssuranceResolverBuilt) {
    cachedKeyStorageAssuranceResolver =
      createConfiguredKeyStorageAssuranceResolver(env.OID4VP_ATTESTING_ISSUERS);
    keyStorageAssuranceResolverBuilt = true;
  }
  return cachedKeyStorageAssuranceResolver;
}

/**
 * The server the status checkers log to and fetch through (#297, #1860).
 *
 * A module-level indirection rather than an instance captured inside a checker's
 * closure, because the two have different lifetimes: a checker is built ONCE per
 * realm and process (it owns the verified-list cache, the in-flight coalescing
 * map and the endpoint breaker) while a `FastifyInstance` is not guaranteed to
 * be — tests build several. Capturing the first instance would send every later
 * audit record and status fetch to a closed one. Refreshed on each
 * {@link resolveWalletVerificationSetup} call, so both always go to the server
 * that is actually serving.
 */
let servingInstance: FastifyInstance | undefined;

/**
 * Write one status-check outcome to the SERVER log (#297, #378).
 *
 * ## Every check, not only the refusals
 *
 * A revocation-rejection counter with no denominator cannot tell "we started
 * rejecting everything" from "traffic grew", so accepted checks are recorded
 * too — and at `info`, not `debug`, because `debug` is off in every deployment
 * that would want the metric and a denominator nobody records is not a
 * denominator. Refusals go to `warn` so they stand out without the operator
 * having to query.
 *
 * ## Server-side only, and that is a hard rule
 *
 * The event carries `statusListUri` and `idx`, which the WALLET chose: they are
 * attacker-influenced strings. They are exactly what an operator needs to tell a
 * revoked credential from a dead status endpoint, and exactly what a client must
 * never be told — the client-visible refusal is the single non-enumerating
 * `InvalidCredentialsError` and stays that way. Nothing here may be copied into
 * a response body, an error, or a header.
 *
 * Never throws: the sink is invoked from inside the checker, and a logger that
 * threw would turn a contained 401 into a 500. The checker contains it as well,
 * so neither end is load-bearing alone.
 */
function recordCredentialStatusAudit(event: CredentialStatusAuditEvent): void {
  // Prefer the request-scoped correlation established by
  // `runWithCredentialStatusAuditContext`; fall back to the server logger, which
  // still records the event but cannot say which login produced it.
  const scope = credentialStatusAuditScope.getStore();
  const log = scope?.log ?? servingInstance?.log;
  if (log === undefined) return;

  const record =
    scope === undefined ? { ...event } : { ...event, realmId: scope.realmId };

  if (event.decision === 'rejected') {
    log.warn(record, 'credential status check refused a credential');
    return;
  }
  log.info(record, 'credential status check accepted a credential');
}

/**
 * Request-scoped correlation for {@link recordCredentialStatusAudit} (#378).
 *
 * ## Why an async store rather than a parameter
 *
 * The audit sink is bound ONCE, when a realm's checker is constructed, because
 * the checker outlives the request: it owns the verified-list cache, the
 * in-flight coalescing map and the endpoint breaker. There is therefore no
 * parameter path from a route to `onAudit` — the same lifetime mismatch that
 * made {@link servingInstance} a module-level indirection in the first place.
 * `AsyncLocalStorage` closes it without widening `CredentialStatusCheckOptions`,
 * so #297's checker keeps taking the `status` claim as `unknown` and keeps
 * testing standalone.
 *
 * ## Why it matters
 *
 * Status refusals deliberately bypass `onRefusal` — the checker's fine-grained
 * reason must never reach the wire, so `onAudit` is the ONLY server-side channel
 * that carries it. An operator reading `credential status check refused a
 * credential` with no request id and no realm cannot tie it to the login attempt
 * that produced it, which makes the one diagnostic the design leaves them
 * unusable for diagnosis.
 *
 * Safe when unset: an unwrapped caller falls back to the server logger and loses
 * only the correlation, never the event.
 */
const credentialStatusAuditScope =
  new AsyncLocalStorage<CredentialStatusAuditScope>();

/** Request-scoped correlation carried alongside a status audit event. */
interface CredentialStatusAuditScope {
  /** The request logger, so audit lines carry Fastify's `reqId`. */
  readonly log: FastifyBaseLogger;
  /** The realm the presentation was made in. */
  readonly realmId: string;
}

/**
 * Run `fn` with status audit events correlated to one request.
 *
 * Wrap the narrowest scope that can emit a status check — the presentation
 * verification call, not the whole handler — so no unrelated event inherits the
 * correlation.
 *
 * @param scope - the request logger and realm to stamp onto each event.
 * @param fn - the work to run; its result is returned unchanged.
 * @returns whatever `fn` returns.
 */
export function runWithCredentialStatusAuditContext<T>(
  scope: CredentialStatusAuditScope,
  fn: () => T
): T {
  return credentialStatusAuditScope.run(scope, fn);
}

/**
 * Whether a request-scoped audit correlation is already established.
 *
 * Lets an inner seam supply a coarser fallback scope without overwriting a
 * richer one a route already set.
 */
export function hasCredentialStatusAuditContext(): boolean {
  return credentialStatusAuditScope.getStore() !== undefined;
}

/**
 * The credential status checker of each realm, by its id, built ONCE (#297).
 *
 * Memoized for a stronger reason than the issuer key resolver above: this object
 * OWNS state. The verified-list cache, the single-flight map that coalesces
 * concurrent lookups of the same URI, and the per-origin circuit breaker are all
 * properties of the instance. Rebuilding it per request would give every login a
 * cold cache, a breaker that can never reach its threshold, and an outbound
 * round-trip — turning a defence into a latency tax and a thundering herd.
 *
 * ## One per realm, because the egress allowlist is
 *
 * An entry of the egress allowlist opens a private list host for the realms it
 * names (ADR-019 Decision 8). With one checker for all of them, a list that one
 * realm may fetch would answer for a realm that may not, and the refusals of the
 * second would open the circuit for the first. The discovery documents of ID-JAG
 * issuers are kept per realm for the same reason (`allowlisted-issuer-keys.ts`).
 * The cost is one fetch per realm of a list that several of them use.
 *
 * `undefined` is a legitimate memoized value ("this deployment configured no
 * status checking"), so presence in the map is what says it was built — `??=`
 * would re-run the factory on every call for exactly the deployments that
 * configured nothing. The map grows with the deployment's realms, never with
 * what a wallet sends.
 */
const credentialStatusCheckers = new Map<
  string,
  CredentialStatusChecker | undefined
>();

function credentialStatusChecker(
  realmId: string
): CredentialStatusChecker | undefined {
  if (!credentialStatusCheckers.has(realmId)) {
    // Throws on a half-configured or unparseable status configuration. The boot
    // already ran the same assertion (`assertCredentialStatusConfigUsable` in
    // `app.ts`), so reaching a throw here means configuration changed under a
    // running process; it surfaces as an operator error, never as a permissive
    // fallback.
    credentialStatusCheckers.set(
      realmId,
      createConfiguredCredentialStatusChecker({
        trustAnchorPems: resolveStatusListTrustAnchorPems(env),
        uriAllowlist: env.OID4VP_STATUS_LIST_URI_ALLOWLIST,
        // Which status issuer may sign a list served from another host
        // (ANT-2026-3988N5GJ). Unset: the signer's certificate must name the
        // list host.
        ...(env.OID4VP_STATUS_LIST_SIGNERS === undefined
          ? {}
          : { signerDelegations: env.OID4VP_STATUS_LIST_SIGNERS }),
        maxTokenAgeSeconds: env.OID4VP_STATUS_LIST_MAX_AGE,
        fetch: async (request) =>
          servingInstance === undefined
            ? { outcome: 'not-sent' }
            : fetchStatusList(servingInstance, realmId, request),
        onAudit: recordCredentialStatusAudit,
      })
    );
  }
  return credentialStatusCheckers.get(realmId);
}

/**
 * Resolve the deployment's wallet verification posture, for one realm.
 *
 * @param fastify - server instance, for logging and for the status fetch.
 * @param realmId - the realm the presentation request was created in: the status
 * checker is that realm's.
 * @returns the setup, or `undefined` when wallet flows must not be served.
 * @throws InvalidConfigurationError when a subject-resolution strategy is
 * selected but half-configured, or when the status-list configuration is
 * half-configured or unusable (#297) — both are operator errors, and neither may
 * degrade into "wallet sign-in is not available today".
 */
export function resolveWalletVerificationSetup(
  fastify: FastifyInstance,
  realmId: string
): WalletVerificationSetup | undefined {
  // Point the status checkers at THIS server before anything can fetch a list
  // or emit an event. See {@link servingInstance} for why it is not captured
  // once.
  servingInstance = fastify;

  const capability = resolveWalletLoginCapability(fastify);
  if (capability === undefined) return undefined;

  // The realm argument is null because `realms.subject_resolution` does not
  // exist yet (#300) — the same call shape `resolveVerifierProfile` is given
  // everywhere else, so per-realm selection lands in one edit.
  const subjectResolution = resolveSubjectResolution(
    null,
    env,
    capability.profile
  );
  if (subjectResolution === undefined) {
    fastify.log.warn(
      'wallet flows unavailable: no usable subject-resolution strategy is selected (#300)'
    );
    return undefined;
  }

  return {
    profile: capability.profile,
    subjectResolution,
    resolveIssuerKey: issuerKeyResolver(),
    credentialStatus: credentialStatusChecker(realmId),
    // Built from the RESOLVED profile, never by object literal (#308/#379).
    // `keyStorageAssuranceResolver()` is `undefined` for a deployment that
    // recorded no attesting issuer, and `keyStorageAssuranceGateFor` then pairs
    // the profile's posture with `DENY_ALL_KEY_STORAGE_ASSURANCE_RESOLVER` —
    // the posture travels and the evidence is refused, which is the correct
    // reading of "this deployment provisioned nothing" and is additionally
    // refused at boot by `assertKeyStorageAssuranceProvisioned` for any profile
    // whose posture is `required`.
    keyStorageAssurance: keyStorageAssuranceGateFor(
      capability.profile,
      keyStorageAssuranceResolver()
    ),
  };
}
