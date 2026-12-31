import {
  type AssuranceLevel,
  createSubjectResolutionStrategy,
  type DcqlQuery,
  parseStoredDcqlQuery,
  PASSWORD_PROVIDER_TYPE,
  prepareWalletLink,
  resolveAssurancePolicy,
  resolveCredentialAssurance,
  type SubjectResolutionStrategyId,
  translateKeyStorageAssurance,
  type ValidatedCredential,
  verifyWalletPresentations,
  WALLET_PROVIDER_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import { env } from '../../config/env';
import {
  resolveWalletAccount,
  warnOnInexactNumericBindingClaims,
} from './wallet-account';
import { createWalletAccountLookup } from './wallet-account-lookup';
import { resolveRealmTrustRegistry } from './wallet-issuer-trust';
import { readWalletPresentationStash } from './wallet-login-flow';
import {
  hasCredentialStatusAuditContext,
  resolveWalletVerificationSetup,
  runWithCredentialStatusAuditContext,
} from './wallet-verification';

/**
 * Establish a realm-scoped status audit correlation, unless a richer one exists.
 *
 * A route that wrapped this call already supplied the REQUEST logger, whose
 * lines carry Fastify's `reqId`; overwriting it with the server logger would
 * trade correlation for none. So this only fills a gap (#378).
 *
 * @param fastify - server instance, for its logger.
 * @param realmId - the realm the presentation was made in.
 * @param fn - the verification call to correlate.
 * @returns whatever `fn` returns.
 */
function withStatusAuditCorrelation<T>(
  fastify: FastifyInstance,
  realmId: string,
  fn: () => T
): T {
  if (hasCredentialStatusAuditContext()) return fn();
  return runWithCredentialStatusAuditContext({ log: fastify.log, realmId }, fn);
}

/**
 * The wallet AUTHENTICATION and ACCOUNT-LINKING seam (issues #239, #235, #238).
 *
 * The single point where "a wallet answered our presentation request" becomes
 * either "this browser is signed in as this user" or "this account now holds a
 * wallet credential". Both live here because they share every gate except the
 * last one, and splitting them across two modules is how one of them ends up
 * running four checks instead of five.
 *
 * ## The order is the security property
 *
 * 1. **Validate the presentation (#234).** Issuer signature, every Disclosure
 *    digest, the validity window, and the Key Binding JWT bound to THIS
 *    request's `nonce` and THIS Verifier's `client_id`.
 * 2. **Trust the issuer (#236).** A validated credential from an untrusted
 *    issuer is a forgery with extra steps.
 * 3. **Read the assurance level (#237).** Strictly AFTER the trust gate: an
 *    untrusted issuer and an unassured trusted issuer both resolve to `'low'`,
 *    so reading a level first would report "authenticated at low assurance"
 *    where the answer is "not authenticated". `'low'` is reported as ABSENT,
 *    which is what makes a wallet login carry no `acr` unless one was earned.
 * 4. **Resolve the subject (#300, ADR-009).** For a LOGIN, the configured
 *    `SubjectResolutionStrategy` — `asserted-lookup` by default, which checks
 *    that the presented credential matches the binding stored for the asserted
 *    account. For a LINK, `session-binding`: the account comes from the session,
 *    and the presentation is never allowed to name one.
 * 5. **Write (#235, #238).** For a LOGIN, `helpers/wallet-account.ts` signs in
 *    the account the strategy matched and refreshes the credential's claims as
 *    `user_attributes` rows; it never creates an account. For a LINK, the
 *    wallet `user_credentials` row is written to the session's account.
 *
 * Steps 1 and 2 are composed in `verifyWalletPresentations`
 * (`@qauth-labs/fastify-plugin-federation`) precisely so a caller cannot wire up
 * only the first. Step 4 is the one ADR-009 §1 says is *"the likeliest way this
 * gets built wrong"*: validity is necessary and not sufficient, because a valid
 * credential proves its holder has *a* credential, not that they own *this
 * account*.
 *
 * ## Sign-in never creates an account; linking is how a wallet gets one
 *
 * ADR-009 §1, as amended on 2026-10-19: a wallet LOGIN signs in an account the
 * presented credential is already bound to, and nothing else. No account for
 * the asserted identifier (`no-match`) and an account that exists without a
 * matching wallet binding (`rejected`) end in the same refusal, with nothing
 * written. Enrolling on `no-match`, as wallet sign-in did before the amendment,
 * told an anonymous caller which identifiers were free and let them claim
 * someone else's (ANT-2026-NCX3VXDP). A wallet is attached to an account only
 * by its owner, from a signed-in session: {@link linkWalletPresentation}.
 *
 * ## Where the inputs come from, and why that matters
 *
 * The presented bytes come from the wallet, through an unauthenticated
 * `direct_post` (`routes/oid4vp/response.ts`) that parks them and decides
 * nothing. Everything they are CHECKED AGAINST — the `nonce`, the `client_id`,
 * the DCQL query, the realm, the asserted identifier, the session — comes from
 * the browser-side flow record or from a verified session cookie. A wallet can
 * therefore choose what it presents and nothing about what makes a presentation
 * acceptable.
 *
 * ## One refusal, always
 *
 * `rejected` covers an unvalidatable presentation, an untrusted issuer, an
 * unknown account, a mismatched binding, an ambiguous lookup and a degraded
 * account store alike. #236's rule is that an untrusted issuer must not be
 * distinguishable from a malformed presentation, and on a login screen the
 * difference between "no such account" and "credential rejected" is an account
 * oracle available to anyone. The specific reason is logged; the browser gets
 * one sentence.
 *
 * Linking adds ONE distinguishable outcome, `conflict`, and only where ADR-009
 * permits it — see {@link linkWalletPresentation}.
 */

/** What both flows know about the presentation request that was answered. */
interface WalletPresentationRequestView {
  /** Realm the presentation request was created in. */
  readonly realmId: string;
  /** SHA-256 of the request `state`, hex — addresses the parked presentation. */
  readonly stateHash: string;
  /** The request `nonce`, from the browser-side flow record. */
  readonly nonce: string;
  /** The request `client_id`, from the browser-side flow record. */
  readonly clientId: string;
  /** The DCQL query that was sent, as stored. */
  readonly dcqlQuery: Record<string, unknown>;
}

/** What the UI knows when a presentation has arrived for a LOGIN. */
export interface WalletPresentationInput extends WalletPresentationRequestView {
  /**
   * The normalized identifier the user asserted (ADR-009 §1). An INPUT to
   * resolution, never its result: it is unauthenticated user input until a
   * validated presentation is shown to entitle its holder to that account.
   */
  readonly assertedIdentifier: string;
}

/**
 * The outcome of turning a presentation into an account.
 *
 * There is ONE failure shape, deliberately. See the module JSDoc.
 */
export type WalletPresentationResolution =
  | {
      readonly status: 'authenticated';
      /** `users.id` the presentation resolved to. */
      readonly userId: string;
      /** Value stored as `user_credentials.external_sub` for this credential. */
      readonly externalSub: string;
      /**
       * eIDAS Level of Assurance this presentation established (#237,
       * ADR-004/ADR-010) — the value that becomes the ID token's `acr` claim.
       *
       * Derived from the CREDENTIAL and its ISSUER, never from anything the
       * wallet signed: OID4VP 1.0 §5 fixes the response type to `vp_token`, so
       * there is no wallet-signed assertion for a level to travel in.
       *
       * Optional, and ABSENT means `'low'` — no `acr` claim. Absence is the
       * correct default for every path that has not positively established a
       * level, including every password login.
       */
      readonly assuranceLevel?: AssuranceLevel;
    }
  | { readonly status: 'rejected' };

/** What a link would add to the account, for the person to confirm. */
export interface PresentedWalletLink {
  /** The validated, trusted issuer's identifier. */
  readonly issuer: string;
  /** The credential's type (`vct`). */
  readonly credentialType: string;
  /** What it says of its holder, in its own order. Unchecked text: a page escapes and bounds it. */
  readonly claims: readonly (readonly [name: string, value: unknown])[];
  /** The identifier of the account it would be added to. */
  readonly accountIdentifier: string;
}

/** The transaction a link's credential row is written in. */
export type WalletLinkTransaction = Parameters<
  Parameters<FastifyInstance['db']['transaction']>[0]
>[0];

/** What the linking flow knows when a presentation has arrived. */
export interface WalletLinkInput extends WalletPresentationRequestView {
  /**
   * `users.id` the browser is ALREADY authenticated as, read from a VERIFIED
   * session at completion time — not from the flow record alone, and never from
   * a request parameter. This value is the entire authority for the link.
   */
  readonly authenticatedUserId: string;
  /**
   * Whether the flow this presentation answers is recorded as same-device:
   * `sameDevice` on the browser-side flow record, written when the flow was
   * started. A link is made ONLY for a same-device flow (ADR-013 as amended
   * 2026-11-07), whose presentation reached the server through a Response
   * Code the session's own browser presented; anything but `true` is refused
   * before the presentation is read. Required, so no caller can leave it out.
   */
  readonly sameDevice: boolean;
  /**
   * Called inside the link's transaction once the credential row is written,
   * just before the `linked` result is returned: what it writes with `tx`
   * (the `wallet.linked` event) commits with the link, or neither does. A
   * throw rolls the link back and propagates. Not called for a conflict or a
   * refusal, which change nothing.
   */
  readonly onLinked?: (
    tx: WalletLinkTransaction,
    linked: WalletLinked
  ) => Promise<void>;
}

/** A completed link: the wallet credential row written to the session's account. */
export interface WalletLinked {
  readonly status: 'linked';
  /** `user_credentials.id` of the row written. */
  readonly credentialId: string;
  /** The value written to `external_sub`. */
  readonly externalSub: string;
  /** Which of ADR-009's account-keying models produced it. */
  readonly subjectSource: SubjectResolutionStrategyId;
  /** Whether an existing wallet row was re-bound rather than a new one added. */
  readonly rebound: boolean;
}

/** The outcome of attaching a wallet credential to the session's account. */
export type WalletLinkResolution =
  | WalletLinked
  /**
   * That wallet, or that `external_sub`, already belongs to a DIFFERENT account.
   *
   * Safe to explain, unlike every refusal on the login path: the caller is an
   * authenticated user acting on their own account, so it enumerates nothing
   * they could not already establish.
   */
  | { readonly status: 'conflict' }
  /** Everything else. One shape. */
  | { readonly status: 'rejected' };

/**
 * Validate the parked presentation and confirm its issuer is trusted.
 *
 * @returns the single validated, issuer-trusted credential, or `null` for every
 * refusal — including a deployment that cannot serve wallet flows at all.
 */
async function verifyPresentedCredential(
  fastify: FastifyInstance,
  request: WalletPresentationRequestView
): Promise<ValidatedCredential | null> {
  let setup;
  try {
    setup = resolveWalletVerificationSetup(fastify, request.realmId);
  } catch (error) {
    // Half-configured (a strategy selected with no binding claims, say). An
    // OPERATOR error, logged loudly — but surfaced as a refusal rather than a
    // 500, because on this path a distinct status is a signal an anonymous
    // caller can drive.
    fastify.log.error(
      { err: error },
      'wallet verification is misconfigured; refusing'
    );
    return null;
  }
  if (setup === undefined) {
    fastify.log.warn(
      'wallet presentation arrived but this deployment serves no wallet flows'
    );
    return null;
  }

  const presentations = await readWalletPresentationStash(
    fastify,
    request.stateHash
  );
  if (presentations === null || presentations.length === 0) {
    fastify.log.warn(
      { stateHash: request.stateHash },
      'no presented credential is parked'
    );
    return null;
  }

  let dcqlQuery: DcqlQuery;
  try {
    dcqlQuery = parseStoredDcqlQuery(request.dcqlQuery);
  } catch (error) {
    fastify.log.error(
      { err: error },
      'wallet flow carries an unusable DCQL query'
    );
    return null;
  }

  const trustRegistry = await resolveRealmTrustRegistry(
    fastify,
    request.realmId
  );

  let validated: readonly ValidatedCredential[];
  try {
    // Correlate this deployment's status audit events (#378). A route that
    // already established a request-scoped correlation keeps it — its logger
    // carries `reqId`, which this one cannot. This fallback exists so a caller
    // without a request context (`linkWalletPresentation`) still stamps the
    // realm rather than emitting an uncorrelatable line.
    validated = await withStatusAuditCorrelation(fastify, request.realmId, () =>
      verifyWalletPresentations(presentations, {
        profile: setup.profile,
        clientId: request.clientId,
        nonce: request.nonce,
        dcqlQuery,
        resolveIssuerKey: setup.resolveIssuerKey,
        trustRegistry,
        // Credential revocation (#297/#378). The realm's one checker, not a
        // per-request object: it owns the verified-list cache, the in-flight
        // coalescing map and the endpoint breaker. Its refusals are reported
        // through its own `onAudit` sink rather than `onRefusal` below — see
        // `wallet-verification.ts`.
        credentialStatus: setup.credentialStatus,
        // Key-storage assurance (#308/#379). Built from the resolved profile in
        // `wallet-verification.ts`, so the posture travels even though this
        // deployment provisions no resolver yet — passing `undefined` here would
        // make a profile that REQUIRES assurance behave like one that forbids
        // it, which is exactly the inert state #379 exists to end.
        keyStorageAssurance: setup.keyStorageAssurance,
        onRefusal: (refusal) => {
          fastify.log.warn(
            {
              gate: refusal.gate,
              detail: refusal.detail,
              realmId: request.realmId,
            },
            'wallet presentation refused'
          );
        },
      })
    );
  } catch {
    // `verifyWalletPresentations` throws the single non-enumerating refusal and
    // has already reported the reason — through `onRefusal` above for the
    // validation and issuer-trust gates, and through the status checker's own
    // `onAudit` sink for a credential-status refusal (#297/#378), which
    // deliberately keeps its fine-grained reason off the error.
    return null;
  }

  // Exactly one, deliberately. QAuth's flows request exactly one Credential
  // Query, so more than one credential means the response does not correspond to
  // the request that was sent — and picking one of several would make WHICH
  // credential authenticates depend on wallet-chosen ordering.
  if (validated.length !== 1 || validated[0] === undefined) {
    fastify.log.warn(
      { count: validated.length },
      'wallet response carried an unexpected number of credentials'
    );
    return null;
  }

  return validated[0];
}

/**
 * Read the eIDAS Level of Assurance a validated, issuer-TRUSTED credential
 * establishes (#237).
 *
 * Never throws and never gates: a deployment with no assurance policy simply
 * emits no `acr`. `'low'` is returned as `undefined` so the single
 * representation of "no assurance" is absence, all the way down to the NULL in
 * `authorization_codes.assurance_level`.
 *
 * ## Where the key-storage evidence enters (#308 → #237, issue #379)
 *
 * `AssuranceEvidence` used to be the literal `undefined` here, which made
 * `IssuerAssuranceEntry.requiresKeyStorage` unsatisfiable by construction — an
 * operator could demand hardware key storage and get `'low'` for every
 * credential, forever. It is now derived from what #308's gate actually
 * established, through `translateKeyStorageAssurance` and through nothing else:
 * the D1 rule (ADR-010 §5) is stated once, in one function, so no call site gets
 * to decide for itself what an attestation is worth.
 *
 * The floor is left unstated HERE, so the translation reads at the strict
 * default. That is the only floor this call site can apply: the policy has not
 * yet chosen an entry, and the floor is a property of the entry. An entry
 * carrying `requiresKeyStorageAttackPotential` re-reads the source-free grade
 * where the entry IS known — inside `createIssuerAssurancePolicy` — through the
 * same one translation rule.
 */
async function resolveAssurance(
  fastify: FastifyInstance,
  realmId: string,
  credential: ValidatedCredential
): Promise<AssuranceLevel | undefined> {
  const realm = await fastify.repositories.realms.findById(realmId);

  const keyStorage = translateKeyStorageAssurance(
    credential.assurance.keyStorageAssurance
  );

  const level = resolveCredentialAssurance(
    resolveAssurancePolicy(
      { name: realm?.name ?? null },
      { OID4VP_ISSUER_ASSURANCE: env.OID4VP_ISSUER_ASSURANCE }
    ),
    credential,
    // Both members, and they are not redundant. `keyStorage` is the reading at
    // the DEFAULT floor, which is all this call site can compute — no entry has
    // been selected yet. `keyStorageAttackPotential` is the source-free grade an
    // entry carrying its own `requiresKeyStorageAttackPotential` re-reads once
    // the policy knows which entry applies.
    {
      keyStorage: keyStorage.keyStorage,
      keyStorageAttackPotential: keyStorage.establishedAttackPotential,
    },
    {
      onPolicyError: (error: unknown) => {
        fastify.log.error({ err: error, realmId }, 'assurance policy threw');
      },
    }
  );

  // The D1a corollary, and the only place it can be honoured: an operator must
  // be able to tell assurance QAuth VERIFIED (`key-attested` — an Appendix D
  // attestation bound to this credential's own key) from assurance it INHERITED
  // (`issuer-attested` — an issuance chain the operator recorded as doing that
  // work). Both can read as `'hardware'`; they are not the same claim, and the
  // policy deliberately cannot see the difference, so the log is where the
  // difference has to survive. Server-side only — nothing here is a distinct
  // wire outcome, and `acr`'s absence stays indistinguishable from a password
  // login either way.
  if (keyStorage.source !== 'none') {
    fastify.log.info(
      {
        realmId,
        keyStorageSource: keyStorage.source,
        keyStorage: keyStorage.keyStorage ?? 'unestablished',
        assuranceLevel: level,
      },
      'wallet presentation carried key-storage assurance'
    );
  }

  return level === 'low' ? undefined : level;
}

/**
 * Resolve a presented credential to an account, or refuse (LOGIN).
 *
 * @param fastify - server instance, for repositories and logging.
 * @param input - the asserted identifier and the request it answers.
 * @returns the authenticated account, or the single uniform refusal.
 */
export async function resolveWalletPresentation(
  fastify: FastifyInstance,
  input: WalletPresentationInput
): Promise<WalletPresentationResolution> {
  const credential = await verifyPresentedCredential(fastify, input);
  if (credential === null) return { status: 'rejected' };

  const setup = resolveWalletVerificationSetup(fastify, input.realmId);
  if (setup === undefined) return { status: 'rejected' };

  try {
    // Assurance (#237) — after trust, before anything is written. See the module
    // JSDoc for why that order is not interchangeable.
    const assuranceLevel = await resolveAssurance(
      fastify,
      input.realmId,
      credential
    );

    const strategy = createSubjectResolutionStrategy(setup.subjectResolution);

    // Resolve to an EXISTING account (#235, #300). `resolveWalletAccount` signs
    // in only on `matched`; every other outcome, `no-match` included, is the
    // one refusal (ADR-009 §1, amended 2026-10-19).
    const resolution = await resolveWalletAccount(fastify, {
      realmId: input.realmId,
      credential,
      assertedIdentifier: input.assertedIdentifier,
      strategy,
      config: setup.subjectResolution,
      // The same gates the presentation just met, for the attributes an
      // EARLIER credential left on a returning account (ANT-2026-ULJIA4P4).
      attributeGates: {
        trustRegistry: await resolveRealmTrustRegistry(fastify, input.realmId),
        credentialStatus: setup.credentialStatus,
      },
      emailVerifyingIssuers: env.OID4VP_EMAIL_VERIFYING_ISSUERS ?? [],
    });

    if (resolution.status !== 'authenticated') return { status: 'rejected' };

    fastify.log.info(
      {
        realmId: input.realmId,
        userId: resolution.userId,
        strategy: strategy.id,
        assuranceLevel,
      },
      'wallet presentation resolved to an account'
    );

    return {
      status: 'authenticated',
      userId: resolution.userId,
      externalSub: resolution.externalSub,
      ...(assuranceLevel === undefined ? {} : { assuranceLevel }),
    };
  } catch (error) {
    // Every refusal renders identically on the wire, including the ones that
    // arrive as exceptions. Neither an `InvalidCredentialsError` nor an
    // `InvalidConfigurationError` may become a distinguishable response, so the
    // reason stays in the log.
    fastify.log.warn(
      { err: error, realmId: input.realmId, stateHash: input.stateHash },
      'wallet presentation rejected'
    );
    return { status: 'rejected' };
  }
}

/** Claims about the credential itself, not about its holder. */
const CREDENTIAL_METADATA_CLAIMS: ReadonlySet<string> = new Set([
  'iat',
  'exp',
  'nbf',
  'jti',
  'vct',
  'vct#integrity',
  'status',
]);

/**
 * What the parked presentation would add to the session's account (LINK), with
 * every gate of {@link linkWalletPresentation} that needs no write: the
 * confirmation page shows it before anything is linked. It writes nothing and
 * leaves the presentation parked, and the link validates it again.
 *
 * @returns `undefined` for a presentation the link would refuse too.
 */
export async function previewWalletLink(
  fastify: FastifyInstance,
  input: Omit<WalletLinkInput, 'onLinked'>
): Promise<PresentedWalletLink | undefined> {
  if (input.sameDevice !== true) return undefined;
  const credential = await verifyPresentedCredential(fastify, input);
  if (credential === null) return undefined;
  const anchor = await fastify.repositories.userCredentials.findByUserIdAndType(
    input.authenticatedUserId,
    PASSWORD_PROVIDER_TYPE
  );
  if (anchor === undefined) {
    fastify.log.warn(
      { userId: input.authenticatedUserId },
      'cannot link a wallet credential: the account carries no identifier-bearing credential'
    );
    return undefined;
  }
  return {
    issuer: credential.issuer.identifier,
    credentialType: credential.credentialType,
    claims: Object.entries(credential.claims).filter(
      ([name]) => !CREDENTIAL_METADATA_CLAIMS.has(name)
    ),
    accountIdentifier: anchor.externalSub,
  };
}

/**
 * Attach a presented credential to the account the browser is already
 * authenticated as (LINK, #238).
 *
 * ADR-004's account-linking model in one function: one `users.id`, a second
 * `user_credentials` row. The wallet row's `external_sub` is the identifier the
 * account ALREADY owns (ADR-009 §1 — *"the same column `PasswordProvider`
 * fills"*), which is what makes a later wallet login resolve back to this exact
 * account rather than to a duplicate.
 *
 * ## Re-linking is an update, not a second row
 *
 * Under `asserted-lookup` every wallet credential on an account keys on the same
 * identifier, and `uniqueIndex(realm_id, provider_type, external_sub)` allows
 * one such row. So a user linking a RE-ISSUED credential re-binds the row they
 * already own. That is safe here in a way it never is on the login path: the
 * caller has proven they are the account holder with a session, which is exactly
 * the proof ADR-009 §5 says linking requires. Refusing instead would lock a user
 * out of wallet login the first time their credential is re-issued.
 *
 * A row owned by a DIFFERENT account is a `conflict` and is never overwritten.
 *
 * ## Same device only
 *
 * A presentation that answers a cross-device flow is refused here, before it
 * is validated: linking is same-device only (ADR-013 as amended 2026-11-07).
 * The link state machine refuses such a flow too; this is the writer's own
 * check, so a second caller cannot skip it.
 *
 * @param fastify - server instance, for repositories and logging.
 * @param input - the session's account and the request that was answered.
 */
export async function linkWalletPresentation(
  fastify: FastifyInstance,
  input: WalletLinkInput
): Promise<WalletLinkResolution> {
  if (input.sameDevice !== true) {
    fastify.log.warn(
      { userId: input.authenticatedUserId },
      'cannot link a wallet credential: the flow is not same-device'
    );
    return { status: 'rejected' };
  }

  const credential = await verifyPresentedCredential(fastify, input);
  if (credential === null) return { status: 'rejected' };

  const setup = resolveWalletVerificationSetup(fastify, input.realmId);
  if (setup === undefined) return { status: 'rejected' };

  // The identifier the account already owns, read from the account rather than
  // from anything the user typed in this flow. Two rows that disagree about the
  // identifier are two accounts as far as every later lookup is concerned.
  const anchor = await fastify.repositories.userCredentials.findByUserIdAndType(
    input.authenticatedUserId,
    PASSWORD_PROVIDER_TYPE
  );
  if (anchor === undefined) {
    fastify.log.warn(
      { userId: input.authenticatedUserId },
      'cannot link a wallet credential: the account carries no identifier-bearing credential'
    );
    return { status: 'rejected' };
  }

  const plan = await prepareWalletLink(credential, setup.subjectResolution, {
    realmId: input.realmId,
    authenticatedUserId: input.authenticatedUserId,
    accountIdentifier: anchor.externalSub,
    lookup: createWalletAccountLookup(fastify),
    onLookupError: (error: unknown) => {
      fastify.log.error(
        { err: error },
        'wallet account lookup failed; refusing the link'
      );
    },
  });

  if (plan.kind === 'conflict') return { status: 'conflict' };
  if (plan.kind !== 'linkable') {
    warnOnInexactNumericBindingClaims(
      fastify,
      setup.subjectResolution,
      credential,
      input.realmId
    );
    return { status: 'rejected' };
  }

  try {
    return await fastify.db.transaction(async (tx) => {
      // The caller's hook, in this transaction, then the result.
      const linked = async (
        resolution: WalletLinked
      ): Promise<WalletLinked> => {
        await input.onLinked?.(tx, resolution);
        return resolution;
      };

      const existing =
        await fastify.repositories.userCredentials.findByRealmProviderSub(
          input.realmId,
          WALLET_PROVIDER_TYPE,
          plan.externalSub,
          tx
        );

      if (existing !== undefined) {
        // Never overwrite another account's row. Note what this is and is not:
        // an `external_sub` KEY COLLISION, not the "this physical wallet is
        // already linked elsewhere" detection ADR-009 says is unavailable under
        // `asserted-lookup`. The two must not be conflated in what an operator
        // is told.
        if (existing.userId !== plan.userId)
          return { status: 'conflict' as const };

        const updated =
          await fastify.repositories.userCredentials.updateCredentialData(
            existing.id,
            plan.credentialData,
            tx
          );

        return linked({
          status: 'linked',
          credentialId: updated.id,
          externalSub: plan.externalSub,
          subjectSource: plan.subjectSource,
          rebound: true,
        });
      }

      const created = await fastify.repositories.userCredentials.create(
        {
          userId: plan.userId,
          realmId: input.realmId,
          providerType: WALLET_PROVIDER_TYPE,
          externalSub: plan.externalSub,
          credentialData: plan.credentialData,
        },
        tx
      );

      return linked({
        status: 'linked',
        credentialId: created.id,
        externalSub: plan.externalSub,
        subjectSource: plan.subjectSource,
        rebound: false,
      });
    });
  } catch (error) {
    // The unique index is the authority under concurrency: two simultaneous
    // links racing for the same `external_sub` both see no existing row, and one
    // of them loses at the insert. A conflict, not a 500.
    if (error instanceof UniqueConstraintError) {
      fastify.log.warn(
        { userId: input.authenticatedUserId },
        'wallet link lost a race for its external_sub'
      );
      return { status: 'conflict' };
    }
    throw error;
  }
}
