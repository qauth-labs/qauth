/**
 * What THIS deployment's crypto layer can actually operate, for the
 * `VerifierProfile` fail-closed boot gate (#299).
 *
 * Split out of `app.ts` so it is a pure, unit-testable function of the
 * deployment's provisioned key material rather than a literal buried in the
 * bootstrap. The gate it feeds
 * (`assertProfileWithinCryptoCapabilities`) refuses to start a deployment whose
 * selected profile declares crypto this deployment cannot honour, so a
 * capability claimed here that is not real is not a documentation bug — it is a
 * lifted security control, and the failure surfaces as 100% of wallet
 * presentations failing in production.
 *
 * The distinction this module exists to hold:
 *
 *   - `@qauth-labs/core-crypto` EXPORTING an algorithm means the code to compute
 *     it exists.
 *   - This deployment being able to OPERATE it means there is a code path that
 *     uses it AND whatever that path needs is in place — a provisioned key,
 *     where the path needs one.
 *
 * `VerifierCryptoCapabilities` documents its fields with the second meaning
 * ("can sign a request with TODAY", "CAN encrypt an Authorization Response"), so
 * this module answers the second question. Deriving the answer from the first —
 * from the mere existence of a library function — is what makes a stale
 * descriptor, and a stale capability descriptor is worse than none.
 *
 * The two halves of that second question do not weigh the same for every
 * capability, and the descriptor has one entry where they come apart. Every
 * SIGNING algorithm needs operator material, so its answer is a predicate over
 * provisioned keys. Response ENCRYPTION needs none — the pair is minted per
 * request (HAIP §5) and the intake decrypts with it — so once the code path
 * exists (#377 Phase C) its answer is a property of the BUILD, not of the
 * configuration, and it is `true` for every deployment. It stays in this
 * function rather than being hoisted to a constant elsewhere so that the whole
 * descriptor is still derived in one place from one stated rule.
 */
import type { JwsAlgorithm } from '@qauth-labs/core-crypto';
import type { VerifierCryptoCapabilities } from '@qauth-labs/fastify-plugin-federation';

/**
 * The signing key material the deployment actually holds: the token keys and
 * the OID4VP verifier's request key as the default realm's key store holds
 * them, and the verifier's certificate chain as the parsed env configures it.
 *
 * Passed in rather than read from `../config/env` or the store here so this
 * stays a pure function: the boot gate's behaviour is then provable in a unit
 * test that does not need a valid environment, which is the same property
 * `createConfiguredProviders` is built around.
 */
export interface ProvisionedSigningKeys {
  /**
   * The algorithms of the default realm's active `token_signing` keys, as its
   * key store holds them (#491): `EdDSA`, `RS256` when it has an RS256 key
   * (#309), and `ML-DSA-65` or `ML-DSA-87` with hybrid signing. Never read from the key
   * variables, which only the key boot step reads.
   */
  readonly tokenSigningAlgorithms: readonly string[];
  /**
   * The algorithms of the default realm's active `oid4vp_request_signing`
   * keys, as its key store holds them (#546): `ES256` once the key boot step
   * imported `OID4VP_VERIFIER_SIGNING_KEY`, or an operator created the key.
   * Read from the published keys, so a process without a private key answers
   * too; never from the key variable, which only the key boot step reads.
   *
   * A DIFFERENT key set from the token keys above, and deliberately named as
   * such. Those are TOKEN-ISSUANCE keys whose public halves are published in
   * `GET /.well-known/jwks.json`; this one proves QAuth's identity
   * to a WALLET and is never in that key set. #298's risk note: *"the two key
   * sets must not be interchangeable."*
   */
  readonly verifierRequestSigningAlgorithms: readonly string[];
  /**
   * `OID4VP_VERIFIER_CERTIFICATE_CHAIN` / `_PATH` after resolution (#377), as
   * individual PEM certificates.
   *
   * Read alongside the stored key because a key with no chain cannot sign
   * anything a wallet can act on: the Verifier identity is established from the `x5c`
   * header, so a signature under a certificate nobody received identifies
   * nobody. Whether the chain VALIDATES is `createVerifierSigningMaterial`'s
   * answer at boot — a deployment whose chain does not validate never reaches a
   * request, because it does not finish starting.
   */
  readonly verifierCertificateChainPems: readonly string[];
}

/**
 * Derive the deployment's verifier crypto capabilities from provisioned keys.
 *
 * The inner record is pinned EXHAUSTIVELY to the crypto layer's own union with
 * `satisfies Record<JwsAlgorithm, boolean>` (#299): widening `JwsAlgorithm`
 * stops this literal compiling until the new algorithm is given an ANSWER, so
 * the descriptor can never go stale by silence. What changed after #298 is the
 * shape of that answer — `true` used to mean "the union names it", which
 * conflated the library with the deployment; now each entry states whether a key
 * for that algorithm exists HERE.
 *
 * Note that "a key exists here" is answered per ALGORITHM, not per PURPOSE. The
 * `ES256` entry reads the OID4VP verifier's key and the `EdDSA`/`RS256` entries
 * read the token-issuance keys, and those two key sets are not interchangeable
 * (#298): a deployment claiming `ES256` can sign an Authorization Request to a
 * wallet, and that is the only thing it claims.
 *
 * @param keys - provisioned signing key material.
 * @returns the capability descriptor handed to `createConfiguredProviders`.
 */
export function deriveCryptoCapabilities(
  keys: ProvisionedSigningKeys
): VerifierCryptoCapabilities {
  const signingKeyProvisioned = {
    // The algorithm every QAuth access token is signed with. The key boot step
    // leaves the default realm an active EdDSA key or refuses to start, but the
    // answer is still read from the store rather than assumed.
    EdDSA: keys.tokenSigningAlgorithms.includes('EdDSA'),
    // A realm holds an RS256 key when one was imported from a variable,
    // created by an operator, or generated for a fresh deployment (#309,
    // #485). Without one nothing in this build can produce an RS256 signature
    // — claiming it unconditionally was the same category of error as
    // claiming ES256.
    RS256: keys.tokenSigningAlgorithms.includes('RS256'),
    // A realm's classical token key may be a P-384 key instead of an Ed25519
    // one (#1245): read from the store as EdDSA is. No verifier profile signs
    // with it today, so it lifts no gate.
    ES384: keys.tokenSigningAlgorithms.includes('ES384'),
    // OPTIONAL (#377), and the ONLY entry whose predicate reads two things
    // rather than one. #298 landed `sign(..., 'ES256', ...)` years before
    // anything could use it; what was missing was never the algorithm but the
    // MATERIAL, and the material is a pair: the stored request key (#546) and
    // the configured chain. A P-256 key with no certificate chain can produce a
    // signature no wallet can attribute to anyone — OID4VP 1.0 §5.9.3
    // establishes the Verifier identity from the `x5c` header — so claiming
    // ES256 on the key alone would lift the gate for a deployment that still
    // cannot present a verifiable request.
    //
    // The chain is read as CONFIGURED, not as VALID. Validity, and whether its
    // leaf names the stored key, are boot REFUSALS in `app.ts` rather than a
    // capability downgrade: a deployment whose chain does not anchor, or names
    // another key, never finishes starting, so it never reaches this
    // descriptor with a false claim. Re-deriving them here would need this pure
    // function to parse certificates, which is exactly the layering the module
    // JSDoc rejects.
    ES256:
      keys.verifierRequestSigningAlgorithms.includes('ES256') &&
      keys.verifierCertificateChainPems.length > 0,
  } satisfies Record<JwsAlgorithm, boolean>;

  return {
    signingAlgs: Object.entries(signingKeyProvisioned)
      .filter(([, provisioned]) => provisioned)
      .map(([alg]) => alg),
    // TRUE, UNCONDITIONALLY — and deliberately so, in a function whose other
    // entries are predicates over provisioned keys (#377 Phase C).
    //
    // The standard this module holds is "can this deployment OPERATE it", and
    // for a signing algorithm that means a key exists here. Response encryption
    // needs no operator key: the ECDH-ES pair is minted PER REQUEST (HAIP §5,
    // "ephemeral encryption public keys specific to each Authorization
    // Request"), its public half is published in `client_metadata`, its private
    // half rides the request-state row, and `POST /oid4vp/response` decrypts
    // with it. All of that ships in this build, so every deployment running it
    // can operate the `direct_post.jwt` mode with nothing configured — which
    // makes `true` the truthful answer and any predicate a lie by omission.
    //
    // It was FALSE before Phase C for the reason ES256 once was: the primitives
    // existed and nothing called them, so a descriptor claiming the capability
    // would have asked wallets for a response QAuth had nowhere to hand to.
    // What changed is the code path, not the configuration, and that is why
    // this entry reads no key. The realm's `data_at_rest` key, which seals the
    // private half since #546, is a standard key every realm holds, so it is
    // no precondition either.
    responseEncryption: true,
  };
}
