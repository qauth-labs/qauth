import type {
  DeliverySigner,
  EventTokenRequest,
  SignedEventToken,
} from '@qauth-labs/server-event-delivery';
import {
  type JwsKeyAlgorithm,
  jwsPurposeOfTyp,
  type Signer,
  type SignJwsAlgorithm,
} from '@qauth-labs/server-keys';

/** A hybrid token as the signer answers it: the JWS and its detached signatures. */
export type HybridSignedEventToken = Awaited<ReturnType<Signer['signHybrid']>>;

/** The ML-DSA parameter sets a client may register for plain ML-DSA logout tokens (#1241). */
const PLAIN_ML_DSA_ALGORITHMS: readonly string[] = [
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];

/**
 * How long the reference endpoint serves the detached signatures of a
 * Security Event Token, which has no `exp`: 24 hours from the delivery
 * attempt that signed it (ADR-022 §5, #1235).
 */
export const SET_SIGNATURE_RETENTION_SECONDS = 24 * 60 * 60;

/**
 * Keeps the detached signatures of a hybrid token the handle signed, under the
 * digest of its signing input, so that the reference endpoint serves them
 * until `exp` (ADR-022 §2): `auth-server` writes them to the store its
 * reference endpoint reads.
 */
export type KeepEventTokenSignature = (entry: {
  readonly realmId: string;
  readonly token: HybridSignedEventToken;
  /** Epoch seconds: the reference endpoint serves the signatures until then. */
  readonly exp: number;
  /** How long the store keeps them, in seconds. */
  readonly ttlSeconds: number;
}) => Promise<void>;

/** How the handle signs a hybrid token. */
export interface DeliverySignerHandleOptions {
  /**
   * `HYBRID_SIGNING_ENABLED`: every logout token and Security Event Token is
   * hybrid while it is on (ADR-022 §5, #1235). Off by default.
   */
  readonly hybridSigning?: boolean;
  /** Where a hybrid token's signatures go. Required with hybrid signing on. */
  readonly keepSignature?: KeepEventTokenSignature;
  /** Now, in epoch milliseconds. */
  readonly now?: () => number;
}

/**
 * The signer handle of the delivery role (ADR-019 Decision 9, issue #460).
 *
 * Every call goes to the signer as the `delivery` caller, whose grant in
 * `SIGNER_POLICY` is webhook signatures, Security Event Tokens, logout tokens
 * and decrypting a destination's stored secret (an SSF receiver's
 * `Authorization` header, #410) and nothing else, so the handle cannot sign
 * an access token or an ID token even in a single deployment, where the signer
 * runs in the same process. A token's type names the key: a SET is signed with
 * the `event_signing` key, a logout token with the `token_signing` key that
 * signs the ID tokens (OpenID Connect Back-Channel Logout 1.0 §2.4, #624). The
 * role gets signatures and plaintexts back, never a key.
 *
 * While hybrid signing is on, both are hybrid (ADR-022 §5, #1235): the key's
 * set signs the token, and the handle keeps its detached signatures before it
 * answers, a logout token's until its `exp`, a SET's for
 * {@link SET_SIGNATURE_RETENTION_SECONDS} from this attempt. A token whose key
 * has no set yet is signed classical until the realm's move (#1195), and so is
 * a logout token in a plain ML-DSA algorithm a client registered (#1241). A
 * store that cannot keep the signatures fails the attempt: a hybrid token
 * whose signature is lost is one no verifier accepts, and the attempt is
 * retried.
 *
 * @param signer - The signer role's signer: `fastify.signer` in-process, or
 *   the remote signer of a distributed deployment.
 * @param options - Hybrid signing, and where its signatures go.
 * @throws Error when hybrid signing is on without `keepSignature`
 */
export function deliverySignerHandle(
  signer: Signer,
  options: DeliverySignerHandleOptions = {}
): DeliverySigner {
  const hybridSigning = options.hybridSigning === true;
  const keepSignature = options.keepSignature;
  if (hybridSigning && keepSignature === undefined) {
    throw new Error(
      'Hybrid signing needs somewhere to keep the signatures of event tokens'
    );
  }
  const now = options.now ?? Date.now;

  const purposeOf = (typ: string) => jwsPurposeOfTyp(typ) ?? 'event_signing';

  async function signClassical(
    request: EventTokenRequest
  ): Promise<SignedEventToken> {
    const token = await signer.signJws('delivery', {
      realmId: request.realmId,
      // A type signJws does not sign falls to event_signing, which refuses it.
      purpose: purposeOf(request.typ),
      typ: request.typ,
      claims: request.claims,
      // A logout token's client algorithm (#1241). The signer takes an
      // ID-token algorithm for a logout token only, and refuses anything
      // else as a misuse.
      ...(request.algorithm === undefined
        ? {}
        : { algorithm: request.algorithm as SignJwsAlgorithm }),
    });
    return { token };
  }

  async function signEventToken(
    request: EventTokenRequest
  ): Promise<SignedEventToken> {
    if (
      !hybridSigning ||
      keepSignature === undefined ||
      (request.algorithm !== undefined &&
        PLAIN_ML_DSA_ALGORITHMS.includes(request.algorithm))
    ) {
      return signClassical(request);
    }
    const purpose = purposeOf(request.typ);
    let hybrid: HybridSignedEventToken;
    try {
      hybrid = await signer.signHybrid('delivery', {
        realmId: request.realmId,
        // The signer refuses a purpose it signs no hybrid token for.
        purpose:
          purpose === 'token_signing' ? 'token_signing' : 'event_signing',
        typ: request.typ,
        claims: request.claims,
        // A plain ML-DSA algorithm took the classical path above.
        ...(request.algorithm === undefined
          ? {}
          : { algorithm: request.algorithm as JwsKeyAlgorithm }),
      });
    } catch (error) {
      if (!isNoHybridSetRefusal(error)) throw error;
      return signClassical(request);
    }
    const nowSeconds = Math.floor(now() / 1000);
    const claimedExp = request.claims['exp'];
    // A logout token until its `exp`; a SET, which has none, for 24 hours.
    const exp =
      typeof claimedExp === 'number' && Number.isFinite(claimedExp)
        ? claimedExp
        : nowSeconds + SET_SIGNATURE_RETENTION_SECONDS;
    const ttlSeconds = exp - nowSeconds;
    if (ttlSeconds <= 0) {
      throw new Error('The event token expired as it was signed');
    }
    await keepSignature({
      realmId: request.realmId,
      token: hybrid,
      exp,
      ttlSeconds,
    });
    return {
      token: hybrid.token,
      pqcSignature: hybrid.pqcSignature,
      pqcAlg: hybrid.pqcAlg,
      ...(hybrid.pqcHbsSignature === undefined || hybrid.pqcHbsAlg === undefined
        ? {}
        : {
            pqcHbsSignature: hybrid.pqcHbsSignature,
            pqcHbsAlg: hybrid.pqcHbsAlg,
          }),
    };
  }

  return Object.freeze({
    signWebhook: (request) =>
      signer.signWebhook('delivery', {
        realmId: request.realmId,
        subscriptionId: request.subscriptionId,
        id: request.id,
        timestamp: request.timestamp,
        body: request.body,
      }),
    signEventToken,
    decrypt: async (request) =>
      new Uint8Array(
        await signer.decrypt('delivery', {
          realmId: request.realmId,
          ciphertext: request.ciphertext,
          context: request.context,
        })
      ),
  } satisfies DeliverySigner);
}

/**
 * Whether `error` is the signer's refusal of a hybrid token for a key with no
 * set yet (`NO_HYBRID_SET`, #1195), from this process's signer or a remote one.
 */
function isNoHybridSetRefusal(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const { code, reason } = error as {
    readonly code?: unknown;
    readonly reason?: unknown;
  };
  return code === 'SIGNER_REQUEST_REFUSED' && reason === 'NO_HYBRID_SET';
}
