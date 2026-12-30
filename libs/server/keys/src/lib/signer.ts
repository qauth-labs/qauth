import type {
  HybridSignedToken,
  MlDsaAlgorithm,
} from '@qauth-labs/core-crypto';
import type { JWK } from 'jose';

import type { SignerCaller } from './signer-policy';
import type {
  JwksPurpose,
  JwsSigningPurpose,
  VerificationKeyPurpose,
} from './signer-typ';

/**
 * The signer: the one component that uses a realm's private keys (ADR-019
 * Decision 9, issue #464).
 *
 * Every other component signs, encrypts and reads verification keys through
 * this interface. In a single deployment the signer runs in-process
 * (`createInProcessSigner`); in a distributed one the other roles reach it over
 * mutual TLS through a client with this same interface (#497).
 *
 * What the interface promises:
 *
 * - **No key leaves it.** No operation returns private key material or a key
 *   object. The one secret it hands out is the cookie HMAC secret, to the
 *   browser-facing role, as ADR-019 Decision 9 provides. A webhook secret is
 *   shown once, by the key factory that creates it, and never by the signer.
 * - **The signer names the issuer and the key.** It sets `iss` from the realm
 *   row and `kid` from the realm's active key. A caller cannot set either, so a
 *   compromised caller cannot mint a token for another issuer or under another
 *   key. A client assertion takes `iss` and `sub` from the upstream provider's
 *   configuration in the same way.
 * - **Each purpose signs only its own token types** (`JWS_TYP_BY_PURPOSE`).
 * - **Each call names its caller's role**, and the role's grants in
 *   `SIGNER_POLICY` decide whether the call runs. A compromised caller still
 *   gets signatures for the purposes its role may use, never a key.
 * - **Keys are never created here.** A realm without a key for the purpose gets
 *   a `SignerKeyNotFoundError`; creating keys is the key factory's job.
 *
 * Claim shaping stays with the caller: it passes the finished claims set,
 * `exp`, `aud`, `iat` and `sub` included, and the signer adds `iss`.
 */
export interface Signer {
  /**
   * Sign `claims` as a compact JWS with the realm's active key of `purpose`.
   *
   * The protected header is `alg`, `kid` and `typ`. The payload is `iss`, from
   * the realm row, followed by `claims`.
   *
   * @throws SignerAccessDeniedError when `caller` may not sign with `purpose`
   * @throws SignerRequestRefusedError when the purpose cannot sign `typ`, the
   *   algorithm does not fit the purpose, `claims` sets `iss`, the request
   *   carries a field the operation does not take (such as `kid`), or the
   *   claims are not a JSON object
   * @throws RealmIssuerNotFoundError when the realm does not exist or has no issuer
   * @throws SignerKeyNotFoundError when the realm has no active key of the
   *   purpose and algorithm
   * @throws KeyCustodyError (`KEY_DECRYPTION_FAILED`, `KEK_UNKNOWN_REF`,
   *   `KEK_UNAVAILABLE`, `KEK_ACCESS_DENIED`) when the key cannot be unwrapped.
   *   The signer never tries another key instead.
   */
  signJws(caller: SignerCaller, request: SignJwsRequest): Promise<string>;

  /**
   * Sign `claims` with one of the realm's hybrid sets: the
   * detached-parallel carrier of ADR-005. `token` is an ordinary compact JWS,
   * EdDSA or ES384 as the realm's classical key is (#1245), or RS256 where
   * the caller names it (#1235), whose protected header also names the
   * ML-DSA key (`pqc_alg`, `pqc_kid`); `pqcSignature` is the ML-DSA signature
   * over the same JWS signing input. `verifyHybrid` in
   * `@qauth-labs/core-crypto` checks both.
   *
   * Every JWS of a `token_signing` or `event_signing` key is hybrid while
   * hybrid signing is on (ADR-022 §5): access tokens, ID tokens, logout
   * tokens and ID-JAG assertions with a `token_signing` set, Security Event
   * Tokens with an `event_signing` set. Each classical key has its own set,
   * so an RS256 ID token never borrows the ML-DSA key of the realm's ES384
   * set.
   *
   * @throws SignerRequestRefusedError (`HYBRID_SIGNING_DISABLED`) when
   *   `HYBRID_SIGNING_ENABLED` is off: the ML-DSA-65 key is then never unwrapped
   * @throws SignerRequestRefusedError (`NO_HYBRID_SET`) when the realm's
   *   classical key that signs now belongs to no set: the realm moves to one
   *   (#1195, #1235), and its tokens are classical until the switch, signed
   *   with {@link signJws}
   * @throws SignerRequestRefusedError (`PURPOSE_NOT_ALLOWED`,
   *   `ALGORITHM_NOT_ALLOWED`) for another purpose than `token_signing` and
   *   `event_signing`, or an algorithm that leads no set of the purpose
   * @throws SignerKeyNotFoundError when the realm has no active classical
   *   key of the algorithm and ML-DSA key of the purpose that form one set
   * @throws the errors of {@link signJws} otherwise
   */
  signHybrid(
    caller: SignerCaller,
    request: SignHybridRequest
  ): Promise<HybridSignedToken>;

  /**
   * Sign a webhook message for one subscription (Standard Webhooks, symmetric
   * form): the value of its `webhook-signature` header. The subscription's
   * `active` secret signs, and during a rotation its `next` secret too, so
   * the header carries `v1,<base64>` signatures separated by a space, active
   * first, and a receiver that knows either secret verifies the message.
   *
   * The signature covers `id`, `timestamp` and the exact bytes of `body`.
   * Send the body as signed: a receiver verifies the raw body.
   *
   * @throws SignerAccessDeniedError when `caller` may not sign webhooks
   * @throws SignerRequestRefusedError when `id` holds a `.`, a space or a
   *   character outside printable ASCII, `timestamp` is not whole seconds,
   *   `body` is neither bytes nor well-formed text, or the request carries a
   *   field the operation does not take
   * @throws SignerKeyNotFoundError when the subscription has no active secret
   * @throws KeyCustodyError when a secret cannot be unwrapped
   */
  signWebhook(
    caller: SignerCaller,
    request: SignWebhookRequest
  ): Promise<string>;

  /**
   * Sign a client assertion for `private_key_jwt` toward an upstream provider
   * (RFC 7523 §2.2, RFC 7521 §4.2), with the active key QAuth holds for that
   * provider. `iss` and `sub` are the client id the provider's configuration
   * names, `aud` is `audience`, and the protected header is `alg`, `kid` and
   * `typ: client-authentication+jwt` (RFC 10070).
   *
   * @throws SignerAccessDeniedError when `caller` may not sign client assertions
   * @throws SignerRequestRefusedError when `claims` sets `iss`, `sub` or `aud`,
   *   lacks `exp` or `jti`, `audience` is not one string, the algorithm is
   *   not one the purpose signs with, or the request carries a field the
   *   operation does not take
   * @throws UpstreamClientNotFoundError when the realm has no configuration
   *   for the provider
   * @throws SignerKeyNotFoundError when the provider has no active key of the
   *   algorithm
   * @throws KeyCustodyError when the key cannot be unwrapped
   */
  signClientAssertion(
    caller: SignerCaller,
    request: SignClientAssertionRequest
  ): Promise<string>;

  /**
   * Sign an OID4VP request object (a JWT-Secured Authorization Request,
   * RFC 9101) with the realm's active `oid4vp_request_signing` key, the ES256
   * key the verifier's X.509 certificate names (#546, HAIP 1.0 §5.1).
   *
   * The protected header is `alg: ES256`, `typ: oauth-authz-req+jwt` and
   * `x5c`, the certificate chain the caller passes, leaf first. The payload is
   * `iss`, set to the request's `client_id` (RFC 9101 §4: the issuer of a
   * request object is its client), followed by `claims`. The signer checks
   * that the leaf certificate holds the public half of the key it signs with,
   * so a request object never carries a chain that names another key.
   *
   * @throws SignerAccessDeniedError when `caller` may not sign request objects
   * @throws SignerRequestRefusedError when `claims` sets `iss` or has no
   *   `client_id` string, the chain is not a list of base64 DER certificates,
   *   its leaf does not parse or holds another key than the realm's active
   *   one, or the request carries a field the operation does not take
   * @throws SignerKeyNotFoundError when the realm has no active ES256
   *   `oid4vp_request_signing` key
   * @throws KeyCustodyError when the key cannot be unwrapped
   */
  signRequestObject(
    caller: SignerCaller,
    request: SignRequestObjectRequest
  ): Promise<string>;

  /**
   * The realm's cookie HMAC secrets: the active one, which signs, and the most
   * recently retired one, which only verifies until its retention ends (#542).
   * Each call returns fresh buffers that belong to the caller.
   *
   * `options.kid` names a key a cookie was signed with (#493): when the key
   * list the signer holds names neither secret by it, the store is read again
   * (at most once a second), so a key another node started using since this
   * one last read is found. The answer may still name neither.
   *
   * @throws SignerKeyNotFoundError when the realm has no active `cookie_hmac` key
   * @throws SignerRequestRefusedError when `options` is not an object with at
   *   most a string `kid`
   */
  getCookieSecrets(
    caller: SignerCaller,
    realmId: string,
    options?: CookieSecretsOptions
  ): Promise<CookieSecrets>;

  /**
   * A key derived from the realm's active cookie HMAC secret for
   * `request.label` (#497, ADR-017 Decision 7): HKDF-SHA-256 (RFC 5869), the
   * secret as its input key, no salt, the label as `info`, 32 bytes
   * (`deriveCookieKey`). A keyed digest every process of the realm must agree
   * on is an HMAC under it, such as the failure ladder's identifier digest,
   * and the key makes no cookie: a role that holds it cannot sign one. Each
   * call returns a fresh buffer that belongs to the caller, and the `kid` of
   * the cookie key it comes from.
   *
   * @throws SignerKeyNotFoundError when the realm has no active `cookie_hmac` key
   * @throws SignerRequestRefusedError (`INVALID_LABEL`) when the label is not
   *   one of `COOKIE_DERIVED_KEY_LABELS`
   */
  getCookieDerivedKey(
    caller: SignerCaller,
    request: CookieDerivedKeyRequest
  ): Promise<CookieDerivedKey>;

  /**
   * Whether `request.mac` is the MAC of a signed cookie of the realm (#493):
   * HMAC-SHA-256 of `cookieMacInput` under the realm's current or previous
   * cookie key that `request.kid` names, compared in constant time. A `kid`
   * neither names makes the store be read again, as `getCookieSecrets` does
   * for one, and is `false` when it still names neither. A role that holds no
   * cookie key checks a cookie with it, and can make none.
   *
   * No caller of this release has a use for it since #711; the nodes of the
   * previous release call it during a rolling upgrade. Remove it in the next
   * release, with its wire path and its grants.
   *
   * @throws SignerKeyNotFoundError when the realm has no active `cookie_hmac` key
   * @throws SignerRequestRefusedError (`INVALID_COOKIE`) when a field is not
   *   of the signed cookie's format
   */
  verifyCookieMac(
    caller: SignerCaller,
    request: VerifyCookieMacRequest
  ): Promise<boolean>;

  /**
   * Encrypt `plaintext` with the realm's active `data_at_rest` key
   * (AES-256-GCM). The result names the key's `kid`, so it still decrypts after
   * a rotation, while the old key is retained. The format is `v1.<kid>.<iv>.<ciphertext>`;
   * the server-keys README describes it.
   *
   * @throws SignerKeyNotFoundError when the realm has no active `data_at_rest` key
   */
  encrypt(caller: SignerCaller, request: EncryptRequest): Promise<string>;

  /**
   * Decrypt what {@link encrypt} returned, with the key its `kid` names. An
   * `active` or `retired` key decrypts; a `next` key has encrypted nothing and
   * a `compromised` one is refused.
   *
   * @throws DataDecryptionError when the ciphertext is malformed, was made for
   *   another realm or `context`, or was changed
   * @throws SignerKeyNotFoundError when the realm holds no usable
   *   `data_at_rest` key with the ciphertext's `kid`
   */
  decrypt(caller: SignerCaller, request: DecryptRequest): Promise<Buffer>;

  /**
   * The public keys that may verify tokens of `purpose`: its `active` keys and
   * its `retired` keys still inside their publication window. A `next` key has
   * signed nothing and a `compromised` one verifies nothing, so neither is
   * listed. The ML-DSA keys of a hybrid pair are listed with the rest. The
   * purposes are `VERIFICATION_KEY_PURPOSES`: the `signJws` purposes, the
   * keys of plain ML-DSA tokens (`ml_dsa_token_signing`, #1241) and the
   * OID4VP request key.
   */
  getVerificationKeys(
    caller: SignerCaller,
    realmId: string,
    purpose: VerificationKeyPurpose
  ): Promise<readonly VerificationKey[]>;

  /**
   * The realm's JWKS (RFC 7517 §5): every published key of
   * `REALM_JWKS_PURPOSES` (`token_signing` and, since #1241,
   * `ml_dsa_token_signing`) inside its publication window, `next` keys included,
   * so relying parties learn a key before it signs. Never a `compromised` key.
   * The order is fixed, so every node returns the same document.
   *
   * With `purpose`, the key set of that purpose alone, by the same rules:
   * `event_signing` is the SSF transmitter's JWKS, which SET receivers read
   * (`JWKS_PURPOSES`). `token_signing` is the realm JWKS.
   *
   * @throws SignerRequestRefusedError (`PURPOSE_NOT_ALLOWED`) for a purpose
   *   no JWKS is served for
   */
  getJwks(
    caller: SignerCaller,
    realmId: string,
    purpose?: JwksPurpose
  ): Promise<RealmJwks>;

  /**
   * The JWKS of the keys QAuth signs client assertions with toward one
   * upstream provider: what the provider registers, or fetches from a
   * `jwks_uri`. The same window rules as {@link getJwks}: `next` keys are
   * listed before they sign, retired keys until their window closes, a
   * `compromised` key never. Empty when the provider has no key.
   */
  getUpstreamJwks(
    caller: SignerCaller,
    realmId: string,
    providerId: string
  ): Promise<RealmJwks>;
}

/**
 * The classical JWS algorithms `signJws` and `signClientAssertion` sign with.
 * The second key of a hybrid pair signs only through `signHybrid`; a plain
 * ML-DSA token is a {@link SignJwsAlgorithm} (#1241).
 */
export type JwsKeyAlgorithm = 'EdDSA' | 'RS256' | 'ES256' | 'ES384';

/**
 * The algorithms `signJws` signs with: the classical ones, and for
 * `token_signing` the ML-DSA parameter sets, each signed alone by the realm's
 * `ml_dsa_token_signing` key of it, never by a hybrid pair's key (#1241).
 */
export type SignJwsAlgorithm = JwsKeyAlgorithm | MlDsaAlgorithm;

/** Input of {@link Signer.signJws}. */
export interface SignJwsRequest {
  readonly realmId: string;
  readonly purpose: JwsSigningPurpose;
  /**
   * The owner of a scoped key. Every purpose `signJws` serves is unscoped, so
   * a scope id is refused; the scoped purposes have their own operations,
   * `signWebhook` and `signClientAssertion`.
   */
  readonly scopeId?: string | null;
  /** The token type. It must be one that `purpose` signs (`JWS_TYP_BY_PURPOSE`). */
  readonly typ: string;
  /**
   * The algorithm of the key to sign with. Defaults to the realm's classical
   * key's for `token_signing` and `event_signing`, `EdDSA` or `ES384` (#1245),
   * to the realm's ID-token algorithm for a logout token (`idTokenAlgorithm`),
   * and to the purpose's default algorithm otherwise. An ID token for a
   * client that registered `id_token_signed_response_alg=RS256` passes
   * `RS256`, and that client's logout tokens too.
   *
   * An ML-DSA parameter set (#1241) is taken for `token_signing` only, for an
   * access token, an ID token or a logout token (`ML_DSA_TOKEN_TYPS`), and
   * only where `SIGNING_ALGORITHM_MODE` enables it: the token is a plain
   * ML-DSA JWS signed by the realm's active `ml_dsa_token_signing` key of
   * that parameter set. A logout token takes any of `ID_TOKEN_ALGORITHMS`.
   */
  readonly algorithm?: SignJwsAlgorithm;
  /** The claims set, without `iss`. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Input of {@link Signer.signHybrid}. */
export interface SignHybridRequest {
  readonly realmId: string;
  /**
   * The purpose whose set signs: `token_signing`, the default, or
   * `event_signing` for a Security Event Token (#1235).
   */
  readonly purpose?: 'token_signing' | 'event_signing';
  /** The token type. It must be one that the purpose signs. */
  readonly typ: string;
  /**
   * The classical algorithm of the set to sign with (#1235): `RS256` for an
   * ID token of a realm that signs them in RS256, or of a client that
   * registered it, and for that client's logout tokens. Defaults to the
   * purpose's classical key, EdDSA or ES384 (#1245), and for a logout token
   * to the realm's ID-token algorithm (`idTokenAlgorithm`). An ML-DSA
   * algorithm is refused: a plain ML-DSA token is signed through `signJws`.
   */
  readonly algorithm?: JwsKeyAlgorithm;
  /** The claims set, without `iss`. */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Input of {@link Signer.signWebhook}. */
export interface SignWebhookRequest {
  readonly realmId: string;
  /** The subscription whose secrets sign: the `scope_id` of its `webhook_signing` keys. */
  readonly subscriptionId: string;
  /** The `webhook-id` header: the event's stable id, the same on every retry. */
  readonly id: string;
  /** The `webhook-timestamp` header: when this attempt is sent, in whole seconds since the epoch. */
  readonly timestamp: number;
  /** The payload as sent: its bytes, or text that is sent as UTF-8. */
  readonly body: Uint8Array | string;
}

/** Input of {@link Signer.signClientAssertion}. */
export interface SignClientAssertionRequest {
  readonly realmId: string;
  /** The upstream provider: the `scope_id` of its `upstream_client_assertion` keys. */
  readonly providerId: string;
  /**
   * The `aud` claim: the upstream authorization server's issuer identifier,
   * its sole value (RFC 10070).
   */
  readonly audience: string;
  /**
   * The algorithm of the key to sign with, the one registered with the
   * provider. Defaults to the purpose's default algorithm (`RS256`).
   */
  readonly algorithm?: JwsKeyAlgorithm;
  /**
   * The other claims, `exp` and `jti` among them (RFC 7523 §3, OpenID Connect
   * Core §9), without `iss`, `sub` or `aud`.
   */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** Input of {@link Signer.signRequestObject}. */
export interface SignRequestObjectRequest {
  readonly realmId: string;
  /**
   * The `x5c` header value: the verifier's certificate chain as base64 DER
   * (RFC 7515 §4.1.6, the standard alphabet), leaf first, without its trust
   * anchor. It is public configuration; the signer checks only that the leaf
   * holds its key's public half, and the wallet validates the chain.
   */
  readonly certificateChain: readonly string[];
  /**
   * The authorization request parameters and the time claims, `client_id`
   * among them, without `iss`: the signer sets `iss` to `client_id`.
   */
  readonly claims: Readonly<Record<string, unknown>>;
}

/** One cookie HMAC secret and the `kid` of the key that holds it. */
export interface CookieSecret {
  readonly kid: string;
  /** The secret. A fresh buffer that belongs to the caller. */
  readonly secret: Buffer;
}

/** Options of {@link Signer.getCookieSecrets}. */
export interface CookieSecretsOptions {
  /** The key a cookie names: the store is read again when the signer's list lacks it. */
  readonly kid?: string;
}

/** What {@link Signer.getCookieSecrets} returns. */
export interface CookieSecrets {
  /** Signs new cookies and verifies them. */
  readonly current: CookieSecret;
  /** Only verifies cookies signed before the last rotation. `null` when there is none. */
  readonly previous: CookieSecret | null;
}

/** Input of {@link Signer.getCookieDerivedKey}. */
export interface CookieDerivedKeyRequest {
  readonly realmId: string;
  /** What the key is for: a label of `COOKIE_DERIVED_KEY_LABELS`. */
  readonly label: string;
}

/** What {@link Signer.getCookieDerivedKey} returns. */
export interface CookieDerivedKey {
  /** The `kid` of the cookie key it is derived from. */
  readonly kid: string;
  /** The derived key, 32 bytes. A fresh buffer that belongs to the caller. */
  readonly key: Buffer;
}

/** Input of {@link Signer.verifyCookieMac}: a signed cookie value's parts. */
export interface VerifyCookieMacRequest {
  readonly realmId: string;
  /** The cookie's name. */
  readonly cookieName: string;
  /** The cookie key the value names. */
  readonly kid: string;
  /** The value's content. */
  readonly payload: string;
  /** The value's MAC, base64url. */
  readonly mac: string;
}

/** Input of {@link Signer.encrypt}. */
export interface EncryptRequest {
  readonly realmId: string;
  readonly plaintext: Uint8Array;
  /**
   * What the ciphertext belongs to, such as a table, column and row id. It is
   * authenticated, not stored: decrypting needs the same value, so a
   * ciphertext copied to another row fails to decrypt. Defaults to the empty
   * string.
   */
  readonly context?: string;
}

/** Input of {@link Signer.decrypt}. */
export interface DecryptRequest {
  readonly realmId: string;
  /** What {@link Signer.encrypt} returned. */
  readonly ciphertext: string;
  /** The `context` the ciphertext was made with. */
  readonly context?: string;
}

/** A key that may verify, as {@link Signer.getVerificationKeys} returns it. */
export interface VerificationKey {
  readonly kid: string;
  /**
   * `EdDSA`, `ES384`, `RS256`, `ES256`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`
   * or `SLH-DSA-SHA2-128f`.
   */
  readonly algorithm: string;
  readonly status: 'active' | 'retired';
  /** The public JWK with `kid`, `alg` and `use`. Never a private member. */
  readonly publicJwk: JWK;
  /**
   * The hybrid set the key belongs to (#1248): the same id on each key of a
   * set, so a verifier finds the set of a token's `kid` and the signatures
   * it makes. `null` for a key outside a set (#1195), whose set makes no
   * other signature; absent where the store did not read it, which tells
   * nothing, so a reader then fails closed.
   */
  readonly pairId?: string | null;
}

/** A JWK Set (RFC 7517 §5). */
export interface RealmJwks {
  readonly keys: readonly JWK[];
}

/**
 * Every operation of {@link Signer}. The policy table, the remote signer's
 * routes (#497) and the test that no operation returns key material all
 * enumerate this list, and a type check keeps it equal to the interface.
 */
export const SIGNER_OPERATIONS = Object.freeze([
  'signJws',
  'signHybrid',
  'signWebhook',
  'signClientAssertion',
  'signRequestObject',
  'getCookieSecrets',
  'getCookieDerivedKey',
  'verifyCookieMac',
  'encrypt',
  'decrypt',
  'getVerificationKeys',
  'getJwks',
  'getUpstreamJwks',
] as const satisfies readonly (keyof Signer)[]);

/** An operation of {@link Signer}. */
export type SignerOperation = (typeof SIGNER_OPERATIONS)[number];

// Fails to compile when the interface gains an operation the list lacks.
type MissingOperation = Exclude<keyof Signer, SignerOperation>;
const everyOperationListed: [MissingOperation] extends [never]
  ? true
  : MissingOperation = true;
void everyOperationListed;
