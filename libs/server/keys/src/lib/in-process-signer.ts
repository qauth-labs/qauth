import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  timingSafeEqual,
  X509Certificate,
} from 'node:crypto';

import {
  extractJwsSigningInput,
  getSignatureBackend,
  type HybridSignedToken,
  isMlDsaAlgorithm,
  isPqcAlgorithm,
  isPqcHbsAlgorithm,
  type MlDsaAlgorithm,
  type MlDsaKey,
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_HEADER_KID_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  PQC_HEADER_VERSION_MEMBER,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
  type PqcAlgorithm,
  type PqcHbsAlgorithm,
  type SignatureAlgorithm,
  signMlDsaJwsWith,
  SLH_DSA_LENGTHS,
  type SlhDsaKey,
} from '@qauth-labs/core-crypto';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { type JWTPayload, SignJWT } from 'jose';

import type { KeyIdentity } from './aad';
import { actChainTokenClaimsProblem } from './act-chain-token-claims';
import { BoundedCache } from './bounded-cache';
import {
  COOKIE_KID_PATTERN,
  COOKIE_MAC_PATTERN,
  COOKIE_NAME_PATTERN,
  cookieMacInput,
  deriveCookieKey,
  isCookieDerivedKeyLabel,
  MAX_COOKIE_PAYLOAD_LENGTH,
} from './cookie-derivation';
import {
  bufferSource,
  isDataKid,
  openData,
  parseDataEnvelope,
  resolveDataContext,
  sealData,
} from './data-at-rest';
import { openKeyMaterial } from './envelope';
import { KeyDecryptionError } from './errors';
import { eventTokenClaimsProblem, isEventTokenTyp } from './event-token-claims';
import type { KekProvider } from './kek-provider';
import { isScopeId, MAX_SCOPE_ID_LENGTH } from './key-factory';
import { HYBRID_MODE_REQUIRED } from './key-generation';
import {
  defaultAlgorithmOf,
  isLeadAlgorithm,
  KEY_PURPOSES,
  type KeyPurpose,
  type KeyPurposeDefinition,
  leadAlgorithmsOf,
  leadsHybridSet,
} from './key-purposes';
import type { KidDenylistView } from './kid-denylist';
import {
  DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS,
  describePurpose,
  isPublishedAt,
  jwksPurposesOf,
  publicJwkOf,
  publicKeyIdentity,
  realmJwksOf,
  resolveRealmId,
  sortForPublication,
  verificationKeysOf,
} from './published-keys';
import type {
  CookieDerivedKey,
  CookieDerivedKeyRequest,
  CookieSecret,
  CookieSecrets,
  CookieSecretsOptions,
  DecryptRequest,
  EncryptRequest,
  JwsKeyAlgorithm,
  RealmJwks,
  SignClientAssertionRequest,
  Signer,
  SignerOperation,
  SignHybridRequest,
  SignJwsRequest,
  SignRequestObjectRequest,
  SignWebhookRequest,
  VerificationKey,
  VerifyCookieMacRequest,
} from './signer';
import {
  RealmIssuerNotFoundError,
  SignerAccessDeniedError,
  SignerKeyNotFoundError,
  SignerRequestRefusedError,
  UpstreamClientNotFoundError,
} from './signer-errors';
import type {
  PublicKeyRecord,
  SignerKeyRecord,
  SignerKeyStore,
  UpstreamClientRecord,
  WrappedSignerKey,
} from './signer-key-store';
import {
  isSignerCallAllowed,
  isSignerCaller,
  type SignerCaller,
} from './signer-policy';
import {
  CLIENT_ASSERTION_TYP,
  ID_TOKEN_ALGORITHMS,
  idTokenAlgorithm,
  isIdTokenAlgorithm,
  isJwsSigningPurpose,
  isTypAllowed,
  isVerificationKeyPurpose,
  JWS_TYP_BY_PURPOSE,
  type JwsSigningPurpose,
  type JwsTyp,
  ML_DSA_TOKEN_TYPS,
  OID4VP_REQUEST_OBJECT_TYP,
} from './signer-typ';
import {
  formatWebhookSignature,
  isWebhookId,
  isWebhookTimestamp,
  MAX_WEBHOOK_ID_LENGTH,
  webhookSignedContent,
} from './webhook-signature';

/**
 * The in-process signer (ADR-019 Decision 9, issue #464): the {@link Signer}
 * of a single deployment, where every role shares the signer's process.
 *
 * ## Keys in memory
 *
 * A key is read and unwrapped the first time an operation needs it, then kept
 * in memory, unwrapped, under a size limit ({@link DEFAULT_SIGNER_KEY_CACHE_SIZE}).
 * Signing and encryption keys are imported as non-extractable WebCrypto keys,
 * so not even this module can export them again. The plaintext material is
 * zeroed as soon as the key is imported; the ML-DSA backends take their seed
 * as a base64url string, a copy that cannot be zeroed.
 *
 * Which key is active is read from the store at most once per refresh
 * interval ({@link DEFAULT_SIGNER_REFRESH_INTERVAL_MS}) per realm, purpose
 * and scope, so a signature with a warm cache runs no database query. A
 * rotation (#542) is seen within one interval; until then the old key, which
 * stays published and verifiable, keeps signing. When the key list changes,
 * the node reads its published keys again, so it never signs with a key its
 * own verification set does not list. Two nodes can still disagree for up to
 * one interval, which the rotation's schedule must allow for. A change made
 * on this process need not wait for it: once it commits, the signer's wiring
 * drops the list it changed ({@link SignerKeyLists.drop}, #1122), and the
 * next call reads it again. A key marked
 * `compromised` likewise stops signing, decrypting and appearing in the JWKS
 * at each node's next read. An emergency retirement (#551) does not wait for
 * it: with the node's copy of the `kid` denylist ({@link
 * InProcessSignerOptions.keyDenylist}), every list cached before the
 * denylist changed is read again on the next call, and a denied `kid` never
 * signs, verifies or is published. A token whose key the denylist names by
 * the time it is signed, as when the retirement lands while the key loads, is
 * dropped, and the key picked again. The realm's issuer never changes once
 * set, so it is read once.
 *
 * ## What it never does
 *
 * - It never creates a key. A missing key is a {@link SignerKeyNotFoundError}.
 * - It never falls back to another key. A key that does not unwrap gives the
 *   key-custody error of the KEK provider, and the call fails.
 * - It never returns key material or a key object, and never puts either in
 *   an error or a log line. The cookie HMAC secret is the one secret it hands
 *   out, as a fresh copy. A webhook secret is imported as a non-extractable
 *   HMAC key and only signs.
 *
 * ## Scoped keys
 *
 * A webhook subscription's secrets and an upstream provider's client-assertion
 * keys are read per realm, purpose and scope, under the same refresh interval,
 * and unwrapped under the scope they belong to: a row moved to another
 * subscription or provider does not open. The client id an assertion names is
 * read from the provider's configuration at most once per interval; a provider
 * that has none is read again on the next call. A rotation, or a deletion with
 * the subscription or provider, reaches a node within one interval.
 */

/** The default size limit of the unwrapped-key cache, in keys. */
export const DEFAULT_SIGNER_KEY_CACHE_SIZE = 256;

/** The default time a key lookup is trusted before the store is asked again, in ms. */
export const DEFAULT_SIGNER_REFRESH_INTERVAL_MS =
  DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS;

/**
 * The least time between two reads that a `decrypt` miss forces, per realm
 * and purpose, in ms. A ciphertext naming a key the cached list lacks reads
 * the list again, but a run of them does not each cost a query.
 */
const MIN_FORCED_READ_INTERVAL_MS = 1_000;

/**
 * How many times a token signature picks its key, when the denylist names the
 * key it picked before the token is handed out (#551): an emergency
 * retirement can land while the key loads. Each pick reads the key list under
 * the denylist's new revision, so the second finds the replacement; the third
 * allows for one more retirement meanwhile.
 */
const SIGNING_KEY_PICKS = 3;

/** Options of {@link createInProcessSigner}. */
export interface InProcessSignerOptions {
  /** Where the keys and realms are read. See {@link SignerKeyStore}. */
  readonly store: SignerKeyStore;
  /** Unwraps each key's data key. */
  readonly kekProvider: KekProvider;
  /**
   * The signature algorithms `SIGNING_ALGORITHM_MODE` enables
   * (`cryptoEnv.enabledSignatureAlgorithms`). They gate the ML-DSA backends.
   */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /**
   * `HYBRID_SIGNING_ENABLED`. When off, `signHybrid` is refused and no
   * hybrid pair's ML-DSA private key is ever unwrapped (ADR-005, #248 F10).
   * A plain ML-DSA token's key (`ml_dsa_token_signing`, #1241) does not
   * depend on it: `SIGNING_ALGORITHM_MODE` gates its parameter set, and a
   * realm holds one only once the operator created it.
   */
  readonly hybridSigning: boolean;
  /** The most unwrapped keys held at once. Defaults to {@link DEFAULT_SIGNER_KEY_CACHE_SIZE}. */
  readonly keyCacheSize?: number;
  /**
   * How long a key lookup is trusted, in ms. Defaults to
   * {@link DEFAULT_SIGNER_REFRESH_INTERVAL_MS}; `0` reads the store on every
   * call.
   */
  readonly refreshIntervalMs?: number;
  /**
   * The node's copy of the `kid` denylist (#551). When its revision changes,
   * every key list cached before is read again on the next call, and a
   * denied `kid` is left out of every list. Without it, a compromised key
   * goes at the next refresh.
   */
  readonly keyDenylist?: KidDenylistView;
  /** The clock, in epoch ms. Defaults to `Date.now`. */
  readonly now?: () => number;
  /**
   * Makes the hash-based signature of a hybrid token whose key set has an
   * SLH-DSA key (#1248): the deployment's signing pool, which signs off the
   * event loop and refuses with a 503 when the realm's queue is full
   * (`createSlhDsaSigningPool`). Without it, the SLH-DSA backend of the
   * crypto library signs, on libuv's thread pool: for tests and tools only.
   */
  readonly hashBasedSigner?: HashBasedSigner;
}

/**
 * What makes the SLH-DSA signature of a hybrid token (#1248, ADR-022): the
 * signing pool, or a stand-in.
 */
export interface HashBasedSigner {
  /**
   * Sign `message` with `key` for `realmId`. The signature waits in the queue
   * that `caller`, the service role that asked for the token, has for the
   * realm.
   *
   * @returns the signature's bytes
   * @throws whatever refuses the signature, such as a full queue; the token
   *   is then not issued
   */
  sign(
    realmId: string,
    key: SlhDsaKey,
    message: Uint8Array,
    caller?: SignerCaller
  ): Promise<Uint8Array>;
  /**
   * Throw what {@link sign} would, when it would refuse a signature now for
   * want of room: asked before the token's other signatures are made, so a
   * refused call costs none of them. Absent: never refused ahead.
   */
  assertRoom?(realmId: string, caller: SignerCaller): void;
}

/**
 * The hold on an in-process signer's key lists that only its wiring gets
 * ({@link createInProcessSignerWithKeyLists}, #1122). It is not part of the
 * {@link Signer}: no caller of the signer reaches it, and neither does
 * another process.
 */
export interface SignerKeyLists {
  /**
   * Drop the realm's key list of `purpose` and `scopeId`, so the next call
   * that needs it reads it again. Call it once a change to those keys has
   * committed, such as an import or a switch of a provider's client-assertion
   * key: the signer would otherwise go on with the list it read before, an
   * empty one included, until the refresh interval ends. A read that started
   * before the drop is not shared with a later call, and its answer is not
   * kept. The first read after the drop finds no earlier list, so it reads
   * the realm's published keys again too, as a first read does.
   *
   * @throws SignerRequestRefusedError (`INVALID_REALM_ID`, `INVALID_SCOPE_ID`)
   *   for a realm id or a scope id the signer refuses
   */
  drop(realmId: string, purpose: KeyPurpose, scopeId: string | null): void;
}

/** What {@link createInProcessSignerWithKeyLists} answers. */
export interface InProcessSignerWithKeyLists {
  readonly signer: Signer;
  readonly keyLists: SignerKeyLists;
}

/**
 * An unwrapped key, as the cache holds it. `hmac` is the cookie HMAC secret,
 * which the signer hands out; `hmac-key` is any other HMAC secret, which only
 * signs. A `jws` key of the OID4VP request purpose carries the identity of its
 * public half (`publicKeyIdentity`), which `signRequestObject` compares with
 * the certificate it is asked to name.
 */
type LoadedKey =
  | {
      readonly kind: 'jws';
      readonly key: CryptoKey;
      readonly publicIdentity?: Readonly<Record<string, string>>;
    }
  | { readonly kind: 'ml-dsa'; readonly key: MlDsaKey }
  | { readonly kind: 'slh-dsa'; readonly key: SlhDsaKey }
  | { readonly kind: 'hmac'; readonly secret: Buffer }
  | { readonly kind: 'hmac-key'; readonly key: CryptoKey }
  | { readonly kind: 'aes'; readonly key: CryptoKey };

/**
 * A store answer, when it was read, and, for a key list, the denylist
 * revision it was read under.
 */
interface Timed<T> {
  readonly value: T;
  readonly readAt: number;
  readonly revision?: number;
}

/** A realm's key list, as the cache holds it: read under a denylist revision. */
interface RevisedTimed<T> extends Timed<T> {
  readonly revision: number;
}

/**
 * Whether an answer read at `readAt` under `revision` may replace `current`:
 * a newer revision always does, an older one never, and within one revision
 * the later read does.
 */
function replaces(
  current: RevisedTimed<unknown> | undefined,
  readAt: number,
  revision: number
) {
  if (current === undefined || current.revision < revision) return true;
  return current.revision === revision && current.readAt <= readAt;
}

/** A realm's key list, and whether a forced read (a miss on a named key) read it. */
interface KeyList extends RevisedTimed<readonly SignerKeyRecord[]> {
  readonly forced: boolean;
}

/** The fields each operation's request takes. Any other field is refused. */
const REQUEST_FIELDS = {
  signJws: ['realmId', 'purpose', 'scopeId', 'typ', 'algorithm', 'claims'],
  signHybrid: ['realmId', 'purpose', 'typ', 'algorithm', 'claims'],
  signWebhook: ['realmId', 'subscriptionId', 'id', 'timestamp', 'body'],
  signClientAssertion: [
    'realmId',
    'providerId',
    'audience',
    'algorithm',
    'claims',
  ],
  signRequestObject: ['realmId', 'certificateChain', 'claims'],
  encrypt: ['realmId', 'plaintext', 'context'],
  decrypt: ['realmId', 'ciphertext', 'context'],
  getCookieDerivedKey: ['realmId', 'label'],
  verifyCookieMac: ['realmId', 'cookieName', 'kid', 'payload', 'mac'],
} as const satisfies Partial<Record<SignerOperation, readonly string[]>>;

/** The algorithms `signJws` signs with, and their WebCrypto import parameters. */
const JWS_IMPORT_PARAMS: Readonly<
  Record<JwsKeyAlgorithm, Parameters<SubtleCrypto['importKey']>[2]>
> = Object.freeze({
  EdDSA: { name: 'Ed25519' },
  RS256: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  ES256: { name: 'ECDSA', namedCurve: 'P-256' },
  ES384: { name: 'ECDSA', namedCurve: 'P-384' },
});

/** The claims the signer sets on a client assertion. */
const CLIENT_ASSERTION_RESERVED_CLAIMS = ['iss', 'sub', 'aud'] as const;

/** The longest client-assertion audience the signer accepts. */
const MAX_AUDIENCE_LENGTH = 2048;

/** The most certificates a request object's `x5c` carries (a leaf and its intermediates). */
export const MAX_REQUEST_OBJECT_CHAIN_LENGTH = 10;

/** The longest base64 certificate the signer accepts in a request object's `x5c`. */
export const MAX_REQUEST_OBJECT_CERTIFICATE_LENGTH = 16_384;

/** RFC 7515 §4.1.6: `x5c` members are base64, not base64url, with padding. */
const STANDARD_BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isJwsKeyAlgorithm(value: unknown): value is JwsKeyAlgorithm {
  return typeof value === 'string' && Object.hasOwn(JWS_IMPORT_PARAMS, value);
}

/**
 * Create the in-process signer of a deployment.
 *
 * @throws InvalidConfigurationError when hybrid signing is on and
 *   `SIGNING_ALGORITHM_MODE` does not enable ML-DSA-65, or a cache option is
 *   out of range
 */
export function createInProcessSigner(options: InProcessSignerOptions): Signer {
  return createInProcessSignerWithKeyLists(options).signer;
}

/**
 * Create the in-process signer of a deployment, with the hold on its key
 * lists ({@link SignerKeyLists}) that the signer's wiring uses to drop a list
 * a committed change made stale (#1122).
 *
 * @throws as {@link createInProcessSigner}
 */
export function createInProcessSignerWithKeyLists(
  options: InProcessSignerOptions
): InProcessSignerWithKeyLists {
  const { store, kekProvider, enabledSignatureAlgorithms } = options;
  // Strict, so a string 'false' from an untyped configuration path stays off.
  const hybridSigning = options.hybridSigning === true;
  const now = options.now ?? Date.now;
  const refreshIntervalMs =
    options.refreshIntervalMs ?? DEFAULT_SIGNER_REFRESH_INTERVAL_MS;
  const keyCacheSize = options.keyCacheSize ?? DEFAULT_SIGNER_KEY_CACHE_SIZE;
  // The crypto library's SLH-DSA backend when no pool is given (#1248).
  const hashBasedSigner: HashBasedSigner = options.hashBasedSigner ?? {
    sign: (_realmId, key, message) =>
      getSignatureBackend(key.alg, enabledSignatureAlgorithms).sign(
        key,
        message
      ),
  };

  if (hybridSigning && !enabledSignatureAlgorithms.includes('ML-DSA-65')) {
    throw new InvalidConfigurationError(HYBRID_MODE_REQUIRED);
  }
  if (!Number.isFinite(refreshIntervalMs) || refreshIntervalMs < 0) {
    throw new InvalidConfigurationError(
      'The signer refresh interval is a non-negative number of ms'
    );
  }
  if (!Number.isSafeInteger(keyCacheSize) || keyCacheSize < 1) {
    throw new InvalidConfigurationError(
      'The signer key cache size is a positive integer'
    );
  }

  // A key pushed out of the cache is dropped, not zeroed or destroyed: a call
  // that is still waiting on it would otherwise sign with, or copy, a cleared
  // key.
  const keys = new BoundedCache<string, LoadedKey>(keyCacheSize);
  const pendingKeys = new Map<string, Promise<LoadedKey>>();
  const keyLists = new BoundedCache<string, KeyList>(keyCacheSize);
  const publicLists = new BoundedCache<
    string,
    RevisedTimed<readonly PublicKeyRecord[]>
  >(keyCacheSize);
  // Raised each time a key-list read drops a realm's published keys, so a
  // published-key read already running cannot store its older answer. A plain
  // map: an evicted count would restart at 0 and let that read in. An entry
  // lives only until the next stored read.
  const publicGenerations = new Map<string, number>();
  // How many times each key-list slot was dropped (#1122). A read keeps its
  // answer only when the count has not moved since it started, and a later
  // call never joins a read from before a drop. A plain map, and an entry is
  // never removed: a count back at 0 would let a read from before the drop
  // keep its answer. It holds one entry per realm, purpose and scope that a
  // committed change on this process dropped.
  const keyListDrops = new Map<string, number>();
  // One store read per slot at a time: concurrent callers share it.
  const pendingReads = new Map<string, Promise<unknown>>();
  const issuers = new BoundedCache<string, string>(keyCacheSize);
  const upstreamClients = new BoundedCache<string, Timed<UpstreamClientRecord>>(
    keyCacheSize
  );

  const keyDenylist = options.keyDenylist;

  /** The denylist revision now: a list read under another is not trusted. */
  function denylistRevision(): number {
    return keyDenylist?.revision() ?? 0;
  }

  /** `records` without a `kid` the realm denies. */
  function withoutDenied<T extends { readonly kid: string }>(
    realmId: string,
    records: readonly T[]
  ): readonly T[] {
    if (keyDenylist === undefined) return Object.freeze([...records]);
    return Object.freeze(
      records.filter((record) => !keyDenylist.isDenied(realmId, record.kid))
    );
  }

  /**
   * Whether the denylist names one of `records` now. A token signed with a key
   * picked before the denylist named it is never handed out: the caller picks
   * again, up to {@link SIGNING_KEY_PICKS} times, then fails.
   */
  function deniedNow(
    realmId: string,
    records: readonly { readonly kid: string }[]
  ): boolean {
    return (
      keyDenylist !== undefined &&
      records.some((record) => keyDenylist.isDenied(realmId, record.kid))
    );
  }

  function isFresh(entry: Timed<unknown> | undefined): boolean {
    return (
      entry !== undefined &&
      (entry.revision === undefined || entry.revision === denylistRevision()) &&
      now() - entry.readAt < refreshIntervalMs
    );
  }

  /** The realm's issuer, read once. */
  async function realmIssuer(realmId: string): Promise<string> {
    const cached = issuers.get(realmId);
    if (cached !== undefined) return cached;
    const issuer = await store.findRealmIssuer(realmId);
    if (typeof issuer !== 'string' || issuer.length === 0) {
      throw new RealmIssuerNotFoundError(realmId);
    }
    issuers.set(realmId, issuer);
    return issuer;
  }

  /**
   * Run `read` once for `slot` however many callers ask while it runs. The
   * time is taken before the read, so an answer is never trusted for longer
   * than the interval since the store was asked.
   */
  function sharedRead<T>(
    slot: string,
    read: (readAt: number) => Promise<T>
  ): Promise<T> {
    let pending = pendingReads.get(slot) as Promise<T> | undefined;
    if (pending === undefined) {
      pending = read(now()).finally(() => pendingReads.delete(slot));
      pendingReads.set(slot, pending);
    }
    return pending;
  }

  /**
   * Every key of the realm's purpose and scope, read at most once per refresh
   * interval. `forceRead` reads again sooner, but not twice within
   * {@link MIN_FORCED_READ_INTERVAL_MS}: only a list another forced read made
   * is trusted for that long. A list any other read made, however young, may
   * predate the key the caller names, so a forced read never takes it (#493).
   */
  async function listKeys(
    realmId: string,
    purpose: KeyPurpose,
    scopeId: string | null,
    forceRead = false
  ): Promise<readonly SignerKeyRecord[]> {
    const slot = keyListSlot(realmId, purpose, scopeId);
    const revision = denylistRevision();
    const drops = keyListDrops.get(slot) ?? 0;
    const cached = keyLists.get(slot);
    if (cached !== undefined && cached.revision === revision) {
      const age = now() - cached.readAt;
      const trusted = !forceRead
        ? refreshIntervalMs
        : cached.forced
          ? Math.min(MIN_FORCED_READ_INTERVAL_MS, refreshIntervalMs)
          : 0;
      if (age < trusted) {
        return cached.value;
      }
    }
    // A read shared across a denylist change or a drop would hand a caller
    // after it a list read before it.
    return sharedRead(
      `${slot}\u0000${revision}\u0000${drops}`,
      async (readAt) => {
        const value = withoutDenied(
          realmId,
          await store.listKeys(realmId, { purpose, scopeId })
        );
        // Dropped while it ran: the list may predate the change, so its caller
        // alone gets it. It may also postdate it, and its caller may sign with
        // a key it names: read the published keys again, as for a changed list.
        if ((keyListDrops.get(slot) ?? 0) !== drops) {
          publicLists.delete(realmId);
          publicGenerations.set(
            realmId,
            (publicGenerations.get(realmId) ?? 0) + 1
          );
          return value;
        }
        const current = keyLists.get(slot);
        if (replaces(current, readAt, revision)) {
          // A key changed status, or there is no earlier list to compare (a
          // first read, or one evicted): the published keys this node holds may
          // be older than this list, so read them again too. Otherwise this node
          // could sign with a key its own verification set still calls `next`.
          if (current === undefined || !sameKeys(current.value, value)) {
            publicLists.delete(realmId);
            publicGenerations.set(
              realmId,
              (publicGenerations.get(realmId) ?? 0) + 1
            );
          }
          keyLists.set(slot, { value, readAt, revision, forced: forceRead });
        }
        return value;
      }
    );
  }

  /**
   * The realm's configuration for `providerId`, read at most once per
   * refresh interval: its client id, and its assertion issuer when it names
   * one. A provider without a client id, or with an assertion issuer that is
   * not a non-empty string, is not kept, so its configuration is used as
   * soon as it is whole.
   */
  async function upstreamClient(
    realmId: string,
    providerId: string
  ): Promise<UpstreamClientRecord> {
    const slot = `upstream\u0000${realmId}\u0000${providerId}`;
    const cached = upstreamClients.get(slot);
    if (cached !== undefined && isFresh(cached)) return cached.value;
    const record = await sharedRead(slot, async (readAt) => {
      const found = await store.findUpstreamClient(realmId, providerId);
      const issuer = found?.assertionIssuer;
      if (
        found === undefined ||
        typeof found.clientId !== 'string' ||
        found.clientId === '' ||
        (issuer !== undefined && (typeof issuer !== 'string' || issuer === ''))
      ) {
        upstreamClients.delete(slot);
        return undefined;
      }
      const value: UpstreamClientRecord = Object.freeze({
        clientId: found.clientId,
        ...(issuer === undefined ? {} : { assertionIssuer: issuer }),
      });
      upstreamClients.set(slot, { value, readAt });
      return value;
    });
    if (record === undefined) throw new UpstreamClientNotFoundError(realmId);
    return record;
  }

  /** The realm's published keys, read at most once per refresh interval. */
  async function listPublicKeys(
    realmId: string
  ): Promise<readonly PublicKeyRecord[]> {
    const cached = publicLists.get(realmId);
    if (cached !== undefined && isFresh(cached)) return cached.value;
    const revision = denylistRevision();
    return sharedRead(
      `public\u0000${realmId}\u0000${revision}`,
      async (readAt) => {
        const generation = publicGenerations.get(realmId) ?? 0;
        const value = withoutDenied(
          realmId,
          await store.listPublicKeys(realmId)
        );
        const current = publicLists.get(realmId);
        // One read per realm and revision runs at a time, so removing the count
        // after a store cannot make an older read match it.
        if (
          (publicGenerations.get(realmId) ?? 0) === generation &&
          replaces(current, readAt, revision)
        ) {
          publicLists.set(realmId, { value, readAt, revision });
          publicGenerations.delete(realmId);
        }
        return value;
      }
    );
  }

  /**
   * The key of the purpose, scope and algorithm that signs or encrypts now:
   * the active key, or, until a scheduled switch takes effect, the key it
   * replaces (`signingKeyOf`, #542).
   */
  async function activeKey(
    realmId: string,
    purpose: KeyPurpose,
    algorithm: string,
    scopeId: string | null = null
  ): Promise<SignerKeyRecord> {
    const records = await listKeys(realmId, purpose, scopeId);
    const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
    // A classical key of a purpose with two (#1245) is found by its key
    // place, so that a switch from one to the other (#1195) leaves the old
    // key signing until it takes effect; it signs only under its own
    // algorithm.
    const at = now();
    const byPlace =
      leadAlgorithmsOf(definition).length > 1 &&
      isLeadAlgorithm(definition, algorithm);
    let record = byPlace
      ? signingLeadOf(records, definition, at)
      : signingKeyOf(records, algorithm, at);
    // A caller that names the other classical algorithm during that switch's
    // delay, as the ID token does once the new key is active in the store,
    // gets the new key, published since the set was planned: as a key alone
    // signs before its activation (`signingKeyOf`).
    if (byPlace && record !== undefined && record.algorithm !== algorithm) {
      record = signingKeyOf(records, algorithm, at);
    }
    if (record === undefined || record.algorithm !== algorithm) {
      throw new SignerKeyNotFoundError(realmId, purpose, { algorithm });
    }
    return record;
  }

  /** The unwrapped key named by `identity`: from memory, or read and unwrapped once. */
  async function loadKey(identity: KeyIdentity): Promise<LoadedKey> {
    const cacheKey = [
      identity.realmId,
      identity.purpose,
      identity.scopeId ?? '',
      identity.algorithm,
      identity.kid,
    ].join('\u0000');
    const cached = keys.get(cacheKey);
    if (cached !== undefined) return cached;

    let pending = pendingKeys.get(cacheKey);
    if (pending === undefined) {
      pending = unwrapKey(identity).then(
        (loaded) => {
          pendingKeys.delete(cacheKey);
          keys.set(cacheKey, loaded);
          return loaded;
        },
        (error: unknown) => {
          pendingKeys.delete(cacheKey);
          throw error;
        }
      );
      pendingKeys.set(cacheKey, pending);
    }
    return pending;
  }

  /**
   * Read one key and unwrap it under the identity the signer expects, not the
   * one the row states. A row moved to another realm, purpose, scope or
   * algorithm therefore fails to open (its associated data differs).
   */
  async function unwrapKey(identity: KeyIdentity): Promise<LoadedKey> {
    const row: WrappedSignerKey | undefined = await store.getWrappedKey(
      identity.realmId,
      identity.kid
    );
    if (row === undefined) {
      throw new SignerKeyNotFoundError(identity.realmId, identity.purpose, {
        kid: identity.kid,
      });
    }
    const material = await openKeyMaterial(kekProvider, row, identity);
    try {
      return await importMaterial(
        identity.purpose,
        identity.algorithm,
        material
      );
    } catch (error) {
      if (error instanceof KeyDecryptionError) throw error;
      // The import error is dropped: it may describe the material.
      throw new KeyDecryptionError({ detail: 'key material did not import' });
    } finally {
      material.fill(0);
    }
  }

  async function importMaterial(
    purpose: string,
    algorithm: string,
    material: Buffer
  ): Promise<LoadedKey> {
    if (isJwsKeyAlgorithm(algorithm)) {
      const key = await crypto.subtle.importKey(
        'pkcs8',
        bufferSource(material),
        JWS_IMPORT_PARAMS[algorithm],
        false,
        ['sign']
      );
      if (purpose !== 'oid4vp_request_signing')
        return Object.freeze({ kind: 'jws', key });
      // Derived from the material itself, not from the published row, so the
      // check in signRequestObject is about the key that signs.
      const publicIdentity = publicKeyIdentity(
        createPublicKey(
          createPrivateKey({ key: material, format: 'der', type: 'pkcs8' })
        ).export({
          format: 'jwk',
        }) as Record<string, unknown>
      );
      if (publicIdentity === undefined) {
        throw new KeyDecryptionError({ detail: 'no public key identity' });
      }
      return Object.freeze({ kind: 'jws', key, publicIdentity });
    }
    switch (algorithm) {
      case 'ML-DSA-44':
      case 'ML-DSA-65':
      case 'ML-DSA-87': {
        const backend = getSignatureBackend(
          algorithm,
          enabledSignatureAlgorithms
        );
        const key = backend.importKey(
          material.toString('base64url'),
          'private',
          {
            extractable: false,
          }
        );
        return Object.freeze({ kind: 'ml-dsa', key });
      }
      case 'SLH-DSA-SHA2-128f': {
        // The hash-based key of a hybrid set (#1248): its 64 FIPS 205 bytes.
        const backend = getSignatureBackend(
          algorithm,
          enabledSignatureAlgorithms
        );
        const key = backend.importKey(
          material.toString('base64url'),
          'private',
          {
            extractable: false,
          }
        );
        return Object.freeze({ kind: 'slh-dsa', key });
      }
      case 'HS256': {
        // Only the cookie HMAC secret is handed out (ADR-019 Decision 9).
        if (purpose === 'cookie_hmac') {
          return Object.freeze({ kind: 'hmac', secret: ownCopy(material) });
        }
        const key = await crypto.subtle.importKey(
          'raw',
          bufferSource(material),
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign']
        );
        return Object.freeze({ kind: 'hmac-key', key });
      }
      case 'A256GCM': {
        const key = await crypto.subtle.importKey(
          'raw',
          bufferSource(material),
          'AES-GCM',
          false,
          ['encrypt', 'decrypt']
        );
        return Object.freeze({ kind: 'aes', key });
      }
      default:
        throw new KeyDecryptionError({ detail: 'unsupported key algorithm' });
    }
  }

  function identityOf(
    realmId: string,
    purpose: KeyPurpose,
    record: SignerKeyRecord,
    scopeId: string | null = null
  ): KeyIdentity {
    return {
      realmId,
      purpose,
      scopeId,
      kid: record.kid,
      algorithm: record.algorithm,
    };
  }

  async function jwsKey(
    realmId: string,
    purpose: KeyPurpose,
    record: SignerKeyRecord,
    scopeId: string | null = null
  ) {
    return (await loadedJwsKey(realmId, purpose, record, scopeId)).key;
  }

  async function loadedJwsKey(
    realmId: string,
    purpose: KeyPurpose,
    record: SignerKeyRecord,
    scopeId: string | null = null
  ) {
    const loaded = await loadKey(identityOf(realmId, purpose, record, scopeId));
    if (loaded.kind !== 'jws')
      throw new KeyDecryptionError({ detail: 'not a JWS signing key' });
    return loaded;
  }

  async function aesKey(
    realmId: string,
    record: SignerKeyRecord
  ): Promise<CryptoKey> {
    const loaded = await loadKey(identityOf(realmId, 'data_at_rest', record));
    if (loaded.kind !== 'aes')
      throw new KeyDecryptionError({ detail: 'not an AES-GCM key' });
    return loaded.key;
  }

  /** The webhook secret of `record`, as a key that only signs. */
  async function webhookKey(
    realmId: string,
    subscriptionId: string,
    record: SignerKeyRecord
  ): Promise<CryptoKey> {
    const loaded = await loadKey(
      identityOf(realmId, 'webhook_signing', record, subscriptionId)
    );
    if (loaded.kind !== 'hmac-key')
      throw new KeyDecryptionError({ detail: 'not an HMAC key' });
    return loaded.key;
  }

  /** A copy of the HMAC secret of `record`, which belongs to the caller. */
  async function secretOf(
    realmId: string,
    record: SignerKeyRecord
  ): Promise<CookieSecret> {
    const loaded = await loadKey(identityOf(realmId, 'cookie_hmac', record));
    if (loaded.kind !== 'hmac')
      throw new KeyDecryptionError({ detail: 'not an HMAC secret' });
    return Object.freeze({ kid: record.kid, secret: ownCopy(loaded.secret) });
  }

  /**
   * The realm's current and previous cookie keys. A `wanted` key neither of
   * them is makes the store be read again: another node may sign with a key
   * this one has not read yet, or read only while it was still `next`
   * (#493). The read is skipped when one for a missing key already ran within
   * the last second.
   *
   * @throws SignerKeyNotFoundError when the realm has no active cookie key
   */
  async function cookieKeyRecords(
    realmId: string,
    wanted?: string
  ): Promise<{
    current: SignerKeyRecord;
    previous: SignerKeyRecord | undefined;
  }> {
    let { current, previous } = cookieKeysOf(
      await listKeys(realmId, 'cookie_hmac', null),
      now()
    );
    if (
      wanted !== undefined &&
      current?.kid !== wanted &&
      previous?.kid !== wanted
    ) {
      ({ current, previous } = cookieKeysOf(
        await listKeys(realmId, 'cookie_hmac', null, true),
        now()
      ));
    }
    if (current === undefined) {
      throw new SignerKeyNotFoundError(realmId, 'cookie_hmac', {
        algorithm: 'HS256',
      });
    }
    return { current, previous };
  }

  function authorize(
    caller: unknown,
    operation: SignerOperation,
    purpose?: string
  ): void {
    if (!isSignerCallAllowed(caller, operation, purpose)) {
      throw new SignerAccessDeniedError(
        isSignerCaller(caller) ? caller : undefined,
        operation,
        purpose
      );
    }
  }

  function signJwt(
    payload: JWTPayload,
    key: CryptoKey,
    header: { alg: string; kid: string; typ: string } & Record<string, string>
  ): Promise<string> {
    return new SignJWT(payload).setProtectedHeader(header).sign(key);
  }

  /**
   * Refuse an access token the `admin` role asks for that is not an
   * act-chain token (#523, `actChainTokenClaimsProblem`): the role's grant
   * names `at+jwt`, and its tokens are held to that one profile. Every other
   * role's are not checked here.
   */
  function assertActChainProfile(
    caller: SignerCaller,
    claims: Record<string, unknown>
  ): void {
    if (caller !== 'admin') return;
    const problem = actChainTokenClaimsProblem(
      claims,
      Math.floor(now() / 1000)
    );
    if (problem !== undefined)
      throw new SignerRequestRefusedError('INVALID_CLAIMS', problem);
  }

  /**
   * Sign `payload` as a plain ML-DSA JWS (#1241) with the realm's active
   * `ml_dsa_token_signing` key of `algorithm`, through the backend the
   * operator's allowlist resolves for it.
   */
  async function signPlainMlDsa(
    realmId: string,
    algorithm: MlDsaAlgorithm,
    typ: string,
    payload: Record<string, unknown>
  ): Promise<string> {
    // Resolved before any key is read: a disabled parameter set throws here.
    const backend = getSignatureBackend(algorithm, enabledSignatureAlgorithms);
    for (let pick = 1; ; pick += 1) {
      const record = await activeKey(
        realmId,
        'ml_dsa_token_signing',
        algorithm
      );
      const loaded = await loadKey(
        identityOf(realmId, 'ml_dsa_token_signing', record)
      );
      if (loaded.kind !== 'ml-dsa' || loaded.key.alg !== algorithm) {
        throw new KeyDecryptionError({ detail: `not an ${algorithm} key` });
      }
      const token = signMlDsaJwsWith(backend, payload, loaded.key, {
        kid: record.kid,
        typ,
      });
      // The key may have been denied while it loaded or signed (#551).
      if (!deniedNow(realmId, [record])) return token;
      if (pick === SIGNING_KEY_PICKS) {
        throw new SignerKeyNotFoundError(realmId, 'ml_dsa_token_signing', {
          algorithm,
          detail: 'each key picked was denied before it signed',
        });
      }
    }
  }

  const keyListHold: SignerKeyLists = Object.freeze({
    drop(
      realmIdInput: string,
      purpose: KeyPurpose,
      scopeIdInput: string | null
    ): void {
      const realmId = resolveRealmId(realmIdInput);
      const scopeId =
        scopeIdInput === null ? null : resolveScope(scopeIdInput, 'scope id');
      const slot = keyListSlot(realmId, purpose, scopeId);
      keyListDrops.set(slot, (keyListDrops.get(slot) ?? 0) + 1);
      keyLists.delete(slot);
    },
  });

  const signer = Object.freeze({
    async signJws(
      caller: SignerCaller,
      request: SignJwsRequest
    ): Promise<string> {
      const fields = readRequest(request, REQUEST_FIELDS.signJws);
      const purpose = fields['purpose'];
      if (!isJwsSigningPurpose(purpose)) {
        throw new SignerRequestRefusedError(
          'PURPOSE_NOT_ALLOWED',
          `${describePurpose(purpose)} does not sign through signJws`
        );
      }
      // First, before the request is read further: the role may sign some
      // type of the purpose. The type itself is checked once it is resolved.
      const grantedTyps = (
        JWS_TYP_BY_PURPOSE[purpose] as readonly string[]
      ).filter((typ) => isSignerCallAllowed(caller, 'signJws', typ));
      if (grantedTyps.length === 0) {
        throw new SignerAccessDeniedError(
          isSignerCaller(caller) ? caller : undefined,
          'signJws',
          purpose
        );
      }
      const realmId = resolveRealmId(fields['realmId']);
      if (fields['scopeId'] !== undefined && fields['scopeId'] !== null) {
        throw new SignerRequestRefusedError(
          'SCOPE_NOT_ALLOWED',
          `Key purpose '${purpose}' is not scoped and takes no scope id`
        );
      }
      const typ = resolveTyp(purpose, fields['typ']);
      // The role's grant names the token types it may ask for: `delivery` may
      // have a logout token signed with the token key, and nothing else of it.
      if (!isSignerCallAllowed(caller, 'signJws', typ)) {
        throw new SignerAccessDeniedError(caller, 'signJws', purpose);
      }
      const definition = KEY_PURPOSES[purpose];
      // A logout token is signed as its client's ID tokens are, with the same
      // keys, so in an ID-token algorithm (OpenID Connect Back-Channel Logout
      // 1.0 §2.4, #624): the one its client registered (#1241), or the
      // realm's when it registered none. A key the realm does not hold is
      // refused below, as for an ID token.
      if (typ === 'logout+jwt' && fields['algorithm'] !== undefined) {
        if (!isIdTokenAlgorithm(fields['algorithm'])) {
          throw new SignerRequestRefusedError(
            'ALGORITHM_NOT_ALLOWED',
            `A logout token is signed as its client's ID tokens are, in one of ${ID_TOKEN_ALGORITHMS.join(', ')}`
          );
        }
      }
      const logoutAlgorithm =
        typ === 'logout+jwt' && fields['algorithm'] === undefined
          ? idTokenAlgorithm(
              (await listKeys(realmId, 'token_signing', null))
                .filter((key) => key.status === 'active')
                .map((key) => key.algorithm)
            )
          : undefined;
      // With no algorithm named, a purpose whose keys may be EdDSA or ES384
      // signs with the one the realm holds (#1245).
      const algorithm =
        fields['algorithm'] ??
        logoutAlgorithm ??
        (leadAlgorithmsOf(definition).length > 1
          ? leadAlgorithmOf(
              await listKeys(realmId, purpose, null),
              definition,
              enabledSignatureAlgorithms,
              now()
            )
          : defaultAlgorithmOf(definition, enabledSignatureAlgorithms));
      // A plain ML-DSA token (#1241): for `token_signing`'s access tokens, ID
      // tokens and logout tokens alone, under a parameter set the operator
      // enabled, signed by the realm's `ml_dsa_token_signing` key of it.
      // Never by a hybrid pair's ML-DSA key: that one signs only beside its
      // classical key, through signHybrid.
      const plainMlDsa =
        purpose === 'token_signing' && isMlDsaAlgorithm(algorithm);
      if (plainMlDsa) {
        if (!(ML_DSA_TOKEN_TYPS as readonly string[]).includes(typ)) {
          throw new SignerRequestRefusedError(
            'ALGORITHM_NOT_ALLOWED',
            `A plain ML-DSA JWS is signed for ${ML_DSA_TOKEN_TYPS.join(', ')} only`
          );
        }
        if (
          !(enabledSignatureAlgorithms as readonly string[]).includes(algorithm)
        ) {
          throw new SignerRequestRefusedError(
            'ALGORITHM_NOT_ALLOWED',
            `${algorithm} is not enabled by SIGNING_ALGORITHM_MODE`
          );
        }
      } else if (
        !isJwsKeyAlgorithm(algorithm) ||
        !(definition.algorithms as readonly string[]).includes(algorithm)
      ) {
        throw new SignerRequestRefusedError(
          'ALGORITHM_NOT_ALLOWED',
          `Key purpose '${purpose}' does not sign JWS with the requested algorithm ` +
            `(allowed: ${definition.algorithms.filter(isJwsKeyAlgorithm).join(', ')}` +
            (purpose === 'token_signing'
              ? ', and ML-DSA alone from its own keys'
              : '') +
            '; a hybrid pair signs only through signHybrid)'
        );
      }
      const claims = resolveClaims(fields['claims']);
      if (isEventTokenTyp(typ)) {
        // A logout token is signed with the ID tokens' key (#624), and the
        // delivery role asks for both kinds of event token: the signer holds
        // each to its kind, so no caller has an access token's or an ID
        // token's claims signed as one (eventTokenClaimsProblem).
        const problem = eventTokenClaimsProblem(
          typ,
          claims,
          Math.floor(now() / 1000)
        );
        if (problem !== undefined)
          throw new SignerRequestRefusedError('INVALID_CLAIMS', problem);
      }
      // The admin role signs one kind of access token: an act-chain token
      // for an admin who acts for a user (#523), held to its profile here.
      assertActChainProfile(caller, claims);

      const issuer = await realmIssuer(realmId);
      if (plainMlDsa) {
        return signPlainMlDsa(realmId, algorithm, typ, {
          iss: issuer,
          ...claims,
        });
      }
      for (let pick = 1; ; pick += 1) {
        const record = await activeKey(realmId, purpose, algorithm);
        const key = await jwsKey(realmId, purpose, record);
        const token = await signJwt(
          { iss: issuer, ...claims } as JWTPayload,
          key,
          {
            alg: algorithm,
            kid: record.kid,
            typ,
          }
        );
        // The key may have been denied while it loaded or signed (#551).
        if (!deniedNow(realmId, [record])) return token;
        if (pick === SIGNING_KEY_PICKS) {
          throw new SignerKeyNotFoundError(realmId, purpose, {
            algorithm,
            detail: 'each key picked was denied before it signed',
          });
        }
      }
    },

    async signHybrid(
      caller: SignerCaller,
      request: SignHybridRequest
    ): Promise<HybridSignedToken> {
      const fields = readRequest(request, REQUEST_FIELDS.signHybrid);
      authorize(caller, 'signHybrid');
      if (!hybridSigning) {
        throw new SignerRequestRefusedError(
          'HYBRID_SIGNING_DISABLED',
          'Hybrid signing is off (HYBRID_SIGNING_ENABLED=false)'
        );
      }
      // Every JWS of a `token_signing` or `event_signing` key is hybrid
      // (ADR-022 §5, #1235): access tokens, ID tokens, logout tokens, ID-JAG
      // assertions and Security Event Tokens.
      const purposeField = fields['purpose'] ?? 'token_signing';
      if (
        purposeField !== 'token_signing' &&
        purposeField !== 'event_signing'
      ) {
        throw new SignerRequestRefusedError(
          'PURPOSE_NOT_ALLOWED',
          `${describePurpose(purposeField)} does not sign through signHybrid`
        );
      }
      const purpose: 'token_signing' | 'event_signing' = purposeField;
      const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
      const realmId = resolveRealmId(fields['realmId']);
      const typ = resolveTyp(purpose, fields['typ']);
      // The hybrid carrier signs with the purpose's keys: only a type the
      // role may have signed through signJws.
      if (!isSignerCallAllowed(caller, 'signJws', typ)) {
        throw new SignerAccessDeniedError(caller, 'signHybrid', purpose);
      }
      // The classical algorithm: the one a key of the purpose leads a set
      // with (#1235), such as RS256 for an ID token of a realm that signs
      // them in RS256, or that a client registered. A plain ML-DSA token
      // (#1241) is signed through signJws, never as a hybrid carrier.
      const named = fields['algorithm'];
      if (
        named !== undefined &&
        (!isJwsKeyAlgorithm(named) || !leadsHybridSet(definition, named))
      ) {
        throw new SignerRequestRefusedError(
          'ALGORITHM_NOT_ALLOWED',
          `Key purpose '${purpose}' signs a hybrid token with one of ` +
            `${definition.algorithms.filter((algorithm) => leadsHybridSet(definition, algorithm)).join(', ')} ` +
            'as its classical key'
        );
      }
      const claims = resolveClaims(fields['claims']);
      if (isEventTokenTyp(typ)) {
        // As through signJws: each kind of event token holds to its claims.
        const problem = eventTokenClaimsProblem(
          typ,
          claims,
          Math.floor(now() / 1000)
        );
        if (problem !== undefined)
          throw new SignerRequestRefusedError('INVALID_CLAIMS', problem);
      }
      // As through signJws: the admin role's one kind of access token (#523).
      assertActChainProfile(caller, claims);

      const issuer = await realmIssuer(realmId);
      for (let pick = 1; ; pick += 1) {
        // Every key of a set switches at the same moment, so the keys that
        // sign now are one set, before and after a scheduled switch alike.
        const records = await listKeys(realmId, purpose, null);
        const at = now();
        // A logout token is signed as its client's ID tokens are (#624): in
        // the realm's ID-token algorithm when its client named none.
        const algorithm =
          named ??
          (typ === 'logout+jwt'
            ? idTokenAlgorithm(
                records
                  .filter((key) => key.status === 'active')
                  .map((key) => key.algorithm)
              )
            : undefined);
        // The set's first key is the purpose's classical key, EdDSA or ES384
        // (#1245) by default, or the one named, such as RS256 (#1235); its
        // second the realm's choice, ML-DSA-65 or ML-DSA-87 (#1198), and its
        // third, where it has one, the hash-based key, SLH-DSA-SHA2-128f
        // (#1248): found through the set, never by their algorithm, so a set
        // never borrows another set's partner.
        const edRecord = signingClassicalOf(records, definition, algorithm, at);
        const classical =
          edRecord?.algorithm ??
          algorithm ??
          leadAlgorithmOf(records, definition, enabledSignatureAlgorithms, at);
        // A classical key with no set at all is a realm that moves to one
        // (#1195, #1235): its tokens are classical until the switch, and the
        // caller signs them through signJws. A set that lacks a key is no
        // such case: nothing is signed.
        if (edRecord !== undefined && edRecord.pairId === null) {
          throw new SignerRequestRefusedError(
            'NO_HYBRID_SET',
            `The realm's ${edRecord.algorithm} ${purpose === 'event_signing' ? 'event' : 'token'} key has no hybrid set yet: it moves to one at its next switch, and signs classical tokens until then`
          );
        }
        const set =
          edRecord === undefined ? undefined : hybridSetOf(records, edRecord);
        if (
          edRecord === undefined ||
          set === undefined ||
          !isJwsKeyAlgorithm(classical)
        ) {
          throw new SignerKeyNotFoundError(realmId, purpose, {
            algorithm: `${classical}+ML-DSA`,
            detail: 'no complete hybrid pair',
          });
        }
        const { mlDsa: mlDsaRecord, slhDsa: slhDsaRecord } = set;
        const pqcAlg = mlDsaRecord.algorithm;
        const pqcHbsAlg = slhDsaRecord?.algorithm;

        // Resolved before anything is signed, so a disabled backend never
        // leaves a classical-only token, or one without a signature its set
        // makes, behind.
        const backend = getSignatureBackend(pqcAlg, enabledSignatureAlgorithms);
        if (pqcHbsAlg !== undefined)
          getSignatureBackend(pqcHbsAlg, enabledSignatureAlgorithms);
        const edKey = await jwsKey(realmId, purpose, edRecord);
        const mlDsa = await loadKey(identityOf(realmId, purpose, mlDsaRecord));
        if (mlDsa.kind !== 'ml-dsa' || mlDsa.key.alg !== pqcAlg) {
          throw new KeyDecryptionError({ detail: `not an ${pqcAlg} key` });
        }
        const slhDsa =
          slhDsaRecord === undefined
            ? undefined
            : await loadKey(identityOf(realmId, purpose, slhDsaRecord));
        if (
          slhDsa !== undefined &&
          (slhDsa.kind !== 'slh-dsa' || slhDsa.key.alg !== pqcHbsAlg)
        ) {
          throw new KeyDecryptionError({
            detail: `not an ${String(pqcHbsAlg)} key`,
          });
        }

        // Before the two signatures made on this thread.
        if (slhDsa !== undefined) hashBasedSigner.assertRoom?.(realmId, caller);

        // The signed pqc_alg names the parameter set of the key that signs
        // the second half; a verifier refuses any other (#1198). A set with
        // a hash-based key signs a v1-rc.1 token that names it in
        // pqc_hbs_alg and pqc_hbs_kid; every other token stays v1-rc.0
        // (ADR-022, the 2026-12-05 amendment).
        const token = await signJwt(
          { iss: issuer, ...claims } as JWTPayload,
          edKey,
          {
            alg: classical,
            kid: edRecord.kid,
            typ,
            [PQC_HEADER_VERSION_MEMBER]:
              slhDsaRecord === undefined
                ? PQC_PARALLEL_HYBRID_ID_V1_RC_0
                : PQC_PARALLEL_HYBRID_ID,
            [PQC_HEADER_ALG_MEMBER]: pqcAlg,
            [PQC_HEADER_KID_MEMBER]: mlDsaRecord.kid,
            ...(slhDsaRecord === undefined
              ? {}
              : {
                  [PQC_HBS_HEADER_ALG_MEMBER]: slhDsaRecord.algorithm,
                  [PQC_HBS_HEADER_KID_MEMBER]: slhDsaRecord.kid,
                }),
          }
        );
        const signingInput = extractJwsSigningInput(token);
        // The hash-based signature first, on the pool, while the ML-DSA one
        // is made here (#1248).
        const hbsSigning =
          slhDsa === undefined || slhDsa.kind !== 'slh-dsa'
            ? undefined
            : hashBasedSigner.sign(realmId, slhDsa.key, signingInput, caller);
        // Awaited below on every path; this only keeps an early throw from
        // leaving its rejection unhandled.
        hbsSigning?.catch(() => undefined);
        let pqcSignature: string;
        try {
          pqcSignature = Buffer.from(
            backend.sign(mlDsa.key, signingInput)
          ).toString('base64url');
        } catch (error) {
          await hbsSigning?.catch(() => undefined);
          throw error;
        }
        let pqcHbsSignature: string | undefined;
        if (hbsSigning !== undefined && pqcHbsAlg !== undefined) {
          const signature = await hbsSigning;
          // A token is never issued with a signature of another length than
          // its set's parameter set makes.
          if (
            !(signature instanceof Uint8Array) ||
            signature.length !== SLH_DSA_LENGTHS[pqcHbsAlg].signature
          ) {
            throw new Error(
              `the ${pqcHbsAlg} signature is not ${SLH_DSA_LENGTHS[pqcHbsAlg].signature} bytes`
            );
          }
          pqcHbsSignature = Buffer.from(signature).toString('base64url');
        }
        // Any key may have been denied while the set loaded or signed (#551).
        const signers =
          slhDsaRecord === undefined
            ? [edRecord, mlDsaRecord]
            : [edRecord, mlDsaRecord, slhDsaRecord];
        if (!deniedNow(realmId, signers)) {
          return Object.freeze(
            pqcHbsSignature === undefined || pqcHbsAlg === undefined
              ? { token, pqcSignature, pqcAlg }
              : { token, pqcSignature, pqcAlg, pqcHbsSignature, pqcHbsAlg }
          );
        }
        if (pick === SIGNING_KEY_PICKS) {
          throw new SignerKeyNotFoundError(realmId, purpose, {
            algorithm: `${classical}+${pqcAlg}`,
            detail: 'each pair picked was denied before it signed',
          });
        }
      }
    },

    async signWebhook(
      caller: SignerCaller,
      request: SignWebhookRequest
    ): Promise<string> {
      const fields = readRequest(request, REQUEST_FIELDS.signWebhook);
      authorize(caller, 'signWebhook');
      const realmId = resolveRealmId(fields['realmId']);
      const subscriptionId = resolveScope(
        fields['subscriptionId'],
        'subscription id'
      );
      const id = fields['id'];
      if (!isWebhookId(id)) {
        throw new SignerRequestRefusedError(
          'INVALID_WEBHOOK_ID',
          `A webhook id is 1 to ${MAX_WEBHOOK_ID_LENGTH} printable ASCII characters, ` +
            'without a full stop or a space'
        );
      }
      const timestamp = fields['timestamp'];
      if (!isWebhookTimestamp(timestamp)) {
        throw new SignerRequestRefusedError(
          'INVALID_TIMESTAMP',
          'A webhook timestamp is a whole, non-negative number of seconds since the epoch'
        );
      }
      const body = resolveWebhookBody(fields['body']);

      const records = await listKeys(
        realmId,
        'webhook_signing',
        subscriptionId
      );
      const usable = (status: SignerKeyRecord['status']) =>
        records.filter(
          (key) => key.status === status && key.algorithm === 'HS256'
        );
      const active = usable('active');
      const [current] = active;
      if (current === undefined || active.length !== 1) {
        throw new SignerKeyNotFoundError(realmId, 'webhook_signing', {
          algorithm: 'HS256',
        });
      }
      // During a rotation the next secret signs too, so a receiver that has
      // already switched verifies the message (Standard Webhooks, "webhook
      // headers"). The key list is oldest first, so the order is stable.
      const content = bufferSource(webhookSignedContent(id, timestamp, body));
      const signatures: string[] = [];
      for (const record of [current, ...usable('next')]) {
        const key = await webhookKey(realmId, subscriptionId, record);
        signatures.push(
          formatWebhookSignature(await crypto.subtle.sign('HMAC', key, content))
        );
      }
      return signatures.join(' ');
    },

    async signClientAssertion(
      caller: SignerCaller,
      request: SignClientAssertionRequest
    ): Promise<string> {
      const fields = readRequest(request, REQUEST_FIELDS.signClientAssertion);
      authorize(caller, 'signClientAssertion');
      const realmId = resolveRealmId(fields['realmId']);
      const providerId = resolveScope(fields['providerId'], 'provider id');
      const audience = fields['audience'];
      if (
        typeof audience !== 'string' ||
        audience.length === 0 ||
        audience.length > MAX_AUDIENCE_LENGTH
      ) {
        throw new SignerRequestRefusedError(
          'INVALID_AUDIENCE',
          'A client assertion audience is one string: the upstream issuer identifier'
        );
      }
      const definition = KEY_PURPOSES.upstream_client_assertion;
      const algorithm = fields['algorithm'] ?? definition.defaultAlgorithm;
      if (
        !isJwsKeyAlgorithm(algorithm) ||
        !(definition.algorithms as readonly string[]).includes(algorithm)
      ) {
        throw new SignerRequestRefusedError(
          'ALGORITHM_NOT_ALLOWED',
          'Client assertions are signed with ' +
            definition.algorithms.join(', ')
        );
      }
      const claims = resolveClaims(
        fields['claims'],
        CLIENT_ASSERTION_RESERVED_CLAIMS
      );
      // RFC 7523 §3 requires exp; OpenID Connect Core §9 requires jti for
      // private_key_jwt.
      if (
        typeof claims['exp'] !== 'number' ||
        !Number.isFinite(claims['exp']) ||
        typeof claims['jti'] !== 'string' ||
        claims['jti'].length === 0
      ) {
        throw new SignerRequestRefusedError(
          'MISSING_CLAIM',
          'A client assertion carries exp, a number, and jti, a non-empty string'
        );
      }

      const client = await upstreamClient(realmId, providerId);
      const record = await activeKey(
        realmId,
        'upstream_client_assertion',
        algorithm,
        providerId
      );
      const key = await jwsKey(
        realmId,
        'upstream_client_assertion',
        record,
        providerId
      );
      return signJwt(
        {
          iss: client.assertionIssuer ?? client.clientId,
          sub: client.clientId,
          aud: audience,
          ...claims,
        } as JWTPayload,
        key,
        {
          alg: algorithm,
          kid: record.kid,
          typ: CLIENT_ASSERTION_TYP,
        }
      );
    },

    async signRequestObject(
      caller: SignerCaller,
      request: SignRequestObjectRequest
    ): Promise<string> {
      const fields = readRequest(request, REQUEST_FIELDS.signRequestObject);
      authorize(caller, 'signRequestObject');
      const realmId = resolveRealmId(fields['realmId']);
      const chain = resolveCertificateChain(fields['certificateChain']);
      const claims = resolveClaims(fields['claims']);
      const clientId = claims['client_id'];
      if (typeof clientId !== 'string' || clientId.length === 0) {
        throw new SignerRequestRefusedError(
          'MISSING_CLAIM',
          'A request object carries client_id, a non-empty string; the signer sets iss to it'
        );
      }
      const leafIdentity = certificateKeyIdentity(chain[0]);

      const record = await activeKey(
        realmId,
        'oid4vp_request_signing',
        'ES256'
      );
      const loaded = await loadedJwsKey(
        realmId,
        'oid4vp_request_signing',
        record
      );
      if (
        loaded.publicIdentity === undefined ||
        !sameIdentity(loaded.publicIdentity, leafIdentity)
      ) {
        throw new SignerRequestRefusedError(
          'CERTIFICATE_KEY_MISMATCH',
          "The leaf certificate does not hold the public half of the realm's active " +
            'oid4vp_request_signing key'
        );
      }
      // No kid: the wallet finds the key in x5c[0], which the client_id names
      // (OID4VP 1.0 §5.9.3), and the header stays what it was before #546.
      return new SignJWT({ iss: clientId, ...claims } as JWTPayload)
        .setProtectedHeader({
          alg: 'ES256',
          typ: OID4VP_REQUEST_OBJECT_TYP,
          x5c: [...chain],
        })
        .sign(loaded.key);
    },

    async getCookieSecrets(
      caller: SignerCaller,
      realmIdInput: string,
      options?: CookieSecretsOptions
    ): Promise<CookieSecrets> {
      const fields = options === undefined ? {} : readRequest(options, ['kid']);
      authorize(caller, 'getCookieSecrets');
      const realmId = resolveRealmId(realmIdInput);
      const wanted = fields['kid'];
      if (wanted !== undefined && typeof wanted !== 'string') {
        throw new SignerRequestRefusedError(
          'INVALID_KID',
          'A cookie key id is a string'
        );
      }
      const { current, previous } = await cookieKeyRecords(realmId, wanted);
      return Object.freeze({
        current: await secretOf(realmId, current),
        previous:
          previous === undefined ? null : await secretOf(realmId, previous),
      });
    },

    async getCookieDerivedKey(
      caller: SignerCaller,
      request: CookieDerivedKeyRequest
    ): Promise<CookieDerivedKey> {
      const fields = readRequest(request, REQUEST_FIELDS.getCookieDerivedKey);
      authorize(caller, 'getCookieDerivedKey');
      const realmId = resolveRealmId(fields['realmId']);
      const label = fields['label'];
      if (!isCookieDerivedKeyLabel(label)) {
        throw new SignerRequestRefusedError(
          'INVALID_LABEL',
          'The label is not one a key is derived for from the cookie key'
        );
      }
      const { current } = await cookieKeyRecords(realmId);
      const secret = await secretOf(realmId, current);
      try {
        return Object.freeze({
          kid: secret.kid,
          key: deriveCookieKey(secret.secret, label),
        });
      } finally {
        secret.secret.fill(0);
      }
    },

    async verifyCookieMac(
      caller: SignerCaller,
      request: VerifyCookieMacRequest
    ): Promise<boolean> {
      const fields = readRequest(request, REQUEST_FIELDS.verifyCookieMac);
      authorize(caller, 'verifyCookieMac');
      const realmId = resolveRealmId(fields['realmId']);
      const { cookieName, kid, payload, mac } = fields;
      if (
        typeof cookieName !== 'string' ||
        !COOKIE_NAME_PATTERN.test(cookieName) ||
        typeof kid !== 'string' ||
        !COOKIE_KID_PATTERN.test(kid) ||
        typeof payload !== 'string' ||
        payload.length === 0 ||
        payload.length > MAX_COOKIE_PAYLOAD_LENGTH ||
        payload.includes('.') ||
        payload.includes('\u0000') ||
        typeof mac !== 'string' ||
        !COOKIE_MAC_PATTERN.test(mac)
      ) {
        throw new SignerRequestRefusedError(
          'INVALID_COOKIE',
          'The cookie is not of the signed cookie format'
        );
      }
      const presented = Buffer.from(mac, 'base64url');
      // The last of 43 characters carries two unused bits: only the canonical
      // spelling of a MAC is accepted, so a signed value has one form.
      if (presented.toString('base64url') !== mac) return false;
      const { current, previous } = await cookieKeyRecords(realmId, kid);
      const record =
        current.kid === kid
          ? current
          : previous?.kid === kid
            ? previous
            : undefined;
      if (record === undefined) return false;
      const secret = await secretOf(realmId, record);
      try {
        const expected = createHmac('sha256', secret.secret)
          .update(cookieMacInput({ cookieName, realmId, kid, payload }))
          .digest();
        return timingSafeEqual(presented, expected);
      } finally {
        secret.secret.fill(0);
      }
    },

    async encrypt(
      caller: SignerCaller,
      request: EncryptRequest
    ): Promise<string> {
      const fields = readRequest(request, REQUEST_FIELDS.encrypt);
      const context = resolveDataContext(fields['context']);
      // A role may be limited to contexts with given prefixes (the web role's
      // OID4VP response keys). The context is not echoed in the refusal.
      if (!isSignerCallAllowed(caller, 'encrypt', context)) {
        throw new SignerAccessDeniedError(
          isSignerCaller(caller) ? caller : undefined,
          'encrypt'
        );
      }
      const realmId = resolveRealmId(fields['realmId']);
      const plaintext = fields['plaintext'];
      if (!(plaintext instanceof Uint8Array)) {
        throw new SignerRequestRefusedError(
          'INVALID_PLAINTEXT',
          'The plaintext is a byte array'
        );
      }

      const record = await activeKey(realmId, 'data_at_rest', 'A256GCM');
      if (!isDataKid(record.kid)) {
        throw new SignerKeyNotFoundError(realmId, 'data_at_rest', {
          algorithm: 'A256GCM',
          detail: 'the active key has a kid the ciphertext format cannot carry',
        });
      }
      return sealData(
        await aesKey(realmId, record),
        record.kid,
        realmId,
        context,
        plaintext
      );
    },

    async decrypt(
      caller: SignerCaller,
      request: DecryptRequest
    ): Promise<Buffer> {
      const fields = readRequest(request, REQUEST_FIELDS.decrypt);
      const context = resolveDataContext(fields['context']);
      // A role may be limited to contexts with given prefixes (the delivery
      // role's destination secrets). The context is not echoed in the refusal.
      if (!isSignerCallAllowed(caller, 'decrypt', context)) {
        throw new SignerAccessDeniedError(
          isSignerCaller(caller) ? caller : undefined,
          'decrypt'
        );
      }
      const realmId = resolveRealmId(fields['realmId']);
      const envelope = parseDataEnvelope(fields['ciphertext']);

      // A retired key opens what it sealed until its retention ends (#542);
      // one retired with no end is kept for good.
      const at = now();
      const usable = (key: SignerKeyRecord) =>
        key.kid === envelope.kid &&
        key.algorithm === 'A256GCM' &&
        (key.status === 'active' ||
          (key.status === 'retired' && isRetained(key, at)));
      // A key created since the last read is not in the cached list yet, so a
      // miss reads the list once more before it gives up.
      const record =
        (await listKeys(realmId, 'data_at_rest', null)).find(usable) ??
        (await listKeys(realmId, 'data_at_rest', null, true)).find(usable);
      if (record === undefined) {
        throw new SignerKeyNotFoundError(realmId, 'data_at_rest', {
          kid: envelope.kid,
        });
      }
      return openData(
        await aesKey(realmId, record),
        envelope,
        realmId,
        context
      );
    },

    async getVerificationKeys(
      caller: SignerCaller,
      realmIdInput: string,
      purpose: string
    ): Promise<readonly VerificationKey[]> {
      if (!isVerificationKeyPurpose(purpose)) {
        throw new SignerRequestRefusedError(
          'PURPOSE_NOT_ALLOWED',
          `${describePurpose(purpose)} has no verification keys`
        );
      }
      authorize(caller, 'getVerificationKeys');
      const realmId = resolveRealmId(realmIdInput);
      return verificationKeysOf(await listPublicKeys(realmId), purpose, now());
    },

    async getJwks(
      caller: SignerCaller,
      realmIdInput: string,
      purpose?: string
    ): Promise<RealmJwks> {
      const purposes = jwksPurposesOf(purpose);
      authorize(caller, 'getJwks');
      const realmId = resolveRealmId(realmIdInput);
      return realmJwksOf(await listPublicKeys(realmId), now(), purposes);
    },

    async getUpstreamJwks(
      caller: SignerCaller,
      realmIdInput: string,
      providerIdInput: string
    ): Promise<RealmJwks> {
      authorize(caller, 'getUpstreamJwks');
      const realmId = resolveRealmId(realmIdInput);
      const providerId = resolveScope(providerIdInput, 'provider id');
      // `realm_public_keys` names no scope; the provider's keys are those its
      // key list names. Read first, so a changed list refreshes the public keys.
      const kids = new Set(
        (await listKeys(realmId, 'upstream_client_assertion', providerId)).map(
          (key) => key.kid
        )
      );
      const at = now();
      const keys = sortForPublication(await listPublicKeys(realmId))
        .filter(
          (record) =>
            record.purpose === 'upstream_client_assertion' &&
            kids.has(record.kid) &&
            record.status !== 'compromised' &&
            isPublishedAt(record, at)
        )
        .map(publicJwkOf);
      return Object.freeze({ keys: Object.freeze(keys) });
    },
  } satisfies Signer);

  return Object.freeze({ signer, keyLists: keyListHold });
}

/** The cache slot of a realm's key list of one purpose and scope. */
function keyListSlot(
  realmId: string,
  purpose: KeyPurpose,
  scopeId: string | null
): string {
  return `keys\u0000${realmId}\u0000${purpose}\u0000${scopeId ?? ''}`;
}

/**
 * The request's own fields, refusing any field the operation does not take.
 * A caller cannot slip in a `kid`, an `iss` or a header this way.
 */
function readRequest<F extends string>(
  request: unknown,
  allowed: readonly F[]
): Partial<Record<F, unknown>> {
  if (
    typeof request !== 'object' ||
    request === null ||
    Array.isArray(request)
  ) {
    throw new SignerRequestRefusedError(
      'UNEXPECTED_FIELD',
      'A signer request is an object'
    );
  }
  for (const field of Object.keys(request)) {
    if (!(allowed as readonly string[]).includes(field)) {
      throw new SignerRequestRefusedError(
        'UNEXPECTED_FIELD',
        `The request field '${field.slice(0, 64)}' is not one this operation takes`
      );
    }
  }
  return request as Partial<Record<F, unknown>>;
}

/** A subscription or provider id: the scope id of its keys, as the key factory stores it. */
function resolveScope(scopeId: unknown, name: string): string {
  if (!isScopeId(scopeId)) {
    throw new SignerRequestRefusedError(
      'INVALID_SCOPE_ID',
      `A ${name} is a non-empty, well-formed string of at most ${MAX_SCOPE_ID_LENGTH} characters`
    );
  }
  return scopeId;
}

/** A webhook body as the bytes that are sent: bytes as given, text as UTF-8. */
function resolveWebhookBody(body: unknown): Uint8Array {
  if (body instanceof Uint8Array) return body;
  // A lone surrogate would be sent as U+FFFD: what is signed would not be
  // what the caller meant to send.
  if (
    typeof body === 'string' &&
    Buffer.from(body, 'utf8').toString('utf8') === body
  ) {
    return Buffer.from(body, 'utf8');
  }
  throw new SignerRequestRefusedError(
    'INVALID_BODY',
    'A webhook body is a byte array or well-formed text'
  );
}

/**
 * A request object's `x5c`: one to {@link MAX_REQUEST_OBJECT_CHAIN_LENGTH}
 * standard-base64 certificates, each at most
 * {@link MAX_REQUEST_OBJECT_CERTIFICATE_LENGTH} characters. A frozen copy, so
 * what is checked is what is signed.
 */
function resolveCertificateChain(
  chain: unknown
): readonly [string, ...string[]] {
  const refusal = () =>
    new SignerRequestRefusedError(
      'INVALID_CERTIFICATE_CHAIN',
      `A certificate chain is 1 to ${MAX_REQUEST_OBJECT_CHAIN_LENGTH} base64 DER certificates, ` +
        'leaf first'
    );
  if (
    !Array.isArray(chain) ||
    chain.length === 0 ||
    chain.length > MAX_REQUEST_OBJECT_CHAIN_LENGTH
  ) {
    throw refusal();
  }
  const copy = [...(chain as unknown[])];
  for (const member of copy) {
    if (
      typeof member !== 'string' ||
      member.length === 0 ||
      member.length > MAX_REQUEST_OBJECT_CERTIFICATE_LENGTH ||
      !STANDARD_BASE64.test(member)
    ) {
      throw refusal();
    }
  }
  return Object.freeze(copy as [string, ...string[]]);
}

/** The public key identity a base64 DER certificate holds, or a refusal. */
function certificateKeyIdentity(
  certificate: string
): Readonly<Record<string, string>> {
  let identity: Readonly<Record<string, string>> | undefined;
  try {
    const jwk = new X509Certificate(
      Buffer.from(certificate, 'base64')
    ).publicKey.export({
      format: 'jwk',
    });
    identity = publicKeyIdentity(jwk as Record<string, unknown>);
  } catch {
    // The parser's message is dropped: it may quote the input.
    identity = undefined;
  }
  if (identity === undefined) {
    throw new SignerRequestRefusedError(
      'INVALID_CERTIFICATE_CHAIN',
      'The leaf certificate does not parse or holds no public key the signer knows'
    );
  }
  return identity;
}

function sameIdentity(
  a: Readonly<Record<string, string>>,
  b: Readonly<Record<string, string>>
): boolean {
  const names = Object.keys(a);
  return (
    names.length === Object.keys(b).length &&
    names.every((name) => a[name] === b[name])
  );
}

function resolveTyp(purpose: JwsSigningPurpose, typ: unknown): JwsTyp {
  if (!isTypAllowed(purpose, typ)) {
    throw new SignerRequestRefusedError(
      'TYP_NOT_ALLOWED',
      `Key purpose '${purpose}' does not sign the requested typ`
    );
  }
  return typ;
}

/**
 * The claims as plain JSON data, refusing the claims the signer sets: `iss`,
 * and for a client assertion `sub` and `aud` too.
 *
 * The claims are serialized and parsed once, so what the signer checks is what
 * it signs: a `toJSON` method could otherwise turn checked claims into
 * different ones, an `iss` among them, at signing time.
 */
function resolveClaims(
  claims: unknown,
  reserved: readonly string[] = ['iss']
): Record<string, unknown> {
  const setsReserved = (value: object) =>
    reserved.some((claim) => Object.hasOwn(value, claim));
  if (
    typeof claims !== 'object' ||
    claims === null ||
    Array.isArray(claims) ||
    setsReserved(claims)
  ) {
    throw claimsRefusal(claims, reserved);
  }
  let normalized: unknown;
  try {
    normalized = JSON.parse(JSON.stringify(claims));
  } catch {
    // The serializer's message is dropped: it may quote a claim.
    throw claimsRefusal(claims, reserved);
  }
  if (
    typeof normalized !== 'object' ||
    normalized === null ||
    Array.isArray(normalized) ||
    setsReserved(normalized)
  ) {
    throw claimsRefusal(normalized, reserved);
  }
  return normalized as Record<string, unknown>;
}

function claimsRefusal(
  claims: unknown,
  reserved: readonly string[]
): SignerRequestRefusedError {
  const set =
    typeof claims === 'object' && claims !== null
      ? reserved.find((claim) => Object.hasOwn(claims, claim))
      : undefined;
  if (set === 'iss' && reserved.length === 1) {
    return new SignerRequestRefusedError(
      'RESERVED_CLAIM',
      "The claims set 'iss'; the signer sets it from the realm row"
    );
  }
  if (set !== undefined) {
    return new SignerRequestRefusedError(
      'RESERVED_CLAIM',
      `The claims set '${set}'; the signer sets ${reserved.join(', ')}`
    );
  }
  return new SignerRequestRefusedError(
    'INVALID_CLAIMS',
    'The claims are not a JSON object'
  );
}

/**
 * A copy of `bytes` in memory of its own. `Buffer.from` would place a small
 * copy in Node's shared allocation pool, where its `.buffer` reaches the
 * bytes of other buffers, a cached secret among them.
 */
function ownCopy(bytes: Uint8Array): Buffer {
  const copy = Buffer.alloc(bytes.length);
  copy.set(bytes);
  return copy;
}

/** Whether two key lists name the same keys with the same statuses. */
function sameKeys(
  a: readonly SignerKeyRecord[],
  b: readonly SignerKeyRecord[]
): boolean {
  const describe = (keys: readonly SignerKeyRecord[]) =>
    keys
      .map((key) => `${key.kid}\u0000${key.status}`)
      .sort()
      .join('\u0001');
  return describe(a) === describe(b);
}

/**
 * The key of `algorithm` that signs or encrypts at `at` (#542): the one active
 * key, once its `activateAt` has passed. A scheduled rotation writes a switch
 * ahead of time, so that every process's key cache learns of the new key
 * before any token it signs reaches them; until that moment, the key it
 * replaces, retired as of the same moment, signs on. A key list with no
 * active key, or with two, which the one-active index makes impossible, has
 * none.
 */
export function signingKeyOf(
  records: readonly SignerKeyRecord[],
  algorithm: string,
  at: number
): SignerKeyRecord | undefined {
  const active = records.filter(
    (key) => key.status === 'active' && key.algorithm === algorithm
  );
  const [key] = active;
  if (key === undefined || active.length !== 1) return undefined;
  if (key.activateAt === null || key.activateAt <= at) return key;
  const outgoing = records.filter(
    (record) =>
      record.status === 'retired' &&
      record.algorithm === algorithm &&
      record.retireAt !== null &&
      record.retireAt > at
  );
  return outgoing.length === 1 ? outgoing[0] : key;
}

/**
 * The algorithm a purpose's key signs with when the caller names none
 * (#1245): for a purpose whose keys may be EdDSA or ES384
 * (`leadAlgorithms`), the one of them the realm has a key that signs at
 * `at` of ({@link signingKeyOf}). A realm holds keys of one of them at a time
 * (the key factory refuses the other), so this is the realm's classical
 * algorithm; were there two, the one the mode lists first. With none, and for
 * every other purpose, the algorithm a new key would get
 * (`defaultAlgorithmOf`), so the signer's refusal names it.
 */
function leadAlgorithmOf(
  records: readonly SignerKeyRecord[],
  definition: KeyPurposeDefinition,
  enabledSignatureAlgorithms: readonly string[],
  at: number
): string {
  const fallback = defaultAlgorithmOf(definition, enabledSignatureAlgorithms);
  if (leadAlgorithmsOf(definition).length < 2) return fallback;
  return signingLeadOf(records, definition, at)?.algorithm ?? fallback;
}

/**
 * The classical key of a purpose whose keys may be EdDSA or ES384 (#1245)
 * that signs at `at`: {@link signingKeyOf} over the two as one key place. A
 * realm holds one active key of either, so a switch from one to the other
 * (#1195) leaves the retired key signing until the switch takes effect, as a
 * switch within one algorithm does. `undefined` with no active key, or two.
 */
function signingLeadOf(
  records: readonly SignerKeyRecord[],
  definition: KeyPurposeDefinition,
  at: number
): SignerKeyRecord | undefined {
  const active = records.filter(
    (key) =>
      key.status === 'active' && isLeadAlgorithm(definition, key.algorithm)
  );
  const [key] = active;
  if (key === undefined || active.length !== 1) return undefined;
  if (key.activateAt === null || key.activateAt <= at) return key;
  const outgoing = records.filter(
    (record) =>
      record.status === 'retired' &&
      isLeadAlgorithm(definition, record.algorithm) &&
      record.retireAt !== null &&
      record.retireAt > at
  );
  return outgoing.length === 1 ? outgoing[0] : key;
}

/**
 * The classical key of `definition` that signs a hybrid token at `at`
 * (#1235): with no `algorithm` named, or one of the purpose's lead
 * algorithms, the lead key ({@link signingLeadOf}), as `activeKey` finds it;
 * a caller that names the other lead algorithm during a switch's delay gets
 * the key of it. Any other algorithm, such as RS256, is a key place of its
 * own ({@link signingKeyOf}).
 */
function signingClassicalOf(
  records: readonly SignerKeyRecord[],
  definition: KeyPurposeDefinition,
  algorithm: string | undefined,
  at: number
): SignerKeyRecord | undefined {
  if (algorithm !== undefined && !isLeadAlgorithm(definition, algorithm)) {
    return signingKeyOf(records, algorithm, at);
  }
  const lead = signingLeadOf(records, definition, at);
  if (
    algorithm === undefined ||
    lead === undefined ||
    lead.algorithm === algorithm
  )
    return lead;
  return signingKeyOf(records, algorithm, at);
}

/**
 * The keys of `lead`'s hybrid set (#1198, #1248): the records that share its
 * `pair_id` and have its status, which are one ML-DSA key of a parameter set
 * a hybrid token's `pqc_alg` may name and, where the set has one, one SLH-DSA
 * key of a set its `pqc_hbs_alg` may name. Every key of a set switches at the
 * same moment, so the partners of the classical key (EdDSA or ES384) that
 * signs now sign now as well, before and after a scheduled switch alike.
 * `undefined` for a key without a set, or a set of other keys.
 */
function hybridSetOf(
  records: readonly SignerKeyRecord[],
  lead: SignerKeyRecord
):
  | {
      readonly mlDsa: SignerKeyRecord & { readonly algorithm: PqcAlgorithm };
      readonly slhDsa?: SignerKeyRecord & {
        readonly algorithm: PqcHbsAlgorithm;
      };
    }
  | undefined {
  if (lead.pairId === null) return undefined;
  const partners = records.filter(
    (record) =>
      record.kid !== lead.kid &&
      record.pairId === lead.pairId &&
      record.status === lead.status
  );
  const mlDsa = partners.filter((record) => isPqcAlgorithm(record.algorithm));
  const slhDsa = partners.filter((record) =>
    isPqcHbsAlgorithm(record.algorithm)
  );
  if (
    mlDsa.length !== 1 ||
    slhDsa.length > 1 ||
    mlDsa.length + slhDsa.length !== partners.length
  ) {
    return undefined;
  }
  return slhDsa.length === 0
    ? {
        mlDsa: mlDsa[0] as SignerKeyRecord & {
          readonly algorithm: PqcAlgorithm;
        },
      }
    : {
        mlDsa: mlDsa[0] as SignerKeyRecord & {
          readonly algorithm: PqcAlgorithm;
        },
        slhDsa: slhDsa[0] as SignerKeyRecord & {
          readonly algorithm: PqcHbsAlgorithm;
        },
      };
}

/**
 * Whether a retired key still verifies or decrypts at `at`: its retention
 * ends at `unpublishAt` (#542), and one retired with no end is kept for good.
 */
function isRetained(record: SignerKeyRecord, at: number): boolean {
  return record.unpublishAt === null || at < record.unpublishAt;
}

/**
 * A realm's cookie keys in a key list at `at`: the key that signs new cookies
 * (`signingKeyOf`), and the previous key, which only verifies.
 *
 * - Until a scheduled switch takes effect, the old key signs and the new
 *   active key is the previous one, so a cookie a node whose clock runs ahead
 *   signed with it already verifies.
 * - Otherwise the previous key is the most recently retired one, while its
 *   retention lasts (#542). A key retired with no end, as the key boot step
 *   retires a replaced cookie key, stays the previous key until the next
 *   replacement.
 */
function cookieKeysOf(
  records: readonly SignerKeyRecord[],
  at: number
): {
  current: SignerKeyRecord | undefined;
  previous: SignerKeyRecord | undefined;
} {
  const current = signingKeyOf(records, 'HS256', at);
  if (current === undefined) return { current, previous: undefined };
  if (current.status === 'retired') {
    const incoming = records.find(
      (key) => key.status === 'active' && key.algorithm === 'HS256'
    );
    return { current, previous: incoming };
  }
  const [previous] = records
    .filter(
      (key) =>
        key.status === 'retired' && key.algorithm === 'HS256' && key !== current
    )
    .sort(byMostRecentlyRetired);
  return {
    current,
    previous:
      previous !== undefined && isRetained(previous, at) ? previous : undefined,
  };
}

/** Newest retirement first; a key without a retirement time, then the newest key, last. */
function byMostRecentlyRetired(a: SignerKeyRecord, b: SignerKeyRecord): number {
  return (b.retireAt ?? -1) - (a.retireAt ?? -1) || b.createdAt - a.createdAt;
}
