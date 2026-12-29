import { PQC_ALGS_JWK_MEMBER as CORE_PQC_ALGS_JWK_MEMBER } from '@qauth-labs/core-crypto';
import type { JWK } from 'jose';

import { BoundedCache } from './bounded-cache';
import {
  isHashBasedCompanion,
  isHybridCompanion,
  KEY_PURPOSES,
  leadsHybridSet,
} from './key-purposes';
import type { KidDenylistView } from './kid-denylist';
import { isRealmId } from './realm-id';
import type { RealmJwks, Signer, VerificationKey } from './signer';
import {
  SignerAccessDeniedError,
  SignerRequestRefusedError,
} from './signer-errors';
import type { PublicKeyRecord, SignerKeyStore } from './signer-key-store';
import { isSignerCallAllowed, isSignerCaller } from './signer-policy';
import {
  isJwksPurpose,
  isVerificationKeyPurpose,
  REALM_JWKS_PURPOSES,
} from './signer-typ';

/**
 * A realm's published keys (`realm_public_keys`), read without a KEK
 * (ADR-019 Decisions 8 and 9, #491, #495).
 *
 * The published keys are public material: the `realm_public_keys` CHECK keeps
 * every private JWK member out, and every role's database user may read the
 * table, while only the signer's reads `realm_keys`. So a process without the
 * signer role lists a realm's verification keys and JWKS from them, as the
 * in-process signer does, and verifies the realm's tokens without holding a
 * KEK or a key. Both build their answers with {@link verificationKeysOf} and
 * {@link realmJwksOf}, so a token verifies the same on every process.
 */

/** The default time a published-key list is trusted before the store is asked again, in ms. */
export const DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS = 60_000;

/** The default number of realms whose published keys are kept. */
export const DEFAULT_PUBLISHED_KEY_CACHE_SIZE = 256;

/**
 * The private members of every JWK key type (RFC 7518 §6, RFC 8037 §2,
 * RFC 9964), as the `realm_public_keys` CHECK lists them.
 */
export const PRIVATE_JWK_MEMBERS = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'oth',
  'k',
  'priv',
] as const;

/**
 * Whether a published key is inside its publication window at `at`.
 *
 * A retired key is inside it only until a set `unpublishAt`: one whose row
 * names no end would stay in the JWKS and the verification set for good, so
 * it fails closed and is out at once. Every step that retires a published key
 * sets the end (#492). A `next` or `active` key's window stays open-ended.
 */
export function isPublishedAt(record: PublicKeyRecord, at: number): boolean {
  if (record.publishAt > at) return false;
  if (record.unpublishAt === null) return record.status !== 'retired';
  return at < record.unpublishAt;
}

/** A fixed order, so every node serves the same JWKS: purpose, then publication, then `kid`. */
export function sortForPublication(
  records: readonly PublicKeyRecord[]
): PublicKeyRecord[] {
  const rank = (purpose: string) => {
    const index = (REALM_JWKS_PURPOSES as readonly string[]).indexOf(purpose);
    return index === -1 ? Number.MAX_SAFE_INTEGER : index;
  };
  return [...records].sort(
    (a, b) =>
      rank(a.purpose) - rank(b.purpose) ||
      a.publishAt - b.publishAt ||
      (a.kid < b.kid ? -1 : a.kid > b.kid ? 1 : 0)
  );
}

/**
 * A frozen copy of a published key's JWK, carrying the row's `kid`. A JWK with
 * a private member is refused rather than served; the `realm_public_keys`
 * CHECK makes one impossible to store.
 */
export function publicJwkOf(record: PublicKeyRecord): JWK {
  const jwk = structuredClone(record.publicJwk) as JWK;
  if (PRIVATE_JWK_MEMBERS.some((member) => Object.hasOwn(jwk, member))) {
    throw new Error(
      `The published key '${record.kid}' carries a private member`
    );
  }
  return deepFreeze({ ...jwk, kid: record.kid });
}

function deepFreeze<T>(value: T): T {
  if (typeof value === 'object' && value !== null) {
    for (const member of Object.values(value)) deepFreeze(member);
    Object.freeze(value);
  }
  return value;
}

/**
 * The keys of `purpose` that may verify at `at`: published, inside their
 * window (a retired key only until its set `unpublishAt`, see
 * {@link isPublishedAt}), and active or retired, in publication order.
 */
export function verificationKeysOf(
  records: readonly PublicKeyRecord[],
  purpose: string,
  at: number
): readonly VerificationKey[] {
  const keys: VerificationKey[] = [];
  for (const record of sortForPublication(records)) {
    if (record.purpose !== purpose || !isPublishedAt(record, at)) continue;
    if (record.status !== 'active' && record.status !== 'retired') continue;
    keys.push(
      Object.freeze({
        kid: record.kid,
        algorithm: record.algorithm,
        status: record.status,
        publicJwk: publicJwkOf(record),
        ...(record.pairId === undefined ? {} : { pairId: record.pairId }),
      })
    );
  }
  return Object.freeze(keys);
}

/**
 * The JWK member that names, on a classical `token_signing` or
 * `event_signing` key (EdDSA, ES384 or RS256, #1235), the post-quantum
 * algorithms its hybrid set signs with beside it (#1195): its ML-DSA key's,
 * then its SLH-DSA key's when the set has one, and none for a key outside a
 * set. A verifier requires of a token exactly the signatures the set of the
 * key that signed it makes (ADR-022), so a realm that moves to a set keeps
 * its older tokens verifiable, and a token of a set is never accepted without
 * its post-quantum signatures. A key whose set this reader cannot tell
 * carries no member, and a verifier then keeps its whole-JWKS rule.
 */
export const PQC_ALGS_JWK_MEMBER = CORE_PQC_ALGS_JWK_MEMBER;

/**
 * The post-quantum algorithms the set of each classical key of `records`
 * signs with, by `kid` (see {@link PQC_ALGS_JWK_MEMBER}), for every purpose
 * whose keys lead hybrid sets: every key of the set is counted, whatever its
 * status, so a set that lost a key still names it, and a token of it fails
 * closed. `[]`, the one value that asks a verifier for no post-quantum
 * signature, is given only to a key outside any set (`pairId` null): a key of
 * a set none of whose other keys `records` holds, such as one whose partners
 * a denylist took out of the list, gets no member, and a verifier keeps its
 * whole-JWKS rule.
 */
function setAlgorithmsByKid(
  records: readonly PublicKeyRecord[]
): Map<string, readonly string[]> {
  const marked = new Map<string, readonly string[]>();
  for (const purpose of SET_PURPOSES) {
    const definition = KEY_PURPOSES[purpose];
    const purposeKeys = records.filter((record) => record.purpose === purpose);
    const bySet = new Map<string, { mlDsa: string[]; hashBased: string[] }>();
    for (const record of purposeKeys) {
      if (typeof record.pairId !== 'string') continue;
      const set = bySet.get(record.pairId) ?? { mlDsa: [], hashBased: [] };
      if (isHybridCompanion(definition, record.algorithm))
        set.mlDsa.push(record.algorithm);
      else if (isHashBasedCompanion(definition, record.algorithm)) {
        set.hashBased.push(record.algorithm);
      }
      bySet.set(record.pairId, set);
    }
    for (const record of purposeKeys) {
      if (
        !leadsHybridSet(definition, record.algorithm) ||
        record.pairId === undefined
      )
        continue;
      if (record.pairId === null) {
        marked.set(record.kid, []);
        continue;
      }
      const set = bySet.get(record.pairId);
      const algorithms =
        set === undefined
          ? []
          : [...new Set([...set.mlDsa.sort(), ...set.hashBased.sort()])];
      if (algorithms.length > 0) marked.set(record.kid, algorithms);
    }
  }
  return marked;
}

/** The purposes whose classical keys lead hybrid sets (#1235): the token and event keys. */
const SET_PURPOSES = Object.freeze(['token_signing', 'event_signing'] as const);

/**
 * The realm's JWKS at `at`: its published token keys inside their window, none
 * compromised, `next` keys included. The window is {@link isPublishedAt}'s, as
 * for the verification set, so a retired key leaves both together. A
 * classical token key names the post-quantum algorithms of its set
 * ({@link PQC_ALGS_JWK_MEMBER}).
 *
 * @param purposes - the purposes of the set: the realm JWKS's by default,
 *   or one of `JWKS_PURPOSES` ({@link jwksPurposesOf})
 */
export function realmJwksOf(
  records: readonly PublicKeyRecord[],
  at: number,
  purposes: readonly string[] = REALM_JWKS_PURPOSES
): RealmJwks {
  const marked = setAlgorithmsByKid(records);
  const keys = sortForPublication(records)
    .filter(
      (record) =>
        purposes.includes(record.purpose) &&
        record.status !== 'compromised' &&
        isPublishedAt(record, at)
    )
    .map((record) => {
      const algorithms = marked.get(record.kid);
      if (algorithms === undefined) return publicJwkOf(record);
      return deepFreeze({
        ...structuredClone(publicJwkOf(record)),
        [PQC_ALGS_JWK_MEMBER]: [...algorithms],
      } as JWK);
    });
  return Object.freeze({ keys: Object.freeze(keys) });
}

/**
 * The purposes of the JWKS `getJwks` serves for `purpose`: the realm JWKS's
 * when none is given or `token_signing` is (its plain ML-DSA keys included,
 * #1241), else that purpose alone.
 *
 * @throws SignerRequestRefusedError (`PURPOSE_NOT_ALLOWED`) for a purpose no
 *   JWKS is served for
 */
export function jwksPurposesOf(purpose: unknown): readonly string[] {
  if (purpose === undefined || purpose === 'token_signing')
    return REALM_JWKS_PURPOSES;
  if (!isJwksPurpose(purpose)) {
    throw new SignerRequestRefusedError(
      'PURPOSE_NOT_ALLOWED',
      `${describePurpose(purpose)} has no JWKS`
    );
  }
  return [purpose];
}

/** A purpose for a refusal, never echoing one that is not a key purpose. */
export function describePurpose(purpose: unknown): string {
  return typeof purpose === 'string' && Object.hasOwn(KEY_PURPOSES, purpose)
    ? `Key purpose '${purpose}'`
    : 'An unknown key purpose';
}

/**
 * The members that identify a public key, whatever else its JWK carries
 * (`kid`, `use`, `alg` on a classical key): the key type and its public value,
 * RFC 7638's required members. `undefined` for a JWK of no key type here.
 */
export function publicKeyIdentity(
  jwk: Readonly<Record<string, unknown>>
): Readonly<Record<string, string>> | undefined {
  const members: Readonly<Record<string, readonly string[]>> = {
    OKP: ['kty', 'crv', 'x'],
    EC: ['kty', 'crv', 'x', 'y'],
    RSA: ['kty', 'n', 'e'],
    AKP: ['kty', 'alg', 'pub'],
  };
  const names =
    typeof jwk['kty'] === 'string' ? members[jwk['kty']] : undefined;
  if (names === undefined) return undefined;
  const identity: Record<string, string> = {};
  for (const name of names) {
    const value = jwk[name];
    if (typeof value !== 'string' || value.length === 0) return undefined;
    identity[name] = value;
  }
  return Object.freeze(identity);
}

/** The realm id a caller named, lower-cased, or a refusal. */
export function resolveRealmId(realmId: unknown): string {
  if (!isRealmId(realmId)) {
    throw new SignerRequestRefusedError(
      'INVALID_REALM_ID',
      'A realm id is a UUID'
    );
  }
  return realmId.toLowerCase();
}

/** What {@link createPublishedKeyReader} reads: the published keys alone. */
export type PublishedKeyStore = Pick<SignerKeyStore, 'listPublicKeys'>;

/** The signer's two public reads, answered from the published keys. */
export type PublishedKeyReader = Pick<
  Signer,
  'getVerificationKeys' | 'getJwks'
>;

/** Options of {@link createPublishedKeyReader}. */
export interface PublishedKeyReaderOptions {
  /** How long a realm's list is trusted, in ms. {@link DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS}. */
  readonly refreshIntervalMs?: number;
  /** The most realms whose lists are kept. {@link DEFAULT_PUBLISHED_KEY_CACHE_SIZE}. */
  readonly cacheSize?: number;
  /** The clock, in epoch ms. */
  readonly now?: () => number;
  /**
   * The node's copy of the `kid` denylist (#551). When its revision changes,
   * every realm's list cached before is read again on the next call, and a
   * denied `kid` is left out of every list. Without it, a compromised key
   * goes at the next refresh.
   */
  readonly keyDenylist?: KidDenylistView;
}

/**
 * Read a realm's verification keys and JWKS from its published keys, without
 * a KEK (#495): the signer's `getVerificationKeys` and `getJwks` for a process
 * that does not hold the signer role. Each realm's list is read at most once
 * per refresh interval, as the in-process signer reads it, so a key the signer
 * starts to sign with reaches this process within one interval of its
 * publication, which precedes its activation. A key an emergency retirement
 * denies leaves both at the next call after the node's denylist sees it.
 *
 * It holds and returns public material only.
 */
export function createPublishedKeyReader(
  store: PublishedKeyStore,
  options: PublishedKeyReaderOptions = {}
): PublishedKeyReader {
  const now = options.now ?? Date.now;
  const refreshIntervalMs =
    options.refreshIntervalMs ?? DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS;
  const keyDenylist = options.keyDenylist;
  const lists = new BoundedCache<
    string,
    { value: readonly PublicKeyRecord[]; readAt: number; revision: number }
  >(options.cacheSize ?? DEFAULT_PUBLISHED_KEY_CACHE_SIZE);
  const pending = new Map<string, Promise<readonly PublicKeyRecord[]>>();

  function authorize(
    caller: unknown,
    operation: 'getVerificationKeys' | 'getJwks'
  ): void {
    if (!isSignerCallAllowed(caller, operation)) {
      throw new SignerAccessDeniedError(
        isSignerCaller(caller) ? caller : undefined,
        operation
      );
    }
  }

  function listPublicKeys(
    realmId: string
  ): Promise<readonly PublicKeyRecord[]> {
    const revision = keyDenylist?.revision() ?? 0;
    const cached = lists.get(realmId);
    if (
      cached !== undefined &&
      cached.revision === revision &&
      now() - cached.readAt < refreshIntervalMs
    ) {
      return Promise.resolve(cached.value);
    }
    // A read shared across a denylist change would hand a caller after the
    // change a list read before it.
    const slot = `${realmId}\u0000${revision}`;
    let read = pending.get(slot);
    if (read === undefined) {
      const readAt = now();
      read = store
        .listPublicKeys(realmId)
        .then((records) => {
          const value = Object.freeze(
            keyDenylist === undefined
              ? [...records]
              : records.filter(
                  (record) => !keyDenylist.isDenied(realmId, record.kid)
                )
          );
          const current = lists.get(realmId);
          if (
            current === undefined ||
            current.revision < revision ||
            (current.revision === revision && current.readAt <= readAt)
          ) {
            lists.set(realmId, { value, readAt, revision });
          }
          return value;
        })
        .finally(() => pending.delete(slot));
      pending.set(slot, read);
    }
    return read;
  }

  return Object.freeze({
    async getVerificationKeys(caller, realmIdInput, purpose) {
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
    async getJwks(caller, realmIdInput, purpose) {
      const purposes = jwksPurposesOf(purpose);
      authorize(caller, 'getJwks');
      const realmId = resolveRealmId(realmIdInput);
      return realmJwksOf(await listPublicKeys(realmId), now(), purposes);
    },
  } satisfies PublishedKeyReader);
}
