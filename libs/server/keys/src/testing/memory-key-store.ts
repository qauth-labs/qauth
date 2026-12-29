import { defined } from '@qauth-labs/shared-testing/defined';

import type { KeyRotationStore } from '../lib/key-rotation';
import type {
  NewStoredKey,
  NewStoredKeyRow,
  StoredKeyFilter,
  StoredKeyStatus,
  StoredKeySummary,
} from '../lib/key-store';
import type { RealmKeyBootStore, StoredPublicKey } from '../lib/realm-key-boot';
import type { WrappedSignerKey } from '../lib/signer-key-store';

/**
 * An in-memory {@link RealmKeyBootStore} for this library's unit tests. Never
 * exported from the package entry point.
 *
 * A transaction keeps everything or nothing: when its work throws, the rows
 * return to what they were when it began, as a database transaction or a
 * savepoint would. Like `realm_keys`, it refuses a second key with the same
 * `kid` in a realm and a second active key for one realm, purpose, scope and
 * algorithm.
 */

/** The transaction handle: which transaction a call ran in. */
export interface MemoryTx {
  readonly id: number;
}

/** A stored key: the row as written, and the lifecycle columns a rotation step sets. */
export interface MemoryStoredKey extends Omit<NewStoredKeyRow, 'status'> {
  readonly status: StoredKeyStatus;
  readonly retireAt?: number | null;
  readonly unpublishAt?: number | null;
  readonly compromisedAt?: number | null;
}

/** A stored row, with its public JWK when one was written. */
export interface MemoryKeyRow {
  readonly key: MemoryStoredKey;
  readonly publicJwk?: Record<string, unknown>;
}

export interface MemoryKeyStore
  extends RealmKeyBootStore<MemoryTx>, KeyRotationStore<MemoryTx> {
  /** The committed rows, oldest first. */
  readonly rows: MemoryKeyRow[];
  /** The denied `kid`s, as `<realm id> <kid>`, in the order they were denied (#551). */
  readonly denied: string[];
  /** Every call, in order, with the transaction it ran in. */
  readonly calls: { readonly method: string; readonly tx?: MemoryTx }[];
  /** The `outer` argument of each `transaction` call. */
  readonly outerTransactions: (MemoryTx | undefined)[];
}

/** Options of {@link createMemoryKeyStore}. */
export interface MemoryKeyStoreOptions {
  /** Called before each `create`; throw from it to make that insert fail. */
  readonly beforeCreate?: (input: NewStoredKey, index: number) => void;
  /** Answer every `findByKid` with a hit, as if the realm already held the `kid`. */
  readonly everyKidTaken?: boolean;
}

/**
 * The algorithms of a hybrid set's partners, which the one-active indexes
 * count per set rather than per purpose (migration 0091, #1235).
 */
const SET_PARTNER_ALGORITHMS: readonly string[] = [
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
];

/** Whether `key` is a hybrid set's partner: of a partner algorithm, in a set. */
function isSetPartner(key: {
  readonly algorithm: string;
  readonly pairId: string | null;
}): boolean {
  return key.pairId !== null && SET_PARTNER_ALGORITHMS.includes(key.algorithm);
}

/**
 * Whether `stored`, as an active key, keeps `key` from being active: the
 * one-active indexes of `realm_keys` (migration 0091, #1235). A key outside
 * a set's partners is one per realm, purpose, scope and algorithm; a set's
 * partner is one per set and algorithm, so two sets of a purpose, an ES384
 * and an RS256 token key's, each hold an ML-DSA key.
 */
function activeConflict(
  stored: {
    readonly status: string;
    readonly realmId: string;
    readonly purpose: string;
    readonly scopeId: string | null;
    readonly algorithm: string;
    readonly pairId: string | null;
    readonly kid: string;
  },
  key: typeof stored
): boolean {
  if (stored.status !== 'active' || stored.kid === key.kid) return false;
  if (stored.algorithm !== key.algorithm) return false;
  if (isSetPartner(stored) || isSetPartner(key)) {
    return (
      isSetPartner(stored) && isSetPartner(key) && stored.pairId === key.pairId
    );
  }
  return (
    stored.realmId === key.realmId &&
    stored.purpose === key.purpose &&
    stored.scopeId === key.scopeId
  );
}

export function createMemoryKeyStore(
  options: MemoryKeyStoreOptions = {}
): MemoryKeyStore {
  const rows: MemoryKeyRow[] = [];
  const denied: string[] = [];
  const calls: { method: string; tx?: MemoryTx }[] = [];
  const outerTransactions: (MemoryTx | undefined)[] = [];
  let nextTx = 1;
  let creates = 0;

  return {
    rows,
    denied,
    calls,
    outerTransactions,

    async transaction<T>(
      work: (tx: MemoryTx) => Promise<T>,
      outer?: MemoryTx
    ): Promise<T> {
      calls.push({ method: 'transaction', tx: outer });
      outerTransactions.push(outer);
      const snapshot = [...rows];
      const deniedSnapshot = [...denied];
      try {
        return await work({ id: nextTx++ });
      } catch (error) {
        rows.splice(0, rows.length, ...snapshot);
        denied.splice(0, denied.length, ...deniedSnapshot);
        throw error;
      }
    },

    async findByKid(
      realmId: string,
      kid: string,
      tx: MemoryTx
    ): Promise<object | undefined> {
      calls.push({ method: 'findByKid', tx });
      if (options.everyKidTaken) return { realmId, kid };
      return rows.find(
        (row) => row.key.realmId === realmId && row.key.kid === kid
      )?.key;
    },

    async listByRealm(
      realmId: string,
      filter: StoredKeyFilter,
      tx: MemoryTx
    ): Promise<readonly StoredKeySummary[]> {
      calls.push({ method: 'listByRealm', tx });
      return rows
        .map((row) => row.key)
        .filter(
          (key) =>
            key.realmId === realmId &&
            (filter.purpose === undefined || key.purpose === filter.purpose) &&
            (filter.scopeId === undefined || key.scopeId === filter.scopeId) &&
            (filter.status === undefined || key.status === filter.status)
        )
        .map((key) => ({
          ...key,
          retireAt: key.retireAt ?? null,
          unpublishAt: key.unpublishAt ?? null,
        }));
    },

    async listRealmIds(
      afterRealmId: string | null,
      limit: number
    ): Promise<readonly string[]> {
      calls.push({ method: 'listRealmIds' });
      return [...new Set(rows.map((row) => row.key.realmId))]
        .filter((realmId) => afterRealmId === null || realmId > afterRealmId)
        .sort()
        .slice(0, limit);
    },

    async getWrappedKey(
      realmId: string,
      kid: string,
      tx: MemoryTx
    ): Promise<WrappedSignerKey | undefined> {
      calls.push({ method: 'getWrappedKey', tx });
      const key = rows.find(
        (row) => row.key.realmId === realmId && row.key.kid === kid
      )?.key;
      if (key === undefined) return undefined;
      return {
        realmId: key.realmId,
        purpose: key.purpose,
        scopeId: key.scopeId,
        kid: key.kid,
        algorithm: key.algorithm,
        status: key.status,
        ciphertext: key.ciphertext,
        iv: key.iv,
        wrappedDek: key.wrappedDek,
        kekRef: key.kekRef,
        aadVersion: key.aadVersion,
      };
    },

    async lockRealm(_realmId: string, tx: MemoryTx): Promise<void> {
      calls.push({ method: 'lockRealm', tx });
    },

    async listPublicKeys(
      realmId: string,
      tx: MemoryTx
    ): Promise<readonly StoredPublicKey[]> {
      calls.push({ method: 'listPublicKeys', tx });
      return rows.flatMap(({ key, publicJwk }) =>
        key.realmId === realmId && publicJwk !== undefined
          ? [
              {
                kid: key.kid,
                purpose: key.purpose,
                status: key.status,
                publicJwk,
              },
            ]
          : []
      );
    },

    async anotherRealmPublishes(
      realmId: string,
      identity: Readonly<Record<string, string>>,
      tx: MemoryTx
    ): Promise<boolean> {
      calls.push({ method: 'anotherRealmPublishes', tx });
      return rows.some(
        ({ key, publicJwk }) =>
          key.realmId !== realmId &&
          publicJwk !== undefined &&
          Object.entries(identity).every(
            ([name, value]) =>
              (publicJwk as Record<string, unknown>)[name] === value
          )
      );
    },

    async create(input: NewStoredKey, tx: MemoryTx): Promise<unknown> {
      calls.push({ method: 'create', tx });
      options.beforeCreate?.(input, creates++);
      const { key } = input;
      if (
        rows.some(
          (row) => row.key.realmId === key.realmId && row.key.kid === key.kid
        )
      ) {
        throw new Error('realm_keys_realm_id_kid_unique');
      }
      if (
        key.status === 'active' &&
        rows.some((row) => activeConflict(row.key, key))
      ) {
        throw new Error('idx_realm_keys_one_active');
      }
      rows.push(
        input.publicJwk === undefined
          ? { key }
          : { key, publicJwk: input.publicJwk }
      );
      return key;
    },

    async updateStatus(
      realmId,
      kid,
      change,
      tx: MemoryTx
    ): Promise<object | undefined> {
      calls.push({ method: 'updateStatus', tx });
      const from = change.status === 'active' ? 'next' : 'active';
      const index = rows.findIndex(
        (row) =>
          row.key.realmId === realmId &&
          row.key.kid === kid &&
          row.key.status === from
      );
      if (index === -1) return undefined;
      const { key } = defined(rows[index]);
      if (
        change.status === 'active' &&
        rows.some((row) => activeConflict(row.key, key))
      ) {
        throw new Error('idx_realm_keys_one_active');
      }
      const updated: MemoryStoredKey =
        change.status === 'active'
          ? { ...key, status: 'active', activateAt: change.activateAt }
          : {
              ...key,
              status: 'retired',
              retireAt: change.retireAt,
              unpublishAt: change.unpublishAt,
            };
      rows[index] = { ...rows[index], key: updated };
      return updated;
    },

    async markCompromised(
      realmId,
      kid,
      compromisedAt,
      tx: MemoryTx
    ): Promise<object | undefined> {
      calls.push({ method: 'markCompromised', tx });
      const index = rows.findIndex(
        (row) =>
          row.key.realmId === realmId &&
          row.key.kid === kid &&
          row.key.status !== 'compromised'
      );
      if (index === -1) return undefined;
      const { key } = defined(rows[index]);
      const updated: MemoryStoredKey = {
        ...key,
        status: 'compromised',
        compromisedAt,
        retireAt: Math.min(key.retireAt ?? compromisedAt, compromisedAt),
        unpublishAt: Math.max(key.publishAt ?? compromisedAt, compromisedAt),
      };
      rows[index] = { ...rows[index], key: updated };
      const entry = `${realmId} ${kid}`;
      if (!denied.includes(entry)) denied.push(entry);
      return updated;
    },

    async deleteByScope(
      realmId,
      purpose,
      scopeId,
      tx: MemoryTx
    ): Promise<readonly string[]> {
      calls.push({ method: 'deleteByScope', tx });
      const deleted: string[] = [];
      for (let index = rows.length - 1; index >= 0; index--) {
        const { key } = defined(rows[index]);
        if (
          key.realmId === realmId &&
          key.purpose === purpose &&
          key.scopeId === scopeId
        ) {
          deleted.unshift(key.kid);
          rows.splice(index, 1);
        }
      }
      return deleted;
    },
  };
}
