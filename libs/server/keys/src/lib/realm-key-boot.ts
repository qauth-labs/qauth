import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';

import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import type { JWK } from 'jose';

import { usesDevelopmentKek } from './development-kek';
import { openKeyMaterial, sealKeyMaterial } from './envelope';
import {
  type EnvironmentKey,
  type EnvironmentKeySettings,
  prepareEnvironmentKeys,
} from './environment-keys';
import type { KekProvider } from './kek-provider';
import {
  KeyChangeRefusedError,
  KeyCreationRefusedError,
  KeyIdConflictError,
} from './key-creation-errors';
import {
  type CreatedKey,
  createRotationKeyFactory,
  type KeyFactoryOptions,
  type RotationKeyFactory,
} from './key-factory';
import { generateKeyMaterial, jwkThumbprintKid } from './key-generation';
import {
  DEFAULT_KEY_PREPUBLISH_DAYS,
  isLeadAlgorithm,
  KEY_PURPOSES,
  type KeyAlgorithm,
  type KeyPurposeDefinition,
  namesHashBasedSet,
  shareKeyPlace,
} from './key-purposes';
import { keyMoveOf, type KeyMoveReason } from './key-rotation-plan';
import type {
  RealmKeyStore,
  StoredKeyStatus,
  StoredKeySummary,
} from './key-store';
import { publicKeyIdentity } from './published-keys';
import { isRealmId } from './realm-id';
import type { WrappedSignerKey } from './signer-key-store';

/**
 * A realm's key boot step (ADR-019 Decision 9 and its answer on existing
 * issuers, issue #485): import the keys the deployment configured in
 * environment variables, then create every standard key the realm still
 * lacks.
 *
 * It runs at every boot, on every node, for the default realm:
 *
 * 1. Under an advisory lock on the realm, so nodes that start together run it
 *    one at a time: the first imports and creates, the others find the keys.
 * 2. Each configured key the realm's store lacks is imported, as an `active`
 *    key. A signing key counts as stored when the realm has a published key
 *    with the same public key (RFC 7638 thumbprint), whatever its `kid`. The
 *    cookie secret counts as stored when a stored `cookie_hmac` key holds the
 *    same bytes: each stored cookie key is opened with the KEK and compared
 *    with the secret in constant time (#493).
 * 3. A signing key or a cookie secret the store lacks, while the realm has an
 *    active key of its algorithm (for a classical token key, of either
 *    classical algorithm, EdDSA or ES384, as a realm signs with one, #1245),
 *    replaces that key: the stored key, and its
 *    hybrid partner, are retired, and a published one is unpublished at once.
 *    Changing the variable is how a deployment replaces a signing key or the
 *    cookie key until rotation through the store ships (manual rotation #544,
 *    emergency retirement #551). A replaced cookie key is the realm's previous
 *    cookie key: cookies it signed keep verifying until the next replacement.
 * 4. Under a `SIGNING_ALGORITHM_MODE` that names the hash-based set (#1248),
 *    an imported hybrid pair gets a new SLH-DSA-SHA2-128f key under its
 *    `pair_id`, generated in the same transaction: no variable holds one, and
 *    the three keys are one new set, so no key joins a set that existed.
 * 5. A realm whose token key set is not the one `SIGNING_ALGORITHM_MODE`
 *    gives a new realm, such as an Ed25519 key alone or in an Ed25519 and
 *    ML-DSA-65 pair, moves to it once (#1195, `keyMoveOf`): a new set, a P-384
 *    key with an ML-DSA-87 and an SLH-DSA-SHA2-128f key by default, or a
 *    P-384 key alone with hybrid signing off, is created as `next` keys,
 *    published at once and planned to sign once the pre-publication window
 *    has run (`createPlannedNextKey`); the scheduled rotation writes the
 *    switch, and the old keys retire like rotated keys. A realm with a `next`
 *    key waiting moves after that key's switch. A key a variable holds is
 *    the operator's: its realm does not move, and the step logs what to do,
 *    or, with hybrid signing on and a classical key without a partner,
 *    refuses to boot.
 * 5a. With hybrid signing on, the realm's other classical keys move to sets
 *    of their own the same way (#1235, ADR-022 §5, `setMoves`): an RS256
 *    token key gets a new RS256 key with an ML-DSA key and, where the mode
 *    names it, an SLH-DSA key, and the event key a new set of the mode's
 *    classical algorithm. Each set is new, published ahead and switched to
 *    by the scheduled rotation; no partner is ever paired with a key that
 *    exists. An RS256 key a variable holds keeps signing classical ID tokens
 *    alone, and the step logs what to do.
 * 6. `provisionRealmKeys` creates the standard keys still missing:
 *    `event_signing` and `data_at_rest`, and `token_signing` and `cookie_hmac`
 *    on a fresh deployment.
 * 7. A fresh realm, one that had no `token_signing` key and imported none,
 *    also gets an RS256 `token_signing` key: OpenID Connect requires an OP to
 *    sign ID tokens with RS256. With hybrid signing on, it is a set of its
 *    own (#1235).
 *
 * A variable that holds a key the store keeps, but not as its active key (a
 * key a replacement retired), changes nothing: the step reports it in
 * `inactive`.
 *
 * All of it is one transaction: every key or none. The step refuses, and
 * stores nothing, when:
 *
 * - a key must be imported and the KEK is the published development KEK: a
 *   real key wrapped with it would be as good as plaintext;
 * - a variable holds a key the realm marked `compromised`;
 * - one key of the hybrid pair is new to the store and the other is not: both
 *   keys of a pair are stored, and replaced, together (ADR-005);
 * - a new key comes with a configured `kid` that is already another stored
 *   key's: a `kid` names one key.
 */

/** A published key as {@link RealmKeyBootStore.listPublicKeys} returns it. */
export interface StoredPublicKey {
  readonly kid: string;
  readonly purpose: string;
  readonly status: StoredKeyStatus;
  readonly publicJwk: Record<string, unknown>;
}

/** The store the boot step works through: the key factory's, plus a lock and the public keys. */
export interface RealmKeyBootStore<Tx> extends RealmKeyStore<Tx> {
  /**
   * Take the realm's key lock for the rest of `tx`: a transaction-level
   * advisory lock, so a second boot step for the realm waits until the first
   * commits or rolls back.
   */
  lockRealm(realmId: string, tx: Tx): Promise<void>;
  /** Every `realm_public_keys` row of the realm, whatever its status or window. */
  listPublicKeys(realmId: string, tx: Tx): Promise<readonly StoredPublicKey[]>;
  /**
   * One key of the realm with its sealed material, or `undefined`. The step
   * opens each stored `cookie_hmac` key with the KEK to compare it with the
   * configured cookie secret.
   */
  getWrappedKey(
    realmId: string,
    kid: string,
    tx: Tx
  ): Promise<WrappedSignerKey | undefined>;
  /**
   * Whether a realm other than `realmId` publishes a key whose public JWK has
   * every member of `identity` ({@link publicKeyIdentity}), whatever its
   * status or window.
   */
  anotherRealmPublishes(
    realmId: string,
    identity: Readonly<Record<string, string>>,
    tx: Tx
  ): Promise<boolean>;
}

/** Options of {@link bootRealmKeys}: the key factory's, the realm and the configured keys. */
export interface BootRealmKeysOptions<Tx> extends Omit<
  KeyFactoryOptions<Tx>,
  'store'
> {
  readonly store: RealmKeyBootStore<Tx>;
  /** The realm, a UUID. */
  readonly realmId: string;
  /**
   * The keys the deployment configured in variables. Pass `mlDsa` only with
   * hybrid signing on: the ML-DSA-65 key is stored only as the second key of
   * a hybrid pair.
   */
  readonly environmentKeys?: EnvironmentKeySettings;
}

/** What happened to one configured key. Never carries key material. */
export interface EnvironmentKeyOutcome {
  readonly purpose: EnvironmentKey['purpose'];
  readonly algorithm: EnvironmentKey['algorithm'];
  /** The `kid` of the stored key that holds it. */
  readonly kid: string;
  /** The variables that set it. */
  readonly variables: readonly string[];
}

/** A configured key that replaced the realm's active key of its algorithm. */
export interface ReplacedKeyOutcome extends EnvironmentKeyOutcome {
  /**
   * The stored keys this boot retired and unpublished for it: the key it
   * replaced, and that key's hybrid partner when the partner was not replaced
   * too.
   */
  readonly retiredKids: readonly string[];
}

/** A configured key the store holds, but not as its active key. */
export interface InactiveKeyOutcome extends EnvironmentKeyOutcome {
  /** The stored key's status: `retired`, or `next`. */
  readonly status: Exclude<StoredKeyStatus, 'active' | 'compromised'>;
  /** The realm's active key of the algorithm, or `null` when it has none. */
  readonly activeKid: string | null;
}

/**
 * What the boot step did about moving the realm's token key set to the one
 * the mode gives a new realm (#1195).
 *
 * - `planned`: it created the new set as `next` keys, which sign from
 *   `activatesAt`, once the scheduled rotation writes the switch.
 * - `waiting`: a `next` key waits already, or a switch is still ahead; the
 *   realm moves after it, at a later boot or rotation run.
 * - `held`: a key variable holds the realm's classical key, so the realm
 *   keeps it.
 */
export type RealmKeyMoveOutcome =
  | {
      readonly kind: 'planned';
      readonly fromKid: string;
      readonly fromAlgorithm: KeyAlgorithm;
      readonly reasons: readonly KeyMoveReason[];
      readonly keys: readonly CreatedKey[];
      readonly activatesAt: number;
    }
  | {
      readonly kind: 'waiting';
      readonly fromKid: string;
      readonly fromAlgorithm: KeyAlgorithm;
      readonly reasons: readonly KeyMoveReason[];
      /** The `next` key that waits, or `null` when a switch to the active key is still ahead. */
      readonly nextKid: string | null;
    }
  | {
      readonly kind: 'held';
      readonly fromKid: string;
      readonly fromAlgorithm: KeyAlgorithm;
      readonly reasons: readonly KeyMoveReason[];
      /** The algorithm of the classical key the realm would move to. */
      readonly algorithm: KeyAlgorithm;
      /** The variables that hold the key. */
      readonly variables: readonly string[];
    };

/** What {@link bootRealmKeys} did. */
export interface RealmKeysBootResult {
  /** The configured keys this boot imported, replacements included. */
  readonly imported: readonly EnvironmentKeyOutcome[];
  /** The imported keys that replaced a stored key, with the keys they retired. */
  readonly replaced: readonly ReplacedKeyOutcome[];
  /** The configured keys the realm already held as active keys. */
  readonly alreadyStored: readonly EnvironmentKeyOutcome[];
  /** The configured keys the store holds, but not as its active key. Nothing changed for them. */
  readonly inactive: readonly InactiveKeyOutcome[];
  /**
   * The keys this boot generated: the missing standard keys, RS256 on a
   * fresh realm, and the set a realm moves to (#1195).
   */
  readonly generated: readonly CreatedKey[];
  /** The move of the realm's token key set (#1195), or `undefined` when it need not move. */
  readonly move: RealmKeyMoveOutcome | undefined;
  /**
   * The moves of the realm's other key sets to hybrid sets (#1235, ADR-022
   * §5): its RS256 token key's, and its event key's. Empty when none must
   * move.
   */
  readonly setMoves: readonly RealmKeySetMoveOutcome[];
}

/**
 * What the boot step did about moving one of the realm's other key sets, its
 * RS256 token key's or its event key's, to a hybrid set (#1235): the outcome
 * of {@link RealmKeyMoveOutcome}, with the purpose and the key place. A key a
 * variable holds is `held`, and signs classical tokens alone until the
 * operator removes the variable: unlike the realm's main token key, it does
 * not stop the boot, since the realm still signs hybrid access tokens.
 */
export type RealmKeySetMoveOutcome = RealmKeyMoveOutcome & {
  readonly purpose: 'token_signing' | 'event_signing';
};

/**
 * Run the key boot step for one realm. See the module comment for the steps
 * and the refusals.
 *
 * @throws InvalidConfigurationError for a configured key that cannot be
 *   imported, an import that would use the development KEK, half a hybrid
 *   pair to import, or a new key whose configured `kid` is already another
 *   stored key's. The message names the variables; the details carry the
 *   stored `kid` where one is involved.
 * @throws KeyCreationRefusedError when the realm id is not a UUID, or when
 *   hybrid signing is on and the realm holds half a pair
 *   (`HYBRID_PAIR_INCOMPLETE`)
 * @throws KeyIdConflictError when a new key's thumbprint `kid` is already
 *   another key's
 */
export async function bootRealmKeys<Tx>(
  options: BootRealmKeysOptions<Tx>
): Promise<RealmKeysBootResult> {
  const { store, kekProvider } = options;
  if (!isRealmId(options.realmId)) {
    throw new KeyCreationRefusedError(
      'INVALID_REALM_ID',
      'A realm id is a UUID'
    );
  }
  // The stored form, as the key factory writes it: the realm id is sealed into
  // each key's associated data.
  const realmId = options.realmId.toLowerCase();
  const now = options.now ?? Date.now;
  const settings = options.environmentKeys ?? {};
  if (settings.mlDsa !== undefined && options.hybridSigning !== true) {
    throw new InvalidConfigurationError(
      'The ML-DSA-65 key is imported only with HYBRID_SIGNING_ENABLED on: it is stored as the second key of a hybrid pair.'
    );
  }
  const prepublishMs =
    options.prepublishMs ?? DEFAULT_KEY_PREPUBLISH_DAYS * DAY_MS;
  const factory = createRotationKeyFactory({
    store,
    kekProvider,
    enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
    hybridSigning: options.hybridSigning,
    ...(options.federationOperator === undefined
      ? {}
      : { federationOperator: options.federationOperator }),
    prepublishMs,
    ...(options.retiredRetentionMs === undefined
      ? {}
      : { retiredRetentionMs: options.retiredRetentionMs }),
    now,
  });

  const keys = await prepareEnvironmentKeys(settings, {
    enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
  });
  try {
    return await store.transaction(async (tx) => {
      await store.lockRealm(realmId, tx);

      const tokenKeysBefore = await store.listByRealm(
        realmId,
        { purpose: 'token_signing', scopeId: null },
        tx
      );
      const { pending, alreadyStored, inactive } = await sortEnvironmentKeys(
        store,
        kekProvider,
        realmId,
        keys,
        tx
      );
      const toImport = pending.map(({ key }) => key);
      checkHybridPair(realmId, keys, toImport);
      await refuseKeysOfAnotherRealm(store, realmId, toImport, tx);
      if (toImport.length > 0 && (await usesDevelopmentKek(kekProvider))) {
        throw new InvalidConfigurationError(
          'Keys from the key variables must be imported into the key store, but no KEK is set: with KEK_PROVIDER=local, KEK or KEK_PATH wraps every stored key, and without one the keys would be wrapped with the published development KEK. Set KEK or KEK_PATH, for example to the output of `openssl rand -base64 32`, and boot again. See this error\'s "details" for the variables.',
          { variables: toImport.flatMap((key) => key.variables) }
        );
      }

      const at = now();
      // Retire first: the one-active index allows no moment with two.
      const replaced = await retireReplacedKeys(
        store,
        realmId,
        pending,
        at,
        tx
      );
      const { imported, pairId } = await importKeys(
        store,
        kekProvider,
        realmId,
        toImport,
        at,
        tx
      );
      const generated: CreatedKey[] = [];
      if (
        pairId !== null &&
        options.hybridSigning === true &&
        namesHashBasedSet(options.enabledSignatureAlgorithms)
      ) {
        generated.push(
          await completeImportedSet(
            store,
            kekProvider,
            realmId,
            pairId,
            options,
            at,
            tx
          )
        );
      }
      // The token keys the variables hold, imported now or before: the
      // operator's, which never move.
      const held = new Map<string, readonly string[]>();
      for (const key of [...imported, ...alreadyStored]) {
        if (key.purpose === 'token_signing') held.set(key.kid, key.variables);
      }
      const importedNow = new Set(
        imported
          .filter((key) => key.purpose === 'token_signing')
          .map((key) => key.kid)
      );
      const move = await moveTokenKeys(
        factory,
        store,
        realmId,
        options,
        held,
        importedNow,
        at,
        prepublishMs,
        tx
      );
      if (move?.kind === 'planned') generated.push(...move.keys);
      // The realm's other classical keys move to sets of their own (#1235):
      // the RS256 token key, and the event key.
      const setMoves: RealmKeySetMoveOutcome[] = [];
      for (const [purpose, place] of OTHER_SET_PLACES) {
        const outcome = await moveKeySet(
          factory,
          store,
          realmId,
          options,
          { purpose, place },
          held,
          importedNow,
          at,
          prepublishMs,
          tx
        );
        if (outcome === undefined) continue;
        if (outcome.kind === 'planned') generated.push(...outcome.keys);
        setMoves.push(Object.freeze({ ...outcome, purpose }));
      }
      generated.push(...(await factory.provisionRealmKeys(realmId, { tx })));
      const fresh =
        tokenKeysBefore.length === 0 &&
        !toImport.some((key) => key.purpose === 'token_signing');
      if (fresh) {
        generated.push(
          ...(await factory.createKey({
            realmId,
            purpose: 'token_signing',
            algorithm: 'RS256',
            tx,
          }))
        );
      }
      return {
        imported,
        replaced,
        alreadyStored,
        inactive,
        generated,
        move,
        setMoves,
      };
    });
  } finally {
    for (const key of keys) key.material.fill(0);
  }
}

const DAY_MS = 86_400_000;

/**
 * The key places whose sets move after the realm's main token key's (#1235,
 * ADR-022 §5): the RS256 token key, and the event key's classical place.
 */
const OTHER_SET_PLACES: readonly (readonly [
  'token_signing' | 'event_signing',
  KeyAlgorithm,
])[] = Object.freeze([
  Object.freeze(['token_signing', 'RS256'] as const),
  Object.freeze([
    'event_signing',
    KEY_PURPOSES.event_signing.defaultAlgorithm,
  ] as const),
]);

/**
 * Move the realm's token key set to the one the mode gives a new realm, once
 * (#1195; ADR-005 and ADR-022, the 2026-12-05 amendments): create the new
 * set as planned `next` keys, published now and signing once the
 * pre-publication window has run. See {@link RealmKeyMoveOutcome}.
 *
 * @throws InvalidConfigurationError when a variable holds the realm's
 *   classical key, hybrid signing is on and the key has no ML-DSA partner:
 *   the realm could sign no hybrid token, and QAuth never moves a key the
 *   operator holds
 */
async function moveTokenKeys<Tx>(
  factory: RotationKeyFactory<Tx>,
  store: RealmKeyBootStore<Tx>,
  realmId: string,
  options: Pick<
    BootRealmKeysOptions<Tx>,
    'enabledSignatureAlgorithms' | 'hybridSigning'
  >,
  held: ReadonlyMap<string, readonly string[]>,
  importedNow: ReadonlySet<string>,
  at: number,
  prepublishMs: number,
  tx: Tx
): Promise<RealmKeyMoveOutcome | undefined> {
  return moveKeySet(
    factory,
    store,
    realmId,
    options,
    {
      purpose: 'token_signing',
      place: KEY_PURPOSES.token_signing.defaultAlgorithm,
    },
    held,
    importedNow,
    at,
    prepublishMs,
    tx
  );
}

/**
 * Move one key set of the realm, the one of `target.place` in
 * `target.purpose`, to the set the mode gives a new realm (#1195, #1235):
 * {@link moveTokenKeys} for the realm's main token key; the same for its
 * RS256 token key and its event key, which move only to a hybrid set. A key a
 * variable holds stops the boot only when it is the realm's main token key.
 */
async function moveKeySet<Tx>(
  factory: RotationKeyFactory<Tx>,
  store: RealmKeyBootStore<Tx>,
  realmId: string,
  options: Pick<
    BootRealmKeysOptions<Tx>,
    'enabledSignatureAlgorithms' | 'hybridSigning'
  >,
  target: {
    readonly purpose: 'token_signing' | 'event_signing';
    readonly place: KeyAlgorithm;
  },
  held: ReadonlyMap<string, readonly string[]>,
  importedNow: ReadonlySet<string>,
  at: number,
  prepublishMs: number,
  tx: Tx
): Promise<RealmKeyMoveOutcome | undefined> {
  const hybridSigning = options.hybridSigning === true;
  const { purpose, place } = target;
  const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
  const mainTokenKey =
    purpose === 'token_signing' && isLeadAlgorithm(definition, place);
  const keys = await store.listByRealm(realmId, { purpose, scopeId: null }, tx);
  const move = keyMoveOf({
    purpose,
    place,
    keys,
    enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
    hybridSigning,
  });
  if (move === undefined) return undefined;
  const fromKid = move.from.kid;
  const fromAlgorithm = move.from.algorithm as KeyAlgorithm;
  const { reasons } = move;

  // Only token keys come from variables.
  const variables = purpose === 'token_signing' ? held.get(fromKid) : undefined;
  if (variables !== undefined) {
    if (mainTokenKey && hybridSigning && reasons.includes('hybrid_set')) {
      const named = variables.join(' and ');
      // A key the store does not hold yet (an upgrade from a release before
      // the key store, #485) would be lost with the variable: the realm
      // would start on new keys, and the tokens it signed would stop
      // verifying at once. The import rolls back with this refusal, so the
      // way out is a boot that imports it first.
      const wayOut = importedNow.has(fromKid)
        ? `The key store does not hold this key yet: boot once with HYBRID_SIGNING_ENABLED=false, which imports it, then remove ${named} and boot again with hybrid signing on, and the realm moves to a ${move.algorithm} hybrid key set it generates, published ahead for KEY_PREPUBLISH_DAYS and then switched to (removing ${named} now would start the realm on new keys, and the tokens this key signed would stop verifying); `
        : `Remove ${named}, and the realm moves to a ${move.algorithm} hybrid key set it generates, published ahead for KEY_PREPUBLISH_DAYS and then switched to; `;
      throw new InvalidConfigurationError(
        `${named} holds the realm's ${fromAlgorithm} token key, which has no ML-DSA partner, and hybrid signing is on (HYBRID_SIGNING_ENABLED, on by default since 0.2.11). ` +
          `QAuth moves a realm to a new hybrid key set only from keys it holds itself, never from a key a variable holds. ` +
          wayOut +
          `or set HYBRID_SIGNING_ENABLED=false to keep signing classical tokens with this key.`,
        { variables, realmId, kid: fromKid }
      );
    }
    return Object.freeze({
      kind: 'held',
      fromKid,
      fromAlgorithm,
      reasons,
      algorithm: move.algorithm,
      variables,
    });
  }

  const waiting = keys.find(
    (key) =>
      key.status === 'next' && shareKeyPlace(definition, key.algorithm, place)
  );
  if (
    waiting !== undefined ||
    (move.from.activateAt ?? move.from.createdAt) > at
  ) {
    return Object.freeze({
      kind: 'waiting',
      fromKid,
      fromAlgorithm,
      reasons,
      nextKid: waiting?.kid ?? null,
    });
  }

  const activatesAt = at + prepublishMs;
  const created = await factory.createPlannedNextKey(
    {
      realmId,
      purpose,
      algorithm: move.algorithm,
      ...(move.companion === undefined ? {} : { companion: move.companion }),
      ...(move.hashBased === undefined ? {} : { hashBased: move.hashBased }),
      tx,
    },
    activatesAt
  );
  return Object.freeze({
    kind: 'planned',
    fromKid,
    fromAlgorithm,
    reasons,
    keys: created,
    activatesAt,
  });
}

/**
 * Refuse to import a configured key that another realm already publishes
 * (#491). A realm's tokens verify only with its own keys, and an issuer rule
 * that accepts another realm's issuer (the admin family's, #509) relies on no
 * two realms holding the same key: a shared key would let one realm's tokens
 * verify as the other's.
 */
async function refuseKeysOfAnotherRealm<Tx>(
  store: RealmKeyBootStore<Tx>,
  realmId: string,
  keys: readonly EnvironmentKey[],
  tx: Tx
): Promise<void> {
  for (const key of keys) {
    const identity =
      key.publicJwk === undefined
        ? undefined
        : publicKeyIdentity(key.publicJwk);
    if (identity === undefined) continue;
    if (await store.anotherRealmPublishes(realmId, identity, tx)) {
      throw new InvalidConfigurationError(
        `${key.variables.join(' and ')} holds a ${key.algorithm} key that another realm of this deployment already stores. Two realms never share a key: each realm's tokens must verify with its own keys only. Set a key of this realm's own, or unset the variable and let the realm keep or generate its own, and boot again.`,
        { variables: key.variables }
      );
    }
  }
}

/** A configured key to import, and the active key it replaces, if any. */
interface PendingImport {
  readonly key: EnvironmentKey;
  readonly replaces?: StoredKeySummary;
}

/**
 * Split the configured keys into those to import, with the active keys they
 * replace, those the realm holds as active keys, and those it holds otherwise.
 */
async function sortEnvironmentKeys<Tx>(
  store: RealmKeyBootStore<Tx>,
  kekProvider: KekProvider,
  realmId: string,
  keys: readonly EnvironmentKey[],
  tx: Tx
): Promise<{
  pending: PendingImport[];
  alreadyStored: EnvironmentKeyOutcome[];
  inactive: InactiveKeyOutcome[];
}> {
  const pending: PendingImport[] = [];
  const alreadyStored: EnvironmentKeyOutcome[] = [];
  const inactive: InactiveKeyOutcome[] = [];
  let published:
    | { readonly key: StoredPublicKey; readonly thumbprint: string }[]
    | undefined;

  for (const key of keys) {
    const active = await store.listByRealm(
      realmId,
      { purpose: key.purpose, scopeId: null, status: 'active' },
      tx
    );
    // A configured ML-DSA-65 key replaces the realm's pair partner whatever
    // its parameter set: a pair has one second key (#1198). A configured
    // classical key replaces the realm's active classical key whatever its
    // algorithm, EdDSA or ES384: a realm signs with one (#1245).
    const definition: KeyPurposeDefinition = KEY_PURPOSES[key.purpose];
    const current = active.find((row) =>
      shareKeyPlace(definition, key.algorithm, row.algorithm)
    );

    let match:
      | { readonly kid: string; readonly status: StoredKeyStatus }
      | undefined;
    if (key.purpose === 'cookie_hmac') {
      match = await findStoredSecret(
        store,
        kekProvider,
        realmId,
        key,
        current,
        tx
      );
    } else {
      published ??= await thumbprintsOf(
        await store.listPublicKeys(realmId, tx)
      );
      match = published.find(
        ({ key: stored, thumbprint }) =>
          stored.purpose === key.purpose && thumbprint === key.thumbprint
      )?.key;
    }
    if (match === undefined) {
      await refuseClassicalSwitchPastNextKey(store, realmId, key, tx);
      pending.push(
        current === undefined ? { key } : { key, replaces: current }
      );
      continue;
    }

    const { status } = match;
    if (status === 'compromised') {
      throw new InvalidConfigurationError(
        `${key.variables.join(' and ')} holds a key the realm marked compromised. Remove the variable.`,
        { variables: key.variables, realmId, kid: match.kid }
      );
    }
    if (status === 'active') {
      alreadyStored.push(outcome(key, match.kid));
    } else {
      inactive.push(
        Object.freeze({
          ...outcome(key, match.kid),
          status,
          activeKid: current?.kid ?? null,
        })
      );
    }
  }
  return { pending, alreadyStored, inactive };
}

/**
 * The stored `cookie_hmac` key that holds the configured cookie secret, or
 * `undefined` (#493). A cookie key has no public half to compare, so each
 * stored key is opened with the KEK, the realm's active key first, and its
 * bytes compared with the secret's in constant time: the SHA-256 digests of
 * both, so neither the comparison nor its length check depends on where or
 * whether the two differ. Every opened copy and every digest is zeroed.
 *
 * @throws the KEK provider's error when a stored cookie key does not open: a
 *   retired cookie key sealed under a KEK no longer configured refuses every
 *   boot whose secret differs from the active key, as the step cannot tell
 *   whether the variable holds it
 */
async function findStoredSecret<Tx>(
  store: RealmKeyBootStore<Tx>,
  kekProvider: KekProvider,
  realmId: string,
  key: EnvironmentKey,
  active: StoredKeySummary | undefined,
  tx: Tx
): Promise<StoredKeySummary | undefined> {
  const stored = await store.listByRealm(
    realmId,
    { purpose: key.purpose, scopeId: null },
    tx
  );
  const ordered = [
    ...(active === undefined ? [] : [active]),
    ...stored.filter(
      (row) => row.kid !== active?.kid && row.algorithm === key.algorithm
    ),
  ];
  const wanted = createHash('sha256').update(key.material).digest();
  try {
    for (const row of ordered) {
      const sealed = await store.getWrappedKey(realmId, row.kid, tx);
      if (sealed === undefined) continue;
      const material = await openKeyMaterial(kekProvider, sealed, {
        realmId: sealed.realmId,
        purpose: sealed.purpose,
        scopeId: sealed.scopeId,
        kid: sealed.kid,
        algorithm: sealed.algorithm,
      });
      const digest = createHash('sha256').update(material).digest();
      material.fill(0);
      try {
        if (timingSafeEqual(digest, wanted)) return row;
      } finally {
        digest.fill(0);
      }
    }
    return undefined;
  } finally {
    wanted.fill(0);
  }
}

/**
 * Refuse half a hybrid pair to import. With hybrid signing on, both keys of
 * the pair are configured; the store holds them under one `pair_id`, so both
 * are new to it, or neither (ADR-005).
 */
function checkHybridPair(
  realmId: string,
  keys: readonly EnvironmentKey[],
  toImport: readonly EnvironmentKey[]
): void {
  const mlDsa = keys.find((key) => key.algorithm === 'ML-DSA-65');
  if (mlDsa === undefined) return;
  // The pair's first key: the configured Ed25519 or P-384 key (#1245).
  const classical = keys.find((key) => isPairLead(key));
  const mlDsaIsNew = toImport.includes(mlDsa);
  if (classical !== undefined && toImport.includes(classical) === mlDsaIsNew)
    return;
  if (classical === undefined) {
    if (!mlDsaIsNew) return;
    throw new InvalidConfigurationError(
      `${mlDsa.variables.join(' and ')} holds an ML-DSA-65 key to import, but no Ed25519 or P-384 key comes with it: both keys of a hybrid pair are stored together.`,
      { variables: mlDsa.variables, realmId }
    );
  }
  const [fresh, kept] = mlDsaIsNew ? [mlDsa, classical] : [classical, mlDsa];
  throw new InvalidConfigurationError(
    `${fresh.variables.join(' and ')} holds a ${fresh.algorithm} key the realm's key store lacks, but ${kept.variables.join(' and ')} holds the ${kept.algorithm} key it already stores. Both keys of a hybrid pair are stored, and replaced, together: set ${kept.variables[0]} to a new key as well, and boot again.`,
    { variables: fresh.variables, realmId }
  );
}

/**
 * Retire the active keys the configured keys replace, with the hybrid partner
 * of each when the partner is not replaced too: a pair retires together
 * (ADR-005). A retired published key leaves its JWKS at once. The variable
 * change took it out of service, so no overlap applies; a deployment that
 * wants one waits for rotation through the store (#544). A retired cookie
 * key is never published: it stays the realm's previous cookie key, which
 * verifies the cookies it signed until the next replacement.
 */
async function retireReplacedKeys<Tx>(
  store: RealmKeyBootStore<Tx>,
  realmId: string,
  pending: readonly PendingImport[],
  at: number,
  tx: Tx
): Promise<ReplacedKeyOutcome[]> {
  const replacedKids = new Set(
    pending.flatMap(({ replaces }) => replaces?.kid ?? [])
  );
  const retired = new Set<string>();
  const replacements: ReplacedKeyOutcome[] = [];
  for (const { key, replaces } of pending) {
    if (replaces === undefined) continue;
    const active = await store.listByRealm(
      realmId,
      { purpose: key.purpose, scopeId: null, status: 'active' },
      tx
    );
    const partners =
      replaces.pairId === null
        ? []
        : active.filter(
            (row) =>
              row.pairId === replaces.pairId &&
              row.kid !== replaces.kid &&
              !replacedKids.has(row.kid)
          );
    const kids = [replaces.kid, ...partners.map((row) => row.kid)].filter(
      (kid) => !retired.has(kid)
    );
    const unpublishAt = KEY_PURPOSES[key.purpose].published ? at : null;
    for (const kid of kids) {
      const moved = await store.updateStatus(
        realmId,
        kid,
        { status: 'retired', retireAt: at, unpublishAt },
        tx
      );
      if (moved === undefined) {
        throw new KeyChangeRefusedError(
          'KEY_CHANGED',
          `A '${key.purpose}' key changed status during the key boot step; nothing was stored`
        );
      }
      retired.add(kid);
    }
    replacements.push(
      Object.freeze({ ...outcome(key, key.kid), retiredKids: kids })
    );
  }
  return replacements;
}

async function thumbprintsOf(
  keys: readonly StoredPublicKey[]
): Promise<{ readonly key: StoredPublicKey; readonly thumbprint: string }[]> {
  return Promise.all(
    keys.map(async (key) => ({
      key,
      thumbprint: await jwkThumbprintKid(key.publicJwk as JWK),
    }))
  );
}

/**
 * Refuse a configured classical key of one algorithm while the realm holds a
 * `next` key of the other (#1245). A realm signs with one classical
 * algorithm, EdDSA or ES384: the replacement retires the active key, but a
 * `next` key of its algorithm, published ahead by a rotation, would stay
 * beside the new key, and every later key the factory creates for the new
 * algorithm, a rotation's or an emergency retirement's replacement, would be
 * refused (`CLASSICAL_ALGORITHM_CONFLICT`). A `next` key cannot be retired,
 * only activated or marked compromised, so the operator decides which.
 */
async function refuseClassicalSwitchPastNextKey<Tx>(
  store: RealmKeyBootStore<Tx>,
  realmId: string,
  key: EnvironmentKey,
  tx: Tx
): Promise<void> {
  const definition: KeyPurposeDefinition = KEY_PURPOSES[key.purpose];
  if ((definition.leadAlgorithms?.length ?? 0) < 2) return;
  if (!isLeadAlgorithm(definition, key.algorithm)) return;
  const waiting = (
    await store.listByRealm(
      realmId,
      { purpose: key.purpose, scopeId: null, status: 'next' },
      tx
    )
  ).find(
    (row) =>
      row.algorithm !== key.algorithm &&
      isLeadAlgorithm(definition, row.algorithm)
  );
  if (waiting === undefined) return;
  throw new InvalidConfigurationError(
    `${key.variables.join(' and ')} holds an ${key.algorithm} key, but the realm's next '${key.purpose}' key '${waiting.kid}' is an ${waiting.algorithm} key, and a realm signs with one classical algorithm. ` +
      `Take that key out first: let the rotation make it active, or retire it in an emergency retirement, which takes a next key out without a replacement. Or set the variable back.`,
    {
      variables: key.variables,
      realmId,
      kid: waiting.kid,
      algorithm: key.algorithm,
      waitingAlgorithm: waiting.algorithm,
    }
  );
}

/**
 * Whether a configured key leads the hybrid pair it is imported in: a
 * `token_signing` key of a lead algorithm, Ed25519 or, since #1245, P-384.
 */
function isPairLead(key: EnvironmentKey): boolean {
  return (
    key.purpose === 'token_signing' &&
    isLeadAlgorithm(KEY_PURPOSES.token_signing, key.algorithm)
  );
}

/**
 * Seal and store the keys to import, as `active` keys. The classical (Ed25519
 * or P-384) and ML-DSA-65 keys share one `pair_id` when both are imported.
 */
async function importKeys<Tx>(
  store: RealmKeyBootStore<Tx>,
  kekProvider: KekProvider,
  realmId: string,
  keys: readonly EnvironmentKey[],
  at: number,
  tx: Tx
): Promise<{
  readonly imported: EnvironmentKeyOutcome[];
  readonly pairId: string | null;
}> {
  // An ML-DSA-65 key to import comes with its classical key
  // (`checkHybridPair`), so the two are the realm's new pair.
  const pairId = keys.some((key) => key.algorithm === 'ML-DSA-65')
    ? randomUUID()
    : null;

  const imported: EnvironmentKeyOutcome[] = [];
  for (const key of keys) {
    if ((await store.findByKid(realmId, key.kid, tx)) !== undefined) {
      if (key.thumbprint !== null && key.kid !== key.thumbprint) {
        throw new InvalidConfigurationError(
          `${key.variables.join(' and ')} holds a new ${key.algorithm} key, but its configured kid is already another stored key's. A new key needs a new kid: change the kid variable, or remove it to use the key's thumbprint.`,
          { variables: key.variables, realmId, kid: key.kid }
        );
      }
      throw new KeyIdConflictError(key.kid);
    }
    const sealed = await sealKeyMaterial(kekProvider, key.material, {
      realmId,
      purpose: key.purpose,
      scopeId: null,
      kid: key.kid,
      algorithm: key.algorithm,
    });
    const row = {
      realmId,
      purpose: key.purpose,
      scopeId: null,
      algorithm: key.algorithm,
      kid: key.kid,
      status: 'active' as const,
      pairId: isPairLead(key) || key.algorithm === 'ML-DSA-65' ? pairId : null,
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      wrappedDek: sealed.wrappedDek,
      kekRef: sealed.kekRef,
      aadVersion: sealed.aadVersion,
      activateAt: at,
      createdAt: at,
    };
    if (key.publicJwk !== undefined) {
      await store.create(
        { key: { ...row, publishAt: at }, publicJwk: { ...key.publicJwk } },
        tx
      );
    } else {
      await store.create({ key: { ...row, publishAt: null } }, tx);
    }
    imported.push(outcome(key, key.kid));
  }
  return { imported, pairId };
}

/**
 * Give a hybrid pair just imported from the key variables its hash-based key
 * (#1248): a new SLH-DSA-SHA2-128f key, sealed under the KEK like the ML-DSA
 * key, active and published at once with the pair, under its `pair_id`. The
 * three keys are stored in one transaction, so they are one new set.
 */
async function completeImportedSet<Tx>(
  store: RealmKeyBootStore<Tx>,
  kekProvider: KekProvider,
  realmId: string,
  pairId: string,
  options: Pick<BootRealmKeysOptions<Tx>, 'enabledSignatureAlgorithms'>,
  at: number,
  tx: Tx
): Promise<CreatedKey> {
  const algorithm = KEY_PURPOSES.token_signing.hashBasedCompanion;
  const generated = await generateKeyMaterial(algorithm, {
    enabledSignatureAlgorithms: options.enabledSignatureAlgorithms,
  });
  try {
    const { kid, publicJwk } = generated;
    if (publicJwk === undefined)
      throw new Error(`An ${algorithm} key has no public JWK`);
    if ((await store.findByKid(realmId, kid, tx)) !== undefined)
      throw new KeyIdConflictError(kid);
    const sealed = await sealKeyMaterial(kekProvider, generated.material, {
      realmId,
      purpose: 'token_signing',
      scopeId: null,
      kid,
      algorithm,
    });
    const base = {
      realmId,
      purpose: 'token_signing' as const,
      scopeId: null,
      algorithm,
      kid,
      status: 'active' as const,
      pairId,
      activateAt: at,
      createdAt: at,
    };
    await store.create(
      {
        key: {
          ...base,
          ciphertext: sealed.ciphertext,
          iv: sealed.iv,
          wrappedDek: sealed.wrappedDek,
          kekRef: sealed.kekRef,
          aadVersion: sealed.aadVersion,
          publishAt: at,
        },
        publicJwk: { ...publicJwk },
      },
      tx
    );
    return Object.freeze({ ...base, publishAt: at, publicJwk });
  } finally {
    generated.material.fill(0);
  }
}

function outcome(key: EnvironmentKey, kid: string): EnvironmentKeyOutcome {
  return Object.freeze({
    purpose: key.purpose,
    algorithm: key.algorithm,
    kid,
    variables: key.variables,
  });
}
