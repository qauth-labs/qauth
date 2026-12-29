import { InvalidConfigurationError } from '@qauth-labs/shared-errors';

import {
  DEFAULT_KEY_PREPUBLISH_DAYS,
  DEFAULT_KEY_RETIRED_RETENTION_DAYS,
  DEFAULT_KEY_ROTATION_PERIOD_DAYS,
  defaultAlgorithmOf,
  defaultCompanionOf,
  hybridCompanionsOf,
  isHashBasedCompanion,
  isHybridCompanion,
  isLeadAlgorithm,
  isSetCompanion,
  KEY_PURPOSES,
  type KeyAlgorithm,
  type KeyPurpose,
  type KeyPurposeDefinition,
  leadAlgorithmsOf,
  leadsHybridSet,
  namesHashBasedSet,
  shareKeyPlace,
} from './key-purposes';
import type { StoredKeySummary } from './key-store';
import { DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS } from './published-keys';

/**
 * The scheduled rotation of a realm's unscoped keys (ADR-019 Decision 9 and
 * its answers on the retired-key lifetime, issue #542).
 *
 * Each rotating purpose of each realm moves through the same steps:
 *
 * 1. When its active key has signed for `period - prepublish`, a `next` key is
 *    created. A published `next` key is in the JWKS at once, and signs
 *    nothing: no verifier accepts it either (#899).
 * 2. When the active key has signed for `period`, and the `next` key has been
 *    published for `prepublish`, the switch is written: the `next` key becomes
 *    `active` and the old key `retired`, both as of a moment
 *    {@link KEY_ACTIVATION_DELAY_MS} ahead. A `next` key that a manual rotation
 *    made (#544, {@link planKeyRotationNow}) carries the moment it was planned
 *    to sign as its `activateAt`, and its switch waits for its window only,
 *    not for the period. Until that moment the old key keeps signing, while every process's key cache, which lives at most one
 *    refresh interval, learns that the new key is `active` and so verifies its
 *    tokens. A signer picks its key by those times (`signingKeyOf`).
 * 3. The retired key stays published, or for the cookie HMAC and data at rest
 *    keeps verifying or decrypting, until `retention` after the switch, or
 *    until the longest-lived thing it signed or sealed has expired, whichever
 *    is later. A data-at-rest key whose ciphertexts may live for ever is kept
 *    with no end.
 *
 * A job that was down past the due date does not skip the overlap: it creates
 * the `next` key, and the old key signs on until the new one has been
 * published for the whole window.
 *
 * The two classical algorithms of the token and event keys, EdDSA and ES384,
 * take one key place (#1245): a realm holds one active key of either, and a
 * rotation plans the place, not each algorithm. A realm whose token key set
 * is not the one `SIGNING_ALGORITHM_MODE` gives a new realm moves to it once
 * (#1195, {@link keyMoveOf}): the `next` set is created at once, whatever the
 * active key's age, and switched to once its pre-publication window has run. Both keys of a hybrid pair move together,
 * in one transaction. Every step runs under the realm's key lock and reads the
 * keys again first, so a second node, or a repeated run, finds nothing left to
 * do. The job itself is `createKeyRotation` (`key-rotation.ts`, custody);
 * this module holds the windows and the plan, which touch no key material.
 */

const DAY_MS = 86_400_000;

/**
 * The purposes the job rotates: those whose default rotation is `automatic`
 * and that are not scoped (`token_signing`, `event_signing`,
 * `oid4vp_response_encryption`, `data_at_rest`, `cookie_hmac` and
 * `agent_wrap`). A scoped key rotates when its owner asks (#547).
 */
export const AUTOMATIC_ROTATION_PURPOSES: readonly KeyPurpose[] = Object.freeze(
  (Object.keys(KEY_PURPOSES) as KeyPurpose[]).filter((purpose) => {
    const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
    return definition.rotation.mode === 'automatic' && !definition.scoped;
  })
);

/**
 * How far ahead of the moment it is written a switch takes effect, in ms: two
 * refresh intervals of the key caches (`DEFAULT_SIGNER_REFRESH_INTERVAL_MS`,
 * `DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS`), one for the cache and one for
 * clock skew between nodes. A process that read its keys just before the
 * switch was written reads them again before the new key signs.
 */
export const KEY_ACTIVATION_DELAY_MS =
  2 * DEFAULT_PUBLISHED_KEY_REFRESH_INTERVAL_MS;

/**
 * The earliest moment a key may have signed, in epoch ms (#551): what an
 * emergency retirement revokes the sessions and refresh families since.
 *
 * A switch is written `activationDelayMs` ahead of its `activateAt`, and a
 * signer whose clock runs ahead, or that has no outgoing key to sign with
 * meanwhile, signs with the new key from then: so the bound starts that much
 * earlier, but never before the key was made. A key with no `activateAt`
 * signed from when it was made.
 */
export function keySignedSince(
  key: { readonly activateAt: number | null; readonly createdAt: number },
  activationDelayMs: number = KEY_ACTIVATION_DELAY_MS
): number {
  if (key.activateAt === null) return key.createdAt;
  return Math.max(key.createdAt, key.activateAt - activationDelayMs);
}

/** What an emergency retirement takes out, and what it ends. See {@link planKeyRetirement}. */
export interface KeyRetirementPlan<
  Key extends StoredKeySummary = StoredKeySummary,
> {
  /** The keys that go: the named one first, then the rest of its hybrid set. */
  readonly retiring: readonly Key[];
  /**
   * Epoch ms. The earliest moment one of them may have signed
   * ({@link keySignedSince}), never later than the retirement; `null` when
   * none ever signed (a `next` key), and nothing is revoked.
   */
  readonly signedSince: number | null;
}

/**
 * What the emergency retirement (#551) of `named`, one of the realm's
 * `token_signing` keys `keys`, takes out at `now`. Pure: the retirement itself
 * runs on it, and the admin API shows it before one (#1510), so an admin is
 * told what the operation then does.
 *
 * Both keys of a hybrid pair go (ADR-019 Decision 9), and an SLH-DSA key with
 * them, but for a partner that was retired in an emergency already.
 */
export function planKeyRetirement<Key extends StoredKeySummary>(
  named: Key,
  keys: readonly Key[],
  now: number,
  activationDelayMs: number = KEY_ACTIVATION_DELAY_MS
): KeyRetirementPlan<Key> {
  const retiring = [
    named,
    ...keys.filter(
      (key) =>
        named.pairId !== null &&
        key.pairId === named.pairId &&
        key.kid !== named.kid &&
        key.status !== 'compromised'
    ),
  ];
  const signed = retiring.filter(
    (key) => key.status === 'active' || key.status === 'retired'
  );
  // Never later than now: an active key whose switch is still ahead may sign
  // already (`keySignedSince`).
  const signedSince =
    signed.length === 0
      ? null
      : Math.min(
          now,
          ...signed.map((key) => keySignedSince(key, activationDelayMs))
        );
  return { retiring, signedSince };
}

/**
 * Purposes whose consumer holds one retired key at a time: the cookie ring
 * has one previous key (`CookieSecrets.previous`). Their next switch waits
 * until the retired key's retention has run, so no cookie loses its key early.
 */
const ONE_RETIRED_KEY_PURPOSES: readonly KeyPurpose[] = Object.freeze([
  'cookie_hmac',
]);

/** The windows of the rotation, in ms. */
export interface KeyRotationSettings {
  /** How long a key signs before it is replaced (`KEY_ROTATION_PERIOD_DAYS`). */
  readonly periodMs: number;
  /** How long a `next` key is published before it signs (`KEY_PREPUBLISH_DAYS`). */
  readonly prepublishMs: number;
  /** How long a retired key stays published at least (`KEY_RETIRED_RETENTION_DAYS`). */
  readonly retiredRetentionMs: number;
  /** How far ahead a switch takes effect. Defaults to {@link KEY_ACTIVATION_DELAY_MS}. */
  readonly activationDelayMs?: number;
}

/** {@link KeyRotationSettings} with every member set. */
export type ResolvedKeyRotationSettings = Required<KeyRotationSettings>;

/** The rotation windows in days, as the deployment settings name them. */
export interface KeyRotationDays {
  readonly periodDays: number;
  readonly prepublishDays: number;
  readonly retiredRetentionDays: number;
  /**
   * The length of the windows' day, in ms: a real day unless a test of the
   * rotation shortens it (`KEY_ROTATION_TEST_DAY_SECONDS`, #543). It scales
   * these three windows only: what a retired key must outlive (the lifetime
   * of a token, a session or a stored value) and the activation delay stay
   * in real time.
   */
  readonly dayMs?: number;
}

/** The windows of {@link KeyRotationDays}, in ms. */
export function keyRotationSettingsFromDays(
  days: KeyRotationDays
): KeyRotationSettings {
  const dayMs = days.dayMs ?? DAY_MS;
  return Object.freeze({
    periodMs: days.periodDays * dayMs,
    prepublishMs: days.prepublishDays * dayMs,
    retiredRetentionMs: days.retiredRetentionDays * dayMs,
  });
}

/** The default windows: 90 days, 7 days and 14 days (ADR-019 Decision 9). */
export const DEFAULT_KEY_ROTATION_SETTINGS: KeyRotationSettings =
  keyRotationSettingsFromDays({
    periodDays: DEFAULT_KEY_ROTATION_PERIOD_DAYS,
    prepublishDays: DEFAULT_KEY_PREPUBLISH_DAYS,
    retiredRetentionDays: DEFAULT_KEY_RETIRED_RETENTION_DAYS,
  });

/**
 * Check the windows and fill in the activation delay.
 *
 * @throws InvalidConfigurationError when a window is not a non-negative whole
 *   number of ms, the period is zero, or the period is shorter than the
 *   pre-publication window: the next key would have to be published before
 *   the key it replaces started to sign.
 */
export function resolveKeyRotationSettings(
  settings: KeyRotationSettings
): ResolvedKeyRotationSettings {
  const resolved: ResolvedKeyRotationSettings = Object.freeze({
    periodMs: settings.periodMs,
    prepublishMs: settings.prepublishMs,
    retiredRetentionMs: settings.retiredRetentionMs,
    activationDelayMs: settings.activationDelayMs ?? KEY_ACTIVATION_DELAY_MS,
  });
  for (const [name, value] of Object.entries(resolved)) {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new InvalidConfigurationError(
        `The key rotation setting '${name}' is a non-negative whole number of ms`
      );
    }
  }
  if (resolved.periodMs === 0) {
    throw new InvalidConfigurationError(
      'The key rotation period is longer than zero'
    );
  }
  if (resolved.periodMs < resolved.prepublishMs) {
    throw new InvalidConfigurationError(
      'The key rotation period (KEY_ROTATION_PERIOD_DAYS) is shorter than the pre-publication ' +
        'window (KEY_PREPUBLISH_DAYS): a next key could not be published for the whole window ' +
        'before it signs',
      { periodMs: resolved.periodMs, prepublishMs: resolved.prepublishMs }
    );
  }
  return resolved;
}

/** One key a rotation step created, activated or retired. */
export interface RotatedKey {
  readonly kid: string;
  readonly algorithm: KeyAlgorithm;
}

/** A `next` key, or a hybrid pair of them, was created. */
export interface NextKeyCreatedStep {
  readonly kind: 'next_created';
  readonly realmId: string;
  readonly purpose: KeyPurpose;
  /** The new keys: the key, then its hybrid companion if it has one. */
  readonly keys: readonly RotatedKey[];
  /** Epoch ms. The earliest moment the new keys may sign. */
  readonly activatesAt: number;
}

/** The `next` keys were made `active`, and the keys they replace `retired`. */
export interface KeysRotatedStep {
  readonly kind: 'rotated';
  readonly realmId: string;
  readonly purpose: KeyPurpose;
  readonly activated: readonly RotatedKey[];
  readonly retired: readonly RotatedKey[];
  /** Epoch ms. When the new keys start to sign and the old keys stop. */
  readonly switchAt: number;
  /**
   * Epoch ms. When the retired keys leave their JWKS and their verification
   * set, or stop verifying or decrypting; `null` when they are kept with no
   * end, as a data-at-rest key whose ciphertexts may live for ever is.
   */
  readonly retainedUntil: number | null;
}

/** One change the rotation wrote. */
export type KeyRotationStep = NextKeyCreatedStep | KeysRotatedStep;

/** What {@link planKeyRotation} decided for one purpose and key place. */
export type KeyRotationPlan =
  | { readonly action: 'none' }
  | {
      readonly action: 'create';
      readonly activatesAt: number;
      /**
       * The algorithm of the new key: the active key's, or the one the realm
       * moves to ({@link KeyMove.algorithm}).
       */
      readonly algorithm: KeyAlgorithm;
      /**
       * The new key is the set a realm moves to (#1195): created as a planned
       * key (`createPlannedNextKey`), with `activatesAt` as its `activateAt`,
       * so that the switch waits for its window only, not the active key's
       * period.
       */
      readonly move: boolean;
    }
  | {
      readonly action: 'activate';
      readonly incoming: readonly StoredKeySummary[];
      readonly outgoing: readonly StoredKeySummary[];
    }
  | {
      readonly action: 'refuse';
      readonly reason: 'AMBIGUOUS_KEYS' | 'SPLIT_HYBRID_PAIR';
      readonly message: string;
    };

/** Input of {@link planKeyRotation}. */
export interface PlanKeyRotationInput {
  readonly purpose: KeyPurpose;
  /**
   * The algorithm to rotate: one of the purpose's, never a hybrid companion.
   * It names its key place: for the token and event keys, EdDSA and ES384
   * name the same one (#1245).
   */
  readonly algorithm: KeyAlgorithm;
  /** Every unscoped key of the realm's purpose, whatever its status. */
  readonly keys: readonly StoredKeySummary[];
  readonly settings: ResolvedKeyRotationSettings;
  /** `HYBRID_SIGNING_ENABLED`. */
  readonly hybridSigning: boolean;
  /** Epoch ms. */
  readonly now: number;
  /**
   * The move of the realm's key set to the mode's (#1195,
   * {@link keyMoveOf}), when it must move and QAuth may move it: no key
   * variable holds its key. With no `next` key waiting, its `next` set is due
   * at once.
   */
  readonly move?: KeyMove;
}

/**
 * What the rotation does next for one purpose and algorithm of a realm. Pure:
 * it reads the keys it is given and the time, and changes nothing.
 *
 * - `none` — the realm holds no active key of the algorithm (provisioning
 *   creates the first), a switch is still ahead, or nothing is due yet.
 * - `create` — a `next` key is due.
 * - `activate` — the `next` keys (`incoming`) replace the active ones
 *   (`outgoing`): the active key, its hybrid partner, and any other active
 *   key of an incoming algorithm, which the one-active index would refuse.
 * - `refuse` — the keys are not in a state the job can choose for: two
 *   active or two `next` keys, or a `next` key that would split a hybrid pair.
 */
/**
 * How long a purpose's switch waits for a key it retired before: for a purpose
 * whose verifiers hold one previous key ({@link ONE_RETIRED_KEY_PURPOSES}),
 * the end of every retired key's retention, so the switch never pushes a
 * previous key out of the ring while its cookies may live. A retired key kept
 * with no end (a replaced cookie key's) holds nothing. `0` for the others.
 */
function previousKeyHold(
  purpose: KeyPurpose,
  keys: readonly StoredKeySummary[]
): number {
  if (!ONE_RETIRED_KEY_PURPOSES.includes(purpose)) return 0;
  let hold = 0;
  for (const key of keys) {
    if (key.status === 'retired' && key.unpublishAt !== null)
      hold = Math.max(hold, key.unpublishAt);
  }
  return hold;
}

export function planKeyRotation(input: PlanKeyRotationInput): KeyRotationPlan {
  const { purpose, algorithm, keys, settings, now } = input;
  const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
  const inPlace = keys.filter((key) =>
    shareKeyPlace(definition, key.algorithm, algorithm)
  );
  const place = placeName(definition, algorithm);
  const active = inPlace.filter((key) => key.status === 'active');
  const [current] = active;
  if (current === undefined) return { action: 'none' };
  if (active.length > 1) {
    return {
      action: 'refuse',
      reason: 'AMBIGUOUS_KEYS',
      message: `The realm holds ${active.length} active ${place} keys for purpose '${purpose}'`,
    };
  }
  const startedAt = current.activateAt ?? current.createdAt;
  // A switch written earlier has not taken effect yet.
  if (startedAt > now) return { action: 'none' };

  const next = inPlace.filter((key) => key.status === 'next');
  if (next.length > 1) {
    return {
      action: 'refuse',
      reason: 'AMBIGUOUS_KEYS',
      message: `The realm holds ${next.length} next ${place} keys for purpose '${purpose}'`,
    };
  }
  const [nextKey] = next;
  if (nextKey === undefined) {
    const hold = previousKeyHold(purpose, inPlace);
    // A realm that moves to the mode's set (#1195) gets it now, published
    // for the whole window before it signs.
    if (input.move !== undefined && input.move.from.kid === current.kid) {
      return {
        action: 'create',
        activatesAt: Math.max(now + settings.prepublishMs, hold),
        algorithm: input.move.algorithm,
        move: true,
      };
    }
    if (now < startedAt + settings.periodMs - settings.prepublishMs)
      return { action: 'none' };
    return {
      action: 'create',
      activatesAt: Math.max(
        startedAt + settings.periodMs,
        now + settings.prepublishMs,
        hold
      ),
      algorithm: current.algorithm as KeyAlgorithm,
      move: false,
    };
  }

  const incoming = incomingKeys(nextKey, keys);
  const split = splitPairRefusal(input, definition, current, keys, incoming);
  if (split !== null) return split;

  const notBefore = switchNotBefore(
    incoming,
    startedAt,
    previousKeyHold(purpose, inPlace),
    settings
  );
  if (now < notBefore) return { action: 'none' };

  // The active key goes, whatever its algorithm: a realm that moves from
  // EdDSA to ES384 (#1195) switches its one key place. A set's partners go
  // with it, and only its own: another set's partners of the same algorithm,
  // such as the ML-DSA key of the RS256 token key's set beside the ES384
  // key's (#1235), stay with their set. A key of an incoming algorithm
  // outside any set goes, which the one-active index would refuse beside it.
  const incomingAlgorithms = new Set(incoming.map((key) => key.algorithm));
  const outgoing = keys.filter(
    (key) =>
      key.status === 'active' &&
      (key.kid === current.kid ||
        (current.pairId !== null && key.pairId === current.pairId) ||
        (incomingAlgorithms.has(key.algorithm) &&
          (key.pairId === null || !isSetCompanion(definition, key.algorithm))))
  );
  return { action: 'activate', incoming, outgoing };
}

/**
 * How a key place is named in a refusal: its algorithm, or for the token and
 * event keys' classical place, both of its algorithms (#1245).
 */
function placeName(
  definition: KeyPurposeDefinition,
  algorithm: string
): string {
  const leads = leadAlgorithmsOf(definition);
  return leads.length > 1 && isLeadAlgorithm(definition, algorithm)
    ? `'${leads.join("' or '")}'`
    : `'${algorithm}'`;
}

/**
 * The key places of a purpose, each named by its first algorithm: every
 * algorithm but a set's companions, with EdDSA and ES384 as one place for
 * the token and event keys (#1245). A rotation plans each place once.
 */
export function keyPlacesOf(
  definition: KeyPurposeDefinition
): readonly KeyAlgorithm[] {
  const places: KeyAlgorithm[] = [];
  for (const algorithm of definition.algorithms) {
    if (isSetCompanion(definition, algorithm)) continue;
    if (places.some((place) => shareKeyPlace(definition, place, algorithm)))
      continue;
    places.push(algorithm);
  }
  return places;
}

/** Why a realm's key set moves (#1195). See {@link keyMoveOf}. */
export type KeyMoveReason =
  /** Its classical key is not of the algorithm the mode names: EdDSA under every mode since #1195. */
  | 'classical_algorithm'
  /** Hybrid signing is on, and its classical key has no ML-DSA partner. */
  | 'hybrid_set'
  /** The mode names the hash-based set, and its set has no SLH-DSA key. */
  | 'hash_based_key';

/**
 * The move of a realm's key set to the one `SIGNING_ALGORITHM_MODE` gives a
 * new realm (#1195). See {@link keyMoveOf}.
 */
export interface KeyMove {
  /** The realm's active classical key, which the new set replaces with its partners. */
  readonly from: StoredKeySummary;
  /** The new set's classical key: the mode's, ES384 under every mode since #1195. */
  readonly algorithm: KeyAlgorithm;
  /** The new set's ML-DSA key, with hybrid signing on; `undefined` otherwise. */
  readonly companion: KeyAlgorithm | undefined;
  /** Whether the new set has an SLH-DSA key, with hybrid signing on; `undefined` otherwise. */
  readonly hashBased: boolean | undefined;
  readonly reasons: readonly KeyMoveReason[];
}

/** Input of {@link keyMoveOf}. */
export interface KeyMoveInput {
  readonly purpose: KeyPurpose;
  /**
   * The key place whose set moves, named by one of its algorithms
   * (`keyPlacesOf`): the purpose's lead place, EdDSA and ES384, by default,
   * or RS256 (#1235).
   */
  readonly place?: KeyAlgorithm;
  /** Every unscoped key of the realm's purpose, whatever its status. */
  readonly keys: readonly StoredKeySummary[];
  /** `cryptoEnv.enabledSignatureAlgorithms` (`SIGNING_ALGORITHM_MODE`). */
  readonly enabledSignatureAlgorithms: readonly string[];
  /** `HYBRID_SIGNING_ENABLED`. */
  readonly hybridSigning: boolean;
}

/**
 * Whether the realm's key set of `purpose` in one key place must move to the
 * set the mode gives a new realm, and to what (#1195, #1235; ADR-005 and
 * ADR-022, the 2026-12-05 amendments, and ADR-022 §5): `undefined` when it
 * need not, or the purpose's keys never pair. Pure, like
 * {@link planKeyRotation}.
 *
 * The realm's one active classical key of the place moves when:
 *
 * - it is not of the algorithm the mode names (`classical_algorithm`): for
 *   the token key's lead place, an Ed25519 key, alone or in a hybrid pair,
 *   moves to P-384;
 * - hybrid signing is on and it has no ML-DSA partner (`hybrid_set`);
 * - the mode names the hash-based set and its set has no SLH-DSA key
 *   (`hash_based_key`).
 *
 * The other places move only to a set (#1235, ADR-022 §7, step 5), with
 * hybrid signing on: an RS256 key stays RS256 and gets partners of its own,
 * and the event key moves to the mode's classical algorithm with them, so
 * that no realm migrates twice. With hybrid signing off, they stay as they
 * are.
 *
 * The new set's ML-DSA key is the mode's (ML-DSA-87 by default), unless the
 * classical key stays of its algorithm and has a partner: then the realm
 * keeps its parameter set, its own choice (#1198). It has an SLH-DSA key when
 * the mode names one or the realm's set has one. A new key is never paired
 * with a key that exists: the whole set is new.
 */
export function keyMoveOf(input: KeyMoveInput): KeyMove | undefined {
  const { keys, enabledSignatureAlgorithms, hybridSigning } = input;
  const definition: KeyPurposeDefinition = KEY_PURPOSES[input.purpose];
  if (hybridCompanionsOf(definition).length === 0) return undefined;
  const place = input.place ?? definition.defaultAlgorithm;
  if (!leadsHybridSet(definition, place)) return undefined;
  const leadPlace =
    isLeadAlgorithm(definition, place) &&
    leadAlgorithmsOf(definition).length > 1;
  // The token key's lead place moves with hybrid signing off as well (#1195);
  // every other place moves only to a set (#1235).
  const tokenLeadPlace = input.purpose === 'token_signing' && leadPlace;
  if (!tokenLeadPlace && !hybridSigning) return undefined;
  const inPlace = keys.filter(
    (key) =>
      key.status === 'active' && shareKeyPlace(definition, key.algorithm, place)
  );
  const [from] = inPlace;
  if (from === undefined || inPlace.length !== 1) return undefined;
  const partners =
    from.pairId === null
      ? []
      : keys.filter(
          (key) =>
            key.kid !== from.kid &&
            key.pairId === from.pairId &&
            key.status === from.status
        );
  const partner = partners.find((key) =>
    isHybridCompanion(definition, key.algorithm)
  );
  const hasHashBasedKey = partners.some((key) =>
    isHashBasedCompanion(definition, key.algorithm)
  );
  const algorithm = leadPlace
    ? defaultAlgorithmOf(definition, enabledSignatureAlgorithms)
    : (from.algorithm as KeyAlgorithm);
  const wantsHashBasedKey =
    hybridSigning && namesHashBasedSet(enabledSignatureAlgorithms);

  const reasons: KeyMoveReason[] = [];
  if (hybridSigning && partner === undefined) reasons.push('hybrid_set');
  else if (wantsHashBasedKey && !hasHashBasedKey)
    reasons.push('hash_based_key');
  // Another place changes its classical algorithm only as it moves to a set.
  if (from.algorithm !== algorithm && (tokenLeadPlace || reasons.length > 0)) {
    reasons.unshift('classical_algorithm');
  }
  if (reasons.length === 0) return undefined;

  if (!hybridSigning) {
    return Object.freeze({
      from,
      algorithm,
      companion: undefined,
      hashBased: undefined,
      reasons: Object.freeze(reasons),
    });
  }
  const companion =
    from.algorithm === algorithm && partner !== undefined
      ? (partner.algorithm as KeyAlgorithm)
      : defaultCompanionOf(definition, enabledSignatureAlgorithms);
  return Object.freeze({
    from,
    algorithm,
    companion,
    hashBased: wantsHashBasedKey || hasHashBasedKey,
    reasons: Object.freeze(reasons),
  });
}

/** The `next` keys that switch together with `lead`: its hybrid pair, or `lead` alone. */
function incomingKeys(
  lead: StoredKeySummary,
  keys: readonly StoredKeySummary[]
): readonly StoredKeySummary[] {
  return lead.pairId === null
    ? [lead]
    : keys.filter((key) => key.status === 'next' && key.pairId === lead.pairId);
}

/**
 * The algorithm of the second key of the realm's active hybrid pair, such as
 * `ML-DSA-87` (#1198): the companion a new pair keeps, so that the realm's
 * choice holds through every rotation, and changes only with a pair an
 * operator creates with another. `undefined` when the active key of the
 * purpose's lead algorithms (EdDSA or ES384, #1245) has no partner, or there
 * is no one such key.
 */
export function pairCompanionOf(
  definition: KeyPurposeDefinition,
  keys: readonly StoredKeySummary[],
  place: KeyAlgorithm = definition.defaultAlgorithm
): KeyAlgorithm | undefined {
  // The pair's first key is of any of the purpose's lead algorithms (#1245),
  // or of the place's own, such as an RS256 token key (#1235).
  const leads = activeKeysOfPlace(definition, keys, place);
  const [lead] = leads;
  if (lead === undefined || leads.length !== 1 || lead.pairId === null)
    return undefined;
  const partner = keys.find(
    (key) =>
      key.pairId === lead.pairId &&
      key.kid !== lead.kid &&
      isHybridCompanion(definition, key.algorithm)
  );
  return partner?.algorithm as KeyAlgorithm | undefined;
}

/**
 * Whether the realm's active hybrid set has the purpose's hash-based key, an
 * SLH-DSA-SHA2-128f key (#1248): a new set that replaces it gets one too, so
 * that a realm keeps it through every rotation, whichever mode the deployment
 * moves to. `false` when the active key of the purpose's lead algorithms has
 * no set, or there is no one such key.
 */
export function pairHasHashBasedKey(
  definition: KeyPurposeDefinition,
  keys: readonly StoredKeySummary[],
  place: KeyAlgorithm = definition.defaultAlgorithm
): boolean {
  const leads = activeKeysOfPlace(definition, keys, place);
  const [lead] = leads;
  if (lead === undefined || leads.length !== 1 || lead.pairId === null)
    return false;
  return keys.some(
    (key) =>
      key.pairId === lead.pairId &&
      key.kid !== lead.kid &&
      isHashBasedCompanion(definition, key.algorithm)
  );
}

/**
 * The active classical keys of the key place `place` names: of the purpose's
 * lead algorithms for one of them (#1245), else of `place` alone, such as the
 * RS256 token key (#1235).
 */
function activeKeysOfPlace(
  definition: KeyPurposeDefinition,
  keys: readonly StoredKeySummary[],
  place: KeyAlgorithm
): readonly StoredKeySummary[] {
  return keys.filter(
    (key) =>
      key.status === 'active' &&
      !isSetCompanion(definition, key.algorithm) &&
      shareKeyPlace(definition, key.algorithm, place)
  );
}

/**
 * The refusal of `incoming` when switching to it would split a hybrid pair:
 * hybrid signing is on, the next key of one of the purpose's lead algorithms
 * has no companion, of any of the purpose's companion algorithms, and the
 * active key it replaces, `current`, has one. `null` otherwise: a realm whose
 * classical key has no partner yet, such as one hybrid signing has just been
 * turned on for, loses nothing by the switch, and moves to a set after it
 * (#1195, {@link keyMoveOf}).
 */
function splitPairRefusal(
  input: Pick<PlanKeyRotationInput, 'purpose' | 'algorithm' | 'hybridSigning'>,
  definition: KeyPurposeDefinition,
  current: StoredKeySummary,
  keys: readonly StoredKeySummary[],
  incoming: readonly StoredKeySummary[]
): {
  readonly action: 'refuse';
  readonly reason: 'SPLIT_HYBRID_PAIR';
  readonly message: string;
} | null {
  const { purpose, algorithm } = input;
  const companions = hybridCompanionsOf(definition);
  if (
    input.hybridSigning === true &&
    companions.length > 0 &&
    leadsHybridSet(definition, algorithm) &&
    !incoming.some((key) => isHybridCompanion(definition, key.algorithm)) &&
    current.pairId !== null &&
    keys.some(
      (key) =>
        key.pairId === current.pairId &&
        key.kid !== current.kid &&
        isHybridCompanion(definition, key.algorithm)
    )
  ) {
    return {
      action: 'refuse',
      reason: 'SPLIT_HYBRID_PAIR',
      message:
        `The next ${placeName(definition, algorithm)} key for purpose '${purpose}' has no ` +
        `'${companions.join("' or '")}' partner, and hybrid signing is on`,
    };
  }
  return null;
}

/** When every key of `incoming` has been published, or created when unpublished, for `prepublishMs`. */
function windowEnd(
  incoming: readonly StoredKeySummary[],
  prepublishMs: number
): number {
  let end = 0;
  for (const key of incoming)
    end = Math.max(end, (key.publishAt ?? key.createdAt) + prepublishMs);
  return end;
}

/**
 * The earliest moment of the switch to `incoming`, from an active key that
 * started at `startedAt`, and no earlier than `hold` ({@link previousKeyHold}).
 *
 * Every `next` key waits for its window. A `next` key that a manual rotation
 * made (#544) carries, as its `activateAt`, the moment it was planned to sign,
 * and the switch to it comes then: before the active key's period has run,
 * since the rotation was approved. Any other `next` key (the job's own, or one
 * an operator made by hand) waits for the period as well, so that only an
 * approved rotation cuts the period short.
 */
function switchNotBefore(
  incoming: readonly StoredKeySummary[],
  startedAt: number,
  hold: number,
  settings: Pick<ResolvedKeyRotationSettings, 'periodMs' | 'prepublishMs'>
): number {
  const window = Math.max(hold, windowEnd(incoming, settings.prepublishMs));
  const planned = incoming.every((key) => key.activateAt !== null)
    ? Math.max(...incoming.map((key) => key.activateAt ?? 0))
    : startedAt + settings.periodMs;
  return Math.max(window, planned);
}

/** What {@link planKeyRotationNow} decided for one purpose and key place. */
export type KeyRotationNowPlan =
  /** The realm holds no active key of the place: there is nothing to rotate. */
  | { readonly action: 'none' }
  /**
   * Create the `next` key now, of `algorithm`: the active key's, or the one
   * the realm moves to (#1195). `activatesAt` is the earliest moment it may
   * sign.
   */
  | {
      readonly action: 'create';
      readonly activatesAt: number;
      readonly algorithm: KeyAlgorithm;
      readonly move: boolean;
    }
  /**
   * A `next` key (or a hybrid pair of them) waits already: keep it, create no
   * second. `activatesAt` is the earliest moment it may sign.
   */
  | {
      readonly action: 'keep';
      readonly keys: readonly StoredKeySummary[];
      readonly activatesAt: number;
    }
  | {
      readonly action: 'refuse';
      readonly reason: 'AMBIGUOUS_KEYS' | 'SPLIT_HYBRID_PAIR';
      readonly message: string;
    };

/**
 * What a manual rotation (#544) does for one purpose and algorithm of a realm,
 * before the rotation is due. Pure, like {@link planKeyRotation}, and with its
 * windows: the new key is published at once and signs only after the
 * pre-publication window, once the scheduled rotation writes the switch.
 *
 * - `none` — the realm holds no active key of the algorithm.
 * - `create` — no `next` key waits: create one now.
 * - `keep` — a `next` key waits already: it is the rotation's key, and no
 *   second one is created. It signs when the scheduled rotation switches to
 *   it: once its window has run if a manual rotation made it, and once the
 *   active key's period has run as well if the job or an operator did.
 * - `refuse` — two active or two `next` keys, or a waiting `next` key that
 *   would split a hybrid pair.
 *
 * The earliest moment a new key may sign is the end of its window, and no
 * earlier than a switch to the active key still ahead or, for the cookie key,
 * the end of the previous cookie key's retention. The rotation writes that
 * moment as the new key's `activateAt` (`createPlannedNextKey`), which is
 * how the scheduled rotation knows the key's switch was approved early.
 */
export function planKeyRotationNow(
  input: PlanKeyRotationInput
): KeyRotationNowPlan {
  const { purpose, algorithm, keys, settings, now } = input;
  const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
  const inPlace = keys.filter((key) =>
    shareKeyPlace(definition, key.algorithm, algorithm)
  );
  const place = placeName(definition, algorithm);
  const active = inPlace.filter((key) => key.status === 'active');
  const [current] = active;
  if (current === undefined) return { action: 'none' };
  if (active.length > 1) {
    return {
      action: 'refuse',
      reason: 'AMBIGUOUS_KEYS',
      message: `The realm holds ${active.length} active ${place} keys for purpose '${purpose}'`,
    };
  }
  const next = inPlace.filter((key) => key.status === 'next');
  if (next.length > 1) {
    return {
      action: 'refuse',
      reason: 'AMBIGUOUS_KEYS',
      message: `The realm holds ${next.length} next ${place} keys for purpose '${purpose}'`,
    };
  }
  const startedAt = current.activateAt ?? current.createdAt;
  const hold = previousKeyHold(purpose, inPlace);
  const [nextKey] = next;
  if (nextKey === undefined) {
    // A realm that must move to the mode's set (#1195) rotates to it.
    const move =
      input.move !== undefined && input.move.from.kid === current.kid;
    return {
      action: 'create',
      activatesAt: Math.max(startedAt, hold, now + settings.prepublishMs),
      algorithm:
        move && input.move !== undefined
          ? input.move.algorithm
          : (current.algorithm as KeyAlgorithm),
      move,
    };
  }
  const incoming = incomingKeys(nextKey, keys);
  const split = splitPairRefusal(input, definition, current, keys, incoming);
  if (split !== null) return split;
  return {
    action: 'keep',
    keys: incoming,
    activatesAt: Math.max(
      startedAt,
      switchNotBefore(incoming, startedAt, hold, settings)
    ),
  };
}

/** The next rotation of one key place. See {@link plannedKeyRotation}. */
export interface PlannedKeyRotation {
  /** The `next` keys that wait to sign; empty while the rotation has not begun. */
  readonly next: readonly StoredKeySummary[];
  /** Epoch ms. When the `next` keys were, or are to be, created and published. */
  readonly publishAt: number;
  /** Epoch ms. The earliest moment they sign in place of the active key. */
  readonly switchAt: number;
}

/**
 * When the scheduled rotation next replaces the active key of the place
 * `algorithm` names, for a page that shows it (#1510): pure, by the windows
 * {@link planKeyRotation} rotates with, whether a `next` key waits or none is
 * due yet. A date is the earliest one: the job runs at intervals, and each
 * step it takes comes at its first run after the date.
 *
 * `null` when no rotation is planned: a purpose the job does not rotate
 * ({@link AUTOMATIC_ROTATION_PURPOSES}), a place with no active key, and keys
 * the job refuses to choose between.
 */
export function plannedKeyRotation(
  input: PlanKeyRotationInput
): PlannedKeyRotation | null {
  const { purpose, algorithm, keys, settings, now } = input;
  if (!AUTOMATIC_ROTATION_PURPOSES.includes(purpose)) return null;
  const plan = planKeyRotationNow(input);
  if (plan.action === 'keep') {
    return {
      next: plan.keys,
      publishAt: Math.max(
        ...plan.keys.map((key) => key.publishAt ?? key.createdAt)
      ),
      switchAt: plan.activatesAt,
    };
  }
  if (plan.action !== 'create') return null;
  // A realm that moves to the mode's set (#1195) begins now, whatever the
  // active key's age; any other rotation begins a window before its period
  // ends, or now when that moment has passed.
  if (plan.move)
    return { next: [], publishAt: now, switchAt: plan.activatesAt };
  const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
  const inPlace = keys.filter((key) =>
    shareKeyPlace(definition, key.algorithm, algorithm)
  );
  // `create` means the place has exactly one active key.
  const current = inPlace.find((key) => key.status === 'active');
  if (current === undefined) return null;
  const periodEnd =
    (current.activateAt ?? current.createdAt) + settings.periodMs;
  const publishAt = Math.max(now, periodEnd - settings.prepublishMs);
  return {
    next: [],
    publishAt,
    switchAt: Math.max(
      periodEnd,
      publishAt + settings.prepublishMs,
      previousKeyHold(purpose, inPlace)
    ),
  };
}
