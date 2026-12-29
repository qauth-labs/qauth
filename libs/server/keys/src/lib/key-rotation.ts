import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';

import {
  type ApprovedOperation,
  checkedApproval,
  isKid,
  isOperationApprovalRefusal,
  KEY_RETIRE_OPERATION,
  KEY_ROTATE_OPERATION,
  keyRetirementOperation,
  type KeyRetireOperation,
  type KeyRotateOperation,
  keyRotationOperation,
  OperationApprovalError,
  operationDigest,
  type SecurityOperationActor,
} from './approved-operation';
import type { KekProvider } from './kek-provider';
import { KeyChangeRefusedError } from './key-creation-errors';
import {
  type CreatedKey,
  createRotationKeyFactory,
  type RotationKeyFactory,
} from './key-factory';
import { isAllowedBySigningMode } from './key-generation';
import {
  isKeyPurpose,
  isLeadAlgorithm,
  isSetCompanion,
  KEY_PURPOSES,
  type KeyAlgorithm,
  type KeyPurpose,
  type KeyPurposeDefinition,
  leadsHybridSet,
  RETIRABLE_KEY_PURPOSES,
  type RetirableKeyPurpose,
} from './key-purposes';
import {
  AUTOMATIC_ROTATION_PURPOSES,
  DEFAULT_KEY_ROTATION_SETTINGS,
  type KeyMove,
  keyMoveOf,
  keyPlacesOf,
  type KeyRotationNowPlan,
  type KeyRotationSettings,
  type KeyRotationStep,
  type NextKeyCreatedStep,
  pairCompanionOf,
  pairHasHashBasedKey,
  planKeyRetirement,
  planKeyRotation,
  planKeyRotationNow,
  type ResolvedKeyRotationSettings,
  resolveKeyRotationSettings,
  type RotatedKey,
} from './key-rotation-plan';
import type {
  RealmKeyStore,
  StoredKeyStatus,
  StoredKeySummary,
} from './key-store';
import { isRealmId } from './realm-id';

/**
 * The scheduled rotation job of #542: it runs the plan of
 * `key-rotation-plan.ts` for every rotating purpose of every realm, and writes
 * what it decides. Beside it, the manual rotation of #544
 * ({@link KeyRotation.rotateNow}) starts one purpose's rotation before it is
 * due, under an approval, and the emergency retirement of #551
 * ({@link KeyRotation.retireNow}) takes a key out at once. Key custody: it
 * creates keys, so only the signer's wiring builds it.
 */

/** The store the rotation works through: the key factory's, plus a lock and the realms that hold keys. */
export interface KeyRotationStore<Tx> extends RealmKeyStore<Tx> {
  /**
   * Take the realm's key lock for the rest of `tx`: the transaction-level
   * advisory lock the key boot step takes too (`RealmKeyBootStore.lockRealm`).
   */
  lockRealm(realmId: string, tx: Tx): Promise<void>;
  /**
   * Up to `limit` ids of realms that hold at least one key, in ascending
   * order, after `afterRealmId` (from the first when `null`).
   */
  listRealmIds(
    afterRealmId: string | null,
    limit: number
  ): Promise<readonly string[]>;
  /**
   * Retire the key with `kid` in an emergency (#551), and its public row
   * with it: mark it `compromised` at `compromisedAt` from any other status,
   * end its signing and its JWKS window at that moment, and put its `kid` on
   * the realm's denylist, which every verifier reads. The realm keys
   * repository's `markCompromised`.
   *
   * @returns the key, or `undefined` when the realm holds no key with `kid`,
   *   or holds it compromised already.
   */
  markCompromised(
    realmId: string,
    kid: string,
    compromisedAt: number,
    tx: Tx
  ): Promise<object | undefined>;
}

/** What a rotation is built from. */
export interface KeyRotationOptions<Tx> {
  readonly store: KeyRotationStore<Tx>;
  /** Wraps each new key's data key. */
  readonly kekProvider: KekProvider;
  /** `cryptoEnv.enabledSignatureAlgorithms`, as the key factory takes it. */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /** `HYBRID_SIGNING_ENABLED`. */
  readonly hybridSigning: boolean;
  /** The windows. Defaults to {@link DEFAULT_KEY_ROTATION_SETTINGS}. */
  readonly settings?: KeyRotationSettings;
  /**
   * The `kid`s of the stored keys the deployment's key variables hold, as the
   * key boot step found them (`JWT_PRIVATE_KEY`, `JWT_MLDSA_PRIVATE_KEY`).
   * Such a key is the operator's, held outside QAuth: the rotation never
   * moves its realm to another algorithm or set for it (#1195), and the boot
   * step says what to do. Read at each step; none when unset.
   */
  readonly heldKids?: () => ReadonlySet<string>;
}

/** One run of the rotation. */
export interface KeyRotationRunOptions<Tx> {
  /** The clock, in epoch ms. Defaults to `Date.now`. */
  readonly now?: () => number;
  /** Stops the run between two purposes. */
  readonly signal?: AbortSignal;
  /**
   * The longest a token, cookie or ciphertext made with a key of `purpose` in
   * the realm may live, in ms: a retired key is kept at least that long after
   * the switch. `null` when one may live for ever; only an unpublished
   * purpose may answer `null`. Asked before the purpose's transaction opens.
   */
  readonly lifetimeOf: (
    realmId: string,
    purpose: KeyPurpose
  ) => Promise<number | null>;
  /**
   * Called for each step inside its transaction, after the keys changed: the
   * place to write the audit row, in the same transaction. A throw rolls the
   * step back.
   */
  readonly onStep?: (step: KeyRotationStep, tx: Tx) => Promise<void>;
  /** How many realm ids {@link KeyRotation.rotateAll} reads at a time. Defaults to 100. */
  readonly pageSize?: number;
}

/** A purpose of a realm the run could not rotate. Its keys were left as they were. */
export interface KeyRotationFailure {
  readonly realmId: string;
  readonly purpose: KeyPurpose;
  readonly error: unknown;
}

/** What a run did. */
export interface KeyRotationReport {
  /** How many realms it looked at. */
  readonly realms: number;
  readonly steps: readonly KeyRotationStep[];
  readonly failures: readonly KeyRotationFailure[];
}

/** A manual rotation: what to rotate, under which approval, and the hooks it calls. */
export interface RotateNowInput<Tx> {
  readonly realmId: string;
  /**
   * The purpose to rotate: one the scheduled rotation rotates
   * (`AUTOMATIC_ROTATION_PURPOSES`). Every active key of it rotates, each
   * algorithm and both keys of a hybrid pair.
   */
  readonly purpose: KeyPurpose;
  /**
   * The key's scope. Absent or `null`: every purpose a manual rotation takes
   * is realm-wide. The canonical record carries it all the same.
   */
  readonly scopeId?: string | null;
  /**
   * The approval of exactly this rotation (`keys.rotate`). It is consumed in
   * the transaction that creates the keys.
   */
  readonly approval: ApprovedOperation<KeyRotateOperation, Tx>;
  /**
   * The caller's open transaction, to rotate inside it as a savepoint: the
   * admin API's (#1510), which consumed its approval in it. The realm's key
   * lock is then held until that transaction ends. Absent: a transaction of
   * the operation's own.
   */
  readonly tx?: Tx;
  /** The clock, in epoch ms. Defaults to `Date.now`. */
  readonly now?: () => number;
  /**
   * The audit hook: called once per operation, inside its transaction, after
   * the keys changed and the approval was consumed, with the actor and the
   * approval id. A throw rolls the whole operation back.
   */
  readonly onAudit: (entry: KeyRotationNowRecord, tx: Tx) => Promise<void>;
  /**
   * The event hook: called inside the transaction for each `next` key (or
   * hybrid pair) the operation created, before the audit hook. A `next` key
   * that waited already is no new step. A throw rolls the operation back.
   */
  readonly onStep?: (step: NextKeyCreatedStep, tx: Tx) => Promise<void>;
}

/** The `next` keys of one algorithm after a manual rotation. */
export interface RotatedNowKeys {
  /** The algorithm rotated: the lead key's, never a hybrid companion's. */
  readonly algorithm: KeyAlgorithm;
  /** The `next` keys: the lead key, then its hybrid companion if it has one. */
  readonly keys: readonly RotatedKey[];
  /** `false` when the keys waited already, and none was created. */
  readonly created: boolean;
  /** Epoch ms. The earliest moment they may sign, once the scheduled rotation writes the switch. */
  readonly activatesAt: number;
}

/** What a manual rotation did, as the audit hook records it and `rotateNow` returns it. */
export interface KeyRotationNowRecord {
  readonly operation: KeyRotateOperation;
  /** The approval it ran under. */
  readonly approvalId: string;
  /** Who asked for it. */
  readonly actor: SecurityOperationActor;
  /** SHA-256 of the operation's canonical record: the digest the approval was consumed for. */
  readonly operationDigest: Buffer;
  readonly realmId: string;
  readonly purpose: KeyPurpose;
  readonly scopeId: string | null;
  /** One entry per algorithm of the purpose the realm holds an active key of. */
  readonly next: readonly RotatedNowKeys[];
}

/** An emergency retirement: which key, under which approval, and the hook it calls. */
export interface RetireNowInput<Tx> {
  readonly realmId: string;
  /**
   * The `kid` of the `token_signing` key to retire, of any status but
   * `compromised`. Both keys of its hybrid pair retire together, whichever of
   * the two it names.
   */
  readonly kid: string;
  /**
   * The approval of exactly this retirement (`keys.retire`). It is consumed in
   * the transaction that retires the key.
   */
  readonly approval: ApprovedOperation<KeyRetireOperation, Tx>;
  /** The caller's open transaction, as {@link RotateNowInput.tx}. */
  readonly tx?: Tx;
  /** The clock, in epoch ms. Defaults to `Date.now`. */
  readonly now?: () => number;
  /**
   * Called once, inside the transaction, after the keys changed and the
   * approval was consumed: the place to write the audit row and the events,
   * and to revoke what the transaction can reach (the refresh families). A
   * throw rolls the whole operation back.
   */
  readonly onRetired: (record: KeyRetirementRecord, tx: Tx) => Promise<void>;
}

/** A key an emergency retirement marked `compromised`. */
export interface RetiredNowKey {
  readonly kid: string;
  readonly algorithm: KeyAlgorithm;
  /** The status it had: what it was doing when it was retired. */
  readonly previousStatus: Exclude<StoredKeyStatus, 'compromised'>;
  /** Epoch ms. When it started, or was to start, to sign; `null` for a `next` key without a plan. */
  readonly activateAt: number | null;
}

/** What an emergency retirement did, as its hook records it and `retireNow` returns it. */
export interface KeyRetirementRecord {
  readonly operation: KeyRetireOperation;
  /** The approval it ran under. */
  readonly approvalId: string;
  /** Who asked for it. */
  readonly actor: SecurityOperationActor;
  /** SHA-256 of the operation's canonical record: the digest the approval was consumed for. */
  readonly operationDigest: Buffer;
  readonly realmId: string;
  readonly purpose: RetirableKeyPurpose;
  /** The `kid` the operation named. */
  readonly kid: string;
  /** Epoch ms. The moment the keys were marked `compromised`, and left the JWKS. */
  readonly retiredAt: number;
  /** The keys marked `compromised`: the named key, then its hybrid partner if it has one. */
  readonly retired: readonly RetiredNowKey[];
  /**
   * The `active` keys created in their place, which sign at once with no
   * pre-publication: one per algorithm a retired key was signing with, the
   * lead key then its hybrid companion. Empty when the retired keys were not
   * the realm's active ones (a `next` or `retired` key).
   */
  readonly replacements: readonly RotatedKey[];
  /**
   * Epoch ms. The earliest moment a retired key may have signed
   * (`planKeyRetirement`), never later than {@link retiredAt}: every
   * session and refresh family created or used since then may rest on a
   * token it signed, so the caller revokes them. `null` when no retired key
   * ever signed (a `next` key), and nothing is revoked.
   */
  readonly signedSince: number | null;
}

/** The scheduled rotation. See {@link createKeyRotation}. */
export interface KeyRotation<Tx> {
  /** The windows it runs with. */
  readonly settings: ResolvedKeyRotationSettings;
  /** Rotate every rotating purpose of one realm. */
  rotateRealm(
    realmId: string,
    run: KeyRotationRunOptions<Tx>
  ): Promise<KeyRotationReport>;
  /** Rotate every rotating purpose of every realm that holds keys. */
  rotateAll(run: KeyRotationRunOptions<Tx>): Promise<KeyRotationReport>;
  /**
   * Start a rotation of one purpose of a realm before it is due (ADR-019
   * Decision 9, #544), under an approval of exactly that rotation. It is a
   * security operation (ADR-019 Decision 7).
   *
   * In one transaction, under the realm's key lock: for each algorithm the
   * realm holds an active key of, it creates the `next` key at once (with its
   * hybrid companion when hybrid signing is on), which is published at once
   * and signs nothing yet. The windows of the scheduled rotation hold: the
   * scheduled rotation switches to the new key once it has been published for
   * the pre-publication window, and the old key stays published for the
   * retention after that. A key that must go at once is retired in an
   * emergency instead (#551).
   *
   * The new key carries the moment it may sign as its `activateAt`, which is
   * how the scheduled rotation knows its switch was approved early: a `next`
   * key without one (the job's own, or one an operator made by hand) waits for
   * the active key's period as well.
   *
   * A `next` key that waits already is the rotation's key: it is returned and
   * no second one is created, and it keeps its own schedule (`activatesAt`).
   * The approval is consumed either way, and the audit hook is called once.
   *
   * @throws OperationApprovalError before anything is read when the approval
   *   is missing, malformed or for another operation; and when
   *   {@link ApprovedOperation.consume} refuses it, with nothing changed.
   *   Any other error of `consume` is passed on as it is, with nothing changed.
   * @throws KeyChangeRefusedError for a malformed realm id, an unknown purpose,
   *   one the scheduled rotation does not rotate (`NOT_A_ROTATING_PURPOSE`),
   *   a scope id (`SCOPE_NOT_ALLOWED`), a realm with no active key of it
   *   (`NO_ACTIVE_KEY`) and keys it cannot choose between (`AMBIGUOUS_KEYS`,
   *   `SPLIT_HYBRID_PAIR`), with nothing changed and the approval unused
   */
  rotateNow(input: RotateNowInput<Tx>): Promise<KeyRotationNowRecord>;
  /**
   * Retire a `token_signing` key in an emergency (ADR-019 Decision 9, #551),
   * under an approval of exactly that retirement. It is a security operation
   * (ADR-019 Decision 7).
   *
   * In one transaction, under the realm's key lock, it marks the key and its
   * hybrid partner `compromised`, which takes them out of the JWKS and the
   * verification set at once and puts their `kid`s on the realm's denylist;
   * for each algorithm a retired key was the realm's `active` key of, it
   * creates a new `active` key (a hybrid pair when hybrid signing is on),
   * which signs at once with no pre-publication. A `next` key that waited
   * keeps waiting. Then it calls the hook, which revokes the refresh families
   * and writes the audit row and the events in the same transaction.
   *
   * A retired key that still signed through a pending switch hands signing to
   * the active key it was to give way to; a retired key that signed no more
   * and a `next` key need no replacement.
   *
   * Nodes see the change through the denylist: a caller invalidates its
   * cached copy after the commit.
   *
   * @throws OperationApprovalError before anything is read when the approval
   *   is missing, malformed or for another operation; and when
   *   {@link ApprovedOperation.consume} refuses it, with nothing changed.
   *   Any other error of `consume` is passed on as it is, with nothing changed.
   * @throws KeyChangeRefusedError for a malformed realm id or `kid`
   *   (`INVALID_REALM_ID`, `INVALID_KID`), a `kid` the realm holds no key of
   *   (`UNKNOWN_KEY`), a key of another purpose (`NOT_A_RETIRABLE_PURPOSE`)
   *   and a key compromised already (`ALREADY_COMPROMISED`), with nothing
   *   changed and the approval unused
   */
  retireNow(input: RetireNowInput<Tx>): Promise<KeyRetirementRecord>;
}

const DEFAULT_PAGE_SIZE = 100;

/**
 * Build the scheduled rotation of a deployment.
 *
 * Safe to run on many nodes at once and to repeat: each purpose of each realm
 * runs in its own transaction under the realm's key lock, and plans from the
 * keys it reads there. A purpose that fails (a refusal, a key another writer
 * moved, a failed audit write) is reported and rolled back; the run goes on
 * with the next.
 *
 * @throws InvalidConfigurationError for windows {@link resolveKeyRotationSettings} refuses
 */
export function createKeyRotation<Tx>(
  options: KeyRotationOptions<Tx>
): KeyRotation<Tx> {
  const { store, kekProvider, enabledSignatureAlgorithms } = options;
  const hybridSigning = options.hybridSigning === true;
  const settings = resolveKeyRotationSettings(
    options.settings ?? DEFAULT_KEY_ROTATION_SETTINGS
  );

  /**
   * The companion of a new pair led by a key of `algorithm`: the one of the
   * realm's pair among `keys` (#1198), so that a realm with an ML-DSA-87
   * partner keeps it. `undefined`, the factory's default, when the new key
   * leads no pair or the realm's key has no partner.
   */
  function companionFor(
    definition: KeyPurposeDefinition,
    algorithm: KeyAlgorithm,
    keys: readonly StoredKeySummary[]
  ): KeyAlgorithm | undefined {
    if (!hybridSigning || !leadsHybridSet(definition, algorithm))
      return undefined;
    return pairCompanionOf(definition, keys, algorithm);
  }

  /**
   * Whether a new set led by a key of `algorithm` gets the hash-based key
   * (#1248): `true` when the realm's set among `keys` has one, so that the
   * realm keeps it; `undefined`, the factory's default (whether the mode
   * names it), otherwise.
   */
  function hashBasedFor(
    definition: KeyPurposeDefinition,
    algorithm: KeyAlgorithm,
    keys: readonly StoredKeySummary[]
  ): true | undefined {
    if (!hybridSigning || !leadsHybridSet(definition, algorithm))
      return undefined;
    return pairHasHashBasedKey(definition, keys, algorithm) ? true : undefined;
  }

  /**
   * The move of the realm's key set of `purpose` in the key place `place`
   * names to the mode's (#1195, #1235, `keyMoveOf`), unless a key variable
   * holds its key: then the realm stays as it is, and the key boot step says
   * what to do.
   */
  function movableKeyMove(
    purpose: KeyPurpose,
    place: KeyAlgorithm,
    keys: readonly StoredKeySummary[]
  ): KeyMove | undefined {
    const move = keyMoveOf({
      purpose,
      place,
      keys,
      enabledSignatureAlgorithms,
      hybridSigning,
    });
    if (move === undefined || options.heldKids?.().has(move.from.kid) === true)
      return undefined;
    return move;
  }

  /**
   * Create the `next` key, or set, of a plan: of the plan's algorithm, with
   * the realm's companion and hash-based key, or the set the realm moves to
   * (#1195), as a planned key whose `activateAt` is `activatesAt`.
   */
  async function createNext(
    factory: RotationKeyFactory<Tx>,
    target: {
      readonly realmId: string;
      readonly purpose: KeyPurpose;
      readonly tx: Tx;
    },
    plan: {
      readonly algorithm: KeyAlgorithm;
      readonly activatesAt: number;
      readonly move: boolean;
    },
    move: KeyMove | undefined,
    keys: readonly StoredKeySummary[],
    planned: boolean
  ): Promise<readonly CreatedKey[]> {
    const definition: KeyPurposeDefinition = KEY_PURPOSES[target.purpose];
    const input =
      plan.move && move !== undefined
        ? {
            ...target,
            algorithm: move.algorithm,
            ...(move.companion === undefined
              ? {}
              : { companion: move.companion }),
            ...(move.hashBased === undefined
              ? {}
              : { hashBased: move.hashBased }),
          }
        : {
            ...target,
            algorithm: plan.algorithm,
            // The new pair keeps the realm's companion (#1198), and its
            // hash-based key (#1248).
            companion: companionFor(definition, plan.algorithm, keys),
            ...withHashBased(hashBasedFor(definition, plan.algorithm, keys)),
          };
    return planned || plan.move
      ? factory.createPlannedNextKey(input, plan.activatesAt)
      : factory.createKey({ ...input, status: 'next' });
  }

  async function rotatePurpose(
    realmId: string,
    purpose: KeyPurpose,
    run: KeyRotationRunOptions<Tx>,
    now: () => number,
    factory: RotationKeyFactory<Tx>
  ): Promise<KeyRotationStep[]> {
    const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
    const lifetimeMs = await run.lifetimeOf(realmId, purpose);
    if (
      lifetimeMs !== null &&
      (!Number.isSafeInteger(lifetimeMs) || lifetimeMs < 0)
    ) {
      throw new TypeError(
        `The lifetime of a '${purpose}' key is a non-negative whole number of ms`
      );
    }
    // EdDSA and ES384 take one key place (#1245): each place is planned once.
    const places = keyPlacesOf(definition);

    return store.transaction(async (tx) => {
      await store.lockRealm(realmId, tx);
      const steps: KeyRotationStep[] = [];
      for (const algorithm of places) {
        const keys = await store.listByRealm(
          realmId,
          { purpose, scopeId: null },
          tx
        );
        const at = now();
        const move = movableKeyMove(purpose, algorithm, keys);
        const plan = planKeyRotation({
          purpose,
          algorithm,
          keys,
          settings,
          hybridSigning,
          now: at,
          ...(move === undefined ? {} : { move }),
        });
        if (plan.action === 'none') continue;
        if (plan.action === 'refuse')
          throw new KeyChangeRefusedError(plan.reason, plan.message);

        let step: KeyRotationStep;
        if (plan.action === 'create') {
          const created = await createNext(
            factory,
            { realmId, purpose, tx },
            plan,
            move,
            keys,
            false
          );
          step = Object.freeze({
            kind: 'next_created',
            realmId,
            purpose,
            keys: Object.freeze(
              created.map((key) =>
                Object.freeze({ kid: key.kid, algorithm: key.algorithm })
              )
            ),
            activatesAt: plan.activatesAt,
          });
        } else {
          if (lifetimeMs === null && definition.published) {
            throw new TypeError(
              `A retired '${purpose}' key is published, so its lifetime has an end`
            );
          }
          const switchAt = at + settings.activationDelayMs;
          // A classical key outside any set that a set replaces, the move of
          // #1195, stays published only as long as the tokens it signed live:
          // a verifier takes its tokens on the classical signature alone for
          // as long as it is published, and anyone who holds the key could
          // otherwise mint such tokens for the whole retention.
          const leavesSetlessKey =
            plan.outgoing.some(
              (key) =>
                key.pairId === null && leadsHybridSet(definition, key.algorithm)
            ) &&
            plan.incoming.some(
              (key) =>
                key.pairId !== null && leadsHybridSet(definition, key.algorithm)
            );
          const retainedUntil =
            lifetimeMs === null
              ? null
              : switchAt +
                (leavesSetlessKey
                  ? lifetimeMs
                  : Math.max(settings.retiredRetentionMs, lifetimeMs));
          // Retire first: the one-active index allows no moment with two.
          for (const key of plan.outgoing) {
            const moved = await store.updateStatus(
              realmId,
              key.kid,
              {
                status: 'retired',
                retireAt: switchAt,
                unpublishAt: retainedUntil,
              },
              tx
            );
            if (moved === undefined) throw keyChanged(purpose);
          }
          for (const key of plan.incoming) {
            const moved = await store.updateStatus(
              realmId,
              key.kid,
              { status: 'active', activateAt: switchAt },
              tx
            );
            if (moved === undefined) throw keyChanged(purpose);
          }
          step = Object.freeze({
            kind: 'rotated',
            realmId,
            purpose,
            activated: Object.freeze(plan.incoming.map(rotatedKey)),
            retired: Object.freeze(plan.outgoing.map(rotatedKey)),
            switchAt,
            retainedUntil,
          });
        }
        if (run.onStep !== undefined) await run.onStep(step, tx);
        steps.push(step);
      }
      return steps;
    });
  }

  async function rotateRealmWith(
    realmId: string,
    run: KeyRotationRunOptions<Tx>,
    now: () => number,
    factory: RotationKeyFactory<Tx>,
    steps: KeyRotationStep[],
    failures: KeyRotationFailure[]
  ): Promise<void> {
    for (const purpose of AUTOMATIC_ROTATION_PURPOSES) {
      run.signal?.throwIfAborted();
      try {
        steps.push(
          ...(await rotatePurpose(realmId, purpose, run, now, factory))
        );
      } catch (error) {
        if (run.signal?.aborted === true) throw error;
        failures.push(Object.freeze({ realmId, purpose, error }));
      }
    }
  }

  function factoryFor(now: () => number): RotationKeyFactory<Tx> {
    // Built per run so the new keys' times come from the run's clock.
    return createRotationKeyFactory<Tx>({
      store,
      kekProvider,
      enabledSignatureAlgorithms,
      hybridSigning,
      prepublishMs: settings.prepublishMs,
      retiredRetentionMs: settings.retiredRetentionMs,
      now,
    });
  }

  function report(
    realms: number,
    steps: KeyRotationStep[],
    failures: KeyRotationFailure[]
  ): KeyRotationReport {
    return Object.freeze({
      realms,
      steps: Object.freeze(steps),
      failures: Object.freeze(failures),
    });
  }

  async function rotateNow(
    input: RotateNowInput<Tx>
  ): Promise<KeyRotationNowRecord> {
    const approval = checkedApproval<Tx>(
      input?.approval,
      KEY_ROTATE_OPERATION,
      'A manual rotation needs an approval'
    );
    const { realmId, purpose } = rotateNowTarget(input);
    if (typeof input.onAudit !== 'function') {
      throw new TypeError('A manual rotation needs its audit hook');
    }
    const now = input.now ?? Date.now;
    // The record is built from what this call does, never handed in: the
    // approval approves it only if it was filed for exactly this digest.
    const operation = keyRotationOperation({
      realmId,
      purpose,
      scopeId: null,
      requester: approval.requester,
      nonce: approval.nonce,
    });
    const digest = operationDigest(operation);
    const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
    const places = keyPlacesOf(definition);
    const factory = factoryFor(now);

    return store.transaction(async (tx) => {
      await store.lockRealm(realmId, tx);
      const keys = await store.listByRealm(
        realmId,
        { purpose, scopeId: null },
        tx
      );
      const at = now();
      // Every key place is planned before anything is written or consumed,
      // so a refusal leaves the approval unused.
      const plans: {
        readonly algorithm: KeyAlgorithm;
        readonly plan: KeyRotationNowPlan;
        readonly move: KeyMove | undefined;
      }[] = [];
      for (const algorithm of places) {
        const move = movableKeyMove(purpose, algorithm, keys);
        const plan = planKeyRotationNow({
          purpose,
          algorithm,
          keys,
          settings,
          hybridSigning,
          now: at,
          ...(move === undefined ? {} : { move }),
        });
        if (plan.action === 'refuse')
          throw new KeyChangeRefusedError(plan.reason, plan.message);
        if (plan.action !== 'none') plans.push({ algorithm, plan, move });
      }
      if (plans.length === 0) {
        throw new KeyChangeRefusedError(
          'NO_ACTIVE_KEY',
          `The realm holds no active '${purpose}' key to rotate`
        );
      }

      try {
        await approval.consume(Buffer.from(digest), tx);
      } catch (error) {
        // A refusal is the approval's answer. Any other error, such as a lost
        // connection or a serialization failure, is a fault, passed on as it
        // is so that the caller may retry; the transaction rolls back either way.
        if (!isOperationApprovalRefusal(error)) throw error;
        throw new OperationApprovalError(
          'refused',
          `Approval ${approval.id} does not approve this rotation`,
          { cause: error }
        );
      }

      const next: RotatedNowKeys[] = [];
      for (const { algorithm, plan, move } of plans) {
        if (plan.action === 'keep') {
          // The waiting key's own algorithm, which may be the other one of
          // its key place (#1245).
          const lead = plan.keys.find(
            (key) => !isSetCompanion(definition, key.algorithm)
          );
          next.push(
            Object.freeze({
              algorithm:
                (lead?.algorithm as KeyAlgorithm | undefined) ?? algorithm,
              keys: Object.freeze(plan.keys.map(rotatedKey)),
              created: false,
              activatesAt: plan.activatesAt,
            })
          );
          continue;
        }
        if (plan.action !== 'create') continue;
        // The planned moment is written on the key: the scheduled rotation
        // switches to it once its window has run, not the active key's period.
        const created = await createNext(
          factory,
          { realmId, purpose, tx },
          plan,
          move,
          keys,
          true
        );
        const rotated = Object.freeze(
          created.map((key) =>
            Object.freeze({ kid: key.kid, algorithm: key.algorithm })
          )
        );
        const step: NextKeyCreatedStep = Object.freeze({
          kind: 'next_created',
          realmId,
          purpose,
          keys: rotated,
          activatesAt: plan.activatesAt,
        });
        if (input.onStep !== undefined) await input.onStep(step, tx);
        next.push(
          Object.freeze({
            algorithm: created[0]?.algorithm ?? plan.algorithm,
            keys: rotated,
            created: true,
            activatesAt: plan.activatesAt,
          })
        );
      }

      const record: KeyRotationNowRecord = Object.freeze({
        operation: KEY_ROTATE_OPERATION,
        approvalId: approval.id,
        actor: operation.requester,
        operationDigest: Buffer.from(digest),
        realmId,
        purpose,
        scopeId: null,
        next: Object.freeze(next),
      });
      await input.onAudit(record, tx);
      return record;
    }, input.tx);
  }

  /**
   * The key `kid` of a realm that an emergency retirement may take, with the
   * realm's other keys of its purpose.
   *
   * @throws KeyChangeRefusedError for a `kid` the realm holds no key of, and a
   *   key of a purpose no emergency retirement takes
   */
  async function retirableKey(realmId: string, kid: string, tx: Tx) {
    for (const purpose of RETIRABLE_KEY_PURPOSES) {
      const keys = await store.listByRealm(
        realmId,
        { purpose, scopeId: null },
        tx
      );
      const named = keys.find((key) => key.kid === kid);
      if (named !== undefined) return { purpose, keys, named };
    }
    // Asked only to tell the two refusals apart: nothing is changed either way.
    const other = await store.findByKid(realmId, kid, tx);
    throw other === undefined
      ? new KeyChangeRefusedError(
          'UNKNOWN_KEY',
          'The realm holds no key with that kid'
        )
      : new KeyChangeRefusedError(
          'NOT_A_RETIRABLE_PURPOSE',
          `Only a key that signs tokens (${RETIRABLE_KEY_PURPOSES.join(', ')}) is retired in an emergency`
        );
  }

  async function retireNow(
    input: RetireNowInput<Tx>
  ): Promise<KeyRetirementRecord> {
    const approval = checkedApproval<Tx>(
      input?.approval,
      KEY_RETIRE_OPERATION,
      'An emergency retirement needs an approval'
    );
    const { realmId, kid } = retireNowTarget(input);
    if (typeof input.onRetired !== 'function') {
      throw new TypeError('An emergency retirement needs its hook');
    }
    const now = input.now ?? Date.now;
    // The record is built from what this call does, never handed in.
    const operation = keyRetirementOperation({
      realmId,
      kid,
      requester: approval.requester,
      nonce: approval.nonce,
    });
    const digest = operationDigest(operation);
    const factory = factoryFor(now);

    return store.transaction(async (tx) => {
      await store.lockRealm(realmId, tx);
      // The key's own purpose decides which keys go and what takes their place.
      const { purpose, keys, named } = await retirableKey(realmId, kid, tx);
      const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
      if (named.status === 'compromised') {
        throw new KeyChangeRefusedError(
          'ALREADY_COMPROMISED',
          'The key is compromised already; nothing was changed'
        );
      }
      const { retiring } = planKeyRetirement(
        named,
        keys,
        now(),
        settings.activationDelayMs
      );
      // The algorithms the realm loses its active key of: each gets a new
      // one. A hybrid companion comes with its lead key's.
      const replaced = [
        ...new Set(
          retiring
            .filter(
              (key) =>
                key.status === 'active' &&
                !isSetCompanion(definition, key.algorithm)
            )
            .map((key) => key.algorithm as KeyAlgorithm)
        ),
      ].filter((algorithm) =>
        isAllowedBySigningMode(algorithm, enabledSignatureAlgorithms)
      );
      try {
        await approval.consume(Buffer.from(digest), tx);
      } catch (error) {
        if (!isOperationApprovalRefusal(error)) throw error;
        throw new OperationApprovalError(
          'refused',
          `Approval ${approval.id} does not approve this retirement`,
          { cause: error }
        );
      }

      const at = now();
      const { signedSince } = planKeyRetirement(
        named,
        keys,
        at,
        settings.activationDelayMs
      );
      // Out first: the one-active index allows no moment with two.
      for (const key of retiring) {
        const moved = await store.markCompromised(realmId, key.kid, at, tx);
        if (moved === undefined) throw keyChanged(purpose);
      }
      const replacements: RotatedKey[] = [];
      // A realm that moves to the other classical algorithm (#1195) holds
      // that set as `next` already: it signs at once in place of the retired
      // key, and the move ends now. No key of the retired algorithm is made
      // beside it, which the one-classical-algorithm rule would refuse.
      const moving = keys.filter(
        (key) =>
          key.status === 'next' &&
          isLeadAlgorithm(definition, key.algorithm) &&
          !retiring.some((retired) => retired.kid === key.kid) &&
          replaced.some(
            (algorithm) =>
              isLeadAlgorithm(definition, algorithm) &&
              algorithm !== key.algorithm
          )
      );
      const [lead] = moving;
      if (lead !== undefined && moving.length === 1) {
        const set = keys.filter(
          (key) =>
            key.kid === lead.kid ||
            (lead.pairId !== null &&
              key.pairId === lead.pairId &&
              key.status === 'next')
        );
        for (const key of set) {
          const moved = await store.updateStatus(
            realmId,
            key.kid,
            { status: 'active', activateAt: at },
            tx
          );
          if (moved === undefined) throw keyChanged(purpose);
          replacements.push(
            Object.freeze({
              kid: key.kid,
              algorithm: key.algorithm as KeyAlgorithm,
            })
          );
        }
      }
      for (const algorithm of moving.length === 1
        ? replaced.filter(
            (algorithm) => !isLeadAlgorithm(definition, algorithm)
          )
        : replaced) {
        const created = await factory.createKey({
          realmId,
          purpose,
          algorithm,
          // The replacement pair keeps the retired pair's companion (#1198),
          // and its hash-based key (#1248).
          companion: companionFor(definition, algorithm, retiring),
          ...withHashBased(hashBasedFor(definition, algorithm, retiring)),
          status: 'active',
          tx,
        });
        replacements.push(
          ...created.map((key) =>
            Object.freeze({ kid: key.kid, algorithm: key.algorithm })
          )
        );
      }

      const record: KeyRetirementRecord = Object.freeze({
        operation: KEY_RETIRE_OPERATION,
        approvalId: approval.id,
        actor: operation.requester,
        operationDigest: Buffer.from(digest),
        realmId,
        purpose,
        kid,
        retiredAt: at,
        retired: Object.freeze(
          retiring.map((key) =>
            Object.freeze({
              kid: key.kid,
              algorithm: key.algorithm as KeyAlgorithm,
              previousStatus: key.status as RetiredNowKey['previousStatus'],
              activateAt: key.activateAt,
            })
          )
        ),
        replacements: Object.freeze(replacements),
        signedSince,
      });
      await input.onRetired(record, tx);
      return record;
    }, input.tx);
  }

  return Object.freeze({
    settings,
    rotateNow,
    retireNow,

    async rotateRealm(
      realmId: string,
      run: KeyRotationRunOptions<Tx>
    ): Promise<KeyRotationReport> {
      if (typeof realmId !== 'string' || !isRealmId(realmId)) {
        throw new KeyChangeRefusedError(
          'INVALID_REALM_ID',
          'A realm id is a UUID'
        );
      }
      const now = run.now ?? Date.now;
      const steps: KeyRotationStep[] = [];
      const failures: KeyRotationFailure[] = [];
      await rotateRealmWith(
        realmId.toLowerCase(),
        run,
        now,
        factoryFor(now),
        steps,
        failures
      );
      return report(1, steps, failures);
    },

    async rotateAll(
      run: KeyRotationRunOptions<Tx>
    ): Promise<KeyRotationReport> {
      const now = run.now ?? Date.now;
      const pageSize = run.pageSize ?? DEFAULT_PAGE_SIZE;
      if (!Number.isSafeInteger(pageSize) || pageSize < 1) {
        throw new TypeError('The realm page size is a positive whole number');
      }
      const factory = factoryFor(now);
      const steps: KeyRotationStep[] = [];
      const failures: KeyRotationFailure[] = [];
      let realms = 0;
      let after: string | null = null;
      for (;;) {
        run.signal?.throwIfAborted();
        const page = await store.listRealmIds(after, pageSize);
        for (const realmId of page) {
          await rotateRealmWith(realmId, run, now, factory, steps, failures);
          realms += 1;
        }
        const last = page.at(-1);
        if (last === undefined || page.length < pageSize) break;
        after = last;
      }
      return report(realms, steps, failures);
    },
  });
}

function rotatedKey(key: StoredKeySummary): RotatedKey {
  return Object.freeze({
    kid: key.kid,
    algorithm: key.algorithm as KeyAlgorithm,
  });
}

function keyChanged(purpose: KeyPurpose): KeyChangeRefusedError {
  return new KeyChangeRefusedError(
    'KEY_CHANGED',
    `A '${purpose}' key changed status during the rotation; nothing was changed`
  );
}

/**
 * The realm and purpose a manual rotation acts on: a UUID realm id in lower
 * case, and a purpose the scheduled rotation rotates, with no scope id.
 *
 * @throws KeyChangeRefusedError otherwise
 */
function rotateNowTarget(
  input: Pick<RotateNowInput<unknown>, 'realmId' | 'purpose' | 'scopeId'>
): {
  readonly realmId: string;
  readonly purpose: KeyPurpose;
} {
  const { realmId, purpose, scopeId } = input;
  if (typeof realmId !== 'string' || !isRealmId(realmId)) {
    throw new KeyChangeRefusedError('INVALID_REALM_ID', 'A realm id is a UUID');
  }
  if (typeof purpose !== 'string' || !isKeyPurpose(purpose)) {
    throw new KeyChangeRefusedError(
      'UNKNOWN_PURPOSE',
      'An unknown key purpose'
    );
  }
  if (!AUTOMATIC_ROTATION_PURPOSES.includes(purpose)) {
    throw new KeyChangeRefusedError(
      'NOT_A_ROTATING_PURPOSE',
      `Key purpose '${purpose}' does not rotate on a schedule, so it has no rotation to start ` +
        'early; its keys change through their own operations'
    );
  }
  if (scopeId !== undefined && scopeId !== null) {
    throw new KeyChangeRefusedError(
      'SCOPE_NOT_ALLOWED',
      `Key purpose '${purpose}' is not scoped and takes no scope id`
    );
  }
  return { realmId: realmId.toLowerCase(), purpose };
}

/**
 * The realm and `kid` an emergency retirement acts on: a UUID realm id in
 * lower case, and a `kid` that could be stored, as given.
 *
 * @throws KeyChangeRefusedError otherwise
 */
function retireNowTarget(
  input: Pick<RetireNowInput<unknown>, 'realmId' | 'kid'>
): {
  readonly realmId: string;
  readonly kid: string;
} {
  const { realmId, kid } = input;
  if (typeof realmId !== 'string' || !isRealmId(realmId)) {
    throw new KeyChangeRefusedError('INVALID_REALM_ID', 'A realm id is a UUID');
  }
  if (!isKid(kid)) {
    throw new KeyChangeRefusedError('INVALID_KID', 'A kid is not well formed');
  }
  return { realmId: realmId.toLowerCase(), kid };
}

/** The `hashBased` member of a key request, when it is set. */
function withHashBased(hashBased: true | undefined): {
  readonly hashBased?: true;
} {
  return hashBased === undefined ? {} : { hashBased };
}
