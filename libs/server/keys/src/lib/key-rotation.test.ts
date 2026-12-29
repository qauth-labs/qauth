import { randomUUID } from 'node:crypto';

import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  compactVerify,
  decodeProtectedHeader,
  importJWK,
  type JWK,
} from 'jose';
import { assert, describe, expect, it, vi } from 'vitest';

import { KEK_A, localProvider } from '../testing/keks';
import {
  createMemoryKeyStore,
  type MemoryKeyStore,
  type MemoryTx,
} from '../testing/memory-key-store';
import {
  createMemorySignerStore,
  type MemorySignerStore,
} from '../testing/memory-signer-store';
import {
  type ApprovedOperation,
  KEY_RETIRE_OPERATION,
  KEY_ROTATE_OPERATION,
  keyRetirementOperation,
  type KeyRetireOperation,
  type KeyRotateOperation,
  keyRotationOperation,
  newOperationNonce,
  OperationApprovalError,
  operationDigest,
  type SecurityOperationActor,
} from './approved-operation';
import {
  DATA_AT_REST_CONSUMERS,
  dataAtRestLifetimeMs,
} from './data-at-rest-consumers';
import { createInProcessSigner, signingKeyOf } from './in-process-signer';
import { KeyChangeRefusedError } from './key-creation-errors';
import { createKeyFactory, type KeyFactory } from './key-factory';
import {
  KEY_PURPOSES,
  type KeyAlgorithm,
  type KeyPurpose,
} from './key-purposes';
import {
  createKeyRotation,
  type KeyRetirementRecord,
  type KeyRotation,
  type KeyRotationNowRecord,
  type KeyRotationReport,
  type KeyRotationRunOptions,
  type RetireNowInput,
  type RotateNowInput,
} from './key-rotation';
import {
  KEY_ACTIVATION_DELAY_MS,
  type KeyRotationSettings,
  type KeyRotationStep,
  type KeysRotatedStep,
  type NextKeyCreatedStep,
} from './key-rotation-plan';
import { createKidDenylist, type KidDenylistView } from './kid-denylist';
import { createPublishedKeyReader } from './published-keys';
import type { Signer } from './signer';
import type { SignerKeyRecord } from './signer-key-store';
import * as policy from './signer-policy';

const DAY = 86_400_000;
const T0 = 1_800_000_000_000;
const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const OTHER_REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
const ISSUER = 'https://a.example.test';
const ED25519_ONLY: readonly SignatureAlgorithm[] = ['EdDSA'];
const HYBRID: readonly SignatureAlgorithm[] = [
  'EdDSA',
  'ML-DSA-65',
  'ML-DSA-87',
  // Enabled, as every ML-DSA mode enables it, but not named (#1248).
  'SLH-DSA-SHA2-128f',
];
const REFRESH_MS = 60_000;

/** The default rule of the tests: a day for published purposes and cookies, kept for data at rest. */
function defaultLifetime(purpose: KeyPurpose): number | null {
  if (KEY_PURPOSES[purpose].published || purpose === 'cookie_hmac') return DAY;
  return null;
}

interface WorldOptions {
  readonly hybrid?: boolean;
  /** The second key of the token pair the realm starts with, `ML-DSA-65` when absent (#1198). */
  readonly companion?: KeyAlgorithm;
  /** The token set the realm starts with has an SLH-DSA key (#1248). */
  readonly hashBased?: boolean;
  readonly settings?: KeyRotationSettings;
  readonly lifetime?: (purpose: KeyPurpose) => number | null;
  readonly realms?: readonly string[];
}

interface World {
  readonly keys: MemoryKeyStore;
  /** The factory the realm's keys were made with, on the world's clock. */
  readonly factory: KeyFactory<MemoryTx>;
  readonly store: MemorySignerStore;
  readonly rotation: KeyRotation<MemoryTx>;
  readonly steps: KeyRotationStep[];
  readonly clock: { now: number };
  /** One run of the job at the clock's time. */
  run(
    overrides?: Partial<KeyRotationRunOptions<MemoryTx>>
  ): Promise<KeyRotationReport>;
  /** A signer of its own, with its own key caches, as on another node. */
  signer(refreshIntervalMs?: number, keyDenylist?: KidDenylistView): Signer;
}

async function world(options: WorldOptions = {}): Promise<World> {
  const hybrid = options.hybrid === true;
  const enabled = hybrid ? HYBRID : ED25519_ONLY;
  const keys = createMemoryKeyStore();
  const kekProvider = localProvider({ KEK: KEK_A });
  const clock = { now: T0 };
  const factory = createKeyFactory({
    store: keys,
    kekProvider,
    enabledSignatureAlgorithms: enabled,
    hybridSigning: hybrid,
    now: () => clock.now,
  });
  for (const realmId of options.realms ?? [REALM]) {
    if (options.companion !== undefined || options.hashBased === true) {
      await factory.createKey({
        realmId,
        purpose: 'token_signing',
        ...(options.companion === undefined
          ? {}
          : { companion: options.companion }),
        ...(options.hashBased === true ? { hashBased: true } : {}),
      });
    }
    await factory.provisionRealmKeys(realmId);
  }
  const store = createMemorySignerStore(keys, {
    [REALM]: ISSUER,
    [OTHER_REALM]: ISSUER,
  });
  const rotation = createKeyRotation({
    store: keys,
    kekProvider,
    enabledSignatureAlgorithms: enabled,
    hybridSigning: hybrid,
    ...(options.settings === undefined ? {} : { settings: options.settings }),
  });
  const steps: KeyRotationStep[] = [];
  const lifetime = options.lifetime ?? defaultLifetime;
  return {
    keys,
    factory,
    store,
    rotation,
    steps,
    clock,
    run: (overrides = {}) =>
      rotation.rotateAll({
        now: () => clock.now,
        lifetimeOf: async (_realmId, purpose) => lifetime(purpose),
        onStep: async (step) => {
          steps.push(step);
        },
        ...overrides,
      }),
    signer: (refreshIntervalMs = REFRESH_MS, keyDenylist?: KidDenylistView) =>
      createInProcessSigner({
        store,
        kekProvider,
        enabledSignatureAlgorithms: enabled,
        hybridSigning: hybrid,
        refreshIntervalMs,
        ...(keyDenylist === undefined ? {} : { keyDenylist }),
        now: () => clock.now,
      }),
  };
}

function accessToken(at: number) {
  return {
    realmId: REALM,
    purpose: 'token_signing' as const,
    typ: 'at+jwt',
    claims: {
      sub: 'user-1',
      aud: 'client-1',
      iat: at / 1000,
      exp: at / 1000 + 300,
    },
  };
}

async function kidOf(token: string): Promise<string> {
  return decodeProtectedHeader(token).kid as string;
}

/** Verify `token` with the keys `signer` accepts, as a verifier would; `false` when none is its key. */
async function verifies(
  signer: Signer,
  token: string,
  purpose: 'token_signing' | 'ml_dsa_token_signing' = 'token_signing'
): Promise<boolean> {
  const { kid, alg } = decodeProtectedHeader(token);
  const keys = await signer.getVerificationKeys('local', REALM, purpose);
  const found = keys.find((key) => key.kid === kid);
  if (found === undefined) return false;
  await compactVerify(token, await importJWK(found.publicJwk as JWK, alg));
  return true;
}

async function jwksKids(signer: Signer): Promise<string[]> {
  return (await signer.getJwks('local', REALM)).keys.map(
    (key) => key.kid as string
  );
}

function stepOf(
  steps: readonly KeyRotationStep[],
  purpose: KeyPurpose,
  kind: KeyRotationStep['kind']
) {
  return steps.filter((step) => step.purpose === purpose && step.kind === kind);
}

function rotatedStep(
  steps: readonly KeyRotationStep[],
  purpose: KeyPurpose
): KeysRotatedStep {
  const [step] = stepOf(steps, purpose, 'rotated');
  if (step === undefined || step.kind !== 'rotated')
    throw new Error(`no rotation of ${purpose}`);
  return step;
}

describe('the scheduled rotation, over a fake clock', () => {
  it('on day 83 creates a next key that is in the JWKS, while the old key still signs', async () => {
    const w = await world();
    const signer = w.signer();
    const oldKid = await kidOf(await signer.signJws('local', accessToken(T0)));

    w.clock.now = T0 + 83 * DAY - 1;
    expect((await w.run()).steps).toEqual([]);

    w.clock.now = T0 + 83 * DAY;
    const report = await w.run();
    expect(report.failures).toEqual([]);
    const [created] = stepOf(report.steps, 'token_signing', 'next_created');
    assert.isDefined(created);
    expect(created).toMatchObject({
      realmId: REALM,
      activatesAt: T0 + 90 * DAY,
    });
    // Every rotating purpose the realm holds a key of gets one.
    expect(report.steps.map((step) => step.purpose).sort()).toEqual(
      ['cookie_hmac', 'data_at_rest', 'event_signing', 'token_signing'].sort()
    );

    const newKid =
      created.kind === 'next_created' ? defined(created.keys[0]).kid : '';
    w.clock.now += REFRESH_MS;
    expect(await jwksKids(signer)).toContain(newKid);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(oldKid);
    // A next key never verifies (#899).
    const verification = await signer.getVerificationKeys(
      'local',
      REALM,
      'token_signing'
    );
    expect(verification.map((key) => key.kid)).not.toContain(newKid);
    // The next SET key is in the SSF transmitter's JWKS, for receivers to fetch first.
    const [event] = stepOf(report.steps, 'event_signing', 'next_created');
    assert.isDefined(event);
    const eventKid =
      event.kind === 'next_created' ? defined(event.keys[0]).kid : '';
    const ssf = await signer.getJwks('local', REALM, 'event_signing');
    expect(ssf.keys.map((key) => key.kid)).toContain(eventKid);
  });

  it('on day 90 switches to the new key, and tokens of the old key still verify', async () => {
    const w = await world();
    const signer = w.signer();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    const oldToken = await signer.signJws('local', accessToken(w.clock.now));

    w.clock.now = T0 + 90 * DAY;
    const report = await w.run();
    const step = rotatedStep(report.steps, 'token_signing');
    expect(step.switchAt).toBe(T0 + 90 * DAY + KEY_ACTIVATION_DELAY_MS);
    expect(step.retainedUntil).toBe(step.switchAt + 14 * DAY);

    // Until the switch takes effect, the old key signs on.
    w.clock.now = step.switchAt - 1;
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(defined(step.retired[0]).kid);
    w.clock.now = step.switchAt;
    const newToken = await signer.signJws('local', accessToken(w.clock.now));
    expect(await kidOf(newToken)).toBe(defined(step.activated[0]).kid);
    expect(await verifies(signer, newToken)).toBe(true);
    expect(await verifies(signer, oldToken)).toBe(true);
  });

  it('on day 104 takes the old key out of the JWKS and the verification set', async () => {
    const w = await world();
    const signer = w.signer();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    const oldToken = await signer.signJws('local', accessToken(w.clock.now));
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    assert.isNotNull(step.retainedUntil);
    const oldKid = defined(step.retired[0]).kid;

    w.clock.now = step.retainedUntil - 1;
    expect(await jwksKids(signer)).toContain(oldKid);
    expect(await verifies(signer, oldToken)).toBe(true);

    w.clock.now = step.retainedUntil;
    expect(step.retainedUntil - T0).toBeLessThanOrEqual(
      104 * DAY + KEY_ACTIVATION_DELAY_MS
    );
    expect(await jwksKids(signer)).not.toContain(oldKid);
    expect(await verifies(signer, oldToken)).toBe(false);
    // Repeating the run changes nothing.
    expect((await w.run()).steps).toEqual([]);
  });

  it('keeps a retired key published until the longest token it signed has expired', async () => {
    // A 30-day token lifetime and no retention of its own: the lifetime decides.
    const w = await world({
      settings: {
        periodMs: 90 * DAY,
        prepublishMs: 7 * DAY,
        retiredRetentionMs: 0,
      },
      lifetime: (purpose) =>
        purpose === 'token_signing' ? 30 * DAY : defaultLifetime(purpose),
    });
    const signer = w.signer();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    const longLived = await signer.signJws('local', accessToken(w.clock.now));
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.retainedUntil).toBe(step.switchAt + 30 * DAY);

    w.clock.now = step.switchAt + 30 * DAY - 1;
    expect(await verifies(signer, longLived)).toBe(true);
    w.clock.now = step.switchAt + 30 * DAY;
    expect(await verifies(signer, longLived)).toBe(false);
  });

  it('flips a hybrid pair in one transaction, and the JWKS never shows half a pair', async () => {
    const w = await world({ hybrid: true });
    const signer = w.signer();
    const pairsShown = async () => {
      const kids = await jwksKids(signer);
      const tokenKeys = w.keys.rows
        .map((row) => row.key)
        .filter(
          (key) => key.purpose === 'token_signing' && kids.includes(key.kid)
        );
      const byPair = new Map<string | null, string[]>();
      for (const key of tokenKeys)
        byPair.set(key.pairId, [
          ...(byPair.get(key.pairId) ?? []),
          key.algorithm,
        ]);
      return [...byPair.values()].map((algorithms) => algorithms.sort());
    };

    w.clock.now = T0 + 83 * DAY;
    const [created] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    assert.isDefined(created);
    expect(
      created.kind === 'next_created' &&
        created.keys.map((key) => key.algorithm)
    ).toEqual(['EdDSA', 'ML-DSA-65']);

    w.clock.now = T0 + 90 * DAY;
    const callsBefore = w.keys.calls.length;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    assert.isNotNull(step.retainedUntil);
    expect(step.activated.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
    expect(step.retired.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
    // All four moves ran in the one transaction of the token_signing step.
    const moves = w.keys.calls
      .slice(callsBefore)
      .filter((call) => call.method === 'updateStatus');
    const tokenMoves = moves.slice(0, 4);
    expect(new Set(tokenMoves.map((call) => call.tx?.id)).size).toBe(1);

    for (const at of [
      T0 + 83 * DAY + REFRESH_MS,
      step.switchAt - 1,
      step.switchAt,
      step.retainedUntil - 1,
      step.retainedUntil,
    ]) {
      w.clock.now = at;
      for (const pair of await pairsShown())
        expect(pair, `at ${at - T0}`).toEqual(['EdDSA', 'ML-DSA-65']);
    }

    // The hybrid carrier uses one pair before the switch and the other after.
    w.clock.now = step.switchAt - 1;
    const hybridRequest = () => {
      const { realmId, typ, claims } = accessToken(w.clock.now);
      return { realmId, typ, claims };
    };
    const before = await signer.signHybrid('local', hybridRequest());
    w.clock.now = step.switchAt;
    const after = await signer.signHybrid('local', hybridRequest());
    expect(await kidOf(before.token)).toBe(
      step.retired.find((key) => key.algorithm === 'EdDSA')?.kid
    );
    expect(await kidOf(after.token)).toBe(defined(step.activated[0]).kid);
  });

  it('keeps a realm’s ML-DSA-87 partner through the scheduled rotation (#1198)', async () => {
    const w = await world({ hybrid: true, companion: 'ML-DSA-87' });
    const signer = w.signer();

    w.clock.now = T0 + 83 * DAY;
    const [created] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    assert.isDefined(created);
    expect(
      created.kind === 'next_created' &&
        created.keys.map((key) => key.algorithm)
    ).toEqual(['EdDSA', 'ML-DSA-87']);

    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.activated.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-87',
    ]);
    expect(step.retired.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-87',
    ]);

    w.clock.now = step.switchAt;
    const { realmId, typ, claims } = accessToken(w.clock.now);
    const signed = await signer.signHybrid('local', { realmId, typ, claims });
    expect(signed.pqcAlg).toBe('ML-DSA-87');
    expect(decodeProtectedHeader(signed.token)).toMatchObject({
      kid: defined(step.activated[0]).kid,
      pqc_alg: 'ML-DSA-87',
      pqc_kid: defined(step.activated[1]).kid,
    });
  });

  it('rotates a set of three keys whole, its SLH-DSA key included (#1248)', async () => {
    const w = await world({ hybrid: true, hashBased: true });
    const signer = w.signer();

    w.clock.now = T0 + 83 * DAY;
    const [created] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    assert.isDefined(created);
    expect(
      created.kind === 'next_created' &&
        created.keys.map((key) => key.algorithm)
    ).toEqual(['EdDSA', 'ML-DSA-65', 'SLH-DSA-SHA2-128f']);

    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.activated.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-65',
      'SLH-DSA-SHA2-128f',
    ]);
    expect(step.retired.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
      'SLH-DSA-SHA2-128f',
    ]);

    w.clock.now = step.switchAt;
    const { realmId, typ, claims } = accessToken(w.clock.now);
    const signed = await signer.signHybrid('local', { realmId, typ, claims });
    expect(decodeProtectedHeader(signed.token)).toMatchObject({
      kid: defined(step.activated[0]).kid,
      pqc_kid: defined(step.activated[1]).kid,
      pqc_hbs_kid: defined(step.activated[2]).kid,
    });
  });

  it('drops the SLH-DSA key only through a next set made by hand under a mode that names none', async () => {
    const w = await world({ hybrid: true, hashBased: true });

    // `keys:create --status next` under a mode without the suffix.
    w.clock.now = T0 + 10 * DAY;
    const created = await w.factory.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      status: 'next',
    });
    expect(created.map((key) => key.algorithm)).toEqual(['EdDSA', 'ML-DSA-65']);

    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.activated.map((key) => key.kid)).toEqual(
      created.map((key) => key.kid)
    );
    expect(step.retired.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
      'SLH-DSA-SHA2-128f',
    ]);

    // The next scheduled set has none either.
    w.clock.now = step.switchAt + 83 * DAY;
    const [next] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    assert.isDefined(next);
    expect(
      next.kind === 'next_created' && next.keys.map((key) => key.algorithm)
    ).toEqual(['EdDSA', 'ML-DSA-65']);
  });

  it('switches a realm to ML-DSA-87 only through a new pair, and retires the ML-DSA-65 partner with its lead (#1198)', async () => {
    const w = await world({ hybrid: true });
    const signer = w.signer();
    const request = () => {
      const { realmId, typ, claims } = accessToken(w.clock.now);
      return { realmId, typ, claims };
    };
    const oldPair = w.keys.rows
      .map((row) => row.key)
      .filter(
        (key) => key.purpose === 'token_signing' && key.status === 'active'
      );
    expect(oldPair.map((key) => key.algorithm)).toEqual(['EdDSA', 'ML-DSA-65']);

    // The operator's new pair waits as `next`; the active pair keeps signing.
    w.clock.now = T0 + 10 * DAY;
    const created = await w.factory.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      companion: 'ML-DSA-87',
      status: 'next',
    });
    expect(created.map((key) => key.algorithm)).toEqual(['EdDSA', 'ML-DSA-87']);
    expect((await signer.signHybrid('local', request())).pqcAlg).toBe(
      'ML-DSA-65'
    );

    // The job finds the next pair waiting: it creates no ML-DSA-65 pair beside it.
    w.clock.now = T0 + 83 * DAY;
    expect(
      stepOf((await w.run()).steps, 'token_signing', 'next_created')
    ).toEqual([]);

    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.activated.map((key) => key.kid)).toEqual(
      created.map((key) => key.kid)
    );
    expect(step.retired.map((key) => key.kid).sort()).toEqual(
      oldPair.map((key) => key.kid).sort()
    );
    const active = w.keys.rows
      .map((row) => row.key)
      .filter(
        (key) => key.purpose === 'token_signing' && key.status === 'active'
      );
    expect(active.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-87',
    ]);

    // One pair signs before the switch, the other after: never a mix.
    w.clock.now = step.switchAt - 1;
    const before = await signer.signHybrid('local', request());
    w.clock.now = step.switchAt;
    const after = await signer.signHybrid('local', request());
    expect(decodeProtectedHeader(before.token)).toMatchObject({
      pqc_alg: 'ML-DSA-65',
      pqc_kid: defined(oldPair[1]).kid,
    });
    expect(before.pqcAlg).toBe('ML-DSA-65');
    expect(decodeProtectedHeader(after.token)).toMatchObject({
      pqc_alg: 'ML-DSA-87',
      pqc_kid: defined(created[1]).kid,
    });
    expect(after.pqcAlg).toBe('ML-DSA-87');

    // The next scheduled pair keeps the new choice.
    w.clock.now = step.switchAt + 83 * DAY;
    const [next] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    assert.isDefined(next);
    expect(
      next.kind === 'next_created' && next.keys.map((key) => key.algorithm)
    ).toEqual(['EdDSA', 'ML-DSA-87']);
  });

  it('after 100 days down, creates the next key, waits the whole window, then switches', async () => {
    const w = await world();
    const signer = w.signer();
    const oldKid = await kidOf(await signer.signJws('local', accessToken(T0)));

    w.clock.now = T0 + 100 * DAY;
    const [created] = stepOf(
      (await w.run()).steps,
      'token_signing',
      'next_created'
    );
    expect(created).toMatchObject({ activatesAt: T0 + 107 * DAY });

    w.clock.now = T0 + 107 * DAY - 1;
    expect(stepOf((await w.run()).steps, 'token_signing', 'rotated')).toEqual(
      []
    );
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(oldKid);

    w.clock.now = T0 + 107 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.retired[0]?.kid).toBe(oldKid);
  });

  it('rotates once when two nodes run the job at the same time', async () => {
    const w = await world();
    // The realm's key lock, as the advisory lock serializes the two nodes.
    let held = Promise.resolve();
    const locked: MemoryKeyStore = {
      ...w.keys,
      transaction<T>(
        work: (tx: MemoryTx) => Promise<T>,
        outer?: MemoryTx
      ): Promise<T> {
        if (outer !== undefined) return w.keys.transaction(work, outer);
        const run = held.then(() => w.keys.transaction(work));
        held = run.then(
          () => undefined,
          () => undefined
        );
        return run;
      },
    };
    const kekProvider = localProvider({ KEK: KEK_A });
    const nodes = [0, 1].map(() =>
      createKeyRotation({
        store: locked,
        kekProvider,
        enabledSignatureAlgorithms: ED25519_ONLY,
        hybridSigning: false,
      })
    );
    const runAll = () =>
      Promise.all(
        nodes.map((node) =>
          node.rotateAll({
            now: () => w.clock.now,
            lifetimeOf: async (_realmId, purpose) => defaultLifetime(purpose),
          })
        )
      );

    w.clock.now = T0 + 83 * DAY;
    const created = (await runAll()).flatMap((report) => report.steps);
    expect(stepOf(created, 'token_signing', 'next_created')).toHaveLength(1);
    w.clock.now = T0 + 90 * DAY;
    const rotated = (await runAll()).flatMap((report) => report.steps);
    expect(stepOf(rotated, 'token_signing', 'rotated')).toHaveLength(1);
    const tokenKeys = w.keys.rows.filter(
      (row) => row.key.purpose === 'token_signing'
    );
    expect(tokenKeys.map((row) => row.key.status).sort()).toEqual([
      'active',
      'retired',
    ]);
  });

  it('verifies cookies of the old cookie key during its retention and not after', async () => {
    const w = await world();
    const signer = w.signer();
    const first = await signer.getCookieSecrets('local', REALM);
    expect(first.previous).toBeNull();

    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'cookie_hmac');
    expect(step.retainedUntil).toBe(step.switchAt + 14 * DAY);
    assert.isNotNull(step.retainedUntil);

    // Before the switch: the old key signs, the new one already verifies.
    w.clock.now = step.switchAt - 1;
    const during = await signer.getCookieSecrets('local', REALM);
    expect(during.current.kid).toBe(first.current.kid);
    expect(during.previous?.kid).toBe(defined(step.activated[0]).kid);

    w.clock.now = step.switchAt;
    const after = await signer.getCookieSecrets('local', REALM);
    expect(after.current.kid).toBe(defined(step.activated[0]).kid);
    expect(after.previous?.kid).toBe(first.current.kid);
    expect(after.previous?.secret.equals(first.current.secret)).toBe(true);

    w.clock.now = step.retainedUntil - 1;
    expect((await signer.getCookieSecrets('local', REALM)).previous?.kid).toBe(
      first.current.kid
    );
    w.clock.now = step.retainedUntil;
    expect((await signer.getCookieSecrets('local', REALM)).previous).toBeNull();
    // A cookie that names the old key finds it no more, even on a forced read.
    expect(
      (
        await signer.getCookieSecrets('local', REALM, {
          kid: first.current.kid,
        })
      ).previous
    ).toBeNull();
  });

  it('keeps cookies of a realm whose sessions outlive the retention for the whole session', async () => {
    const w = await world({
      lifetime: (purpose) =>
        purpose === 'cookie_hmac' ? 30 * DAY : defaultLifetime(purpose),
    });
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'cookie_hmac');
    expect(step.retainedUntil).toBe(step.switchAt + 30 * DAY);
  });

  it('keeps a retired data-at-rest key while its ciphertexts may live, and switches encryption', async () => {
    const w = await world();
    const signer = w.signer();
    const sealed = await signer.encrypt('local', {
      realmId: REALM,
      plaintext: Buffer.from('stored secret'),
      context: 'test:1',
    });
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'data_at_rest');
    // A stored secret has no end, so the key is kept with none.
    expect(step.retainedUntil).toBeNull();

    w.clock.now = step.switchAt + 400 * DAY;
    const resealed = await signer.encrypt('local', {
      realmId: REALM,
      plaintext: Buffer.from('stored secret'),
      context: 'test:1',
    });
    // The second part of a ciphertext names the key that sealed it.
    expect(sealed.split('.')[1]).toBe(defined(step.retired[0]).kid);
    expect(resealed.split('.')[1]).toBe(defined(step.activated[0]).kid);
    expect(
      (
        await signer.decrypt('local', {
          realmId: REALM,
          ciphertext: sealed,
          context: 'test:1',
        })
      ).toString()
    ).toBe('stored secret');
  });

  it('stops decrypting with a retired data-at-rest key once its retention has run', async () => {
    const w = await world({
      settings: {
        periodMs: 90 * DAY,
        prepublishMs: 7 * DAY,
        retiredRetentionMs: 0,
      },
      lifetime: (purpose) =>
        purpose === 'data_at_rest' ? DAY : defaultLifetime(purpose),
    });
    const signer = w.signer();
    const sealed = await signer.encrypt('local', {
      realmId: REALM,
      plaintext: Buffer.from('short-lived'),
    });
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'data_at_rest');
    expect(step.retainedUntil).toBe(step.switchAt + DAY);
    assert.isNotNull(step.retainedUntil);

    w.clock.now = step.retainedUntil - 1;
    expect(
      (
        await signer.decrypt('local', { realmId: REALM, ciphertext: sealed })
      ).toString()
    ).toBe('short-lived');
    w.clock.now = step.retainedUntil;
    await expect(
      signer.decrypt('local', { realmId: REALM, ciphertext: sealed })
    ).rejects.toThrow();
  });

  it('rotates every realm that holds keys, paging through them', async () => {
    const w = await world({ realms: [REALM, OTHER_REALM] });
    w.clock.now = T0 + 83 * DAY;
    const report = await w.run({ pageSize: 1 });
    expect(report.realms).toBe(2);
    expect(
      new Set(
        stepOf(report.steps, 'token_signing', 'next_created').map(
          (step) => step.realmId
        )
      )
    ).toEqual(new Set([REALM, OTHER_REALM]));
  });

  it('reports a purpose that fails and goes on with the others; the failed step changes nothing', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    const before = w.keys.rows.length;
    const report = await w.run({
      onStep: async (step) => {
        if (step.purpose === 'token_signing')
          throw new Error('audit store down');
        w.steps.push(step);
      },
    });
    expect(report.failures).toEqual([
      expect.objectContaining({ realmId: REALM, purpose: 'token_signing' }),
    ]);
    // The other purposes moved; the token key's next key was rolled back.
    expect(report.steps.map((step) => step.purpose)).not.toContain(
      'token_signing'
    );
    expect(report.steps.length).toBe(3);
    expect(w.keys.rows.length).toBe(before + 3);
    // The next run creates it.
    const retry = await w.run();
    expect(stepOf(retry.steps, 'token_signing', 'next_created')).toHaveLength(
      1
    );
  });

  it('refuses to retire a published key without an end to its lifetime', async () => {
    const w = await world({ lifetime: () => null });
    w.clock.now = T0 + 83 * DAY;
    // Creating the next key needs no lifetime.
    expect((await w.run()).failures).toEqual([]);
    w.clock.now = T0 + 90 * DAY;
    const report = await w.run();
    expect(report.failures.map((failure) => failure.purpose).sort()).toEqual([
      'event_signing',
      'token_signing',
    ]);
    expect(report.failures[0]?.error).toBeInstanceOf(TypeError);
  });

  it('stops between purposes when the run is aborted', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    const controller = new AbortController();
    controller.abort(new Error('stopped'));
    await expect(w.run({ signal: controller.signal })).rejects.toThrow(
      'stopped'
    );
    expect(w.steps).toEqual([]);
  });

  it('refuses a malformed realm id for one realm', async () => {
    const w = await world();
    await expect(
      w.rotation.rotateRealm('not-a-realm', { lifetimeOf: async () => DAY })
    ).rejects.toBeInstanceOf(KeyChangeRefusedError);
  });
});

describe('verifiers learn of a new key before it signs (the review of #899)', () => {
  /**
   * A signing node and a verifying node, each with its own key cache. The
   * verifier last read its keys just before the switch was written, while
   * the new key was still `next`.
   */
  async function nodes(activationDelayMs?: number) {
    const w = await world({
      settings: {
        periodMs: 90 * DAY,
        prepublishMs: 7 * DAY,
        retiredRetentionMs: 14 * DAY,
        ...(activationDelayMs === undefined ? {} : { activationDelayMs }),
      },
    });
    // The signing node reads its keys on every call, the worst case.
    const signing = w.signer(0);
    const verifying = w.signer(REFRESH_MS);
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY - 1;
    await verifying.getVerificationKeys('local', REALM, 'token_signing');
    w.clock.now = T0 + 90 * DAY;
    await w.run();
    return { w, signing, verifying };
  }

  it('refuses no token across an automatic rotation', async () => {
    const { w, signing, verifying } = await nodes();
    const kids = new Set<string>();
    for (
      let at = T0 + 90 * DAY;
      at <= T0 + 90 * DAY + 5 * REFRESH_MS;
      at += 5_000
    ) {
      w.clock.now = at;
      const token = await signing.signJws('local', accessToken(at));
      kids.add(await kidOf(token));
      expect(
        await verifies(verifying, token),
        `at +${at - T0 - 90 * DAY} ms`
      ).toBe(true);
    }
    // The run did cross the switch.
    expect(kids.size).toBe(2);
  });

  it('would refuse fresh tokens if the switch took effect at once', async () => {
    const { w, signing, verifying } = await nodes(0);
    w.clock.now = T0 + 90 * DAY + 1;
    const token = await signing.signJws('local', accessToken(w.clock.now));
    expect(await verifies(verifying, token)).toBe(false);
  });
});

/** The enabled list of `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`. */
const DEFAULT_MODE: readonly SignatureAlgorithm[] = [
  'ES384',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
  'ML-DSA-65',
  'ML-DSA-44',
  'EdDSA',
];
/** When the moving realms' scheduled rotation first runs. */
const START = T0 + DAY;

/**
 * A realm as a release before 0.2.11 made it (an Ed25519 token key alone), and
 * the rotation and signer of the default mode. `hold`: the realm's Ed25519
 * token key is one a key variable holds.
 */
async function movingWorld(hold = false) {
  const keys = createMemoryKeyStore();
  const kekProvider = localProvider({ KEK: KEK_A });
  const clock = { now: T0 };
  // The realm as a release before 0.2.11 made it.
  await createKeyFactory({
    store: keys,
    kekProvider,
    enabledSignatureAlgorithms: ED25519_ONLY,
    hybridSigning: false,
    now: () => clock.now,
  }).provisionRealmKeys(REALM);
  const store = createMemorySignerStore(keys, { [REALM]: ISSUER });
  const heldKids = new Set(
    keys.rows
      .filter(
        ({ key }) =>
          hold && key.purpose === 'token_signing' && key.algorithm === 'EdDSA'
      )
      .map(({ key }) => key.kid)
  );
  const rotation = createKeyRotation({
    store: keys,
    kekProvider,
    enabledSignatureAlgorithms: DEFAULT_MODE,
    hybridSigning: true,
    heldKids: () => heldKids,
  });
  const signer = createInProcessSigner({
    store,
    kekProvider,
    enabledSignatureAlgorithms: DEFAULT_MODE,
    hybridSigning: true,
    refreshIntervalMs: REFRESH_MS,
    now: () => clock.now,
  });
  const run = () =>
    rotation.rotateAll({
      now: () => clock.now,
      lifetimeOf: async (_realmId, purpose) => defaultLifetime(purpose),
    });
  return { keys, clock, rotation, signer, run };
}

// #1195: hybrid signing on by default, and the token key set the mode gives
// a new realm is P-384, ML-DSA-87 and SLH-DSA-SHA2-128f. A realm made before
// moves to it once, through the scheduled rotation.
describe('the move of an Ed25519 realm to the default key set (#1195)', () => {
  it('pre-publishes the set at once, signs classical until the switch, then ES384 hybrid tokens', async () => {
    const w = await movingWorld();
    const edToken = await w.signer.signJws('local', accessToken(T0));
    expect(decodeProtectedHeader(edToken).alg).toBe('EdDSA');
    const edKid = await kidOf(edToken);
    // No set yet: the hybrid token is refused with a reason the caller reads.
    await expect(
      w.signer.signHybrid('local', {
        realmId: REALM,
        typ: 'at+jwt',
        claims: accessToken(T0).claims,
      })
    ).rejects.toMatchObject({ reason: 'NO_HYBRID_SET' });

    w.clock.now = START;
    const report = await w.run();
    expect(report.failures).toEqual([]);
    const [created] = stepOf(report.steps, 'token_signing', 'next_created');
    expect(created).toMatchObject({ activatesAt: START + 7 * DAY });
    const set = created?.kind === 'next_created' ? created.keys : [];
    expect(set.map((key) => key.algorithm)).toEqual([
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ]);
    // Published for the window, never verifying, while the old key signs.
    w.clock.now += REFRESH_MS;
    expect(await jwksKids(w.signer)).toEqual(
      expect.arrayContaining(set.map((key) => key.kid))
    );
    expect(
      await kidOf(await w.signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(edKid);
    // A second run plans nothing more.
    expect(
      stepOf((await w.run()).steps, 'token_signing', 'next_created')
    ).toEqual([]);

    // The switch, once the window has run.
    w.clock.now = START + 7 * DAY;
    const switched = await w.run();
    expect(rotatedStep(switched.steps, 'token_signing')).toMatchObject({
      realmId: REALM,
    });
    // During the switch's delay, a token that names ES384, as an ID token
    // does once the new key is active in the store, is signed by the new
    // key, published since the set was planned; the default signs EdDSA.
    w.clock.now += REFRESH_MS;
    expect(
      decodeProtectedHeader(
        await w.signer.signJws('local', {
          ...accessToken(w.clock.now),
          typ: 'JWT',
          algorithm: 'ES384',
        })
      )
    ).toMatchObject({ alg: 'ES384', kid: set[0]?.kid });
    expect(
      await kidOf(await w.signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(edKid);
    w.clock.now = START + 7 * DAY;
    // The old key signs until the switch takes effect, the new set after.
    w.clock.now += KEY_ACTIVATION_DELAY_MS;
    const hybrid = await w.signer.signHybrid('local', {
      realmId: REALM,
      typ: 'at+jwt',
      claims: accessToken(w.clock.now).claims,
    });
    const header = decodeProtectedHeader(hybrid.token);
    expect(header).toMatchObject({
      alg: 'ES384',
      kid: set[0]?.kid,
      pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1',
      pqc_alg: 'ML-DSA-87',
      pqc_kid: set[1]?.kid,
      pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      pqc_hbs_kid: set[2]?.kid,
    });
    expect(
      decodeProtectedHeader(
        await w.signer.signJws('local', accessToken(w.clock.now))
      ).alg
    ).toBe('ES384');
    // A token of the old key verifies while the tokens it signed live: the
    // key carries no post-quantum key, so it leaves the JWKS a token
    // lifetime after the switch (a day here), not after the 14-day retention.
    expect(await verifies(w.signer, edToken)).toBe(true);
    const switchAt = START + 7 * DAY + KEY_ACTIVATION_DELAY_MS;
    w.clock.now = switchAt + DAY / 2;
    await w.run();
    w.clock.now += REFRESH_MS;
    expect(await verifies(w.signer, edToken)).toBe(true);
    w.clock.now = switchAt + DAY + 1;
    await w.run();
    w.clock.now += REFRESH_MS;
    expect(await verifies(w.signer, edToken)).toBe(false);
  });

  it('never moves a realm whose token key a key variable holds', async () => {
    const w = await movingWorld(true);
    w.clock.now = START;
    const report = await w.run();
    expect(report.failures).toEqual([]);
    expect(stepOf(report.steps, 'token_signing', 'next_created')).toEqual([]);
  });
});

describe('signingKeyOf', () => {
  const record = (
    overrides: Partial<SignerKeyRecord> & { kid: string }
  ): SignerKeyRecord => ({
    algorithm: 'EdDSA',
    status: 'active',
    pairId: null,
    activateAt: T0,
    retireAt: null,
    unpublishAt: null,
    createdAt: T0,
    ...overrides,
  });

  it('is the active key once its activation has passed', () => {
    const active = record({ kid: 'a' });
    expect(signingKeyOf([active], 'EdDSA', T0)).toBe(active);
    expect(
      signingKeyOf([record({ kid: 'a', activateAt: null })], 'EdDSA', T0)?.kid
    ).toBe('a');
  });

  it('is the key the active one replaces until the switch takes effect', () => {
    const outgoing = record({
      kid: 'old',
      status: 'retired',
      retireAt: T0 + 10,
    });
    const incoming = record({ kid: 'new', activateAt: T0 + 10 });
    expect(signingKeyOf([outgoing, incoming], 'EdDSA', T0 + 9)).toBe(outgoing);
    expect(signingKeyOf([outgoing, incoming], 'EdDSA', T0 + 10)).toBe(incoming);
  });

  it('is the active key when nothing else can sign, and none for two active keys', () => {
    expect(
      signingKeyOf([record({ kid: 'new', activateAt: T0 + 10 })], 'EdDSA', T0)
        ?.kid
    ).toBe('new');
    expect(
      signingKeyOf([record({ kid: 'a' }), record({ kid: 'b' })], 'EdDSA', T0)
    ).toBeUndefined();
    expect(signingKeyOf([record({ kid: 'a' })], 'RS256', T0)).toBeUndefined();
  });
});

describe('DATA_AT_REST_CONSUMERS', () => {
  it("names every context prefix the signer's policy grants", () => {
    const prefixes = Object.entries(policy)
      .filter(([name]) => name.endsWith('_CONTEXT_PREFIX'))
      .map(([, value]) => value as string);
    expect(prefixes.length).toBeGreaterThan(0);
    expect(
      DATA_AT_REST_CONSUMERS.map((consumer) => consumer.contextPrefix).sort()
    ).toEqual([...prefixes].sort());
  });

  it('keeps a retired key for good while one consumer stores ciphertexts with no end', () => {
    expect(dataAtRestLifetimeMs()).toBeNull();
    expect(
      dataAtRestLifetimeMs([
        { contextPrefix: 'a:', description: 'a', longestLifetimeMs: 1_000 },
        { contextPrefix: 'b:', description: 'b', longestLifetimeMs: 5_000 },
      ])
    ).toBe(5_000);
  });
});

describe('rotateNow: a manual rotation under an approval (#544)', () => {
  const ADMIN: SecurityOperationActor = Object.freeze({
    kind: 'human',
    realmId: OTHER_REALM,
    accountId: '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6eaa',
  });

  /** An approval of a test, single use, filed for one rotation by `requester`. */
  interface TestApproval extends ApprovedOperation<
    KeyRotateOperation,
    MemoryTx
  > {
    /** The digest and transaction of each successful use. */
    readonly uses: { readonly digest: Buffer; readonly tx: MemoryTx }[];
  }

  function approvalOf(
    filedFor: { readonly realmId: string; readonly purpose: KeyPurpose },
    requester: SecurityOperationActor = ADMIN
  ): TestApproval {
    const nonce = newOperationNonce();
    const filed = operationDigest(
      keyRotationOperation({
        realmId: filedFor.realmId,
        purpose: filedFor.purpose,
        requester,
        nonce,
      })
    );
    const uses: { digest: Buffer; tx: MemoryTx }[] = [];
    return {
      id: randomUUID(),
      operation: KEY_ROTATE_OPERATION,
      requester,
      nonce,
      uses,
      async consume(digest, tx) {
        if (uses.length > 0)
          throw new OperationApprovalError('refused', 'used already');
        if (!digest.equals(filed)) {
          throw new OperationApprovalError(
            'refused',
            'filed for another operation'
          );
        }
        uses.push({ digest, tx });
      },
    };
  }

  /** A manual rotation of `purpose` in the realm at the clock's time, with an approval of it. */
  function rotateNow(
    w: World,
    purpose: KeyPurpose,
    overrides: Partial<RotateNowInput<MemoryTx>> = {}
  ): Promise<KeyRotationNowRecord> {
    return w.rotation.rotateNow({
      realmId: REALM,
      purpose,
      now: () => w.clock.now,
      onAudit: async () => undefined,
      ...overrides,
      approval: overrides.approval ?? approvalOf({ realmId: REALM, purpose }),
    });
  }

  /** Every stored key's lifecycle, to show that a refused call changed nothing. */
  function snapshot(w: World) {
    return w.keys.rows.map((row) => ({
      kid: row.key.kid,
      purpose: row.key.purpose,
      status: row.key.status,
      activateAt: row.key.activateAt,
      retireAt: row.key.retireAt,
      unpublishAt: row.key.unpublishAt,
    }));
  }

  /** The realm's keys of `purpose`, as the store holds them. */
  function stored(w: World, purpose: KeyPurpose) {
    return w.keys.rows
      .filter((row) => row.key.realmId === REALM && row.key.purpose === purpose)
      .map((row) => ({
        kid: row.key.kid,
        algorithm: row.key.algorithm,
        status: row.key.status,
      }));
  }

  it('fails without a valid approval, at compile time and at run time, and changes nothing', async () => {
    const w = await world();
    const before = snapshot(w);
    const base = {
      realmId: REALM,
      purpose: 'token_signing' as const,
      onAudit: async () => undefined,
    };

    // @ts-expect-error -- a manual rotation does not compile without an approval
    await expect(w.rotation.rotateNow(base)).rejects.toMatchObject({
      name: 'OperationApprovalError',
      reason: 'missing',
    });
    const retire: ApprovedOperation<'keys.retire', MemoryTx> = {
      ...approvalOf({ realmId: REALM, purpose: 'token_signing' }),
      operation: 'keys.retire',
    };
    await expect(
      // @ts-expect-error -- nor with the approval of another operation
      w.rotation.rotateNow({ ...base, approval: retire })
    ).rejects.toMatchObject({
      reason: 'other_operation',
    });
    const anyOperation: ApprovedOperation<string, MemoryTx> = approvalOf({
      realmId: REALM,
      purpose: 'token_signing',
    });
    const typedLoosely = w.rotation.rotateNow({
      ...base,
      // @ts-expect-error -- nor with one whose operation is any string, though it is this one
      approval: anyOperation,
    });
    await expect(
      (await world()).rotation.rotateNow({ ...base, approval: retire as never })
    ).rejects.toMatchObject({ reason: 'other_operation' });
    // At run time, an approval of exactly this rotation is one, whatever its static type.
    await expect(typedLoosely).resolves.toMatchObject({
      approvalId: anyOperation.id,
    });

    const afterLoose = snapshot(w);
    const valid = approvalOf({ realmId: REALM, purpose: 'token_signing' });
    for (const malformed of [
      'approved',
      { ...valid, id: 'approval-1' },
      { ...valid, nonce: 'short' },
      { ...valid, requester: { kind: 'human' } },
      { ...valid, consume: undefined },
      { ...valid, operation: undefined },
    ]) {
      await expect(
        w.rotation.rotateNow({ ...base, approval: malformed as never }),
        JSON.stringify(malformed)
      ).rejects.toMatchObject({
        name: 'OperationApprovalError',
        reason: 'malformed',
      });
    }
    const noAudit = { ...base, approval: valid, onAudit: undefined };
    // @ts-expect-error -- nor without its audit hook
    await expect(w.rotation.rotateNow(noAudit)).rejects.toThrow(TypeError);
    expect(valid.uses).toEqual([]);
    expect(snapshot(w)).toEqual(afterLoose);
    expect(afterLoose).toHaveLength(before.length + 1);
  });

  it('refuses an approval filed for another realm, purpose or requester, and changes nothing', async () => {
    const w = await world();
    const before = snapshot(w);
    for (const approval of [
      approvalOf({ realmId: OTHER_REALM, purpose: 'token_signing' }),
      approvalOf({ realmId: REALM, purpose: 'event_signing' }),
      {
        ...approvalOf({ realmId: REALM, purpose: 'token_signing' }),
        requester: { ...ADMIN, accountId: 'other' },
      },
    ]) {
      const refused = rotateNow(w, 'token_signing', { approval });
      await expect(refused).rejects.toBeInstanceOf(OperationApprovalError);
      await expect(refused).rejects.toMatchObject({
        reason: 'refused',
        statusCode: 403,
      });
    }
    // A used approval approves nothing more.
    const once = approvalOf({ realmId: REALM, purpose: 'token_signing' });
    await rotateNow(w, 'token_signing', { approval: once });
    const after = snapshot(w);
    await expect(
      rotateNow(w, 'token_signing', { approval: once })
    ).rejects.toMatchObject({
      reason: 'refused',
    });
    expect(snapshot(w)).toEqual(after);
    expect(after.length).toBe(before.length + 1);
  });

  it('passes a fault of the approval on as it is, and takes a refusal from any copy of the module', async () => {
    const w = await world();
    const before = snapshot(w);
    const failing = (error: Error): TestApproval => ({
      ...approvalOf({ realmId: REALM, purpose: 'token_signing' }),
      consume: async () => {
        throw error;
      },
    });
    // A serialization failure is no refusal: the caller may retry it.
    const fault = Object.assign(new Error('could not serialize access'), {
      code: '40001',
    });
    await expect(
      rotateNow(w, 'token_signing', { approval: failing(fault) })
    ).rejects.toBe(fault);
    const foreign = Object.assign(new Error('used already'), {
      code: 'OPERATION_APPROVAL_REFUSED',
    });
    await expect(
      rotateNow(w, 'token_signing', { approval: failing(foreign) })
    ).rejects.toMatchObject({
      name: 'OperationApprovalError',
      reason: 'refused',
      cause: foreign,
    });
    expect(snapshot(w)).toEqual(before);
  });

  it('creates the next key at once and publishes it; it signs only after the pre-publication window', async () => {
    const w = await world();
    const signer = w.signer();
    w.clock.now = T0 + 10 * DAY;
    const oldKid = await kidOf(
      await signer.signJws('local', accessToken(w.clock.now))
    );

    const record = await rotateNow(w, 'token_signing');
    expect(record.next).toEqual([
      {
        algorithm: 'EdDSA',
        keys: [{ kid: expect.any(String), algorithm: 'EdDSA' }],
        created: true,
        activatesAt: T0 + 17 * DAY,
      },
    ]);
    const newKid = defined(defined(record.next[0]).keys[0]).kid;
    expect(stored(w, 'token_signing')).toEqual([
      { kid: oldKid, algorithm: 'EdDSA', status: 'active' },
      { kid: newKid, algorithm: 'EdDSA', status: 'next' },
    ]);
    // The key carries the moment it was approved to sign: the scheduled rotation reads it.
    expect(
      w.keys.rows.find((row) => row.key.kid === newKid)?.key.activateAt
    ).toBe(T0 + 17 * DAY);
    // Published at once, and signs nothing yet; no verifier accepts it before it signs (#899).
    w.clock.now += REFRESH_MS;
    expect(await jwksKids(signer)).toContain(newKid);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(oldKid);
    const verification = await signer.getVerificationKeys(
      'local',
      REALM,
      'token_signing'
    );
    expect(verification.map((key) => key.kid)).not.toContain(newKid);

    // The scheduled rotation writes the switch once the window has run, long before day 90.
    w.clock.now = T0 + 17 * DAY - 1;
    expect(stepOf((await w.run()).steps, 'token_signing', 'rotated')).toEqual(
      []
    );
    w.clock.now = T0 + 17 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step).toMatchObject({
      activated: [{ kid: newKid }],
      retired: [{ kid: oldKid }],
      switchAt: T0 + 17 * DAY + KEY_ACTIVATION_DELAY_MS,
      retainedUntil: T0 + 17 * DAY + KEY_ACTIVATION_DELAY_MS + 14 * DAY,
    });
    w.clock.now = step.switchAt - 1;
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(oldKid);
    w.clock.now = step.switchAt;
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(newKid);
  });

  it('returns the next key that waits already, and creates no second one', async () => {
    const w = await world();
    w.clock.now = T0 + 10 * DAY;
    const first = await rotateNow(w, 'token_signing');
    w.clock.now = T0 + 11 * DAY;
    const second = await rotateNow(w, 'token_signing');
    expect(second.next).toEqual([{ ...first.next[0], created: false }]);
    expect(
      stored(w, 'token_signing').filter((key) => key.status === 'next')
    ).toHaveLength(1);
    // The scheduled rotation's own next key is the rotation's key too.
    w.clock.now = T0 + 83 * DAY;
    const job = await w.run();
    const [created] = stepOf(job.steps, 'event_signing', 'next_created');
    assert.isDefined(created);
    const waiting = await rotateNow(w, 'event_signing');
    expect(waiting.next).toEqual([
      {
        algorithm: 'EdDSA',
        keys: created.kind === 'next_created' ? created.keys : [],
        created: false,
        activatesAt: T0 + 90 * DAY,
      },
    ]);
  });

  it('keeps a next key an operator made by hand to its own schedule: it waits for the period', async () => {
    const w = await world();
    w.clock.now = T0 + 10 * DAY;
    const byHand = createKeyFactory({
      store: w.keys,
      kekProvider: localProvider({ KEK: KEK_A }),
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      now: () => w.clock.now,
    });
    const [made] = await byHand.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      status: 'next',
    });
    assert.isDefined(made);
    expect(made.activateAt).toBeNull();
    // No approval cut the period short, so its window alone does not switch it (#542).
    w.clock.now = T0 + 17 * DAY;
    expect(stepOf((await w.run()).steps, 'token_signing', 'rotated')).toEqual(
      []
    );

    w.clock.now = T0 + 20 * DAY;
    const kept = await rotateNow(w, 'token_signing');
    expect(kept.next).toEqual([
      {
        algorithm: 'EdDSA',
        keys: [{ kid: made.kid, algorithm: 'EdDSA' }],
        created: false,
        activatesAt: T0 + 90 * DAY,
      },
    ]);
    w.clock.now = T0 + 90 * DAY - 1;
    expect(stepOf((await w.run()).steps, 'token_signing', 'rotated')).toEqual(
      []
    );
    w.clock.now = T0 + 90 * DAY;
    expect(rotatedStep((await w.run()).steps, 'token_signing')).toMatchObject({
      activated: [{ kid: made.kid }],
    });
  });

  it('rotates both keys of a hybrid pair together', async () => {
    const w = await world({ hybrid: true });
    w.clock.now = T0 + DAY;
    const steps: NextKeyCreatedStep[] = [];
    const record = await rotateNow(w, 'token_signing', {
      onStep: async (step) => {
        steps.push(step);
      },
    });
    expect(record.next).toHaveLength(1);
    expect(record.next[0]?.keys.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
    expect(steps).toEqual([
      {
        kind: 'next_created',
        realmId: REALM,
        purpose: 'token_signing',
        keys: defined(record.next[0]).keys,
        activatesAt: T0 + 8 * DAY,
      },
    ]);
    const next = w.keys.rows.filter(
      (row) => row.key.purpose === 'token_signing' && row.key.status === 'next'
    );
    expect(next).toHaveLength(2);
    expect(defined(next[0]).key.pairId).not.toBeNull();
    expect(next[0]?.key.pairId).toBe(defined(next[1]).key.pairId);

    w.clock.now = T0 + 8 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.activated.map((key) => key.kid)).toEqual(
      defined(record.next[0]).keys.map((key) => key.kid)
    );
    expect(step.retired.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
  });

  it('keeps the realm’s ML-DSA-87 partner in the pair it creates (#1198)', async () => {
    const w = await world({ hybrid: true, companion: 'ML-DSA-87' });
    w.clock.now = T0 + DAY;

    const record = await rotateNow(w, 'token_signing');

    expect(record.next[0]?.keys.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-87',
    ]);
  });

  it('calls the audit hook once per operation, with the actor and the approval id, in its transaction', async () => {
    const w = await world();
    w.clock.now = T0 + DAY;
    const approval = approvalOf({ realmId: REALM, purpose: 'cookie_hmac' });
    const calls: string[] = [];
    const audits: { entry: KeyRotationNowRecord; tx: MemoryTx }[] = [];
    const record = await rotateNow(w, 'cookie_hmac', {
      approval,
      onStep: async () => {
        calls.push('step');
      },
      onAudit: async (entry, tx) => {
        calls.push('audit');
        audits.push({ entry, tx });
      },
    });
    expect(audits).toHaveLength(1);
    const { entry, tx } = defined(audits[0]);
    expect(entry).toBe(record);
    expect(entry).toMatchObject({
      operation: 'keys.rotate',
      approvalId: approval.id,
      actor: ADMIN,
      realmId: REALM,
      purpose: 'cookie_hmac',
      scopeId: null,
    });
    // The digest the approval was consumed for, in the same transaction.
    expect(approval.uses).toEqual([{ digest: entry.operationDigest, tx }]);
    expect(calls).toEqual(['step', 'audit']);

    // A second operation is audited once more, though it creates nothing.
    const again = vi.fn<
      (entry: KeyRotationNowRecord, tx: MemoryTx) => Promise<void>
    >(async () => undefined);
    await rotateNow(w, 'cookie_hmac', { onAudit: again });
    expect(again).toHaveBeenCalledTimes(1);
    expect(again.mock.calls[0]?.[0]).toMatchObject({
      next: [{ created: false }],
    });
  });

  it('runs inside the caller’s transaction when it is given one, and in its own otherwise (#1510)', async () => {
    const w = await world();
    const outer: MemoryTx = { id: 9_000 };
    w.keys.outerTransactions.length = 0;
    await rotateNow(w, 'token_signing', { tx: outer });
    expect(w.keys.outerTransactions[0]).toBe(outer);
    w.keys.outerTransactions.length = 0;
    await rotateNow(w, 'token_signing');
    expect(w.keys.outerTransactions[0]).toBeUndefined();
  });

  it('rolls the new key back when the audit hook fails', async () => {
    const w = await world();
    const before = snapshot(w);
    await expect(
      rotateNow(w, 'token_signing', {
        onAudit: async () => {
          throw new Error('audit write failed');
        },
      })
    ).rejects.toThrow('audit write failed');
    expect(snapshot(w)).toEqual(before);
  });

  it.each([
    ['a scoped purpose', 'webhook_signing', {}, 'NOT_A_ROTATING_PURPOSE'],
    [
      'a purpose that rotates by its own operation',
      'federation_entity',
      {},
      'NOT_A_ROTATING_PURPOSE',
    ],
    ['a scope id', 'token_signing', { scopeId: 'sub-1' }, 'SCOPE_NOT_ALLOWED'],
    [
      'a realm with no key of the purpose',
      'oid4vp_response_encryption',
      {},
      'NO_ACTIVE_KEY',
    ],
    ['an unknown purpose', 'signing', {}, 'UNKNOWN_PURPOSE'],
    [
      'a malformed realm id',
      'token_signing',
      { realmId: 'realm-1' },
      'INVALID_REALM_ID',
    ],
  ] as const)(
    'refuses %s, with the approval unused',
    async (_name, purpose, overrides, reason) => {
      const w = await world();
      const before = snapshot(w);
      const approval = approvalOf({
        realmId: REALM,
        purpose: purpose === 'signing' ? 'token_signing' : purpose,
      });
      await expect(
        rotateNow(w, purpose as KeyPurpose, { approval, ...overrides })
      ).rejects.toMatchObject({ name: 'KeyChangeRefusedError', reason });
      expect(approval.uses).toEqual([]);
      expect(snapshot(w)).toEqual(before);
    }
  );
});

describe('retireNow: an emergency retirement under an approval (#551)', () => {
  const OPERATOR: SecurityOperationActor = Object.freeze({
    kind: 'break_glass',
    operatingSystemUser: 'qauth-ops',
  });

  /** An approval of a test, single use, filed for the retirement of one kid. */
  interface TestApproval extends ApprovedOperation<
    KeyRetireOperation,
    MemoryTx
  > {
    readonly uses: { readonly digest: Buffer; readonly tx: MemoryTx }[];
  }

  function approvalOf(
    filedFor: { readonly realmId: string; readonly kid: string },
    requester: SecurityOperationActor = OPERATOR
  ): TestApproval {
    const nonce = newOperationNonce();
    const filed = operationDigest(
      keyRetirementOperation({
        realmId: filedFor.realmId,
        kid: filedFor.kid,
        requester,
        nonce,
      })
    );
    const uses: { digest: Buffer; tx: MemoryTx }[] = [];
    return {
      id: randomUUID(),
      operation: KEY_RETIRE_OPERATION,
      requester,
      nonce,
      uses,
      async consume(digest, tx) {
        if (uses.length > 0)
          throw new OperationApprovalError('refused', 'used already');
        if (!digest.equals(filed)) {
          throw new OperationApprovalError(
            'refused',
            'filed for another operation'
          );
        }
        uses.push({ digest, tx });
      },
    };
  }

  /** Retire `kid` at the clock's time, with an approval of it. */
  function retireNow(
    w: World,
    kid: string,
    overrides: Partial<RetireNowInput<MemoryTx>> = {}
  ): Promise<KeyRetirementRecord> {
    return w.rotation.retireNow({
      realmId: REALM,
      kid,
      now: () => w.clock.now,
      onRetired: async () => undefined,
      ...overrides,
      approval: overrides.approval ?? approvalOf({ realmId: REALM, kid }),
    });
  }

  function snapshot(w: World) {
    return {
      rows: w.keys.rows.map((row) => ({
        kid: row.key.kid,
        status: row.key.status,
        retireAt: row.key.retireAt,
        unpublishAt: row.key.unpublishAt,
      })),
      denied: [...w.keys.denied],
    };
  }

  /** The realm's `token_signing` keys of `status`. */
  function tokenKeys(w: World, status: string) {
    return w.keys.rows
      .filter(
        (row) =>
          row.key.realmId === REALM &&
          row.key.purpose === 'token_signing' &&
          row.key.status === status
      )
      .map((row) => row.key);
  }

  function activeKid(w: World, algorithm = 'EdDSA'): string {
    const [key] = tokenKeys(w, 'active').filter(
      (each) => each.algorithm === algorithm
    );
    if (key === undefined) throw new Error(`no active ${algorithm} key`);
    return key.kid;
  }

  it('fails without an approval, or with one of another operation, and changes nothing', async () => {
    const w = await world();
    const kid = activeKid(w);
    const before = snapshot(w);
    const base = { realmId: REALM, kid, onRetired: async () => undefined };

    // @ts-expect-error -- an emergency retirement does not compile without an approval
    await expect(w.rotation.retireNow(base)).rejects.toMatchObject({
      name: 'OperationApprovalError',
      reason: 'missing',
      statusCode: 403,
    });
    const rotation: ApprovedOperation<KeyRotateOperation, MemoryTx> = {
      ...approvalOf({ realmId: REALM, kid }),
      operation: KEY_ROTATE_OPERATION,
    };
    await expect(
      // @ts-expect-error -- nor with the approval of a manual rotation
      w.rotation.retireNow({ ...base, approval: rotation })
    ).rejects.toMatchObject({
      reason: 'other_operation',
    });
    const valid = approvalOf({ realmId: REALM, kid });
    for (const malformed of [
      'approved',
      { ...valid, id: 'approval-1' },
      { ...valid, nonce: 'short' },
      { ...valid, consume: undefined },
    ]) {
      await expect(
        w.rotation.retireNow({ ...base, approval: malformed as never }),
        JSON.stringify(malformed)
      ).rejects.toMatchObject({
        name: 'OperationApprovalError',
        reason: 'malformed',
      });
    }
    const noHook = { ...base, approval: valid, onRetired: undefined };
    // @ts-expect-error -- nor without its hook
    await expect(w.rotation.retireNow(noHook)).rejects.toThrow(TypeError);
    expect(valid.uses).toEqual([]);
    expect(snapshot(w)).toEqual(before);
  });

  it('refuses an approval filed for another realm, kid or requester, or used already', async () => {
    const w = await world();
    const kid = activeKid(w);
    const before = snapshot(w);
    for (const approval of [
      approvalOf({ realmId: OTHER_REALM, kid }),
      approvalOf({ realmId: REALM, kid: `${kid}x` }),
      {
        ...approvalOf({ realmId: REALM, kid }),
        requester: { ...OPERATOR, operatingSystemUser: 'root' },
      },
    ]) {
      await expect(retireNow(w, kid, { approval })).rejects.toMatchObject({
        name: 'OperationApprovalError',
        reason: 'refused',
      });
    }
    expect(snapshot(w)).toEqual(before);

    const once = approvalOf({ realmId: REALM, kid });
    await retireNow(w, kid, { approval: once });
    const newKid = activeKid(w);
    // The used approval retires nothing more, not even the replacement.
    await expect(
      retireNow(w, newKid, { approval: once })
    ).rejects.toMatchObject({
      reason: 'refused',
    });
    expect(tokenKeys(w, 'active').map((key) => key.kid)).toEqual([newKid]);
  });

  it('retires the active key at once: out of the JWKS, denied, and a new key signs', async () => {
    const w = await world();
    const signer = w.signer(0);
    w.clock.now = T0 + 10 * DAY;
    const oldToken = await signer.signJws('local', accessToken(w.clock.now));
    const oldKid = await kidOf(oldToken);
    expect(await verifies(signer, oldToken)).toBe(true);

    const record = await retireNow(w, oldKid);
    expect(record).toMatchObject({
      operation: KEY_RETIRE_OPERATION,
      actor: OPERATOR,
      realmId: REALM,
      purpose: 'token_signing',
      kid: oldKid,
      retiredAt: T0 + 10 * DAY,
      retired: [
        {
          kid: oldKid,
          algorithm: 'EdDSA',
          previousStatus: 'active',
          activateAt: T0,
        },
      ],
      replacements: [{ kid: expect.any(String), algorithm: 'EdDSA' }],
      // Every session and family since the key began to sign is to be revoked.
      signedSince: T0,
    });
    const [compromised] = tokenKeys(w, 'compromised');
    expect(compromised).toMatchObject({
      kid: oldKid,
      compromisedAt: T0 + 10 * DAY,
      retireAt: T0 + 10 * DAY,
      unpublishAt: T0 + 10 * DAY,
    });
    expect(w.keys.denied).toEqual([`${REALM} ${oldKid}`]);

    // The new key signs at once, with no pre-publication.
    const [replacement] = record.replacements;
    assert.isDefined(replacement);
    expect(tokenKeys(w, 'active')).toMatchObject([
      {
        kid: replacement.kid,
        activateAt: T0 + 10 * DAY,
        publishAt: T0 + 10 * DAY,
      },
    ]);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(replacement.kid);
    expect(await jwksKids(signer)).not.toContain(oldKid);
    expect(await jwksKids(signer)).toContain(replacement.kid);
    expect(await verifies(signer, oldToken)).toBe(false);

    // Retiring it again changes nothing, and leaves that approval unused.
    const again = approvalOf({ realmId: REALM, kid: oldKid });
    await expect(
      retireNow(w, oldKid, { approval: again })
    ).rejects.toMatchObject({
      name: 'KeyChangeRefusedError',
      reason: 'ALREADY_COMPROMISED',
      statusCode: 409,
    });
    expect(again.uses).toEqual([]);
  });

  it('reaches a running signer and published-key reader at once through the denylist, not a refresh later', async () => {
    const w = await world();
    w.clock.now = T0 + 10 * DAY;
    const denylist = createKidDenylist({
      load: async () => ({
        entries: w.keys.denied.map((entry) => {
          const [realmId = '', kid = ''] = entry.split(' ');
          return { realmId, kid };
        }),
        complete: true,
      }),
      now: () => w.clock.now,
    });
    await denylist.refresh();
    // Two nodes that have served the realm already: their key lists are warm.
    const signer = w.signer(REFRESH_MS, denylist);
    const reader = createPublishedKeyReader(w.store, {
      keyDenylist: denylist,
      now: () => w.clock.now,
    });
    const stale = w.signer(REFRESH_MS);
    const oldToken = await signer.signJws('local', accessToken(w.clock.now));
    const oldKid = await kidOf(oldToken);
    expect(await verifies(signer, oldToken)).toBe(true);
    expect(await verifies(stale, oldToken)).toBe(true);
    expect(
      (await reader.getJwks('local', REALM)).keys.map((key) => key.kid)
    ).toContain(oldKid);

    const record = await retireNow(w, oldKid);
    // The writer's node reads its denylist again after the commit; the clock has not moved.
    await denylist.refresh();
    expect(await verifies(signer, oldToken)).toBe(false);
    expect(await jwksKids(signer)).not.toContain(oldKid);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(defined(record.replacements[0]).kid);
    const readerKids = (await reader.getJwks('local', REALM)).keys.map(
      (key) => key.kid
    );
    expect(readerKids).not.toContain(oldKid);
    expect(readerKids).toContain(defined(record.replacements[0]).kid);
    const verification = await reader.getVerificationKeys(
      'local',
      REALM,
      'token_signing'
    );
    expect(verification.map((key) => key.kid)).toEqual([
      defined(record.replacements[0]).kid,
    ]);
    // A node without the denylist holds the key until its next refresh.
    expect(await verifies(stale, oldToken)).toBe(true);
    w.clock.now += REFRESH_MS;
    expect(await verifies(stale, oldToken)).toBe(false);
  });

  it.each([
    ['signJws', false],
    ['signHybrid', true],
  ])(
    '%s never hands out a token whose key the denylist named while it loaded, and signs with the replacement',
    async (_operation, hybrid) => {
      const w = await world({ hybrid });
      w.clock.now = T0 + 10 * DAY;
      const denylist = createKidDenylist({
        load: async () => ({
          entries: w.keys.denied.map((entry) => {
            const [realmId = '', kid = ''] = entry.split(' ');
            return { realmId, kid };
          }),
          complete: true,
        }),
        now: () => w.clock.now,
      });
      await denylist.refresh();
      const lead = activeKid(w);
      // The node has not loaded the key yet: its first key read waits until
      // the retirement committed and the denylist names the key.
      let release: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let loading = false;
      const store: MemorySignerStore = {
        ...w.store,
        async getWrappedKey(realmId, kid) {
          if (!loading) {
            loading = true;
            await gate;
          }
          return w.store.getWrappedKey(realmId, kid);
        },
      };
      const signer = createInProcessSigner({
        store,
        kekProvider: localProvider({ KEK: KEK_A }),
        enabledSignatureAlgorithms: hybrid ? HYBRID : ED25519_ONLY,
        hybridSigning: hybrid,
        refreshIntervalMs: REFRESH_MS,
        keyDenylist: denylist,
        now: () => w.clock.now,
      });
      const { realmId, typ, claims } = accessToken(w.clock.now);
      const signing = hybrid
        ? signer
            .signHybrid('local', { realmId, typ, claims })
            .then((signed) => signed.token)
        : signer.signJws('local', {
            realmId,
            purpose: 'token_signing',
            typ,
            claims,
          });
      await vi.waitFor(() => expect(loading).toBe(true));

      const record = await retireNow(w, lead);
      await denylist.refresh();
      expect(denylist.isDenied(REALM, lead)).toBe(true);
      release();

      const token = await signing;
      const header = decodeProtectedHeader(token);
      expect(header.kid).toBe(defined(record.replacements[0]).kid);
      if (hybrid) {
        expect(header['pqc_kid']).toBe(defined(record.replacements[1]).kid);
        expect(record.retired.map((key) => key.kid)).not.toContain(
          header['pqc_kid']
        );
      }
      expect(await verifies(signer, token)).toBe(true);
    }
  );

  it('fails, rather than hand out a token, when the key it signed with is denied and none other is left', async () => {
    const w = await world();
    w.clock.now = T0 + 10 * DAY;
    // A denylist that names every kid it is asked about once a key has loaded.
    let loaded = false;
    const denylist: KidDenylistView = {
      isDenied: () => loaded,
      revision: () => (loaded ? 1 : 0),
    };
    const store: MemorySignerStore = {
      ...w.store,
      async getWrappedKey(realmId, kid) {
        loaded = true;
        return w.store.getWrappedKey(realmId, kid);
      },
    };
    const signer = createInProcessSigner({
      store,
      kekProvider: localProvider({ KEK: KEK_A }),
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      refreshIntervalMs: REFRESH_MS,
      keyDenylist: denylist,
      now: () => w.clock.now,
    });
    await expect(
      signer.signJws('local', accessToken(w.clock.now))
    ).rejects.toMatchObject({
      name: 'SignerKeyNotFoundError',
    });
  });

  it('retires a hybrid pair as a pair, whichever key it names, and replaces it with a pair', async () => {
    const w = await world({ hybrid: true });
    w.clock.now = T0 + DAY;
    const lead = activeKid(w, 'EdDSA');
    const companion = activeKid(w, 'ML-DSA-65');

    const record = await retireNow(w, companion);
    expect(record.retired.map((key) => [key.kid, key.previousStatus])).toEqual([
      [companion, 'active'],
      [lead, 'active'],
    ]);
    expect(record.replacements.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
    expect(
      tokenKeys(w, 'compromised')
        .map((key) => key.kid)
        .sort()
    ).toEqual([lead, companion].sort());
    expect([...w.keys.denied].sort()).toEqual(
      [`${REALM} ${companion}`, `${REALM} ${lead}`].sort()
    );
    const active = tokenKeys(w, 'active');
    expect(active.map((key) => key.kid).sort()).toEqual(
      record.replacements.map((key) => key.kid).sort()
    );
    expect(defined(active[0]).pairId).not.toBeNull();
    expect(active[0]?.pairId).toBe(defined(active[1]).pairId);
    const signer = w.signer(0);
    expect(await jwksKids(signer)).not.toContain(lead);
    expect(await jwksKids(signer)).not.toContain(companion);
  });

  it('replaces an ML-DSA-87 pair with an ML-DSA-87 pair (#1198)', async () => {
    const w = await world({ hybrid: true, companion: 'ML-DSA-87' });
    w.clock.now = T0 + DAY;
    const lead = activeKid(w, 'EdDSA');
    const companion = activeKid(w, 'ML-DSA-87');

    const record = await retireNow(w, lead);

    expect(record.retired.map((key) => key.kid)).toEqual([lead, companion]);
    expect(record.replacements.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'ML-DSA-87',
    ]);
    expect(
      tokenKeys(w, 'active')
        .map((key) => key.algorithm)
        .sort()
    ).toEqual(['EdDSA', 'ML-DSA-87']);
  });

  it('retires a next key with no replacement, and nothing to revoke', async () => {
    const w = await world();
    w.clock.now = T0 + 10 * DAY;
    const active = activeKid(w);
    const factory = createKeyFactory({
      store: w.keys,
      kekProvider: localProvider({ KEK: KEK_A }),
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      now: () => w.clock.now,
    });
    const [next] = await factory.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      status: 'next',
    });
    assert.isDefined(next);

    const record = await retireNow(w, next.kid);
    expect(record).toMatchObject({
      retired: [{ kid: next.kid, previousStatus: 'next', activateAt: null }],
      replacements: [],
      signedSince: null,
    });
    expect(activeKid(w)).toBe(active);
    expect(await jwksKids(w.signer(0))).not.toContain(next.kid);
  });

  it('retires a retired key with no replacement, revoking since it began to sign', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    const [old] = step.retired;
    assert.isDefined(old);
    w.clock.now = step.switchAt + DAY;
    const current = activeKid(w);

    const record = await retireNow(w, old.kid);
    expect(record).toMatchObject({
      retired: [{ kid: old.kid, previousStatus: 'retired', activateAt: T0 }],
      replacements: [],
      signedSince: T0,
    });
    expect(activeKid(w)).toBe(current);
    const signer = w.signer(0);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(current);
    expect(await jwksKids(signer)).not.toContain(old.kid);
  });

  it('hands signing to the incoming key when it retires the key that still signs through a switch', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    const signer = w.signer(0);
    // Until the switch takes effect, the retired key signs.
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(defined(step.retired[0]).kid);

    const record = await retireNow(w, defined(step.retired[0]).kid);
    expect(record.replacements).toEqual([]);
    expect(
      await kidOf(await signer.signJws('local', accessToken(w.clock.now)))
    ).toBe(defined(step.activated[0]).kid);
  });

  it('revokes since the switch was written when it retires the incoming key before the switch takes effect', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    w.clock.now = T0 + 90 * DAY;
    const step = rotatedStep((await w.run()).steps, 'token_signing');
    expect(step.switchAt).toBeGreaterThan(w.clock.now);

    const record = await retireNow(w, defined(step.activated[0]).kid);
    // A signer with no outgoing key, or a clock ahead, signs with it already.
    expect(record.signedSince).toBe(
      step.switchAt - w.rotation.settings.activationDelayMs
    );
    expect(record.signedSince).toBeLessThanOrEqual(record.retiredAt);
  });

  // #1195: an emergency retirement of the key a realm moves away from ends
  // the move at once: the planned set signs, the old key is compromised and
  // denied, and no key of the old algorithm is made beside the set.
  it('hands signing to the set a realm moves to at once, ending the move (#1195)', async () => {
    const w = await movingWorld();
    w.clock.now = START;
    await w.run();
    const [edKey] = w.keys.rows
      .map((row) => row.key)
      .filter(
        (key) => key.purpose === 'token_signing' && key.algorithm === 'EdDSA'
      );
    const planned = w.keys.rows
      .map((row) => row.key)
      .filter(
        (key) => key.purpose === 'token_signing' && key.status === 'next'
      );
    expect(planned.map((key) => key.algorithm)).toEqual([
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ]);

    w.clock.now += DAY;
    const record = await w.rotation.retireNow({
      realmId: REALM,
      kid: edKey?.kid ?? '',
      now: () => w.clock.now,
      onRetired: async () => undefined,
      approval: approvalOf({ realmId: REALM, kid: edKey?.kid ?? '' }),
    });
    expect(record.retired.map((key) => key.kid)).toEqual([edKey?.kid]);
    expect(record.replacements.map((key) => key.kid)).toEqual(
      planned.map((key) => key.kid)
    );
    const statuses = Object.fromEntries(
      w.keys.rows
        .filter((row) => row.key.purpose === 'token_signing')
        .map((row) => [row.key.algorithm, [row.key.status, row.key.activateAt]])
    );
    expect(statuses).toEqual({
      EdDSA: ['compromised', T0],
      ES384: ['active', w.clock.now],
      'ML-DSA-87': ['active', w.clock.now],
      'SLH-DSA-SHA2-128f': ['active', w.clock.now],
    });
    // The set signs hybrid tokens at once.
    const hybrid = await w.signer.signHybrid('local', {
      realmId: REALM,
      typ: 'at+jwt',
      claims: accessToken(w.clock.now).claims,
    });
    expect(decodeProtectedHeader(hybrid.token)).toMatchObject({
      alg: 'ES384',
      kid: planned[0]?.kid,
    });
  });

  it('leaves a waiting next key to the scheduled rotation, which goes on', async () => {
    const w = await world();
    w.clock.now = T0 + 83 * DAY;
    await w.run();
    const [waiting] = tokenKeys(w, 'next');
    assert.isDefined(waiting);
    const record = await retireNow(w, activeKid(w));
    expect(tokenKeys(w, 'next').map((key) => key.kid)).toEqual([waiting.kid]);
    // The replacement starts a period of its own; the waiting key switches in after it.
    w.clock.now = T0 + 90 * DAY;
    const report = await w.run();
    expect(report.failures).toEqual([]);
    expect(stepOf(report.steps, 'token_signing', 'rotated')).toEqual([]);
    expect(activeKid(w)).toBe(defined(record.replacements[0]).kid);
  });

  it('runs inside the caller’s transaction when it is given one (#1510)', async () => {
    const w = await world();
    const outer: MemoryTx = { id: 9_000 };
    w.keys.outerTransactions.length = 0;
    await retireNow(w, activeKid(w), { tx: outer });
    expect(w.keys.outerTransactions[0]).toBe(outer);
  });

  it('calls its hook once, in its transaction, and rolls everything back when the hook fails', async () => {
    const w = await world();
    const kid = activeKid(w);
    const approval = approvalOf({ realmId: REALM, kid });
    const hooked: { record: KeyRetirementRecord; tx: MemoryTx }[] = [];
    const record = await retireNow(w, kid, {
      approval,
      onRetired: async (entry, tx) => {
        hooked.push({ record: entry, tx });
      },
    });
    expect(hooked).toHaveLength(1);
    expect(hooked[0]?.record).toBe(record);
    expect(approval.uses).toEqual([
      { digest: record.operationDigest, tx: defined(hooked[0]).tx },
    ]);
    expect(record.approvalId).toBe(approval.id);

    const other = await world();
    const before = snapshot(other);
    await expect(
      retireNow(other, activeKid(other), {
        onRetired: async () => {
          throw new Error('audit write failed');
        },
      })
    ).rejects.toThrow('audit write failed');
    expect(snapshot(other)).toEqual(before);
  });

  it.each([
    ['a malformed realm id', { realmId: 'realm-1' }, 'INVALID_REALM_ID'],
    ['an empty kid', { kid: '' }, 'INVALID_KID'],
    ['a kid the realm holds no key of', { kid: 'no-such-kid' }, 'UNKNOWN_KEY'],
  ] as const)(
    'refuses %s, with the approval unused',
    async (_name, overrides, reason) => {
      const w = await world();
      const kid = 'kid' in overrides ? overrides.kid : activeKid(w);
      const before = snapshot(w);
      const approval = approvalOf({
        realmId: REALM,
        kid: kid === '' ? 'k' : kid,
      });
      await expect(
        retireNow(w, kid, { approval, ...overrides })
      ).rejects.toMatchObject({
        name: 'KeyChangeRefusedError',
        reason,
      });
      expect(approval.uses).toEqual([]);
      expect(snapshot(w)).toEqual(before);
    }
  );

  it('retires a key of plain ML-DSA tokens at once, and replaces it with one of its purpose and parameter set', async () => {
    const w = await world({ hybrid: true });
    for (const algorithm of ['ML-DSA-87', 'ML-DSA-65'] as const) {
      await w.factory.createKey({
        realmId: REALM,
        purpose: 'ml_dsa_token_signing',
        algorithm,
      });
    }
    const plain = (status: string) =>
      w.keys.rows
        .filter(
          (row) =>
            row.key.purpose === 'ml_dsa_token_signing' &&
            row.key.status === status
        )
        .map((row) => row.key);
    const others = () =>
      snapshot(w).rows.filter(
        (row) => !plain('active').some((key) => key.kid === row.kid)
      );
    const [retiring] = plain('active').filter(
      (key) => key.algorithm === 'ML-DSA-65'
    );
    const [kept] = plain('active').filter(
      (key) => key.algorithm === 'ML-DSA-87'
    );
    assert.isDefined(retiring);
    assert.isDefined(kept);
    const tokenKeysBefore = others();
    const signer = w.signer(0);
    const token = await signer.signJws('local', {
      ...accessToken(w.clock.now),
      algorithm: 'ML-DSA-65',
    });
    expect(await kidOf(token)).toBe(retiring.kid);
    expect(await verifies(signer, token, 'ml_dsa_token_signing')).toBe(true);

    const record = await retireNow(w, retiring.kid);
    expect(record).toMatchObject({
      purpose: 'ml_dsa_token_signing',
      kid: retiring.kid,
      retired: [
        { kid: retiring.kid, algorithm: 'ML-DSA-65', previousStatus: 'active' },
      ],
      replacements: [{ algorithm: 'ML-DSA-65' }],
    });
    expect(record.replacements).toHaveLength(1);
    expect(plain('compromised').map((key) => key.kid)).toEqual([retiring.kid]);
    expect(plain('active').map((key) => key.kid)).toEqual(
      expect.arrayContaining([kept.kid, record.replacements[0]?.kid])
    );
    expect(w.keys.denied).toEqual([`${REALM} ${retiring.kid}`]);
    expect(await jwksKids(signer)).not.toContain(retiring.kid);
    expect(await verifies(signer, token, 'ml_dsa_token_signing')).toBe(false);
    // The keys of the realm's other tokens stay as they were.
    expect(others().filter((row) => row.kid !== retiring.kid)).toEqual(
      tokenKeysBefore
    );
  });

  it('refuses a key of another purpose, with the approval unused', async () => {
    const w = await world();
    const [eventKey] = w.keys.rows.filter(
      (row) =>
        row.key.purpose === 'event_signing' && row.key.status === 'active'
    );
    assert.isDefined(eventKey);
    const before = snapshot(w);
    const approval = approvalOf({ realmId: REALM, kid: eventKey.key.kid });
    await expect(
      retireNow(w, eventKey.key.kid, { approval })
    ).rejects.toMatchObject({
      reason: 'NOT_A_RETIRABLE_PURPOSE',
      statusCode: 400,
    });
    expect(approval.uses).toEqual([]);
    expect(snapshot(w)).toEqual(before);
  });
});
