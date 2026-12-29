import { monitorEventLoopDelay } from 'node:perf_hooks';

import {
  getSignatureBackend,
  SLH_DSA_LENGTHS,
  type SlhDsaKey,
} from '@qauth-labs/core-crypto';
import { PqcHbsSigningBusyError } from '@qauth-labs/shared-errors';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import { DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS } from './remote-signer';
import type { SignerCaller } from './signer-policy';
import {
  createSlhDsaSigningPool,
  DEFAULT_SLH_DSA_MAX_WAIT_MS,
  DEFAULT_SLH_DSA_QUEUE_PER_THREAD,
  type SlhDsaQueueFull,
  type SlhDsaSigningPool,
} from './slh-dsa-signing-pool';

const ALG = 'SLH-DSA-SHA2-128f' as const;
const ENABLED = ['ES384', 'ML-DSA-87', ALG] as const;

let privateKey: SlhDsaKey;
let publicKey: SlhDsaKey;

beforeAll(() => {
  const pair = getSignatureBackend(ALG, ENABLED).generateKeyPair();
  privateKey = pair.privateKey;
  publicKey = pair.publicKey;
});

const pools: SlhDsaSigningPool[] = [];
afterEach(async () => {
  await Promise.all(pools.splice(0).map((pool) => pool.close()));
});

/**
 * A pool for one test. Its wait deadline is 30 s unless the test sets one:
 * the tests that queue many signatures at once measure something else, and a
 * loaded host would make the default 1 s refuse some of them.
 */
function pool(
  options: Parameters<typeof createSlhDsaSigningPool>[0]
): SlhDsaSigningPool {
  const created = createSlhDsaSigningPool({ maxWaitMs: 30_000, ...options });
  pools.push(created);
  return created;
}

async function verifies(
  message: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  try {
    await getSignatureBackend(ALG, ENABLED).verify(
      publicKey,
      message,
      signature
    );
    return true;
  } catch {
    return false;
  }
}

const message = (n: number) => new TextEncoder().encode(`header.payload-${n}`);

describe('createSlhDsaSigningPool (#1248)', () => {
  it('signs off the event loop: each signature verifies over its own message', async () => {
    const signing = pool({ threads: 2 });
    const signatures = await Promise.all(
      [0, 1, 2].map((n) => signing.sign('realm-a', privateKey, message(n)))
    );
    for (const [n, signature] of signatures.entries()) {
      expect(signature).toHaveLength(SLH_DSA_LENGTHS[ALG].signature);
      expect(await verifies(message(n), signature)).toBe(true);
    }
    expect(signing.stats()).toMatchObject({
      signed: 3,
      refused: 0,
      queued: 0,
      running: 0,
    });
  });

  it('starts no thread before its first signature, and no more than it is given', async () => {
    const signing = pool({ threads: 2 });
    expect(signing.stats().threads).toBe(0);
    await Promise.all(
      [0, 1, 2, 3].map((n) => signing.sign('realm-a', privateKey, message(n)))
    );
    expect(signing.stats().threads).toBe(2);
  });

  it('keeps the event loop under 10 ms of delay while it signs 100 signatures', async () => {
    const signing = pool({ threads: 3 });
    // Every thread starts before the measurement, as on a server already
    // signing: starting one is a cost the first signatures pay once.
    await Promise.all(
      [0, 1, 2].map((n) => signing.sign('warm-up', privateKey, message(-n)))
    );
    expect(signing.stats().threads).toBe(3);
    const histogram = monitorEventLoopDelay({ resolution: 1 });
    histogram.enable();
    const signatures = await Promise.all(
      Array.from({ length: 100 }, (_, n) =>
        signing.sign(`realm-${n % 4}`, privateKey, message(n))
      )
    );
    histogram.disable();
    expect(signatures).toHaveLength(100);
    // Nanoseconds. The mean and the median: a shared host stalls an idle
    // event loop now and then by more than 10 ms itself, so its tail measures
    // the host. A signature made on the event loop holds it about 25 ms, and
    // would put both far above 10 ms.
    expect(histogram.mean / 1e6).toBeLessThan(10);
    expect(histogram.percentile(50) / 1e6).toBeLessThan(10);
  }, 60_000);

  it("refuses a signature beyond the realm's queue with a 503 error, and logs it", async () => {
    const full: SlhDsaQueueFull[] = [];
    const signing = pool({
      threads: 1,
      queuePerThread: 2,
      onQueueFull: (event) => full.push(event),
    });
    expect(signing.capacityPerRealm).toBe(2);
    // One signs now; two wait; the fourth finds the queue full.
    const admitted = [0, 1, 2].map((n) =>
      signing.sign('busy', privateKey, message(n))
    );
    const refused = signing.sign('busy', privateKey, message(3));

    await expect(refused).rejects.toBeInstanceOf(PqcHbsSigningBusyError);
    await expect(refused).rejects.toMatchObject({
      statusCode: 503,
      retryAfterSeconds: 1,
    });
    expect(full).toEqual([
      {
        realmId: 'busy',
        caller: 'local',
        queued: 2,
        capacity: 2,
        closing: false,
        expired: false,
      },
    ]);
    // Another realm has a queue of its own.
    const other = signing.sign('quiet', privateKey, message(4));
    await expect(Promise.all([...admitted, other])).resolves.toHaveLength(4);
    expect(signing.stats()).toMatchObject({ signed: 4, refused: 1 });
  });

  it("serves the realms' queues in turn, so one realm's burst does not hold another back", async () => {
    const signing = pool({ threads: 1, queuePerThread: 16 });
    const order: string[] = [];
    const track = (realmId: string, n: number) =>
      signing
        .sign(realmId, privateKey, message(n))
        .then(() => order.push(realmId));
    const burst = Array.from({ length: 6 }, (_, n) => track('burst', n));
    const single = track('single', 99);
    await Promise.all([...burst, single]);
    // The first burst signature took the thread; the single one comes next.
    expect(order.indexOf('single')).toBeLessThanOrEqual(2);
  }, 30_000);

  it('gives each caller of a realm a queue of its own, served in turn', async () => {
    const signing = pool({ threads: 1, queuePerThread: 4 });
    const order: string[] = [];
    const track = (caller: SignerCaller, n: number) =>
      signing
        .sign('shared', privateKey, message(n), caller)
        .then(() => order.push(caller));
    // One signs, four wait: the caller's queue is full, and the next is refused.
    const flood = Array.from({ length: 5 }, (_, n) => track('delivery', n));
    await expect(
      signing.sign('shared', privateKey, message(9), 'delivery')
    ).rejects.toBeInstanceOf(PqcHbsSigningBusyError);
    expect(() => signing.assertRoom('shared', 'delivery')).toThrow(
      PqcHbsSigningBusyError
    );
    expect(() => signing.assertRoom('shared', 'api')).not.toThrow();
    const token = track('api', 10);
    await Promise.all([...flood, token]);
    // After the one being made, and one of the flood at most.
    expect(order.indexOf('api')).toBeLessThanOrEqual(2);
  });

  it('lets no caller hold another back by spreading its signatures over many realms', async () => {
    const signing = pool({ threads: 1, queuePerThread: 4 });
    const order: string[] = [];
    const track = (realmId: string, caller: SignerCaller, n: number) =>
      signing
        .sign(realmId, privateKey, message(n), caller)
        .then(() => order.push(caller));
    const flood = Array.from({ length: 12 }, (_, n) =>
      track(`realm-${n}`, 'delivery', n)
    );
    const token = track('realm-0', 'api', 20);
    await Promise.all([...flood, token]);
    expect(order.indexOf('api')).toBeLessThanOrEqual(2);
  });

  it('drains on close: queued signatures finish, new ones are refused', async () => {
    const full: SlhDsaQueueFull[] = [];
    const signing = createSlhDsaSigningPool({
      threads: 1,
      maxWaitMs: 30_000,
      onQueueFull: (e) => full.push(e),
    });
    const queued = [0, 1, 2].map((n) =>
      signing.sign('realm-a', privateKey, message(n))
    );
    const closed = signing.close();
    await expect(
      signing.sign('realm-a', privateKey, message(3))
    ).rejects.toBeInstanceOf(PqcHbsSigningBusyError);
    expect(full).toEqual([
      expect.objectContaining({ realmId: 'realm-a', closing: true }),
    ]);
    const signatures = await Promise.all(queued);
    for (const [n, signature] of signatures.entries()) {
      expect(await verifies(message(n), signature)).toBe(true);
    }
    await closed;
    expect(signing.stats().threads).toBe(0);
    // A second close waits for the same.
    await expect(signing.close()).resolves.toBeUndefined();
  });

  it('refuses a signature that waits past its deadline for a thread, with the same 503 error', async () => {
    const full: SlhDsaQueueFull[] = [];
    // A thread takes tens of ms to start and 25 ms to sign: the second
    // signature waits far longer than 1 ms for it.
    const signing = pool({
      threads: 1,
      maxWaitMs: 1,
      onQueueFull: (event) => full.push(event),
    });
    const first = signing.sign('realm-a', privateKey, message(0));
    const waiting = signing.sign('realm-a', privateKey, message(1));

    await expect(waiting).rejects.toBeInstanceOf(PqcHbsSigningBusyError);
    expect(full).toEqual([
      {
        realmId: 'realm-a',
        caller: 'local',
        queued: 0,
        capacity: 32,
        closing: false,
        expired: true,
      },
    ]);
    // The one a thread took is not cut off.
    expect(await verifies(message(0), await first)).toBe(true);
    expect(signing.stats()).toMatchObject({ queued: 0, signed: 1, refused: 1 });
  });

  it('waits 1 s at most for a thread by default, under the remote signer attempt timeout', () => {
    expect(DEFAULT_SLH_DSA_MAX_WAIT_MS).toBe(1_000);
    expect(DEFAULT_SLH_DSA_MAX_WAIT_MS).toBeLessThan(
      DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS
    );
  });

  it('signs with a private key only', async () => {
    const signing = pool({ threads: 1 });
    await expect(
      signing.sign('realm-a', publicKey, message(0))
    ).rejects.toThrow('signs with a private key');
  });

  it.each([0, 1.5, -1, Number.NaN])('refuses %s threads', (threads) => {
    expect(() => createSlhDsaSigningPool({ threads })).toThrow(TypeError);
  });

  it.each([0, 1.5, -1])('refuses a deadline of %s ms', (maxWaitMs) => {
    expect(() => createSlhDsaSigningPool({ threads: 1, maxWaitMs })).toThrow(
      TypeError
    );
  });

  it('queues 32 signatures per thread and realm by default', () => {
    expect(DEFAULT_SLH_DSA_QUEUE_PER_THREAD).toBe(32);
    expect(pool({ threads: 3 }).capacityPerRealm).toBe(96);
  });
});
