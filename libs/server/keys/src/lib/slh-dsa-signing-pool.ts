import { createPrivateKey, type JsonWebKeyInput, type KeyObject } from 'node:crypto';
import { Worker } from 'node:worker_threads';

import { SLH_DSA_LENGTHS, SlhDsaKey } from '@qauth-labs/core-crypto';
import { PqcHbsSigningBusyError } from '@qauth-labs/shared-errors';

import type { HashBasedSigner } from './in-process-signer';

/**
 * The pool of worker threads that makes the hash-based signatures of hybrid
 * tokens (ADR-022, the 2026-12-05 amendment; #1248).
 *
 * An SLH-DSA-SHA2-128f signature takes about 25 ms of one core. Made on the
 * event loop, each would stall every other request of the process for that
 * long; made through `node:crypto`'s asynchronous `sign`, it would run on
 * libuv's thread pool, four threads by default, which also hashes passwords
 * (Argon2id), resolves host names and reads files, so a burst of tokens would
 * queue sign-ins and outbound requests behind it. So the signatures are made
 * here, on threads of their own (`node:worker_threads`), each signing
 * synchronously with `node:crypto`.
 *
 * - **Per-realm queues.** Each realm waits in its own bounded queue, and the
 *   pool takes from the realms' queues in turn, so one realm's burst cannot
 *   keep another realm's tokens waiting. When a realm's queue holds
 *   {@link SlhDsaSigningPool.capacityPerRealm} signatures, the next one is
 *   refused with {@link PqcHbsSigningBusyError} (a `503` with `Retry-After`):
 *   a token is never issued without the signature its key set makes.
 * - **A deadline.** A signature that waits longer than
 *   {@link SlhDsaSigningPoolOptions.maxWaitMs} for a thread leaves its queue
 *   and is refused the same way. The per-realm bound alone does not bound the
 *   wait: with several realms queued, each waits for the others' turns too,
 *   and a split `api` node gives up on a signer call after
 *   `DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS` (2 s), counting it as an
 *   outage towards opening its circuit, rather than passing a `503` on.
 * - **Keys.** The private key goes to a thread as a `KeyObject`, which
 *   `postMessage` clones inside OpenSSL; its bytes are never copied into a
 *   message. A thread signs with it and keeps nothing.
 * - **Threads** start with the first signature, so a deployment whose sets
 *   have no SLH-DSA key runs none. A thread holds the process open only while
 *   it signs. A thread that dies fails its signature, and another starts in
 *   its place at the next one.
 * - **Shutdown** ({@link SlhDsaSigningPool.close}) refuses new signatures,
 *   finishes every queued one (each still under the deadline), then ends the
 *   threads.
 */

/** Signatures each realm may queue per thread, by default: about 0.8 s of the pool's work. */
export const DEFAULT_SLH_DSA_QUEUE_PER_THREAD = 32;

/**
 * How long a signature may wait for a thread, by default: half the remote
 * signer's attempt timeout, so a split `api` node gets the `503` back before
 * it gives up on the call.
 */
export const DEFAULT_SLH_DSA_MAX_WAIT_MS = 1_000;

/** What {@link SlhDsaSigningPoolOptions.onQueueFull} is told. */
export interface SlhDsaQueueFull {
  /** The realm whose queue is full. */
  readonly realmId: string;
  /** The signatures queued for the realm. */
  readonly queued: number;
  /** The most a realm may queue: {@link SlhDsaSigningPool.capacityPerRealm}. */
  readonly capacity: number;
  /** Whether the pool refused because it is closing, rather than full. */
  readonly closing: boolean;
  /**
   * Whether the signature was admitted, then waited longer than
   * {@link SlhDsaSigningPoolOptions.maxWaitMs} for a thread.
   */
  readonly expired: boolean;
}

/** Options of {@link createSlhDsaSigningPool}. */
export interface SlhDsaSigningPoolOptions {
  /** How many threads sign: `PQC_HBS_SIGNING_THREADS`, at least 1. */
  readonly threads: number;
  /**
   * Signatures each realm may queue per thread. Defaults to
   * {@link DEFAULT_SLH_DSA_QUEUE_PER_THREAD}.
   */
  readonly queuePerThread?: number;
  /**
   * How long, in ms, a signature may wait for a thread before it is refused.
   * Defaults to {@link DEFAULT_SLH_DSA_MAX_WAIT_MS}.
   */
  readonly maxWaitMs?: number;
  /**
   * Called for each signature the pool refuses, before the refusal is thrown:
   * the hook for the log line operators alert on. It must not throw.
   */
  readonly onQueueFull?: (event: SlhDsaQueueFull) => void;
}

/** The pool's counts, for metrics and tests. */
export interface SlhDsaSigningPoolStats {
  /** Threads started. */
  readonly threads: number;
  /** Signatures being made now. */
  readonly running: number;
  /** Signatures waiting, over every realm. */
  readonly queued: number;
  /** Signatures made since the pool was created. */
  readonly signed: number;
  /** Signatures refused since the pool was created. */
  readonly refused: number;
}

/** The pool: a {@link HashBasedSigner} for the in-process signer, and its shutdown. */
export interface SlhDsaSigningPool extends HashBasedSigner {
  /** The most threads it runs. */
  readonly threads: number;
  /** The most signatures one realm may queue: threads × queue per thread. */
  readonly capacityPerRealm: number;
  /** Its counts now. */
  stats(): SlhDsaSigningPoolStats;
  /**
   * Refuse every new signature, finish every queued one, then end the
   * threads. Resolves once they have ended; a second call waits for the same.
   */
  close(): Promise<void>;
}

/**
 * The code each thread runs. Plain JavaScript, run with `eval`, so that it
 * needs no file of its own beside the bundle. It signs pure SLH-DSA with the
 * empty context, as the crypto library's backend does (FIPS 205 §10.2.1).
 */
const WORKER_SOURCE = `
'use strict';
const { parentPort } = require('node:worker_threads');
const { sign } = require('node:crypto');
parentPort.on('message', (job) => {
  let signature;
  try {
    signature = sign(null, job.message, job.key);
  } catch (error) {
    parentPort.postMessage({ id: job.id, error: String((error && error.message) || error) });
    return;
  }
  parentPort.postMessage({ id: job.id, signature });
});
`;

/** A signature waiting or being made. */
interface Job {
  readonly id: number;
  readonly realmId: string;
  readonly key: KeyObject;
  readonly message: Uint8Array;
  readonly length: number;
  readonly resolve: (signature: Uint8Array) => void;
  readonly reject: (error: Error) => void;
  /** Refuses the signature once it has waited {@link SlhDsaSigningPoolOptions.maxWaitMs}. */
  deadline?: ReturnType<typeof setTimeout>;
}

/** A thread, and the signature it makes now. */
interface Thread {
  readonly worker: Worker;
  job: Job | undefined;
}

/** The answer a thread posts. */
interface ThreadAnswer {
  readonly id?: unknown;
  readonly signature?: unknown;
  readonly error?: unknown;
}

/**
 * Create the signing pool of a process that holds the signer role.
 *
 * @throws TypeError when `threads`, `queuePerThread` or `maxWaitMs` is not a
 *   whole number from 1 up
 */
export function createSlhDsaSigningPool(options: SlhDsaSigningPoolOptions): SlhDsaSigningPool {
  const { threads } = options;
  const queuePerThread = options.queuePerThread ?? DEFAULT_SLH_DSA_QUEUE_PER_THREAD;
  const maxWaitMs = options.maxWaitMs ?? DEFAULT_SLH_DSA_MAX_WAIT_MS;
  for (const [name, value] of [
    ['threads', threads],
    ['queuePerThread', queuePerThread],
    ['maxWaitMs', maxWaitMs],
  ] as const) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw new TypeError(`The SLH-DSA signing pool's ${name} is a whole number from 1 up`);
    }
  }
  const capacityPerRealm = threads * queuePerThread;

  /** The realms with queued signatures, in the order the pool serves them. */
  const queues = new Map<string, Job[]>();
  const pool: Thread[] = [];
  const keyObjects = new WeakMap<SlhDsaKey, KeyObject>();
  let nextId = 0;
  let queued = 0;
  let signed = 0;
  let refused = 0;
  let closing = false;
  let closed: Promise<void> | undefined;
  let drained: (() => void) | undefined;

  const refuse = (realmId: string): never => {
    refused += 1;
    options.onQueueFull?.({
      realmId,
      queued: queues.get(realmId)?.length ?? 0,
      capacity: capacityPerRealm,
      closing,
      expired: false,
    });
    throw new PqcHbsSigningBusyError();
  };

  /** A queued signature past its deadline: out of its queue, and refused. */
  const expire = (job: Job) => {
    const jobs = queues.get(job.realmId);
    const index = jobs?.indexOf(job) ?? -1;
    // Taken by a thread in the meantime.
    if (jobs === undefined || index === -1) return;
    jobs.splice(index, 1);
    queued -= 1;
    if (jobs.length === 0) queues.delete(job.realmId);
    refused += 1;
    try {
      options.onQueueFull?.({
        realmId: job.realmId,
        queued: jobs.length,
        capacity: capacityPerRealm,
        closing,
        expired: true,
      });
    } catch {
      // A timer's callback: a hook that throws must not end the process.
    }
    job.reject(new PqcHbsSigningBusyError());
    // A drain may have been waiting for this one.
    dispatch();
  };

  /** The `KeyObject` of a private key, made once per key object the signer holds. */
  const keyObjectOf = (key: SlhDsaKey): KeyObject => {
    const known = keyObjects.get(key);
    if (known !== undefined) return known;
    const material = key.material();
    const { publicKey: half } = SLH_DSA_LENGTHS[key.alg];
    const keyObject = createPrivateKey({
      key: {
        kty: 'AKP',
        alg: key.alg,
        pub: Buffer.from(material.subarray(material.length - half)).toString('base64url'),
        priv: Buffer.from(material).toString('base64url'),
      },
      format: 'jwk',
    } as JsonWebKeyInput);
    keyObjects.set(key, keyObject);
    return keyObject;
  };

  const idle = (): Thread | undefined => {
    const free = pool.find((thread) => thread.job === undefined);
    if (free !== undefined) return free;
    if (pool.length < threads && !closing) return start();
    return undefined;
  };

  const start = (): Thread => {
    // An empty environment: the thread reads no setting, so it holds none of
    // the process's secrets either.
    const worker = new Worker(WORKER_SOURCE, {
      eval: true,
      env: {},
      name: 'qauth-slh-dsa-signer',
    });
    worker.unref();
    const thread: Thread = { worker, job: undefined };
    pool.push(thread);
    worker.on('message', (answer: ThreadAnswer) => settle(thread, answer));
    worker.on('error', (error: unknown) =>
      fail(thread, error instanceof Error ? error : new Error(String(error)))
    );
    worker.on('exit', (code) => fail(thread, new Error(`The signing thread exited (${code})`)));
    return thread;
  };

  /** A thread that failed or exited: its signature fails, and it leaves the pool. */
  const fail = (thread: Thread, error: Error) => {
    const index = pool.indexOf(thread);
    if (index === -1) return;
    pool.splice(index, 1);
    const { job } = thread;
    thread.job = undefined;
    if (job !== undefined) {
      job.reject(new Error('The SLH-DSA signing thread failed', { cause: error }));
    }
    void thread.worker.terminate().catch(() => undefined);
    dispatch();
  };

  const settle = (thread: Thread, answer: ThreadAnswer) => {
    const { job } = thread;
    if (job === undefined || answer.id !== job.id) {
      fail(thread, new Error('The signing thread answered a signature it was not asked for'));
      return;
    }
    thread.job = undefined;
    thread.worker.unref();
    const { signature } = answer;
    if (signature instanceof Uint8Array && signature.length === job.length) {
      signed += 1;
      job.resolve(signature);
    } else {
      job.reject(
        new Error(
          typeof answer.error === 'string'
            ? `The SLH-DSA signature failed: ${answer.error}`
            : `The SLH-DSA signature is not ${job.length} bytes`
        )
      );
    }
    dispatch();
  };

  /** Give each free thread the next signature, taking from the realms in turn. */
  const dispatch = () => {
    while (queued > 0) {
      const thread = idle();
      if (thread === undefined) break;
      const [realmId, jobs] = queues.entries().next().value as [string, Job[]];
      const job = jobs.shift() as Job;
      queued -= 1;
      clearTimeout(job.deadline);
      // The realm goes to the back of the turn, or out of it when empty.
      queues.delete(realmId);
      if (jobs.length > 0) queues.set(realmId, jobs);
      thread.job = job;
      // Held open while it signs, so a caller that waits for it is not cut off.
      thread.worker.ref();
      thread.worker.postMessage({ id: job.id, key: job.key, message: job.message });
    }
    if (closing && queued === 0 && pool.every((thread) => thread.job === undefined)) {
      drained?.();
    }
  };

  return Object.freeze({
    threads,
    capacityPerRealm,

    sign(realmId: string, key: SlhDsaKey, message: Uint8Array): Promise<Uint8Array> {
      if (!(key instanceof SlhDsaKey) || key.kind !== 'private') {
        return Promise.reject(new TypeError('The SLH-DSA signing pool signs with a private key'));
      }
      if (closing) return Promise.reject(asError(() => refuse(realmId)));
      const jobs = queues.get(realmId) ?? [];
      if (jobs.length >= capacityPerRealm) return Promise.reject(asError(() => refuse(realmId)));
      let keyObject: KeyObject;
      try {
        keyObject = keyObjectOf(key);
      } catch (error) {
        return Promise.reject(error);
      }
      return new Promise<Uint8Array>((resolve, reject) => {
        const job: Job = {
          id: (nextId += 1),
          realmId,
          key: keyObject,
          // A copy the pool owns: the caller may reuse its buffer.
          message: Uint8Array.from(message),
          length: SLH_DSA_LENGTHS[key.alg].signature,
          resolve,
          reject,
        };
        jobs.push(job);
        queued += 1;
        job.deadline = setTimeout(() => expire(job), maxWaitMs);
        // A waiting signature holds no process open: its caller's request does.
        job.deadline.unref();
        if (!queues.has(realmId)) queues.set(realmId, jobs);
        dispatch();
      });
    },

    stats(): SlhDsaSigningPoolStats {
      return Object.freeze({
        threads: pool.length,
        running: pool.filter((thread) => thread.job !== undefined).length,
        queued,
        signed,
        refused,
      });
    },

    close(): Promise<void> {
      if (closed !== undefined) return closed;
      closing = true;
      closed = new Promise<void>((resolve) => {
        drained = resolve;
        dispatch();
      }).then(async () => {
        const threadsLeft = pool.splice(0);
        await Promise.all(threadsLeft.map((thread) => thread.worker.terminate()));
      });
      return closed;
    },
  });
}

/** The error `fn` throws. */
function asError(fn: () => never): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  return new Error('unreachable');
}
