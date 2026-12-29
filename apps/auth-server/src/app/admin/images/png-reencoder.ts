import { dirname, join } from 'node:path';
import { Worker } from 'node:worker_threads';

import {
  createRealmTurns,
  RealmTurnRefusedError,
} from '@qauth-labs/fastify-plugin-signer';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';

import {
  PNG_THREAD_TAG,
  PngImageError,
  type PngImageRules,
  type PngThreadAnswer,
  type PngThreadJob,
  type ReencodedPng,
} from './png-upload';

/**
 * The thread that checks and re-encodes uploaded pictures (`./png-upload.ts`).
 *
 * A picture of the largest dimensions takes a core for a second or more, which
 * on the event loop would hold every other request of the process. So one
 * thread does it, one picture at a time. The realms take turns: a realm has one
 * picture in work and a few waiting, and one more, or one that waited too
 * long, is refused with a `503` and `Retry-After`.
 *
 * The thread starts with the first picture and does not hold the process open
 * while it is idle. It gets an empty environment and a deadline for each
 * picture; past it the thread is ended, and the next picture starts another.
 */

/** The longest one picture may take, in ms. */
const PICTURE_DEADLINE_MS = 15_000;

/** The `Retry-After` of a refused picture, in seconds. */
const RETRY_AFTER_SECONDS = 5;

const turns = createRealmTurns({
  total: 1,
  perRealm: 1,
  queuePerRealm: 4,
  maxWaitMs: 10_000,
});

/** The thread's program: `png-upload.ts` from source, `png-reencode.js` beside the bundle. */
export function pngThreadProgram(moduleFile: string): string {
  return join(
    dirname(moduleFile),
    moduleFile.endsWith('.ts') ? 'png-upload.ts' : 'png-reencode.js'
  );
}

let thread: Worker | undefined;

function startedThread(): Worker {
  if (thread !== undefined) return thread;
  const started = new Worker(pngThreadProgram(__filename), {
    workerData: PNG_THREAD_TAG,
    env: {},
    execArgv: [],
    name: PNG_THREAD_TAG,
    resourceLimits: { maxOldGenerationSizeMb: 128 },
  });
  // Without a listener, an error of an idle thread would end the process.
  started.on('error', () => undefined);
  started.on('exit', () => {
    if (thread === started) thread = undefined;
  });
  thread = started;
  return started;
}

/** Have the thread work on one picture. */
function onThread(job: PngThreadJob): Promise<PngThreadAnswer> {
  const worker = startedThread();
  return new Promise<PngThreadAnswer>((resolve, reject) => {
    const settle = (): void => {
      clearTimeout(deadline);
      worker.off('message', answered);
      worker.off('error', failed);
      worker.off('exit', exited);
      worker.unref();
    };
    const answered = (answer: PngThreadAnswer): void => {
      settle();
      resolve(answer);
    };
    const failed = (cause: unknown): void => {
      settle();
      if (thread === worker) thread = undefined;
      void worker.terminate();
      reject(new Error('The picture thread failed', { cause }));
    };
    const exited = (code: number): void =>
      failed(new Error(`it exited (${code})`));
    const deadline = setTimeout(
      () => failed(new Error('past its deadline')),
      PICTURE_DEADLINE_MS
    );
    worker.on('message', answered);
    worker.on('error', failed);
    worker.on('exit', exited);
    worker.ref();
    worker.postMessage(job);
  });
}

/**
 * Check an uploaded picture and re-encode it, off the event loop.
 *
 * @throws PngImageError naming why the picture is refused
 * @throws TemporarilyUnavailableError when `realmId` has too many in work
 */
export async function reencodePngAside(
  realmId: string,
  bytes: Uint8Array,
  rules: PngImageRules
): Promise<ReencodedPng> {
  let leave: () => void;
  try {
    leave = await turns.enter(realmId);
  } catch (error) {
    if (!(error instanceof RealmTurnRefusedError)) throw error;
    throw new TemporarilyUnavailableError(RETRY_AFTER_SECONDS, {
      reason: 'pictures_busy',
    });
  }
  try {
    const answer = await onThread({ bytes, rules });
    if ('refusal' in answer) {
      throw new PngImageError(answer.refusal.reason, answer.refusal.message);
    }
    const { image } = answer.picture;
    // A clone of a Buffer is a plain Uint8Array.
    return {
      ...answer.picture,
      image: Buffer.from(image.buffer, image.byteOffset, image.byteLength),
    };
  } finally {
    leave();
  }
}
