import { AsyncLocalStorage } from 'node:async_hooks';
import { Socket } from 'node:net';

/**
 * The credential adapter kit's guard on the network (#1657): while an adapter
 * runs, a call of the global `fetch` and every connection Node opens (through
 * `node:http`, `node:https`, `node:net`, `node:tls` or a package on top of
 * them) is refused and counted. An adapter's calls go through `context.egress`.
 *
 * Only what the adapter does is refused. The platform its author brings may be
 * a server of its own, reached over the network, and so may anything else in
 * the same process. A datagram or a child process gets past the guard.
 *
 * It lives under `src/testing/`, because it replaces what server code must not
 * touch.
 *
 * @experimental
 */

/**
 * The guard of one run.
 *
 * @experimental
 */
export interface NetworkGuard {
  /** Run `work` as the adapter's: each connection it opens is refused. */
  run<T>(work: () => Promise<T>): Promise<T>;
  /** Run `work` as the platform's: it may open connections. */
  exempt<T>(work: () => Promise<T>): Promise<T>;
  /** How often this run's adapter went for the network itself. */
  calls(): number;
  /** Lower the guard. What it replaced comes back with the last one. */
  restore(): void;
}

/** The run a call belongs to, across its awaits. */
const runs = new AsyncLocalStorage<{ count: number }>();

/** How many guards are up, and what the first of them replaced. */
let active = 0;
let replaced:
  | {
      readonly fetch: typeof fetch;
      readonly connect: typeof Socket.prototype.connect;
      readonly guardedFetch: typeof fetch;
    }
  | undefined;

const refusal = () =>
  new Error('the network is refused here: send through context.egress');

function raise(): void {
  active += 1;
  if (active > 1) return;
  // Kept to be put back, and called with the socket it was called on.
  // oxlint-disable-next-line typescript/unbound-method -- called with `apply`
  const { connect } = Socket.prototype;
  const original = { fetch: globalThis.fetch, connect };
  const guardedFetch: typeof fetch = (...call) => {
    const run = runs.getStore();
    if (run === undefined) return original.fetch(...call);
    run.count += 1;
    return Promise.reject(refusal());
  };
  replaced = { ...original, guardedFetch };
  globalThis.fetch = guardedFetch;
  Socket.prototype.connect = function refusedConnect(
    this: Socket,
    ...call: unknown[]
  ) {
    const run = runs.getStore();
    if (run === undefined)
      return Reflect.apply(original.connect, this, call) as Socket;
    run.count += 1;
    // As a connection fails: once its caller had time to listen for it.
    process.nextTick(() => this.destroy(refusal()));
    return this;
  } as typeof Socket.prototype.connect;
}

function lower(): void {
  active -= 1;
  if (active > 0 || replaced === undefined) return;
  // The sign-in kit replaces `fetch` too. Where it did so after this guard, or
  // put its own original back before it, what is there is not this guard's.
  if (globalThis.fetch === replaced.guardedFetch)
    globalThis.fetch = replaced.fetch;
  Socket.prototype.connect = replaced.connect;
  replaced = undefined;
}

/**
 * Put the guard up. Guards nest, and runs that overlap each count their own
 * calls.
 *
 * @experimental
 */
export function guardNetwork(): NetworkGuard {
  const counter = { count: 0 };
  let lowered = false;
  raise();
  return {
    run: (work) => runs.run(counter, work),
    exempt: (work) => runs.exit(work),
    calls: () => counter.count,
    restore: () => {
      if (lowered) return;
      lowered = true;
      lower();
    },
  };
}
