import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { vi } from 'vitest';

/**
 * TEST SUPPORT — what a flow test brings about and no request can: a store that fails at one call, and
 * a change another request makes between two calls of one request. Each lasts for one call and is undone
 * by `vi.restoreAllMocks()`; every other call reaches the real store.
 */

type Method = (...args: unknown[]) => unknown;

/** The error a client gives when its server is gone. */
const gone = () => new Error('the flow test took this store away');

function methodOf(
  owner: object,
  method: string
): { methods: Record<string, Method>; real: Method } {
  const methods = owner as Record<string, Method>;
  // A fault of this method that a walk before left behind is over.
  const current = defined(methods[method]);
  if (vi.isMockFunction(current)) current.mockRestore();
  return { methods, real: defined(methods[method]).bind(owner) };
}

/** Runs `change` once, right before the next call of a method that `when` takes; the call then runs as it is. */
export function before<T extends object>(
  owner: T,
  method: keyof T & string,
  change: () => Promise<unknown>,
  when: () => Promise<boolean> = () => Promise.resolve(true)
): void {
  const { methods, real } = methodOf(owner, method);
  let changed = false;
  vi.spyOn(methods, method).mockImplementation(async (...args) => {
    if (!changed && (await when())) {
      changed = true;
      await change();
    }
    return real(...args);
  });
}

/** Fails one call of a method: the first after `after` others that `when` takes. */
export function failOnce<T extends object>(
  owner: T,
  method: keyof T & string,
  {
    after = 0,
    when = () => true,
  }: { after?: number; when?: (...args: unknown[]) => boolean } = {}
): { readonly failed: () => boolean } {
  const { methods, real } = methodOf(owner, method);
  let left = after;
  let failed = false;
  vi.spyOn(methods, method).mockImplementation((...args) => {
    if (failed || !when(...args)) return real(...args);
    if (left > 0) {
      left -= 1;
      return real(...args);
    }
    failed = true;
    return Promise.reject(gone());
  });
  return { failed: () => failed };
}

/** Fails one `MULTI` of Redis when it is executed: the first after `after` others. */
export function failTransactionOnce(
  redis: FastifyInstance['redis'],
  { after = 0 }: { after?: number } = {}
): { readonly failed: () => boolean } {
  const { methods, real } = methodOf(redis, 'multi');
  let left = after;
  let failed = false;
  vi.spyOn(methods, 'multi').mockImplementation((...args) => {
    const transaction = real(...args) as { exec: () => Promise<unknown> };
    if (!failed && left === 0) {
      failed = true;
      transaction.exec = () => Promise.reject(gone());
    } else if (left > 0) left -= 1;
    return transaction;
  });
  return { failed: () => failed };
}

/** Fails one `MULTI` of Redis when it is executed: the first with `command` on a key that holds `key`. */
export function failTransactionWith(
  redis: FastifyInstance['redis'],
  command: string,
  key: string
): { readonly failed: () => boolean } {
  const { methods, real } = methodOf(redis, 'multi');
  let failed = false;
  vi.spyOn(methods, 'multi').mockImplementation((...args) => {
    const transaction = real(...args) as Record<string, Method>;
    const queue = methodOf(transaction, command).real;
    transaction[command] = (...given) => {
      if (!failed && keyHolds(key)(given[0])) {
        failed = true;
        transaction['exec'] = () => Promise.reject(gone());
      }
      return queue(...given);
    };
    return transaction;
  });
  return { failed: () => failed };
}

/** Whether a Redis command's first argument, its key, holds `part`. */
export const keyHolds =
  (part: string) =>
  (key: unknown): boolean =>
    typeof key === 'string' && key.includes(part);
