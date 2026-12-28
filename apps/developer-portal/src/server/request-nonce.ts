import { AsyncLocalStorage } from 'node:async_hooks';

const storage = new AsyncLocalStorage<string>();

/** Run `fn` as the making of the answer whose inline scripts carry `nonce`. */
export function withAnswerNonce<T>(nonce: string, fn: () => T): T {
  return storage.run(nonce, fn);
}

/**
 * The script nonce of the answer being made (`headers.ts`), for the router
 * Start creates itself; `undefined` outside `handler.ts`, as in `vite dev`,
 * which sends no policy.
 */
export function answerNonce(): string | undefined {
  return storage.getStore();
}
