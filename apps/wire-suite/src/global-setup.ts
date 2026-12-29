import type { TestProject } from 'vitest/node';

import { readWireConfig } from './config';
import { signUpRunAccount } from './fixtures/sign-up';
import type { ProvidedAccount } from './fixtures/users';

/** Where the run keeps its one sign-up, whichever Vitest project's setup asks first. */
const SIGN_UP = Symbol.for('qauth.wire-suite.sign-up');

type RunState = { [SIGN_UP]?: Promise<ProvidedAccount> };

/**
 * Vitest global setup for the wire suite.
 *
 * Runs before any test file is collected. A configuration problem — above all
 * a missing `QAUTH_WIRE_ALLOW_WRITES=1` — throws here, so the run stops before
 * it sends a request.
 *
 * Then it signs up the run's one account (`fixtures/users.ts` says why one)
 * and hands it to the tests. A target it cannot sign up at does not stop the
 * run: the reason goes to the tests instead, and each test that signs in fails
 * with it.
 *
 * Vitest may run this once for each of its projects; the sign-up happens once.
 */
export default async function setup(project: TestProject): Promise<void> {
  const config = readWireConfig();
  const run = globalThis as RunState;
  if (run[SIGN_UP] === undefined) {
    console.log(
      `wire-suite: target ${config.baseUrl} (admin ${config.adminUrl})`
    );
    run[SIGN_UP] = signUpRunAccount().then(
      (user) => ({ user }),
      (error: unknown) => {
        const missing = error instanceof Error ? error.message : String(error);
        console.warn(`wire-suite: no account for this run: ${missing}`);
        return { missing };
      }
    );
  }
  project.provide('wireAccount', await run[SIGN_UP]);
}
