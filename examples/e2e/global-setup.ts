import type { TestProject } from 'vitest/node';

import { Stack } from './stack.js';

/**
 * One stack for the whole run: started before the first example's test, and
 * stopped, with its volumes, after the last.
 */
export default async function setup(
  project: TestProject
): Promise<() => Promise<void>> {
  const { stack, info } = await Stack.start();
  project.provide('stack', info);
  return async () => {
    await stack.stop();
  };
}
