#!/usr/bin/env node
/**
 * Replays protocol flows with delurio, once QAUTH_GRAPH_ALLOW_WRITES=1 confirms that the server may be
 * written to (#565): a replay creates users and clients, and `delurio replay` does not ask first.
 *
 *   pnpm nx run graphs:replay -- <flow id>... --project <id>
 *   pnpm nx run graphs:replay -- --bound --project <id>
 *
 * `--bound` replays every flow whose binding is for HTTP, in the order they need (`boundRuns`); CI's
 * `wire-suite` job runs that (#568). Every other argument goes to `delurio replay` as it was typed
 * (graphs/README.md, "Replaying a protocol flow"). Exit: delurio's own code, the highest one where it
 * ran more than once, and 2 without the confirmation.
 */
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import { boundRuns, flowsOf } from './flows.mjs';

const BOUND = '--bound';

function replay(args) {
  const delurio = dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json'));
  const { status, error } = spawnSync(
    process.execPath,
    [join(delurio, 'js/cli.js'), 'replay', ...args],
    { stdio: 'inherit' }
  );
  if (error !== undefined) throw error;
  return status ?? 2;
}

if (process.env.QAUTH_GRAPH_ALLOW_WRITES === '1') {
  const typed = process.argv.slice(2);
  const args = typed.filter((arg) => arg !== BOUND);
  const runs = typed.includes(BOUND) ? boundRuns(flowsOf()) : [[]];
  // A run that failed does not stop the next: one job reports every flow.
  process.exitCode = Math.max(...runs.map((flows) => replay([...flows, ...args])));
} else {
  console.error(
    'graphs:replay: refusing to start: a replay creates users and clients on the server at the address of graphs/bindings/server.binding.yaml. Set QAUTH_GRAPH_ALLOW_WRITES=1 to confirm that this server may be written to.'
  );
  process.exitCode = 2;
}
