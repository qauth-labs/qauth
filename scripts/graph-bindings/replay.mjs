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
 * (graphs/README.md, "Replaying a protocol flow").
 *
 * Exit: delurio's own code, and 2 without the confirmation. With `--bound` the highest code of its
 * runs, where a run whose only gaps are exits without a walk is 0 (outcome.mjs).
 */
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import { boundRuns, flowsOf } from './flows.mjs';
import { outcomeOf } from './outcome.mjs';

const BOUND = '--bound';
/** delurio's code for a replay that ran and did not match; 2 is one that could not run. */
const DID_NOT_MATCH = 1;
/** Where delurio writes the reports without `--out`. */
const REPORTS = '.delurio/replay';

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

/** One run of `--bound`: delurio's code, or 0 where all that is missing is a walk to an exit. */
function replayBound(flows, args) {
  const since = Date.now();
  const code = replay([...flows, ...args]);
  if (code !== DID_NOT_MATCH) return code;
  const at = args.findIndex((arg) => arg === '--out' || arg.startsWith('--out='));
  const out = at === -1 ? REPORTS : (args[at].split('=')[1] ?? args[at + 1]);
  const outcomes = flows.map((id) => ({ id, ...outcomeOf(join(out, id), since) }));
  for (const { id, says } of outcomes) console.log(`graphs:replay: ${id}: ${says}`);
  return outcomes.every(({ ok }) => ok) ? 0 : code;
}

if (process.env.QAUTH_GRAPH_ALLOW_WRITES === '1') {
  const typed = process.argv.slice(2);
  const args = typed.filter((arg) => arg !== BOUND);
  // A run that failed does not stop the next: one job reports every flow.
  process.exitCode = typed.includes(BOUND)
    ? Math.max(...boundRuns(flowsOf()).map((flows) => replayBound(flows, args)))
    : replay(args);
} else {
  console.error(
    'graphs:replay: refusing to start: a replay creates users and clients on the server at the address of graphs/bindings/server.binding.yaml. Set QAUTH_GRAPH_ALLOW_WRITES=1 to confirm that this server may be written to.'
  );
  process.exitCode = 2;
}
