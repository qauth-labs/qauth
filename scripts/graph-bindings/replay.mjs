#!/usr/bin/env node
/**
 * Replays protocol flows with delurio, once QAUTH_GRAPH_ALLOW_WRITES=1 confirms that the server may be
 * written to (#565): a replay creates users and clients, and `delurio replay` does not ask first.
 *
 *   pnpm nx run graphs:replay -- <flow id>... --project <id>
 *
 * Every argument goes to `delurio replay` as it was typed (graphs/README.md, "Replaying a protocol
 * flow"). Exit: delurio's own code, and 2 without the confirmation.
 */
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

if (process.env.QAUTH_GRAPH_ALLOW_WRITES === '1') {
  const delurio = dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json'));
  const args = [join(delurio, 'js/cli.js'), 'replay', ...process.argv.slice(2)];
  const { status, error } = spawnSync(process.execPath, args, { stdio: 'inherit' });
  if (error !== undefined) throw error;
  process.exitCode = status ?? 2;
} else {
  console.error(
    'graphs:replay: refusing to start: a replay creates users and clients on the server at the address of graphs/bindings/server.binding.yaml. Set QAUTH_GRAPH_ALLOW_WRITES=1 to confirm that this server may be written to.'
  );
  process.exitCode = 2;
}
