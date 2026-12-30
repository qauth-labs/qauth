/**
 * Replays every UI graph that has a binding with delurio's own engine (#566), and says what the
 * walks reached:
 *
 *   pnpm nx run ui-checks:replay [-- [--here] [--copy <broken copy>] [<flow id>...]]
 *
 * It starts the effect stub, the fixture page and the check server of each app a binding opens
 * (pages.json), runs `delurio replay` on the flows of each folder
 * of graphs, and then `delurio coverage` on what it wrote. The reports go to dist/ui-checks/replay:
 * replay.md, replay.json and coverage.json of each flow, and coverage.txt. `--copy` serves a broken
 * copy of the fixture page (fixtures/replay/server.ts), which the replay must fail.
 *
 * delurio's engine runs at delur.io and walks the pages from there, through a connection this
 * machine opens. With `--here`, as in CI, delurio fetches the engine and walks them on this machine, in its own
 * Chromium. Both need a project at delur.io (DELURIO_PROJECT) and a person signed in with
 * `pnpm exec delurio login`, or in CI the token that is signed for the job; README.md ("Running a replay") lists what is
 * sent. Without them, the walk of e2e/self-test-replay.e2e.ts checks the fixture page here.
 *
 * delurio walks a flow's main story and the way to each of its exits, and calls an exit no scenario of
 * the binding leads to a failure. Here it is one no walk reached, like any other state.
 *
 * Exit: 0 every step matched, 1 one did not, 2 it could not run (Nx makes every failure 1). A state no walk reached is
 * printed, and fails nothing here: CI's `graphs-coverage` job names it (scripts/graph-ci).
 */
import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';

import {
  DELURIO,
  ENDED_AFTER_REPORTS,
  isReported,
  replay,
} from '../../../scripts/graph-bindings/delurio.mts';
import { COPIES, isCopy } from '../fixtures/replay/server.ts';
import { onlyUnbound, runsOf } from '../src/bindings.ts';
import { WORKSPACE_ROOT } from '../src/registry.ts';
import {
  requireProject,
  selectFlows,
  startServers,
} from './replay-servers.mts';

const OUTPUT = join(WORKSPACE_ROOT, 'dist/ui-checks/replay');

function filesNamed(name: string, folder: string): string[] {
  return readdirSync(folder, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === name)
    .map((entry) => join(entry.parentPath, entry.name));
}

async function main(): Promise<number> {
  const { values, positionals: named } = parseArgs({
    allowPositionals: true,
    options: { copy: { type: 'string' }, here: { type: 'boolean' } },
  });
  const { copy, here } = values;
  if (copy !== undefined && !isCopy(copy)) {
    throw new Error(
      `no copy is named ${copy}; there are: ${Object.keys(COPIES).join(', ')}`
    );
  }
  requireProject();
  const folders = selectFlows(named);
  const bound = folders.flatMap(({ flows }) => flows);

  rmSync(OUTPUT, { recursive: true, force: true });
  mkdirSync(OUTPUT, { recursive: true });
  const servers = await startServers(bound, copy);
  try {
    let status = 0;
    const runs = folders.flatMap(({ graphs, flows }) =>
      runsOf(flows).map((run) => ({ graphs, flows: run }))
    );
    for (const [at, { graphs, flows }] of runs.entries()) {
      // delurio reads the folder called `graphs` where it runs.
      const out = join(OUTPUT, String(at));
      const args = [
        ...flows.map(({ id }) => id),
        ...(here ? ['--here'] : []),
        '--out',
        out,
      ];
      const retries = process.env['CI'] === 'true' ? 1 : 0;
      const code = await replay(args, {
        cwd: dirname(graphs),
        retries,
        reported: (since) =>
          flows.every(({ id }) => isReported(join(out, id), since)),
      });
      const texts = filesNamed('replay.json', out).map((file) =>
        readFileSync(file, 'utf8')
      );
      const judged = code === 1 || code === ENDED_AFTER_REPORTS;
      const unbound =
        judged && texts.length === flows.length && texts.every(onlyUnbound);
      if (unbound)
        console.log(
          'every walk with a binding matched; the rest is listed below'
        );
      status = Math.max(status, unbound ? 0 : judged ? 1 : code);
    }
    const reports = filesNamed('coverage.json', OUTPUT).flatMap((file) => [
      '--report',
      file,
    ]);
    if (reports.length > 0) {
      const [file = '', ...delurio] = DELURIO;
      const coverage = spawnSync(
        file,
        [
          ...delurio,
          'coverage',
          ...bound.map(({ folder }) => folder),
          ...reports,
        ],
        { encoding: 'utf8' }
      );
      writeFileSync(
        join(OUTPUT, 'coverage.txt'),
        coverage.stdout + coverage.stderr
      );
      console.log(coverage.stdout + coverage.stderr);
    }
    return status;
  } finally {
    await servers.close();
  }
}

main().then(
  (status) => {
    process.exitCode = status;
  },
  (error: unknown) => {
    console.error(
      `ui-checks:replay: ${error instanceof Error ? error.message : String(error)}`
    );
    process.exitCode = 2;
  }
);
