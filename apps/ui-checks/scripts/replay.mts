/**
 * Replays every UI graph that has a binding with delurio's own engine (#566), and says what the
 * walks reached:
 *
 *   pnpm nx run ui-checks:replay [-- [--copy <broken copy>] [<flow id>...]]
 *
 * It starts the effect stub and the fixture page, runs `delurio replay` on the flows of each folder
 * of graphs, and then `delurio coverage` on what it wrote. The reports go to dist/ui-checks/replay:
 * replay.md, replay.json and coverage.json of each flow, and coverage.txt. `--copy` serves a broken
 * copy of the fixture page (fixtures/replay/server.ts), which the replay must fail.
 *
 * delurio's engine runs at delur.io and walks the pages from there, through a connection this
 * machine opens. So it needs a project there (DELURIO_PROJECT) and a person signed in with
 * `pnpm exec delurio login`, or in CI the token GitHub signs for the job; README.md ("Running a replay") lists what is sent. Without them, the walk
 * of e2e/self-test-replay.e2e.ts checks the fixture page here.
 *
 * Exit: 0 every step matched, 1 one did not, 2 it could not run (Nx makes every failure 1). A state no walk reached is
 * printed, and fails nothing here: CI's `graphs-coverage` job fails on it (scripts/graph-ci).
 */
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';

import { readDomain } from '../effect-stub/operations.ts';
import { EFFECT_STUB_PORT, startEffectStub, writeExamples } from '../effect-stub/server.ts';
import { COPIES, isCopy, startFixture } from '../fixtures/replay/server.ts';
import { boundFlows, GRAPHS_FOLDERS, readBinding } from '../src/bindings.ts';
import { UI_CHECKS_ROOT, WORKSPACE_ROOT } from '../src/registry.ts';

const OUTPUT = join(WORKSPACE_ROOT, 'dist/ui-checks/replay');
const FIXTURE_GRAPHS = join(UI_CHECKS_ROOT, 'fixtures/replay/graphs');
const DELURIO = join(
  dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json')),
  'js/cli.js'
);

function filesNamed(name: string, folder: string): string[] {
  return readdirSync(folder, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === name)
    .map((entry) => join(entry.parentPath, entry.name));
}

async function main(): Promise<number> {
  const { values, positionals: named } = parseArgs({
    allowPositionals: true,
    options: { copy: { type: 'string' } },
  });
  const { copy } = values;
  if (copy !== undefined && !isCopy(copy)) {
    throw new Error(`no copy is named ${copy}; there are: ${Object.keys(COPIES).join(', ')}`);
  }
  if (!process.env['DELURIO_PROJECT']) {
    throw new Error(
      'DELURIO_PROJECT is not set: the replay runs at delur.io, for a project there and a person ' +
        'signed in with `pnpm exec delurio login` (apps/ui-checks/README.md, "Replaying the UI graphs")'
    );
  }
  const folders = GRAPHS_FOLDERS.map((graphs) => ({
    graphs,
    flows: boundFlows(graphs).filter(({ id }) => named.length === 0 || named.includes(id)),
  })).filter(({ flows }) => flows.length > 0);
  const bound = folders.flatMap(({ flows }) => flows);
  const unknown = named.filter((id) => !bound.some((flow) => flow.id === id));
  if (unknown.length > 0) throw new Error(`no UI graph with a binding is ${unknown.join(' or ')}`);

  rmSync(OUTPUT, { recursive: true, force: true });
  mkdirSync(OUTPUT, { recursive: true });
  // An open server keeps the process alive: whatever fails from here on, the ones that started end.
  const started: { close(): Promise<void> }[] = [];
  try {
    const stub = await startEffectStub({
      domains: [readDomain(join(FIXTURE_GRAPHS, 'domain'))],
      port: EFFECT_STUB_PORT,
    });
    started.push(stub);
    writeExamples(stub, join(OUTPUT, 'effect-stub.json'));
    const { apps } = readBinding(join(FIXTURE_GRAPHS, 'revoke-consent/binding.yaml')).binding;
    started.push(
      await startFixture({
        api: stub.origin,
        port: Number(new URL(apps['fixture'] ?? '').port),
        copy,
      })
    );
    let status = 0;
    for (const [at, { graphs, flows }] of folders.entries()) {
      // delurio reads the folder called `graphs` where it runs.
      const replay = spawn(
        process.execPath,
        [DELURIO, 'replay', ...flows.map(({ id }) => id), '--out', join(OUTPUT, String(at))],
        { cwd: dirname(graphs), stdio: 'inherit' }
      );
      const [code] = (await once(replay, 'exit')) as [number | null];
      status = Math.max(status, code ?? 2);
    }
    const reports = filesNamed('coverage.json', OUTPUT).flatMap((file) => ['--report', file]);
    if (reports.length > 0) {
      const coverage = spawnSync(
        process.execPath,
        [DELURIO, 'coverage', ...bound.map(({ folder }) => folder), ...reports],
        { encoding: 'utf8' }
      );
      writeFileSync(join(OUTPUT, 'coverage.txt'), coverage.stdout + coverage.stderr);
      console.log(coverage.stdout + coverage.stderr);
    }
    return status;
  } finally {
    await Promise.all(started.map((server) => server.close()));
  }
}

main().then(
  (status) => {
    process.exitCode = status;
  },
  (error: unknown) => {
    console.error(`ui-checks:replay: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 2;
  }
);
