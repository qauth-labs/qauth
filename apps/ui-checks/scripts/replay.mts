/**
 * Replays every UI graph that has a binding with delurio's own engine (#566), and says what the
 * walks reached:
 *
 *   pnpm nx run ui-checks:replay [-- [--copy <broken copy>] [<flow id>...]]
 *
 * It starts the effect stub, the fixture page and the check server of each app a binding opens
 * (pages.json), runs `delurio replay` on the flows of each folder
 * of graphs, and then `delurio coverage` on what it wrote. The reports go to dist/ui-checks/replay:
 * replay.md, replay.json and coverage.json of each flow, and coverage.txt. `--copy` serves a broken
 * copy of the fixture page (fixtures/replay/server.ts), which the replay must fail.
 *
 * delurio's engine runs at delur.io and walks the pages from there, through a connection this
 * machine opens. So it needs a project there (DELURIO_PROJECT) and a person signed in with
 * `pnpm exec delurio login`, or in CI the token GitHub signs for the job; README.md ("Running a replay") lists what is sent. Without them, the walk
 * of e2e/self-test-replay.e2e.ts checks the fixture page here.
 *
 * delurio walks a flow's main story and the way to each of its exits, and calls an exit no scenario of
 * the binding leads to a failure. Here it is one no walk reached, like any other state.
 *
 * Exit: 0 every step matched, 1 one did not, 2 it could not run (Nx makes every failure 1). A state no walk reached is
 * printed, and fails nothing here: CI's `graphs-coverage` job fails on it (scripts/graph-ci).
 */
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';

import {
  DELURIO,
  ENDED_AFTER_REPORTS,
  isReported,
  replay,
} from '../../../scripts/graph-bindings/delurio.mts';
import { readDomain } from '../effect-stub/operations.ts';
import {
  EFFECT_STUB_PORT,
  startEffectStub,
  writeExamples,
} from '../effect-stub/server.ts';
import { COPIES, isCopy, startFixture } from '../fixtures/replay/server.ts';
import {
  boundFlows,
  GRAPHS_FOLDERS,
  onlyUnbound,
  openedApps,
  readBinding,
  runsOf,
} from '../src/bindings.ts';
import {
  loadPages,
  type RegisteredApp,
  UI_CHECKS_ROOT,
  WORKSPACE_ROOT,
} from '../src/registry.ts';

const OUTPUT = join(WORKSPACE_ROOT, 'dist/ui-checks/replay');
const FIXTURE_GRAPHS = join(UI_CHECKS_ROOT, 'fixtures/replay/graphs');

function filesNamed(name: string, folder: string): string[] {
  return readdirSync(folder, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === name)
    .map((entry) => join(entry.parentPath, entry.name));
}

/** How long an app may take to build and answer. */
const START_LIMIT = 180_000;

/** Builds an app and starts its check server, as the browser checks do. */
async function startApp({
  project,
  server,
}: RegisteredApp): Promise<{ close(): Promise<void> }> {
  // A server already there may serve another checkout's build.
  if (await answers(server.url))
    throw new Error(`${server.url} is taken: ${project} needs it`);
  // A process group of its own, so that the shell's children end with it.
  const child = spawn(server.command, {
    cwd: join(WORKSPACE_ROOT, server.cwd),
    shell: true,
    detached: true,
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  const ended = once(child, 'close');
  const close = async () => {
    try {
      // The group, which may outlive the shell that started it.
      if (child.pid !== undefined) process.kill(-child.pid, 'SIGTERM');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error;
    }
    await ended;
  };
  for (
    const until = Date.now() + START_LIMIT;
    Date.now() < until;
    await sleep(250)
  ) {
    if (child.exitCode !== null) {
      await close();
      throw new Error(`${project}'s server ended with ${child.exitCode}`);
    }
    if (await answers(server.url)) return { close };
  }
  await close();
  throw new Error(`${project} did not answer at ${server.url}`);
}

const answers = (url: string): Promise<boolean> =>
  fetch(url).then(
    ({ ok }) => ok,
    () => false
  );

async function main(): Promise<number> {
  const { values, positionals: named } = parseArgs({
    allowPositionals: true,
    options: { copy: { type: 'string' } },
  });
  const { copy } = values;
  if (copy !== undefined && !isCopy(copy)) {
    throw new Error(
      `no copy is named ${copy}; there are: ${Object.keys(COPIES).join(', ')}`
    );
  }
  if (!process.env['DELURIO_PROJECT']) {
    throw new Error(
      'DELURIO_PROJECT is not set: the replay runs at delur.io, for a project there and a person ' +
        'signed in with `pnpm exec delurio login` (apps/ui-checks/README.md, "Replaying the UI graphs")'
    );
  }
  const folders = GRAPHS_FOLDERS.map((graphs) => ({
    graphs,
    flows: boundFlows(graphs).filter(
      ({ id }) => named.length === 0 || named.includes(id)
    ),
  })).filter(({ flows }) => flows.length > 0);
  const bound = folders.flatMap(({ flows }) => flows);
  const unknown = named.filter((id) => !bound.some((flow) => flow.id === id));
  if (unknown.length > 0)
    throw new Error(`no UI graph with a binding is ${unknown.join(' or ')}`);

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
    const { apps } = readBinding(
      join(FIXTURE_GRAPHS, 'revoke-consent/binding.yaml')
    ).binding;
    started.push(
      await startFixture({
        api: stub.origin,
        port: Number(new URL(apps['fixture'] ?? '').port),
        copy,
      })
    );
    const opened = new Set(
      bound.flatMap(({ folder }) => openedApps(join(folder, 'binding.yaml')))
    );
    const served = loadPages().apps.filter(({ server }) =>
      opened.has(server.url)
    );
    const servers = await Promise.allSettled(served.map(startApp));
    for (const app of servers)
      if (app.status === 'fulfilled') started.push(app.value);
    for (const app of servers) if (app.status === 'rejected') throw app.reason;
    let status = 0;
    const runs = folders.flatMap(({ graphs, flows }) =>
      runsOf(flows).map((run) => ({ graphs, flows: run }))
    );
    for (const [at, { graphs, flows }] of runs.entries()) {
      // delurio reads the folder called `graphs` where it runs.
      const out = join(OUTPUT, String(at));
      const args = [...flows.map(({ id }) => id), '--out', out];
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
    await Promise.all(started.map((server) => server.close()));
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
