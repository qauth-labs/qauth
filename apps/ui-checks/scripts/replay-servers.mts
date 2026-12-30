/**
 * What delurio's engine meets on this machine, for `ui-checks:replay` (#566) and `ui-checks:gallery`
 * (#567): the flows asked for, the project the run is for, and the effect stub, the fixture page and
 * the check servers their bindings open.
 */
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { readDomain } from '../effect-stub/operations.ts';
import {
  EFFECT_STUB_PORT,
  startEffectStub,
  writeExamples,
} from '../effect-stub/server.ts';
import {
  type CopyName,
  type GalleryCopyName,
  startFixture,
} from '../fixtures/replay/server.ts';
import {
  type BoundFlow,
  boundFlows,
  GRAPHS_FOLDERS,
  openedApps,
  readBinding,
} from '../src/bindings.ts';
import {
  loadPages,
  type RegisteredApp,
  UI_CHECKS_ROOT,
  WORKSPACE_ROOT,
} from '../src/registry.ts';

const FIXTURE_GRAPHS = join(UI_CHECKS_ROOT, 'fixtures/replay/graphs');
/** Where graphs/bindings/effects.binding.yaml (`data`) reads what the stub answers with. */
const EXAMPLES = join(WORKSPACE_ROOT, 'dist/ui-checks/replay/effect-stub.json');

export interface Running {
  close(): Promise<void>;
}

/** The flows of one folder of graphs, which delurio reads in one run. */
export interface FlowsOfFolder {
  readonly graphs: string;
  readonly flows: readonly BoundFlow[];
}

/** Throws unless DELURIO_PROJECT names the project delurio's engine runs for. */
export function requireProject(): void {
  if (process.env['DELURIO_PROJECT']) return;
  throw new Error(
    "DELURIO_PROJECT is not set: delurio's engine runs at delur.io, for a project there and a person " +
      'signed in with `pnpm exec delurio login` (apps/ui-checks/README.md, "Replaying the UI graphs")'
  );
}

/** The bound flows with these ids, by their folder of graphs; every one of them when none is named. */
export function selectFlows(named: readonly string[]): FlowsOfFolder[] {
  const folders = GRAPHS_FOLDERS.map((graphs) => ({
    graphs,
    flows: boundFlows(graphs).filter(
      ({ id }) => named.length === 0 || named.includes(id)
    ),
  })).filter(({ flows }) => flows.length > 0);
  const found = new Set(
    folders.flatMap(({ flows }) => flows.map(({ id }) => id))
  );
  const unknown = named.filter((id) => !found.has(id));
  if (unknown.length > 0)
    throw new Error(`no UI graph with a binding is ${unknown.join(' or ')}`);
  return folders;
}

/** How long an app may take to build and answer. */
const START_LIMIT = 180_000;

const answers = (url: string): Promise<boolean> =>
  fetch(url).then(
    ({ ok }) => ok,
    () => false
  );

/** Builds an app and starts its check server, as the browser checks do. */
async function startApp({ project, server }: RegisteredApp): Promise<Running> {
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

/**
 * Starts the effect stub, the fixture page or the broken copy named, and the check server of each app
 * the flows' bindings open (pages.json). The caller closes them; what started ends when one does not.
 */
export async function startServers(
  flows: readonly BoundFlow[],
  copy?: CopyName | GalleryCopyName
): Promise<Running> {
  // An open server keeps the process alive: whatever fails from here on, the ones that started end.
  const started: Running[] = [];
  const close = async () => {
    await Promise.all(started.map((server) => server.close()));
  };
  try {
    const stub = await startEffectStub({
      domains: [readDomain(join(FIXTURE_GRAPHS, 'domain'))],
      port: EFFECT_STUB_PORT,
    });
    started.push(stub);
    writeExamples(stub, EXAMPLES);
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
      flows.flatMap(({ folder }) => openedApps(join(folder, 'binding.yaml')))
    );
    const served = loadPages().apps.filter(({ server }) =>
      opened.has(server.url)
    );
    const servers = await Promise.allSettled(served.map(startApp));
    for (const app of servers)
      if (app.status === 'fulfilled') started.push(app.value);
    for (const app of servers) if (app.status === 'rejected') throw app.reason;
    return { close };
  } catch (error) {
    await close();
    throw error;
  }
}
