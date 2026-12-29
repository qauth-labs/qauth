/**
 * Takes the state gallery of every UI graph that has a binding (#567, ADR-021 §3), with delurio's own
 * engine: every state of each flow that has a screen, on the running app, in light and dark at 360 and
 * 1280 pixels, scanned for WCAG 2.2 AA:
 *
 *   pnpm nx run ui-checks:gallery [-- [--copy <broken copy>] [<flow id>...]]
 *
 * A flow whose binding names a folder of baselines (`gallery.baseline`) is held to the pictures there.
 * The others are captured and scanned, and compared with nothing: the pictures of every page would be
 * drawn again with each change to a shared component (README.md, "The state gallery"). delurio calls
 * those captures new and ends with 1, so what it reports of them is judged here.
 *
 * What the engine needs and what is sent is as for scripts/replay.mts. Everything goes to
 * dist/ui-checks/gallery: a folder for each flow with delurio's page of its captures (index.html) and
 * its reports, `a11y.json`, the accessibility findings by graph id and state, and `summary.md`, which is
 * the job's summary too in CI.
 *
 * `--copy` serves a broken copy of the fixture page (`GALLERY_COPIES` in fixtures/replay/server.ts), for
 * a look at what the gallery makes of it. `--update` makes the captures the baselines of the flows that
 * have them; `ui-checks:update-snapshots` runs it.
 *
 * Exit: 0 every state is captured, and each capture held to a baseline is that; 1 one is not; 2 it could
 * not run (Nx makes every failure 1). An accessibility finding is reported, and fails nothing here.
 */
import { appendFileSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';

import { load, shownIn } from '@delurio/cli/graph';

import { replay } from '../../../scripts/graph-bindings/delurio.mts';
import { GALLERY_COPIES, isGalleryCopy } from '../fixtures/replay/server.ts';
import { baselineOf, type BoundFlow, runsOf } from '../src/bindings.ts';
import {
  a11yOf,
  type FlowGallery,
  judge,
  readGallery,
  summaryOf,
} from '../src/gallery.ts';
import { WORKSPACE_ROOT } from '../src/registry.ts';
import {
  requireProject,
  selectFlows,
  startServers,
} from './replay-servers.mts';

const OUTPUT = join(WORKSPACE_ROOT, 'dist/ui-checks/gallery');

/** The states of a flow that have a screen: at most one walk leads to each. */
function screensOf({ folder }: BoundFlow): number {
  const { flow, ui } = load(folder);
  const nodes = Object.values(ui.nodes);
  return Object.keys(flow.states).filter((state) =>
    nodes.some((node) => shownIn(node, state))
  ).length;
}

async function main(): Promise<number> {
  const { values, positionals: named } = parseArgs({
    allowPositionals: true,
    options: {
      copy: { type: 'string' },
      update: { type: 'boolean', default: false },
    },
  });
  const { copy, update } = values;
  if (copy !== undefined && !isGalleryCopy(copy))
    throw new Error(
      `no copy is named ${copy}; there are: ${Object.keys(GALLERY_COPIES).join(', ')}`
    );
  if (copy !== undefined && update)
    throw new Error('a broken copy is no baseline: --copy or --update');
  requireProject();

  const isHeld = (flow: BoundFlow) => baselineOf(flow) !== undefined;
  const selected = selectFlows(named);
  const without = selected.flatMap(({ flows }) =>
    flows.filter((flow) => !isHeld(flow)).map(({ id }) => id)
  );
  if (update && named.length > 0 && without.length > 0)
    throw new Error(
      `the binding names no gallery.baseline: ${without.join(', ')}`
    );
  // A run is held to its baselines or is not, as delurio has one exit code for all of it.
  const runs = selected.flatMap(({ graphs, flows }) =>
    (update ? [true] : [true, false]).flatMap((held) =>
      runsOf(
        flows.filter((flow) => isHeld(flow) === held),
        screensOf
      ).map((run) => ({ graphs, flows: run, held }))
    )
  );
  if (runs.length === 0) throw new Error('no flow has baselines to update');

  rmSync(OUTPUT, { recursive: true, force: true });
  mkdirSync(OUTPUT, { recursive: true });
  const galleries: FlowGallery[] = [];
  const problems: string[] = [];
  let status = 0;
  const servers = await startServers(
    runs.flatMap(({ flows }) => flows),
    copy
  );
  try {
    for (const { graphs, flows, held } of runs) {
      const args = [
        ...flows.map(({ id }) => id),
        '--gallery',
        ...(update ? ['--update-baselines'] : []),
        '--out',
        OUTPUT,
      ];
      const code = await replay(args, {
        // delurio reads the folder called `graphs` where it runs.
        cwd: dirname(graphs),
        retries: process.env['CI'] === 'true' ? 1 : 0,
      });
      const read: FlowGallery[] = [];
      for (const flow of flows) {
        const baseline = update ? undefined : baselineOf(flow);
        try {
          read.push(
            readGallery(
              flow.id,
              join(OUTPUT, flow.id),
              baseline === undefined
                ? undefined
                : { baseline, matched: code === 0 }
            )
          );
        } catch (error) {
          // A run that could not take the gallery says so below.
          if (code !== 0 && code !== 1) continue;
          status = 2;
          problems.push(
            `${flow.id}: its gallery cannot be read: ${error instanceof Error ? error.message : String(error)}`
          );
        }
      }
      const verdict = judge(code, held, read);
      status = Math.max(status, verdict.status);
      problems.push(...verdict.problems);
      galleries.push(...read);
    }
  } finally {
    await servers.close();
  }

  const summary = summaryOf(galleries, problems);
  writeFileSync(
    join(OUTPUT, 'a11y.json'),
    `${JSON.stringify(a11yOf(galleries), null, 2)}\n`
  );
  writeFileSync(join(OUTPUT, 'summary.md'), summary);
  const job = process.env['GITHUB_STEP_SUMMARY'];
  if (job) appendFileSync(job, summary);
  console.log(summary);
  return status;
}

main().then(
  (status) => {
    process.exitCode = status;
  },
  (error: unknown) => {
    console.error(
      `ui-checks:gallery: ${error instanceof Error ? error.message : String(error)}`
    );
    process.exitCode = 2;
  }
);
