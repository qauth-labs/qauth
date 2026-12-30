/**
 * The bindings of the UI graphs (#566): which flows a browser replay can walk, and what a binding
 * says once the shared one it extends is read under it.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import { load, shownIn } from '@delurio/cli/graph';
import { readYaml } from '@delurio/cli/yaml';
import { z } from 'zod';

import { UI_CHECKS_ROOT, WORKSPACE_ROOT } from './registry.ts';

/** What every binding of a flow with screens extends. */
export const APPS_BINDING = join(
  WORKSPACE_ROOT,
  'graphs/bindings/apps.binding.yaml'
);

/**
 * The folders of graphs a replay reads, each called `graphs`, as delurio looks for one: QAuth's own,
 * and the fixture page's.
 */
export const GRAPHS_FOLDERS = [
  join(WORKSPACE_ROOT, 'graphs'),
  join(UI_CHECKS_ROOT, 'fixtures/replay/graphs'),
];

const actionSchema = z.looseObject({
  run: z.array(z.union([z.string(), z.number()])).optional(),
});

/** The keys of a binding this project reads. delurio's schema holds the whole file (`graphs:check`). */
const bindingSchema = z.looseObject({
  kind: z.literal('binding'),
  flow: z.string().optional(),
  extends: z.string().optional(),
  apps: z.record(z.string(), z.string()).default({}),
  gallery: z
    .looseObject({
      themes: z
        .array(z.union([z.string(), z.looseObject({ name: z.string() })]))
        .optional(),
      widths: z.array(z.number()).optional(),
      baseline: z.string().optional(),
    })
    .default({}),
  events: z.record(z.string(), z.array(actionSchema)).default({}),
  states: z
    .record(
      z.string(),
      z.looseObject({
        text: z.string().optional(),
        /** The request the state waits for, and how it fails on the way through each `FAIL.<class>`. */
        call: z
          .union([
            z.string(),
            z.looseObject({ url: z.string(), method: z.string().optional() }),
          ])
          .optional(),
        fail: z
          .record(
            z.string(),
            z.union([
              z.string(),
              z.looseObject({ status: z.number().optional() }),
            ])
          )
          .optional(),
      })
    )
    .default({}),
  /** How many walks of a flow delurio makes at once. */
  parallel: z.union([z.literal(false), z.literal(2)]).optional(),
  scenarios: z
    .record(
      z.string(),
      z.looseObject({
        open: z.string().optional(),
        setup: z.array(actionSchema).default([]),
        walks: z.array(z.unknown()).default([]),
      })
    )
    .default({}),
});

export type Binding = z.infer<typeof bindingSchema>;
export type Action = z.infer<typeof actionSchema>;

/** A binding with the one it extends under it, map by map, and the files it was read from. */
export interface ReadBinding {
  readonly binding: Binding;
  readonly files: readonly string[];
}

export function readBinding(file: string): ReadBinding {
  const own = bindingSchema.parse(readYaml(readFileSync(file, 'utf8')));
  if (own.extends === undefined) return { binding: own, files: [file] };
  const { binding: base, files } = readBinding(
    resolve(dirname(file), own.extends)
  );
  return {
    binding: {
      ...base,
      ...own,
      apps: { ...base.apps, ...own.apps },
      gallery: { ...base.gallery, ...own.gallery },
      events: { ...base.events, ...own.events },
      states: { ...base.states, ...own.states },
      scenarios: { ...base.scenarios, ...own.scenarios },
    },
    files: [file, ...files],
  };
}

/** The addresses of the apps a flow's own binding names, as `{ceremonyApp}`: those its replay opens. */
export function openedApps(file: string): string[] {
  const { apps } = readBinding(file).binding;
  const text = readFileSync(file, 'utf8');
  return Object.entries(apps)
    .filter(([name]) => text.includes(`{${name}}`))
    .map(([, url]) => url);
}

/** What the state gallery (#567) must hold of a flow: a capture of each state, in each theme at each width. */
export interface Matrix {
  readonly states: readonly string[];
  readonly themes: readonly string[];
  readonly widths: readonly number[];
}

/** The states of a flow that have a screen, with the themes and the widths its binding asks for. */
export function matrixOf({ id, folder }: BoundFlow): Matrix {
  const { flow, ui } = load(folder);
  const nodes = Object.values(ui.nodes);
  const { themes, widths } = readBinding(join(folder, 'binding.yaml')).binding
    .gallery;
  if (!themes?.length || !widths?.length)
    throw new Error(`${id}: its binding names no themes or widths (gallery)`);
  return {
    states: Object.keys(flow.states).filter((state) =>
      nodes.some((node) => shownIn(node, state))
    ),
    themes: themes.map((theme) =>
      typeof theme === 'string' ? theme : theme.name
    ),
    widths,
  };
}

/**
 * The folder of the pictures a flow's state gallery (#567) is held to. A binding that names none
 * (`gallery.baseline`) has its states captured and scanned, and compared with nothing.
 */
export function baselineOf({ folder }: BoundFlow): string | undefined {
  const { baseline } = readBinding(join(folder, 'binding.yaml')).binding
    .gallery;
  return baseline === undefined ? undefined : resolve(folder, baseline);
}

const replaySchema = z.looseObject({
  schema: z.literal('delurio-replay/0'),
  walks: z.array(z.looseObject({ status: z.string() })),
});

/**
 * Whether the walks of a flow's `replay.json` that did not pass are only the ones its binding has no
 * scenario for, and at least one walk did pass.
 */
export function onlyUnbound(text: string): boolean {
  const statuses = replaySchema
    .parse(JSON.parse(text))
    .walks.map(({ status }) => status);
  return (
    statuses.includes('pass') &&
    statuses.every((status) => ['pass', 'not bound'].includes(status))
  );
}

/** Whether a binding extends the apps' one, at any depth. A parent not written yet extends nothing. */
function extendsApps(file: string): boolean {
  if (file === APPS_BINDING) return true;
  if (!existsSync(file)) return false;
  const { extends: parent } = bindingSchema.parse(
    readYaml(readFileSync(file, 'utf8'))
  );
  return parent !== undefined && extendsApps(resolve(dirname(file), parent));
}

export interface BoundFlow {
  readonly id: string;
  /** The flow's folder. */
  readonly folder: string;
}

/**
 * The most walks of one run. delur.io makes 200 in one, and none of a flow that comes after them, but it
 * also ends a run after 15 minutes, and the replay then starts again from its first flow. The account
 * console's walks take about 4.5 seconds each, so 200 of them end just before that or just after it.
 */
export const MAX_RUN_WALKS = 120;

const flowSchema = z.looseObject({
  states: z.record(z.string(), z.looseObject({ type: z.string().optional() })),
});

/** How many walks delurio plans for a flow: its main story, one to each end, and those its scenarios list. */
export function walksOf({ folder }: BoundFlow): number {
  const { states } = flowSchema.parse(
    readYaml(readFileSync(join(folder, 'flow.yaml'), 'utf8'))
  );
  const { scenarios } = readBinding(join(folder, 'binding.yaml')).binding;
  const ends = Object.values(states).filter(({ type }) => type === 'final');
  const listed = Object.values(scenarios).flatMap(({ walks }) => walks);
  return 1 + ends.length + listed.length;
}

/**
 * How much of a run a flow takes, in walks made one after another. A binding whose walks share nothing says
 * `parallel: 2`, and delurio walks two of them at once: nine flows of the admin console took 39 seconds in place of 65
 * on 2026-12-30. So a run full of such flows makes 200 walks, which is delur.io's most.
 */
export function shareOf(flow: BoundFlow): number {
  const { parallel } = readBinding(join(flow.folder, 'binding.yaml')).binding;
  return parallel === 2 ? Math.ceil(walksOf(flow) * 0.6) : walksOf(flow);
}

/**
 * The flows in as many runs as their walks need, in their order. A flow with more walks than a run
 * makes is refused here, as delur.io would leave its last ones out.
 */
export function runsOf(
  flows: readonly BoundFlow[],
  count: (flow: BoundFlow) => number = shareOf
): BoundFlow[][] {
  const runs: BoundFlow[][] = [];
  let left = 0;
  for (const flow of flows) {
    const walks = count(flow);
    if (walks > MAX_RUN_WALKS) {
      throw new Error(
        `${flow.id} has ${walks} walks, and a run makes at most ${MAX_RUN_WALKS}`
      );
    }
    if (walks > left) {
      runs.push([]);
      left = MAX_RUN_WALKS;
    }
    runs.at(-1)?.push(flow);
    left -= walks;
  }
  return runs;
}

/**
 * The flows of a folder of graphs that a browser replay walks: those with a `ui.yaml` and a
 * `binding.yaml` that extends the apps' one. A binding that extends the server's is replayed over
 * HTTP, and is not this project's.
 */
export function boundFlows(graphs: string): BoundFlow[] {
  return readdirSync(graphs, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === 'binding.yaml')
    .map((entry) => entry.parentPath)
    .filter(
      (folder) =>
        existsSync(join(folder, 'ui.yaml')) &&
        extendsApps(join(folder, 'binding.yaml'))
    )
    .sort()
    .map((folder) => {
      const { flow } = readBinding(join(folder, 'binding.yaml')).binding;
      if (flow === undefined)
        throw new Error(`${folder}/binding.yaml names no flow`);
      return { id: flow, folder };
    });
}
