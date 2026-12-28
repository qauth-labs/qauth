/**
 * The bindings of the UI graphs (#566): which flows a browser replay can walk, and what a binding
 * says once the shared one it extends is read under it.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { z } from 'zod';

import { UI_CHECKS_ROOT, WORKSPACE_ROOT } from './registry.ts';

/** What every binding of a flow with screens extends. */
export const APPS_BINDING = join(WORKSPACE_ROOT, 'graphs/bindings/apps.binding.yaml');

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
  events: z.record(z.string(), z.array(actionSchema)).default({}),
  states: z.record(z.string(), z.looseObject({ text: z.string().optional() })).default({}),
  scenarios: z
    .record(
      z.string(),
      z.looseObject({ open: z.string().optional(), setup: z.array(actionSchema).default([]) })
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
  const { binding: base, files } = readBinding(resolve(dirname(file), own.extends));
  return {
    binding: {
      ...base,
      ...own,
      apps: { ...base.apps, ...own.apps },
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

const replaySchema = z.looseObject({
  schema: z.literal('delurio-replay/0'),
  walks: z.array(z.looseObject({ status: z.string() })),
});

/**
 * Whether the walks of a flow's `replay.json` that did not pass are only the ones its binding has no
 * scenario for, and at least one walk did pass.
 */
export function onlyUnbound(text: string): boolean {
  const statuses = replaySchema.parse(JSON.parse(text)).walks.map(({ status }) => status);
  return (
    statuses.includes('pass') && statuses.every((status) => ['pass', 'not bound'].includes(status))
  );
}

/** Whether a binding extends the apps' one, at any depth. A parent not written yet extends nothing. */
function extendsApps(file: string): boolean {
  if (file === APPS_BINDING) return true;
  if (!existsSync(file)) return false;
  const { extends: parent } = bindingSchema.parse(readYaml(readFileSync(file, 'utf8')));
  return parent !== undefined && extendsApps(resolve(dirname(file), parent));
}

export interface BoundFlow {
  readonly id: string;
  /** The flow's folder. */
  readonly folder: string;
}

/**
 * The flows of a folder of graphs that a browser replay walks: those with a `ui.yaml` and a
 * `binding.yaml` that extends the apps' one. A binding that extends the server's is replayed over
 * HTTP, even where its flow has screens (core.authorization), and is not this project's.
 */
export function boundFlows(graphs: string): BoundFlow[] {
  return readdirSync(graphs, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name === 'binding.yaml')
    .map((entry) => entry.parentPath)
    .filter(
      (folder) => existsSync(join(folder, 'ui.yaml')) && extendsApps(join(folder, 'binding.yaml'))
    )
    .sort()
    .map((folder) => {
      const { flow } = readBinding(join(folder, 'binding.yaml')).binding;
      if (flow === undefined) throw new Error(`${folder}/binding.yaml names no flow`);
      return { id: flow, folder };
    });
}
