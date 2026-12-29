/**
 * The flows of QAuth's graphs, and which of the two replays walks each (#568, ADR-021 §3). A flow's
 * binding says it: one that extends graphs/bindings/server.binding.yaml is replayed over HTTP
 * (`graphs:replay`), one that extends graphs/bindings/apps.binding.yaml in a browser
 * (`ui-checks:replay`), and a flow without a binding by neither.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { readYaml } from '@delurio/cli/yaml';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

/** Where graphs are: QAuth's own, and the page the browser replay is proven on (#566). */
export const GRAPHS_FOLDERS = Object.freeze([
  join(ROOT, 'graphs'),
  join(ROOT, 'apps/ui-checks/fixtures/replay/graphs'),
]);

const SHARED_BINDINGS = new Map([
  [join(ROOT, 'graphs/bindings/server.binding.yaml'), 'http'],
  [join(ROOT, 'graphs/bindings/apps.binding.yaml'), 'browser'],
]);

/** The replay a binding is for, by the shared binding it extends, at any depth. */
function replayOf(file) {
  const shared = SHARED_BINDINGS.get(file);
  if (shared !== undefined || !existsSync(file)) return shared;
  const { extends: base } = readYaml(readFileSync(file, 'utf8'));
  return base === undefined
    ? undefined
    : replayOf(resolve(dirname(file), base));
}

/**
 * Every flow under the folders, by id.
 *
 * `replay` is the one that walks it, `http` or `browser`. A flow with screens whose binding is for
 * HTTP has none: delurio refuses that replay.
 *
 * @param {readonly string[]} [folders]
 * @returns {{ id: string, folder: string, screens: boolean, replay: 'http' | 'browser' | undefined }[]}
 */
export function flowsOf(folders = GRAPHS_FOLDERS) {
  return folders
    .flatMap((graphs) =>
      readdirSync(graphs, { recursive: true, withFileTypes: true })
    )
    .filter((entry) => entry.isFile() && entry.name === 'flow.yaml')
    .map(({ parentPath: folder }) => {
      const { id } = readYaml(readFileSync(join(folder, 'flow.yaml'), 'utf8'));
      const screens = existsSync(join(folder, 'ui.yaml'));
      const replay = replayOf(join(folder, 'binding.yaml'));
      return {
        id,
        folder,
        screens,
        replay: screens && replay === 'http' ? undefined : replay,
      };
    })
    .sort((a, b) => (a.id < b.id ? -1 : 1));
}

/**
 * The runs `graphs:replay -- --bound` makes, in order: every flow replayed over HTTP, once.
 *
 * The registration flows go last. The token flows write codes that are a minute old, and what
 * `core.registration-dcr` does to the account would refuse them (#1623). They are a run of their own
 * because delurio walks the flows of one run in the order of their folders, whatever the order they
 * are named in; and one run holds 200 walks at most, which the flows would pass together.
 *
 * @param {readonly { id: string, replay: string | undefined }[]} flows
 * @returns {string[][]}
 */
export function boundRuns(flows) {
  const bound = flows
    .filter(({ replay }) => replay === 'http')
    .map(({ id }) => id);
  const last = (id) => id.startsWith('core.registration-');
  return [bound.filter((id) => !last(id)), bound.filter(last)].filter(
    (run) => run.length > 0
  );
}
