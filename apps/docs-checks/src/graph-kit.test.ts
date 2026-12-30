import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

import { formatAs, REPO_ROOT } from './workspace';

/**
 * delurio's kit for libs/ui, `graphs/kits/libs-ui` (#561).
 *
 * The kit's tokens are libs/ui's: `tokens.json` is a copy of its token file, and
 * `dark.json` the same colours in dark, which libs/ui keeps under
 * `$extensions.mode.dark` and delurio reads from a file of their own. They are
 * copies because delurio's hosted check reads `graphs/` alone, where a path out
 * of it would leave every UI graph unloadable. This test is their generator, so
 * they cannot drift: `pnpm nx test docs-checks -- -u` writes both after a token
 * changed, and without `-u` it fails until they match.
 */

const KIT = 'graphs/kits/libs-ui';
/** libs/ui's token file, as it is committed. */
const SOURCE = readFileSync(
  join(REPO_ROOT, 'libs/ui/src/tokens/tokens.json'),
  'utf8'
);

interface Group {
  [key: string]: unknown;
}

const isGroup = (value: unknown): value is Group =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The tokens of a group that has a dark value, each with that value, and the types they inherit. */
function darkOf(group: Group): Group {
  const dark: Group = {};
  for (const [key, child] of Object.entries(group)) {
    if (key === '$type') dark[key] = child;
    if (key.startsWith('$') || !isGroup(child)) continue;
    if (!('$value' in child)) {
      const inner = darkOf(child);
      if (Object.keys(inner).some((name) => !name.startsWith('$')))
        dark[key] = inner;
      continue;
    }
    const mode = isGroup(child['$extensions'])
      ? child['$extensions']['mode']
      : undefined;
    if (isGroup(mode) && 'dark' in mode) dark[key] = { $value: mode['dark'] };
  }
  return dark;
}

/** Every folder under `graphs/flows` that draws screens. */
function uiGraphs(): string[] {
  return readdirSync(join(REPO_ROOT, 'graphs/flows'), {
    recursive: true,
    withFileTypes: true,
  })
    .filter((entry) => entry.isFile() && entry.name === 'ui.yaml')
    .map((entry) => entry.parentPath)
    .sort();
}

describe('the kit for libs/ui', () => {
  it('has the tokens of libs/ui (regenerate with `pnpm nx test docs-checks -- -u`)', async () => {
    const path = join(REPO_ROOT, KIT, 'tokens.json');
    await expect(SOURCE).toMatchFileSnapshot(path);
  });

  it('has the dark values of libs/ui (regenerate with `pnpm nx test docs-checks -- -u`)', async () => {
    const path = join(REPO_ROOT, KIT, 'dark.json');
    const dark = darkOf(JSON.parse(SOURCE) as Group);
    await expect(
      formatAs(path, JSON.stringify(dark, null, 2))
    ).toMatchFileSnapshot(path);
  });

  it('is the kit of every UI graph', () => {
    const graphs = uiGraphs();
    expect(graphs.length).toBeGreaterThan(50);
    // Without `kit:` delurio draws its plain components, and neither the check nor the kit check
    // says anything of libs/ui.
    const without = graphs.filter((folder) => {
      const kit = /^kit: (\S+)$/m.exec(
        readFileSync(join(folder, 'ui.yaml'), 'utf8')
      )?.[1];
      return (
        kit === undefined || relative(REPO_ROOT, join(folder, kit)) !== KIT
      );
    });
    expect(without.map((folder) => relative(REPO_ROOT, folder))).toEqual([]);
  });
});
