#!/usr/bin/env node
/**
 * upgrade-grants — fail CI when a grant is new since the last release and the
 * upgrade guide has no `GRANT` line for it.
 *
 * A deployment that applies the roles' grants by hand takes them from
 * `apps/docs-site/src/content/docs/operate/upgrades.md`. A grant the guide
 * leaves out reaches it as `permission denied` after the upgrade.
 *
 * The baseline is the latest release tag reachable from HEAD, pre-releases
 * excluded, as operators upgrade from releases. Both grants maps are loaded
 * as code: the released one from git, the current one from the working copy.
 *
 * Exit codes:
 *   0  every new grant is in the guide
 *   1  one is not; the missing statements are printed
 *   2  input error: no release tag, or a map that cannot be loaded
 *
 * Usage: node scripts/upgrade-grants/check.mjs
 */

import { execFileSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { selectBaselineTag } from '../stable-surface/lib.mjs';
import {
  grantsOfGuide,
  grantsOfMap,
  missingFromGuide,
  statementOf,
  withFileImports,
} from './lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const GUIDE = 'apps/docs-site/src/content/docs/operate/upgrades.md';
const DB_LIB = 'libs/infra/db/src/lib';
/** The grants map and what it imports, `role-grants.ts` for its types. */
const MAP_FILES = [
  'role-grants.ts',
  'database-users/roles.ts',
  'database-users/grants-map.ts',
];

const git = (...args) =>
  execFileSync('git', args, {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });

/** The grants map whose files `read` gives, and its roles. */
async function loadMap(read) {
  const dir = mkdtempSync(join(tmpdir(), 'upgrade-grants-'));
  try {
    mkdirSync(join(dir, 'database-users'));
    for (const file of MAP_FILES) {
      writeFileSync(
        join(dir, file),
        withFileImports(read(`${DB_LIB}/${file}`))
      );
    }
    const load = (file) => import(pathToFileURL(join(dir, file)).href);
    const map = await load('database-users/grants-map.ts');
    const { DATABASE_ROLES } = await load('database-users/roles.ts');
    return { grants: grantsOfMap(map), roles: DATABASE_ROLES };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

try {
  const tag = selectBaselineTag(
    git('tag', '--list', 'v*', '--merged', 'HEAD').split('\n')
  );
  if (tag === null)
    throw new Error(
      'no release tag is reachable from HEAD; run git fetch --tags'
    );
  const read = (path) => readFileSync(join(ROOT, path), 'utf8');
  const released = await loadMap((path) => git('show', `${tag}:${path}`));
  const current = await loadMap(read);
  const missing = missingFromGuide({
    released: released.grants,
    current: current.grants,
    guide: grantsOfGuide(read(GUIDE), current.roles),
  });
  if (missing.length === 0) {
    console.log(`Every grant that is new since ${tag} is in ${GUIDE}.`);
  } else {
    console.error(
      `${missing.length} grants are new since ${tag} and not in ${GUIDE}.\n` +
        'Add each to the section of the change that needs it, and say what fails without it:\n\n' +
        missing.map(statementOf).join('\n')
    );
    process.exitCode = 1;
  }
} catch (error) {
  console.error(`upgrade-grants: ${error.message}`);
  process.exitCode = 2;
}
