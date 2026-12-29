#!/usr/bin/env node
/**
 * since-versions — fail CI when a configuration key, a removed key or an event
 * type names a release that is not the first one to have it.
 *
 * Two mistakes put a wrong version on the public pages. A change that merges
 * after the release it names was cut is not in that release; and a version that
 * was planned, then skipped for another number, never ships. Either way an
 * operator sets a key that does nothing, or waits for an event that never
 * comes.
 *
 * What a release has is read from its own pages, at its tag. Every stable
 * release tag counts, on this branch or not, as a release can be cut from a
 * branch that is not merged back.
 *
 * Exit codes:
 *   0  every version is right
 *   1  one is not; each is printed
 *   2  input error: no release tag, or a page with no items
 *
 * Usage: node scripts/since-versions/check.mjs
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseReleaseTag } from '../stable-surface/lib.mjs';
import { itemsOfPages, topReleaseOfChangelog, wrongVersions } from './lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DOCS = 'apps/docs-site/src/content/docs';
const PAGES = {
  configuration: `${DOCS}/operate/configuration.md`,
  events: `${DOCS}/reference/events.md`,
};

const git = (...args) =>
  execFileSync('git', args, {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });

/** A page as a release has it; empty when the release has no such page. */
const pageAt = (tag, path) =>
  git('ls-tree', '--name-only', tag, '--', path).trim() === ''
    ? ''
    : git('show', `${tag}:${path}`);

try {
  const tags = git('tag', '--list', 'v*')
    .split('\n')
    .filter((tag) => parseReleaseTag(tag)?.prerelease.length === 0);
  if (tags.length === 0)
    throw new Error('there is no release tag; run git fetch --tags');
  const releases = tags.map((tag) => ({
    tag,
    items: itemsOfPages({
      configuration: pageAt(tag, PAGES.configuration),
      events: pageAt(tag, PAGES.events),
    }),
  }));

  const read = (path) => readFileSync(join(ROOT, path), 'utf8');
  const current = itemsOfPages({
    configuration: read(PAGES.configuration),
    events: read(PAGES.events),
  });
  for (const kind of ['key ', 'removed key ', 'event ']) {
    if (![...current.keys()].some((item) => item.startsWith(kind))) {
      throw new Error(
        `the pages list no "${kind.trim()}"; their format has changed`
      );
    }
  }

  const problems = wrongVersions({
    current,
    releases,
    changelogTop: topReleaseOfChangelog(read('CHANGELOG.md')),
  });
  if (problems.length === 0) {
    console.log(
      `All ${current.size} keys and event types name the release they came with.`
    );
  } else {
    console.error(
      `${problems.length} problems with the versions in ${PAGES.configuration} and ${PAGES.events}.\n` +
        'Correct `since` or `removedIn` in libs/server/config/src/lib/registry or\n' +
        'libs/shared/events/src/lib/types, then write the pages again:\n' +
        '  pnpm nx test docs-checks -- -u && pnpm nx run shared-events:schema-export\n\n' +
        problems.join('\n')
    );
    process.exitCode = 1;
  }
} catch (error) {
  console.error(`since-versions: ${error.message}`);
  process.exitCode = 2;
}
