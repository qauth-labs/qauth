/**
 * The rules of the since-versions check: the release each configuration key
 * and event type names as its first must be the first release that has it.
 *
 * Both sides are read from the generated pages `operate/configuration.md` and
 * `reference/events.md`, which unit tests hold to the registries, so a
 * release's own pages say what that release has.
 *
 * An item is one string: `key <NAME>`, `removed key <NAME>` or `event <urn>`.
 */

import { compareReleases, parseReleaseTag } from '../stable-surface/lib.mjs';

const KEY = /^`([A-Z][A-Z0-9_]*)`$/;
const EVENT = /^- Identifier: `([^`]+)`\n- Category: .* · Since: v?(\S+)$/gm;

/**
 * Every item of the two pages with the version its line names.
 *
 * The columns are found by the header of each table, so a page of an older
 * release with other columns gives no item rather than a wrong one.
 *
 * @param {{configuration: string, events: string}} pages
 * @returns {Map<string, string>}
 */
export function itemsOfPages({ configuration, events }) {
  const items = new Map();
  let header = null;
  for (const line of configuration.split('\n')) {
    if (!line.startsWith('|')) {
      header = null;
      continue;
    }
    const cells = line.split('|').map((cell) => cell.trim());
    if (header === null) {
      header = cells;
      continue;
    }
    const name = KEY.exec(cells[header.indexOf('Key')] ?? '')?.[1];
    if (name === undefined) continue;
    if (header.includes('Since'))
      items.set(`key ${name}`, cells[header.indexOf('Since')]);
    else if (header.includes('Removed in')) {
      items.set(`removed key ${name}`, cells[header.indexOf('Removed in')]);
    }
  }
  for (const [, type, since] of events.matchAll(EVENT))
    items.set(`event ${type}`, since);
  return items;
}

/** The version of the topmost release heading of the changelog, or null. */
export function topReleaseOfChangelog(changelog) {
  return /^## \[(\d+\.\d+\.\d+)[^\]]*\]/m.exec(changelog)?.[1] ?? null;
}

/**
 * What is wrong with the versions the current pages name, one line each.
 *
 * - An item a release has names the first release that has it. The oldest
 *   release with the pages cannot tell when its items came, so those name any
 *   release up to it.
 * - An item no release has names the next release. While the changelog does not
 *   say which that is, all such items must agree on one version newer than the
 *   latest release. Once the release is prepared and the changelog has its
 *   heading, they must name that version.
 *
 * @param {{
 *   current: Map<string, string>,
 *   releases: readonly {tag: string, items: Map<string, string>}[],
 *   changelogTop: string | null,
 * }} input `releases` are the stable releases, in any order; one without the
 *   pages has no items.
 * @returns {string[]}
 */
export function wrongVersions({ current, releases, changelogTop }) {
  const parsed = (version) => parseReleaseTag(`v${version}`);
  const sorted = releases
    .map((release) => ({ ...release, version: parseReleaseTag(release.tag) }))
    .sort((a, b) => compareReleases(a.version, b.version));
  const latest = sorted.at(-1);
  const oldest = sorted.find(({ items }) => items.size > 0);
  const top = changelogTop === null ? null : parsed(changelogTop);
  const prepared =
    top !== null && compareReleases(top, latest.version) > 0
      ? changelogTop
      : null;

  const problems = [];
  const unreleased = new Map();
  for (const [item, since] of current) {
    const first = sorted.find(({ items }) => items.has(item));
    if (first === undefined) {
      unreleased.set(item, since);
    } else if (first === oldest) {
      const named = sorted.find(({ tag }) => tag === `v${since}`);
      if (
        named === undefined ||
        compareReleases(named.version, first.version) > 0
      ) {
        problems.push(
          `${item} says ${since}: name the release it came with, ${first.tag} or older`
        );
      }
    } else if (`v${since}` !== first.tag) {
      problems.push(
        `${item} says ${since}: the first release that has it is ${first.tag}`
      );
    }
  }

  const upcoming = new Set();
  for (const [item, since] of unreleased) {
    const version = parsed(since);
    if (prepared !== null) {
      if (since !== prepared) {
        problems.push(
          `${item} says ${since}: no release has it, and the next one is ${prepared}`
        );
      }
    } else if (
      version === null ||
      compareReleases(version, latest.version) <= 0
    ) {
      problems.push(
        `${item} says ${since}: no release has it, so name the next one, after ${latest.tag}`
      );
    } else {
      upcoming.add(since);
    }
  }
  if (upcoming.size > 1) {
    const versions = [...upcoming].sort((a, b) =>
      compareReleases(parsed(a), parsed(b))
    );
    const lines = [...unreleased]
      .filter(([, since]) => upcoming.has(since))
      .map(([item, since]) => `  ${since}  ${item}`);
    problems.push(
      `what no release has yet names ${versions.length} next releases (${versions.join(', ')}); there is one:\n` +
        lines.join('\n')
    );
  }
  return problems;
}
