/**
 * What changed for qauth.dev between two status feeds (`export.mts`): the
 * features that are new, those that are gone, and those whose name, state or
 * flag changed. The site needs a text for every feature of the feed and does
 * not build without one, so the person who cuts a release reads this list
 * before the tag (RELEASING.md, "Release").
 *
 *   node scripts/site-status/compare.mts <before> <after>
 *
 * Both are files. The list goes to standard output, one Markdown list item per
 * feature, and `release-npm.yml` puts it in its job summary.
 *
 * Exit codes:
 *   0  the list is printed, or that nothing changed
 *   2  the arguments are wrong, or a feed cannot be read or has a format this
 *      script does not know
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { SiteStatus, SiteStatusFeature } from './export.mts';
import { SITE_STATUS_FORMAT, VERSION_RE } from './export.mts';

export const NOTHING_CHANGED = 'Nothing changed for the site.';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** The feed a file holds; a format other than this commit's is refused by name. */
export function parseFeed(text: string): SiteStatus {
  let feed: unknown;
  try {
    feed = JSON.parse(text);
  } catch {
    throw new Error('it is not JSON');
  }
  if (!isRecord(feed)) throw new Error('it is not a status feed');
  if (feed['format'] !== SITE_STATUS_FORMAT) {
    throw new Error(
      `its format is ${JSON.stringify(feed['format'])}, and this script reads ${SITE_STATUS_FORMAT} alone`
    );
  }
  const { version, features } = feed;
  if (
    typeof version !== 'string' ||
    !VERSION_RE.test(version) ||
    !Array.isArray(features) ||
    !features.every(isRecord)
  ) {
    throw new Error(`it is no sound ${SITE_STATUS_FORMAT} feed`);
  }
  return feed as unknown as SiteStatus;
}

const flagText = ({ flag }: SiteStatusFeature): string =>
  flag ? `\`${flag.name}\`, ${flag.default} by default` : 'none';

const label = ({ id, name }: SiteStatusFeature): string =>
  `${name} (\`${id}\`)`;

/** What differs in one feature, or an empty list. */
function differences(
  before: SiteStatusFeature,
  after: SiteStatusFeature
): string[] {
  const parts: string[] = [];
  if (before.name !== after.name) parts.push(`it was named "${before.name}"`);
  if (before.state !== after.state)
    parts.push(`state ${before.state} → ${after.state}`);
  if (flagText(before) !== flagText(after))
    parts.push(`flag ${flagText(before)} → ${flagText(after)}`);
  return parts;
}

/**
 * One line per feature that is new, gone or changed, in this order, or the
 * line that nothing changed. The features are matched by their id, which is
 * never renamed.
 */
export function compareFeeds(before: SiteStatus, after: SiteStatus): string[] {
  const old = new Map(before.features.map((feature) => [feature.id, feature]));
  const kept = new Set(after.features.map((feature) => feature.id));

  const added: string[] = [];
  const changed: string[] = [];
  for (const feature of after.features) {
    const was = old.get(feature.id);
    if (!was) {
      const flag = feature.flag ? `, flag ${flagText(feature)}` : '';
      added.push(`- New: ${label(feature)}, ${feature.state}${flag}`);
      continue;
    }
    const parts = differences(was, feature);
    if (parts.length > 0)
      changed.push(`- Changed: ${label(feature)}: ${parts.join('; ')}`);
  }
  const gone = before.features
    .filter((feature) => !kept.has(feature.id))
    .map((feature) => `- Gone: ${label(feature)}`);

  const lines = [...added, ...gone, ...changed];
  return lines.length > 0 ? lines : [NOTHING_CHANGED];
}

function readFeed(path: string): SiteStatus {
  try {
    return parseFeed(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(
      `cannot read the feed ${path}: ${(error as Error).message}`,
      {
        cause: error,
      }
    );
  }
}

function main(argv: string[]): number {
  const [before, after] = argv;
  if (!before || !after || argv.length !== 2) {
    process.stderr.write(
      'usage: node scripts/site-status/compare.mts <before> <after>\n'
    );
    return 2;
  }
  let lines: string[];
  try {
    lines = compareFeeds(readFeed(before), readFeed(after));
  } catch (error) {
    process.stderr.write(`site-status: ${(error as Error).message}\n`);
    return 2;
  }
  process.stdout.write(`${lines.join('\n')}\n`);
  return 0;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  process.exitCode = main(process.argv.slice(2));
}
