/**
 * The status feed a release carries: `qauth-status.json`, every feature of
 * `apps/docs-site/src/lib/status.ts` by its stable id, with its state and
 * the flag that gates it. qauth.dev reads the feed of the latest release, so
 * the site says what that release holds without a hand-kept copy.
 *
 * `release-npm.yml` builds the feed as a dry run on a pull request that changes
 * what a release packs, and attaches it to the draft release a tag starts;
 * `export.test.ts` builds it on every code change. `compare.mts` lists what
 * changed between two feeds, for the person who cuts a release. Once a release
 * is published, `site-rebuild.yml` asks the site to rebuild and waits until it
 * shows that release (`wait.mts`).
 *
 *   node scripts/site-status/export.mts <version> <out-file>
 *
 * The format id is `qauth-status/1-rc.0` until 1.0 (ADR-018 §5). A change a
 * reader cannot ignore raises the rc number; adding a field does not.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { findOpenWorkIssueRefs } from '../../apps/docs-site/src/invariants/status-claims.ts';
import type {
  FeatureState,
  FeatureStatus,
} from '../../apps/docs-site/src/lib/status.ts';
import { FEATURE_STATUS } from '../../apps/docs-site/src/lib/status.ts';

export const SITE_STATUS_FORMAT = 'qauth-status/1-rc.0';

const STATES: readonly FeatureState[] = ['shipped', 'partial', 'planned'];
const ID_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** A version a feed names: X.Y.Z or X.Y.Z-rc.N. */
export const VERSION_RE = /^\d+\.\d+\.\d+(?:-rc\.\d+)?$/;
/** The states whose summary must list open work, so the issue-state check can see it close. */
const UNFINISHED: readonly FeatureState[] = ['partial', 'planned'];

export interface SiteStatusFeature {
  id: string;
  name: string;
  state: FeatureState;
  flag?: { name: string; default: 'on' | 'off' };
}

export interface SiteStatus {
  format: typeof SITE_STATUS_FORMAT;
  version: string;
  features: SiteStatusFeature[];
}

/** Every rule the feed's entries must meet; empty when the list is sound. */
export function siteStatusProblems(
  features: readonly FeatureStatus[]
): string[] {
  const problems: string[] = [];
  const seen = new Set<string>();
  for (const feature of features) {
    const label = feature.id || feature.feature;
    if (!ID_RE.test(feature.id))
      problems.push(`${label}: id is not kebab-case`);
    if (seen.has(feature.id)) problems.push(`${label}: id is used twice`);
    seen.add(feature.id);
    if (!STATES.includes(feature.state))
      problems.push(`${label}: unknown state ${feature.state}`);
    // The issue-state check (scripts/check-issue-state-claims.mts) fails CI once
    // an issue listed here closes, and the entry must then be rewritten. When
    // its last open issue goes, this rule keeps it from staying unfinished:
    // it moves to `shipped`, or names the open work that is left.
    if (
      UNFINISHED.includes(feature.state) &&
      findOpenWorkIssueRefs([{ id: label, content: feature.summary }])
        .length === 0
    ) {
      problems.push(
        `${label}: a ${feature.state} entry lists its open work with an issue, after "Open:" (#N); ` +
          'if none is left, the feature is shipped'
      );
    }
  }
  return problems;
}

export function buildSiteStatus(
  version: string,
  features: readonly FeatureStatus[]
): SiteStatus {
  if (!VERSION_RE.test(version)) {
    throw new Error(
      `version ${JSON.stringify(version)} is not X.Y.Z or X.Y.Z-rc.N`
    );
  }
  const problems = siteStatusProblems(features);
  if (problems.length > 0) {
    throw new Error(
      `the feature list is not a sound feed:\n- ${problems.join('\n- ')}`
    );
  }
  return {
    format: SITE_STATUS_FORMAT,
    version,
    features: features.map((feature) => ({
      id: feature.id,
      name: feature.feature,
      state: feature.state,
      ...(feature.flag
        ? { flag: { name: feature.flag.name, default: feature.flag.default } }
        : {}),
    })),
  };
}

function main(argv: string[]): void {
  const [version, outFile] = argv;
  if (!version || !outFile) {
    process.stderr.write(
      'usage: node scripts/site-status/export.mts <version> <out-file>\n'
    );
    process.exit(2);
  }
  const feed = buildSiteStatus(version, FEATURE_STATUS);
  const out = resolve(outFile);
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(feed, null, 2)}\n`);
  process.stdout.write(
    `${out}: ${feed.features.length} features at ${version}\n`
  );
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  main(process.argv.slice(2));
}
