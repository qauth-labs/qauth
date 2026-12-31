import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The upgrade guide's query for clients whose list columns hold no list
 * (#1865) is the one the migration's integration test runs. That test cannot
 * read the page itself: a docs page among the inputs of `infra-db` would run
 * its suites, and those of every project that depends on it, for each edit of
 * the docs (`docs-inputs.test.ts`).
 */

const GUIDE = 'apps/docs-site/src/content/docs/operate/upgrades.md';
const HEADING = "### A client's list columns hold only lists";
const MIGRATION_TEST =
  'libs/infra/db/src/lib/schema/migration-0145.integration.test.ts';

const read = (file: string) => readFileSync(join(REPO_ROOT, file), 'utf8');

describe('the upgrade guide on the client list columns', () => {
  it('shows the query that the integration test of migration 0145 runs', () => {
    const section = read(GUIDE).split(`\n${HEADING}\n`)[1] ?? '';
    const shown = /^```sql\n(SELECT [\s\S]*?)^```$/m.exec(section)?.[1];
    const run = /^const GUIDE_QUERY = `\n([\s\S]*?)^`;$/m.exec(
      read(MIGRATION_TEST)
    )?.[1];

    expect(shown).toBeDefined();
    expect(run).toBe(shown);
  });
});
