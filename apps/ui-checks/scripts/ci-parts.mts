#!/usr/bin/env node
/**
 * The jobs CI runs the UI checks in: one per affected project, or several for a
 * project whose checks take long. A part names the suites it runs, and the parts
 * of one project hold every suite of `playwright.config.ts` once
 * (`src/ci-parts.test.ts`), so splitting a project drops no check.
 *
 * The split follows the time the suites took on CI on 2026-12-28, summed over
 * their tests, since a keyboard test takes four times as long as a visual one:
 * Playwright's own `--shard` over a whole project counts tests alone.
 *
 * Usage, in the `ui-checks-plan` job of ci.yml:
 *   node apps/ui-checks/scripts/ci-parts.mts '["admin-console","ui"]'
 * It prints the job matrix as JSON on one line.
 */
import { pathToFileURL } from 'node:url';

interface Part {
  /** The suites it runs. */
  readonly suites: readonly string[];
  /** The share of those suites' tests it takes, as Playwright's `--shard`. */
  readonly shard?: string;
}

/** One job of CI. */
interface CiPart {
  /** Names the job's artifacts. */
  readonly id: string;
  /** Names its check. */
  readonly name: string;
  readonly project: string;
  /** Playwright's options, separated by spaces. */
  readonly arguments: string;
}

export const PARTS: Readonly<Record<string, readonly Part[]>> = {
  'admin-console': [
    { suites: ['a11y', 'keyboard', 'mirror'], shard: '1/2' },
    { suites: ['a11y', 'keyboard', 'mirror'], shard: '2/2' },
    { suites: ['phone', 'visual', 'links', 'no-js', 'size', 'csp'] },
  ],
  'ceremony-app': [
    { suites: ['a11y', 'keyboard', 'phone'] },
    { suites: ['mirror', 'visual', 'links', 'no-js', 'size', 'csp'] },
  ],
};

/** The jobs for the affected UI projects. */
export function ciParts(projects: readonly string[]): CiPart[] {
  return projects.flatMap((project) => {
    const parts = Object.hasOwn(PARTS, project) ? PARTS[project] : undefined;
    if (parts === undefined)
      return [{ id: project, name: project, project, arguments: '' }];
    return parts.map(({ suites, shard }, index) => ({
      id: `${project}-${index + 1}`,
      name: `${project} ${index + 1}/${parts.length}`,
      project,
      arguments: [
        ...suites.map((suite) => `--project=${suite}`),
        ...(shard === undefined ? [] : [`--shard=${shard}`]),
      ].join(' '),
    }));
  });
}

if (
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const projects: unknown = JSON.parse(process.argv[2] ?? '');
  if (
    !Array.isArray(projects) ||
    projects.some((project) => typeof project !== 'string')
  ) {
    throw new Error('usage: ci-parts.mts <JSON array of project names>');
  }
  console.log(JSON.stringify(ciParts(projects)));
}
