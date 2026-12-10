import { readdirSync, readFileSync } from 'node:fs';
import { join, matchesGlob, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * The inputs of `graphs:check` cover the code its anchors name (#560).
 *
 * The check resolves every `source: <path>:<line>` anchor of the graphs against
 * the repository and fails on a file that is not there or a line past its end
 * (delurio's `source-unresolved`, graphs/README.md). It is cacheable, so the
 * anchored files are among its inputs beside `graphs/**`. They are declared by
 * tree, never as all of `apps/`, which would put every docs page among its
 * inputs (docs-inputs.test.ts). An anchor into a tree the inputs leave out is
 * checked against a file the hash does not see: moving or deleting that line
 * would leave a cached pass replaying. This test names such an anchor first,
 * so its tree is added to `graphs/project.json`.
 */

/** A `source:` anchor: a repository path with at least one directory, then `:<line>`. */
const ANCHOR = /\bsource:\s*['"]?([\w.@-]+(?:\/[\w.@-]+)+):\d+/g;

/** Every YAML file under `graphs/`, relative to the repository root. */
function graphFiles(): string[] {
  return readdirSync(join(REPO_ROOT, 'graphs'), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => relative(REPO_ROOT, join(entry.parentPath, entry.name)));
}

/** Every file an anchor of the graphs names, sorted. */
function anchoredFiles(): string[] {
  const found = new Set<string>();
  for (const file of graphFiles()) {
    for (const match of readFileSync(join(REPO_ROOT, file), 'utf8').matchAll(ANCHOR)) {
      found.add(match[1]);
    }
  }
  return [...found].sort();
}

/** The file patterns of `graphs:check`'s inputs, relative to the repository root. */
function checkInputPatterns(): string[] {
  const project = JSON.parse(readFileSync(join(REPO_ROOT, 'graphs/project.json'), 'utf8'));
  const inputs: unknown[] = project.targets.check.inputs;
  return inputs.flatMap((input) => {
    if (typeof input !== 'string') return [];
    if (input.startsWith('{workspaceRoot}/')) return [input.slice('{workspaceRoot}/'.length)];
    if (input.startsWith('{projectRoot}/'))
      return [`graphs/${input.slice('{projectRoot}/'.length)}`];
    return [];
  });
}

describe('the inputs of graphs:check', () => {
  it('reads the anchors of the graphs and the inputs of the check', () => {
    const anchored = anchoredFiles();
    expect(anchored.length).toBeGreaterThan(50);
    expect(anchored).toContain('apps/auth-server/src/app/routes/auth/logout.ts');
    expect(anchored).toContain('libs/infra/db/src/lib/repositories/user-credentials.repository.ts');
    expect(anchored).not.toContain('requester');
    expect(checkInputPatterns()).toContain('graphs/**/*');
  });

  it('cover every file a source: anchor names', () => {
    const patterns = checkInputPatterns();
    const uncovered = anchoredFiles().filter(
      (file) => !patterns.some((pattern) => matchesGlob(file, pattern))
    );
    expect(uncovered).toEqual([]);
  });
});
