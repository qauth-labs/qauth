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

/** The value of a `source:` key on its own line, up to a space, a quote, a comma or a brace. */
const SOURCE_VALUE = /\bsource:[ \t]*['"]?([^\s'",{}]+)/g;

/**
 * The file a `source:` value anchors, or `undefined` for a value that is no
 * anchor. delurio's anchor is `<path>` or `<path>:<line>`, the path holding no
 * colon and no space (SPEC §9), so a URL or a URN is none. A bare word with
 * neither a directory nor a line, such as `requester`, is the value of another
 * field named `source`, never a root-level file.
 */
function anchoredPath(value: string): string | undefined {
  const path = /^([^\s:]+?)(?::\d+)?$/.exec(value)?.[1];
  if (path === undefined) return undefined;
  return path.includes('/') || path !== value ? path : undefined;
}

/** Every YAML file under `graphs/`, relative to the repository root. */
function graphFiles(): string[] {
  return readdirSync(join(REPO_ROOT, 'graphs'), {
    recursive: true,
    withFileTypes: true,
  })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => relative(REPO_ROOT, join(entry.parentPath, entry.name)));
}

/** Every file an anchor of the graphs names, sorted. */
function anchoredFiles(): string[] {
  const found = new Set<string>();
  for (const file of graphFiles()) {
    for (const match of readFileSync(join(REPO_ROOT, file), 'utf8').matchAll(
      SOURCE_VALUE
    )) {
      const path = anchoredPath(match[1] ?? '');
      if (path !== undefined) found.add(path);
    }
  }
  return [...found].sort();
}

/** The file patterns of `graphs:check`'s inputs, relative to the repository root. */
function checkInputPatterns(): string[] {
  const project = JSON.parse(
    readFileSync(join(REPO_ROOT, 'graphs/project.json'), 'utf8')
  );
  const inputs: unknown[] = project.targets.check.inputs;
  return inputs.flatMap((input) => {
    if (typeof input !== 'string') return [];
    if (input.startsWith('{workspaceRoot}/'))
      return [input.slice('{workspaceRoot}/'.length)];
    if (input.startsWith('{projectRoot}/'))
      return [`graphs/${input.slice('{projectRoot}/'.length)}`];
    return [];
  });
}

describe('the inputs of graphs:check', () => {
  it('reads the anchors of the graphs and the inputs of the check', () => {
    const anchored = anchoredFiles();
    expect(anchored.length).toBeGreaterThan(50);
    expect(anchored).toContain(
      'apps/auth-server/src/app/routes/auth/mail-pass.ts'
    );
    expect(anchored).toContain(
      'libs/infra/db/src/lib/repositories/user-credentials.repository.ts'
    );
    expect(anchored).not.toContain('requester');
    expect(checkInputPatterns()).toContain('graphs/**/*');
  });

  it('reads an anchor with or without a line, and nothing else named source', () => {
    expect(anchoredPath('apps/auth-server/src/main.ts:12')).toBe(
      'apps/auth-server/src/main.ts'
    );
    expect(anchoredPath('libs/infra/db/drizzle/0088_realm.sql')).toBe(
      'libs/infra/db/drizzle/0088_realm.sql'
    );
    expect(
      anchoredPath('apps/console/src/app/[locale]/(auth)/page+x.tsx:3')
    ).toBe('apps/console/src/app/[locale]/(auth)/page+x.tsx');
    expect(anchoredPath('package.json:3')).toBe('package.json');
    expect(anchoredPath('requester')).toBeUndefined();
    expect(anchoredPath('https://api.consent.example/')).toBeUndefined();
    expect(anchoredPath('urn:qauth:aud:account:v1-rc.1')).toBeUndefined();
  });

  it('cover every file a source: anchor names', () => {
    const patterns = checkInputPatterns();
    const uncovered = anchoredFiles().filter(
      (file) => !patterns.some((pattern) => matchesGlob(file, pattern))
    );
    expect(uncovered).toEqual([]);
  });
});
