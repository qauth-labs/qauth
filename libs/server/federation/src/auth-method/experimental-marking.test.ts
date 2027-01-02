import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { EXPERIMENTAL_ITEMS } from '@qauth-labs/shared-stability';
import { describe, expect, it } from 'vitest';

import * as federation from '../index';
import { AUTH_METHOD_CONTRACT, AUTH_METHOD_STABILITY } from './index';

/**
 * The contract is experimental (ADR-018 §4), and says so in three places: in
 * code (`AUTH_METHOD_STABILITY`, readable at run time and tied to the
 * experimental-feature registry), in the types (every exported declaration of
 * this module carries `@experimental` in its TSDoc, which editors and API
 * extractors show), and in the docs (the registry item names its page, which
 * `@qauth-labs/shared-stability` checks carries `experimental: true`).
 *
 * The contract itself is declared in `@qauth-labs/plugin-sdk` (#1009), whose
 * own test holds its declarations to the same rule; this one covers what the
 * server declares around it.
 */
const MODULE_DIRECTORIES = [__dirname];

/** Each exported declaration of a module, with the doc comment right above it. */
function exportedDeclarations(source: string): { name: string; doc: string }[] {
  const lines = source.split('\n');
  const found: { name: string; doc: string }[] = [];
  lines.forEach((line, index) => {
    const match =
      /^export (?:declare )?(?:async )?(?:abstract )?(?:const|function|class|interface|type|enum) (\w+)/.exec(
        line
      );
    if (match === null) return;
    let end = index - 1;
    while (end >= 0 && lines[end]?.trim() === '') end -= 1;
    let doc = '';
    if (end >= 0 && lines[end]?.trim().endsWith('*/')) {
      let start = end;
      while (start >= 0 && !lines[start]?.trim().startsWith('/**')) start -= 1;
      doc = lines.slice(Math.max(start, 0), end + 1).join('\n');
    }
    found.push({ name: match[1] ?? '', doc });
  });
  return found;
}

describe('the AuthMethod contract is marked experimental', () => {
  const files = MODULE_DIRECTORIES.flatMap((directory) =>
    readdirSync(directory)
      .filter(
        (file) =>
          file.endsWith('.ts') &&
          !file.endsWith('.test.ts') &&
          file !== 'index.ts'
      )
      .map((file) => join(directory, file))
  );

  it('finds the modules it is asserting about', () => {
    expect(
      files.map((file) => file.slice(file.lastIndexOf('src'))).sort()
    ).toEqual([
      'src/auth-method/contract.ts',
      'src/auth-method/plugin-loader.ts',
      'src/auth-method/plugin-manifest.ts',
      'src/auth-method/plugin-package.ts',
    ]);
  });

  it('in the types: every exported declaration carries @experimental', () => {
    const unmarked: string[] = [];
    let declarations = 0;
    for (const file of files) {
      for (const { name, doc } of exportedDeclarations(
        readFileSync(file, 'utf8')
      )) {
        declarations += 1;
        if (!/@experimental\b/.test(doc)) unmarked.push(`${file}: ${name}`);
      }
    }
    expect(declarations).toBeGreaterThan(10);
    expect(unmarked).toEqual([]);
  });

  it('in code: the contract names its stability and its registry item', () => {
    expect(AUTH_METHOD_STABILITY).toEqual({
      stability: 'experimental',
      experimentalItem: 'plugin-api',
    });
    expect(AUTH_METHOD_CONTRACT).toMatch(/-rc\.\d+$/);
    expect(federation.AUTH_METHOD_STABILITY).toBe(AUTH_METHOD_STABILITY);
  });

  it('in the docs: the registry item names a docs page', () => {
    const item = EXPERIMENTAL_ITEMS.find(
      (entry) => entry.id === AUTH_METHOD_STABILITY.experimentalItem
    );
    expect(item?.stable).toBe(false);
    expect(item?.docsPage).toBe('/extend/auth-method-contract/');
  });
});
