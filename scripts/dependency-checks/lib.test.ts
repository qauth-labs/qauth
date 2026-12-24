/**
 * Guard for `scripts/dependency-checks/lib.mjs`, the declared-dependencies
 * rule (#370, #1560).
 *
 * The rule holds in the repository, so CI's run of the CLI shows it passing.
 * These tests drive its failure modes, and hold each exception to a package
 * the project still declares.
 */
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { EXEMPT, manifestProblems } from './lib.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');

describe('manifestProblems', () => {
  it('passes a manifest that declares what is imported, in any production section', () => {
    const manifest = {
      dependencies: { fastify: 'catalog:' },
      peerDependencies: { react: 'catalog:' },
      optionalDependencies: { 'pino-pretty': 'catalog:' },
      devDependencies: { vitest: 'catalog:' },
    };

    expect(manifestProblems(manifest, ['react', 'fastify', 'pino-pretty'])).toEqual([]);
  });

  it('passes a manifest with no dependencies when nothing is imported', () => {
    expect(manifestProblems({}, [])).toEqual([]);
  });

  // The defect of #370: the workspace resolves the import, the image does not.
  it('refuses an import declared only in devDependencies', () => {
    const manifest = { devDependencies: { '@qauth-labs/core-crypto': 'workspace:*' } };

    expect(manifestProblems(manifest, ['@qauth-labs/core-crypto'])).toEqual([
      expect.stringMatching(/^"@qauth-labs\/core-crypto" .* only in devDependencies/),
    ]);
  });

  it('refuses an import declared nowhere, with or without a dependencies section', () => {
    const problem = '"zod" is imported by shipped source but not declared; add it to dependencies';

    expect(manifestProblems({}, ['zod'])).toEqual([problem]);
    expect(manifestProblems({ dependencies: {} }, ['zod'])).toEqual([problem]);
  });

  it.each(['dependencies', 'peerDependencies', 'optionalDependencies'])(
    'refuses a package in %s that nothing imports',
    (section) => {
      expect(manifestProblems({ [section]: { zod: 'catalog:' } }, [])).toEqual([
        expect.stringMatching(new RegExp(`^"zod" is in ${section} but no shipped source imports`)),
      ]);
    }
  );

  it('ignores an unused devDependency', () => {
    expect(manifestProblems({ devDependencies: { vitest: 'catalog:' } }, [])).toEqual([]);
  });

  it('reports every problem, missing packages first', () => {
    const manifest = { dependencies: { unused: 'catalog:', fastify: 'catalog:' } };

    expect(manifestProblems(manifest, ['zod', 'fastify', 'ajv'])).toEqual([
      expect.stringContaining('"ajv"'),
      expect.stringContaining('"zod"'),
      expect.stringContaining('"unused"'),
    ]);
  });

  it('reports an exempt package neither as missing nor as unused', () => {
    expect(manifestProblems({}, ['zod'], ['zod'])).toEqual([]);
    expect(manifestProblems({ dependencies: { react: 'catalog:' } }, [], ['react'])).toEqual([]);
  });
});

describe('EXEMPT', () => {
  it.each(Object.entries(EXEMPT))('%s still declares every package it names', (root, names) => {
    const manifest = JSON.parse(readFileSync(resolve(REPO_ROOT, root, 'package.json'), 'utf8'));
    const declared = Object.keys({
      ...manifest.dependencies,
      ...manifest.peerDependencies,
      ...manifest.optionalDependencies,
      ...manifest.devDependencies,
    });

    expect(declared).toEqual(expect.arrayContaining([...names]));
  });
});
