import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

import { assert, describe, expect, it } from 'vitest';

/** Every module an entry reaches through its static imports: its files and its packages. */
function moduleGraph(entry: string): {
  files: string[];
  packages: Set<string>;
} {
  const files = new Set<string>();
  const packages = new Set<string>();
  const pending = [entry];
  while (pending.length > 0) {
    const file = pending.pop() as string;
    if (files.has(file)) continue;
    files.add(file);
    const source = readFileSync(file, 'utf8');
    for (const match of source.matchAll(
      /(?:^|\n)\s*(?:import|export)\b[^'"]*?\bfrom\s*['"]([^'"]+)['"]|\bimport\s*\(?\s*['"]([^'"]+)['"]/g
    )) {
      const specifier = match[1] ?? match[2];
      assert.isDefined(specifier);
      if (specifier.startsWith('.'))
        pending.push(resolveFile(dirname(file), specifier));
      else
        packages.add(
          specifier.startsWith('@')
            ? specifier.split('/').slice(0, 2).join('/')
            : (specifier.split('/')[0] ?? specifier)
        );
    }
  }
  return {
    files: [...files].map((f) => relative(__dirname, f)).sort(),
    packages,
  };
}

function resolveFile(from: string, specifier: string): string {
  const base = resolve(from, specifier);
  const file = [base, `${base}.ts`, `${base}.tsx`, join(base, 'index.ts')].find(
    (candidate) => existsSync(candidate) && statSync(candidate).isFile()
  );
  if (!file) throw new Error(`cannot resolve ${specifier} from ${from}`);
  return file;
}

const COMPONENT_LIBRARIES =
  /^(react-aria|react-aria-components|react-stately|@react-aria|@react-stately|@react-types|@internationalized)$/;

describe('the entry points of @qauth-labs/ui', () => {
  const staticEntry = moduleGraph(join(__dirname, 'index.ts'));
  const interactiveEntry = moduleGraph(join(__dirname, 'interactive/index.ts'));

  it('the static entry imports no react-aria-components module, nor any component library', () => {
    expect(
      [...staticEntry.packages].filter((p) => COMPONENT_LIBRARIES.test(p))
    ).toEqual([]);
    expect(
      staticEntry.files.filter((f) => f.startsWith('interactive'))
    ).toEqual([]);
  });

  it('the static entry reaches only React, the styling helpers and the message format', () => {
    // FormatJS's message formatter and its parser (#574): every component takes its text from
    // the catalog through the i18n entry. Neither is a component library.
    expect([...staticEntry.packages].sort()).toEqual([
      '@formatjs/icu-messageformat-parser',
      'class-variance-authority',
      'clsx',
      'intl-messageformat',
      'react',
      'tailwind-merge',
    ]);
  });

  it('the i18n entry imports no component library either, so the ceremony app may use it', () => {
    const i18nEntry = moduleGraph(join(__dirname, 'i18n/index.ts'));
    expect(
      [...i18nEntry.packages].filter((p) => COMPONENT_LIBRARIES.test(p))
    ).toEqual([]);
    expect(i18nEntry.files.filter((f) => f.startsWith('interactive'))).toEqual(
      []
    );
  });

  it('the interactive entry wraps react-aria-components (so the check above can fail)', () => {
    expect(interactiveEntry.packages.has('react-aria-components')).toBe(true);
  });

  it('the package exports the two entries', () => {
    const manifest = JSON.parse(
      readFileSync(join(__dirname, '../package.json'), 'utf8')
    ) as {
      exports: Record<string, string>;
    };
    expect(manifest.exports['.']).toBe('./src/index.ts');
    expect(manifest.exports['./interactive']).toBe(
      './src/interactive/index.ts'
    );
    expect(manifest.exports['./interactive.css']).toBe(
      './src/styles/interactive.css'
    );
    expect(manifest.exports['./i18n']).toBe('./src/i18n/index.ts');
  });
});
