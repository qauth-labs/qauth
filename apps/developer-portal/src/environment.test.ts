import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  CLIENT_ID_VARIABLE,
  CLIENT_KEY_FILE_VARIABLE,
  HSTS_ENABLED_VARIABLE,
  HSTS_MAX_AGE_VARIABLE,
  ISSUER_VARIABLE,
  PUBLIC_URL_VARIABLE,
  TWIN_URL_VARIABLE,
} from './server/settings';

/**
 * One portal image serves any deployment (#1513): the server reads every
 * address at run time, and the build puts none of them into the browser's
 * code. A `VITE_` variable would: Vite writes its value into the bundle, so an
 * image built for one auth server could serve no other.
 *
 * Vite's own `import.meta.env` flags (`SSR`, `DEV`, …) name nothing of a
 * deployment, and are allowed.
 */

const SOURCE_ROOT = import.meta.dirname;

/** Vite's own flags, set at build time from nothing of the environment. */
const VITE_FLAGS = new Set(['SSR', 'DEV', 'PROD', 'MODE', 'BASE_URL']);

/** The portal's own code: every `.ts` and `.tsx` under `src/` but tests and test helpers. */
function sourceFiles(dir = SOURCE_ROOT): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory())
      return entry.name === 'testing' ? [] : sourceFiles(path);
    return /\.tsx?$/.test(entry.name) &&
      !/\.(test|spec)\.tsx?$/.test(entry.name)
      ? [path]
      : [];
  });
}

/** How a read of one variable follows the environment object: `.NAME` or `['NAME']`. */
const NAME = String.raw`(?:\??\.([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"]+)\2\s*\])?`;

/**
 * What `text` reads of `object`, by name; `*` for a read with no name (the
 * whole object, or a computed key), which could be any variable.
 */
function readsOf(object: string, text: string): string[] {
  const read = new RegExp(`${object.replaceAll('.', '\\.')}${NAME}`, 'g');
  return [...text.matchAll(read)].map((match) => match[1] ?? match[3] ?? '*');
}

/** What `text` reads of `import.meta.env`, at build time. */
export const buildTimeReads = (text: string) =>
  readsOf('import.meta.env', text);

/** What `text` reads of `process.env`, at run time. */
export const runTimeReads = (text: string) => readsOf('process.env', text);

/** What the portal's server reads, by name; `PORT` and `HOST` are srvx's. */
const EXPECTED = [
  'AUTH_SERVER_URL',
  'PORTAL_TRUST_PROXY',
  ISSUER_VARIABLE,
  CLIENT_ID_VARIABLE,
  CLIENT_KEY_FILE_VARIABLE,
  PUBLIC_URL_VARIABLE,
  TWIN_URL_VARIABLE,
  HSTS_ENABLED_VARIABLE,
  HSTS_MAX_AGE_VARIABLE,
];

describe('what the developer portal reads from its environment', () => {
  const reads = sourceFiles().flatMap((path) =>
    runTimeReads(readFileSync(path, 'utf8')).map((name) => ({
      file: relative(SOURCE_ROOT, path),
      name,
    }))
  );

  it('is its settings, each read by name', () => {
    expect(
      reads
        .filter(({ name }) => name !== '*')
        .map(({ name }) => name)
        .sort()
    ).toEqual([...EXPECTED].sort());
  });

  it('is handed on whole once: to refuse a setting that was removed', () => {
    expect(reads.filter(({ name }) => name === '*')).toEqual([
      { file: 'node-entry.ts', name: '*' },
    ]);
  });
});

describe('what the developer portal’s build takes from its environment', () => {
  it('is nothing: every variable is read at run time', () => {
    const reads = sourceFiles().flatMap((path) =>
      buildTimeReads(readFileSync(path, 'utf8'))
        .filter((name) => !VITE_FLAGS.has(name))
        .map((name) => `${relative(SOURCE_ROOT, path)}: ${name}`)
    );
    expect(reads).toEqual([]);
  });

  it('is found in every spelling, and in a read with no name', () => {
    const text = [
      'const a = import.meta.env.VITE_A;',
      "const b = import.meta.env['VITE_B'];",
      'const c = import.meta.env.SSR;',
      'const d = import.meta.env?.VITE_D;',
      'const e = import.meta.env;',
      'const f = import.meta.env[name];',
    ].join('\n');
    expect(buildTimeReads(text)).toEqual([
      'VITE_A',
      'VITE_B',
      'SSR',
      'VITE_D',
      '*',
      '*',
    ]);
  });

  it('is looked for in the portal’s own code, the server entry among it', () => {
    const files = sourceFiles().map((path) => relative(SOURCE_ROOT, path));
    expect(files).toContain('node-entry.ts');
    expect(files).toContain(join('server', 'config.ts'));
    expect(files).not.toContain('environment.test.ts');
  });
});
