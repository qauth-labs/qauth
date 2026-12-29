import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { API, flattenDiagnosticMessage } from 'typescript/sync';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

/**
 * The accessibility lint of `.oxlintrc.json` (#557, ADR-020 §5 criterion 6): Oxlint's port of
 * eslint-plugin-jsx-a11y runs on the JSX of libs/ui and of every app, so `nx lint ui` fails on an
 * `<img>` without `alt`.
 *
 * Oxlint reads only files on disk, so the samples go to a temporary directory laid out like the
 * workspace, next to a configuration holding the accessibility block exactly as `.oxlintrc.json`
 * has it. The first test checks that no other block sets a `jsx-a11y/` rule, so the block tested
 * here is the one that applies.
 */

/** The TypeScript compiler, a process of its own: it reads `.oxlintrc.json`, which has comments. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(__dirname, '../../..');
const OXLINT = join(
  dirname(createRequire(__filename).resolve('oxlint/package.json')),
  'bin',
  'oxlint'
);

interface OxlintConfig {
  plugins?: string[];
  overrides?: Array<{ files: string[]; rules?: Record<string, unknown> }>;
  rules?: Record<string, unknown>;
}

function workspaceConfig(): OxlintConfig {
  const path = join(WORKSPACE_ROOT, '.oxlintrc.json');
  const { config, error } = compiler.parseConfigFileTextToJson(
    path,
    readFileSync(path, 'utf8')
  );
  if (error) throw new Error(flattenDiagnosticMessage(error, '\n'));
  return config as OxlintConfig;
}

const setsA11y = (rules: Record<string, unknown> | undefined) =>
  Object.keys(rules ?? {}).some((rule) => rule.startsWith('jsx-a11y/'));

const IMAGE_WITHOUT_ALT =
  'export const Logo = () => <img src="/logo.svg" />;\n';
const IMAGE_WITH_ALT =
  'export const Logo = () => <img src="/logo.svg" alt="QAuth" />;\n';

/** Where the block applies, and a place it does not (no app, no design system). */
const LINTED = [
  'libs/ui/src/sample.tsx',
  'apps/developer-portal/src/routes/sample.tsx',
];
const NOT_LINTED = 'libs/sdk/react/src/sample.tsx';

let sandbox: string;
const codesByPath = new Map<string, string[]>();

beforeAll(() => {
  const config = workspaceConfig();
  const block = (config.overrides ?? []).find((override) =>
    setsA11y(override.rules)
  );
  if (!block)
    throw new Error('.oxlintrc.json has no block that sets a jsx-a11y rule');
  sandbox = mkdtempSync(join(tmpdir(), 'qauth-a11y-lint-'));
  writeFileSync(
    join(sandbox, '.oxlintrc.json'),
    JSON.stringify({
      plugins: config.plugins,
      categories: { correctness: 'off' },
      overrides: [block],
    })
  );
  const samples = new Map<string, string>();
  for (const path of [...LINTED, NOT_LINTED]) {
    samples.set(path, IMAGE_WITHOUT_ALT);
    samples.set(path.replace('sample', 'sample-with-alt'), IMAGE_WITH_ALT);
  }
  for (const [path, code] of samples) {
    mkdirSync(dirname(join(sandbox, path)), { recursive: true });
    writeFileSync(join(sandbox, path), code);
    codesByPath.set(path, []);
  }
  const run = spawnSync(
    process.execPath,
    [OXLINT, '-c', '.oxlintrc.json', '--format=json', ...samples.keys()],
    { cwd: sandbox, encoding: 'utf8' }
  );
  let report: {
    diagnostics: Array<{ code: string; filename: string; severity: string }>;
  };
  try {
    report = JSON.parse(run.stdout) as typeof report;
  } catch {
    throw new Error(`Oxlint did not report: ${run.stdout}${run.stderr}`);
  }
  for (const diagnostic of report.diagnostics) {
    codesByPath
      .get(diagnostic.filename)
      ?.push(`${diagnostic.severity} ${diagnostic.code}`);
  }
}, 60_000);

afterAll(() => {
  if (sandbox) rmSync(sandbox, { recursive: true, force: true });
});

describe('the accessibility lint', () => {
  it('is set by one block of .oxlintrc.json alone', () => {
    const config = workspaceConfig();
    expect(setsA11y(config.rules)).toBe(false);
    expect(
      (config.overrides ?? []).filter((override) => setsA11y(override.rules))
    ).toHaveLength(1);
    expect(config.plugins).toContain('jsx-a11y');
  });

  it.each(LINTED)('fails an <img> without alt in %s', (path) => {
    expect(codesByPath.get(path)).toEqual(['error jsx-a11y(alt-text)']);
    expect(codesByPath.get(path.replace('sample', 'sample-with-alt'))).toEqual(
      []
    );
  });

  it('leaves the JSX of a library outside libs/ui and the apps alone', () => {
    expect(codesByPath.get(NOT_LINTED)).toEqual([]);
  });
});
