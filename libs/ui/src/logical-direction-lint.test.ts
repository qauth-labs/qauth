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
 * The direction guard of `.oxlintrc.json` (#1559): a Tailwind class that names the left or the
 * right side fails lint in libs/ui and in every app built with it, so a page in a right-to-left
 * language mirrors.
 *
 * As `a11y-lint.test.ts` does, the samples go to a temporary directory laid out like the
 * workspace, next to a configuration holding the guard's block exactly as `.oxlintrc.json` has it
 * and the local plugin that implements the rule.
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

const GUARD_RULE = 'qauth/no-physical-direction';

interface OxlintConfig {
  plugins?: string[];
  jsPlugins?: string[];
  overrides?: Array<{
    files: string[];
    excludeFiles?: string[];
    rules?: Record<string, unknown>;
  }>;
  rules?: Record<string, unknown>;
}

interface Diagnostic {
  message: string;
  code: string;
  filename: string;
  severity: string;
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

const configures = (rules: Record<string, unknown> | undefined) =>
  rules !== undefined && GUARD_RULE in rules;

/** Each physical class with the logical one the rule names for it. */
const REFUSED = {
  'ml-2': 'ms-2',
  'mr-auto': 'me-auto',
  'pl-0.5': 'ps-0.5',
  'pr-px': 'pe-px',
  'scroll-ml-4': 'scroll-ms-4',
  'scroll-pr-4': 'scroll-pe-4',
  'left-0': 'inset-s-0',
  'right-1/2': 'inset-e-1/2',
  'left-full': 'inset-s-full',
  'text-left': 'text-start',
  'text-right': 'text-end',
  'float-left': 'float-start',
  'clear-right': 'clear-end',
  'border-l': 'border-s',
  'border-r-2': 'border-e-2',
  'border-l-destructive': 'border-s-destructive',
  'rounded-l': 'rounded-s',
  'rounded-r-md': 'rounded-e-md',
  'rounded-tl-md': 'rounded-ss-md',
  'rounded-tr': 'rounded-se',
  'rounded-bl-[3px]': 'rounded-es-[3px]',
  'rounded-br-md': 'rounded-ee-md',
  // Under variants, negative, important and arbitrary.
  '-ml-2': '-ms-2',
  '!pl-2': '!ps-2',
  'pl-2!': 'ps-2!',
  'sm:-mr-2': 'sm:-me-2',
  'file:mr-3': 'file:me-3',
  'lg:[&_ul]:pl-4': 'lg:[&_ul]:ps-4',
  'group-has-[:checked]/toggle:ml-4': 'group-has-[:checked]/toggle:ms-4',
  'rtl:ml-2': 'rtl:ms-2',
  'pl-[calc(100%-1rem)]': 'ps-[calc(100%-1rem)]',
  'pr-(--gap)': 'pe-(--gap)',
  'left-[var(--x,theme(spacing.2))]': 'inset-s-[var(--x,theme(spacing.2))]',
} as const;

/** Logical classes, classes of both sides, and words that only begin like a physical class. */
const ALLOWED = [
  'ms-2 me-auto ps-4 pe-px scroll-ms-4 inset-s-0 inset-e-1/2 text-start text-end',
  'border-s-2 border-e rounded-s rounded-ee-md float-start clear-end',
  'mx-2 px-4 inset-x-0 border-x text-center border rounded-lg rounded-b-md border-border',
  'group-has-[:checked]/toggle:translate-x-4 rtl:group-has-[:checked]/toggle:-translate-x-4',
  'ml-dsa-87 pl-PL left-out right-hand left right border-left',
  '[&_.ml-2]:ms-2',
];

/** Where a class can stand in the code: each holds `%` in its place. */
const PLACES = {
  'a className': 'export const A = () => <p className="flex % gap-2" />;\n',
  'an argument':
    "export const a = (cn: (...c: unknown[]) => string) => cn('flex', '%');\n",
  'a key of an object': "export const a = { '%': true };\n",
  'a branch of a ?:':
    "export const a = (on: boolean) => (on ? 'flex %' : 'flex');\n",
  'a template literal':
    'export const a = (size: string) => `${size} % flex`;\n',
} as const;

const REFUSED_CODE = "export const a = 'ml-2';\n";

/** Where the guard looks: libs/ui, its gallery and the apps built with it, `.ts` files too. */
const GUARDED = [
  'libs/ui/src/primitives/sample.tsx',
  'libs/ui/src/interactive/sample.ts',
  'libs/ui/gallery/src/sample.tsx',
  'apps/ceremony-app/src/components/sample.tsx',
  'apps/ceremony-spike/src/routes/sample.tsx',
  'apps/account-console/src/routes/sample.tsx',
  'apps/admin-console/src/components/sample.tsx',
  'apps/developer-portal/src/routes/sample.tsx',
];

/** Where it does not: tests, test helpers, and code with no Tailwind classes. */
const UNGUARDED = [
  'libs/ui/src/primitives/sample.test.tsx',
  'apps/admin-console/src/testing/sample.ts',
  'apps/auth-server/src/app/sample.ts',
];

let sandbox: string;
const found = new Map<string, Diagnostic[]>();

const refusedPath = (index: number) => `libs/ui/src/refused-${index}.ts`;
const allowedPath = (index: number) => `libs/ui/src/allowed-${index}.ts`;
const placePath = (index: number) => `libs/ui/src/place-${index}.tsx`;

beforeAll(() => {
  const config = workspaceConfig();
  sandbox = mkdtempSync(join(tmpdir(), 'qauth-logical-direction-'));
  writeFileSync(
    join(sandbox, '.oxlintrc.json'),
    JSON.stringify({
      plugins: config.plugins,
      jsPlugins: (config.jsPlugins ?? [])
        .filter((plugin) => plugin.startsWith('.'))
        .map((plugin) => join(WORKSPACE_ROOT, plugin)),
      categories: { correctness: 'off' },
      overrides: (config.overrides ?? []).filter((override) =>
        configures(override.rules)
      ),
    })
  );

  const samples = new Map<string, string>();
  Object.keys(REFUSED).forEach((physical, index) =>
    samples.set(refusedPath(index), `export const a = '${physical}';\n`)
  );
  ALLOWED.forEach((classes, index) =>
    samples.set(allowedPath(index), `export const a = '${classes}';\n`)
  );
  Object.values(PLACES).forEach((code, index) =>
    samples.set(placePath(index), code.replaceAll('%', 'sm:pl-4'))
  );
  for (const path of [...GUARDED, ...UNGUARDED])
    samples.set(path, REFUSED_CODE);
  for (const [path, code] of samples) {
    mkdirSync(dirname(join(sandbox, path)), { recursive: true });
    writeFileSync(join(sandbox, path), code);
    found.set(path, []);
  }

  const run = spawnSync(
    process.execPath,
    [OXLINT, '-c', '.oxlintrc.json', '--format=json', ...samples.keys()],
    { cwd: sandbox, encoding: 'utf8' }
  );
  let report: { diagnostics: Diagnostic[] };
  try {
    report = JSON.parse(run.stdout) as typeof report;
  } catch {
    throw new Error(`Oxlint did not report: ${run.stdout}${run.stderr}`);
  }
  for (const diagnostic of report.diagnostics)
    found.get(diagnostic.filename)?.push(diagnostic);
}, 60_000);

afterAll(() => {
  if (sandbox) rmSync(sandbox, { recursive: true, force: true });
});

/** The one error a sample fails with, by the class it names and the one it suggests. */
const refusal = (physical: string, logical: string) => [
  expect.objectContaining({
    severity: 'error',
    code: 'qauth(no-physical-direction)',
    message: `'${physical}' stays on its side in a right-to-left language. Write '${logical}', which mirrors.`,
  }),
];

describe('the direction lint', () => {
  it('is set by one block of .oxlintrc.json alone', () => {
    const config = workspaceConfig();
    expect(configures(config.rules)).toBe(false);
    expect(
      (config.overrides ?? []).filter((block) => configures(block.rules))
    ).toHaveLength(1);
  });

  it.each(
    Object.entries(REFUSED).map((pair, index) => [...pair, index] as const)
  )('fails %s and names %s', (physical, logical, index) => {
    expect(found.get(refusedPath(index))).toEqual(refusal(physical, logical));
  });

  it.each(ALLOWED.map((classes, index) => [classes, index] as const))(
    'lets pass: %s',
    (_, index) => {
      expect(found.get(allowedPath(index))).toEqual([]);
    }
  );

  it.each(Object.keys(PLACES).map((place, index) => [place, index] as const))(
    'reads %s',
    (_, index) => {
      expect(found.get(placePath(index))).toEqual(
        refusal('sm:pl-4', 'sm:ps-4')
      );
    }
  );

  it.each(GUARDED)('looks at %s', (path) => {
    expect(found.get(path)).toEqual(refusal('ml-2', 'ms-2'));
  });

  it.each(UNGUARDED)('leaves %s alone', (path) => {
    expect(found.get(path)).toEqual([]);
  });
});
