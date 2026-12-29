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
 * The text-literal guard of `.oxlintrc.json` (ADR-020 fork F, #574): the
 * pages of libs/ui, the ceremony app and the consoles take their text from the
 * message catalog, so a literal in their JSX fails lint; the developer
 * portal's pages predate the catalog, so there it is a warning.
 *
 * As `ui-entry-rule.test.ts` does for the static-entry guard, the samples go
 * to a temporary directory laid out like the workspace, next to a
 * configuration holding the guard's blocks exactly as `.oxlintrc.json` has
 * them and the local plugin that implements the rule.
 */

/** The TypeScript compiler, a process of its own: it reads `.oxlintrc.json`, which has comments. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(import.meta.dirname, '../../..');
const OXLINT = join(
  dirname(createRequire(import.meta.url).resolve('oxlint/package.json')),
  'bin',
  'oxlint'
);

const GUARD_RULE = 'qauth/jsx-no-literals';

interface OxlintConfig {
  plugins?: string[];
  jsPlugins?: string[];
  rules?: Record<string, unknown>;
  overrides?: Array<{
    files: string[];
    excludeFiles?: string[];
    rules?: Record<string, unknown>;
  }>;
}

interface Diagnostic {
  message: string;
  code: string;
  filename: string;
  severity: string;
}

/** `.oxlintrc.json`, which has comments, read the way TypeScript reads a tsconfig. */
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

/** Where a literal fails lint: the page code of libs/ui, the ceremony app and the consoles. */
const GUARDED = [
  'libs/ui/src/primitives/sample.tsx',
  'apps/ceremony-app/src/routes/sample.tsx',
  'apps/ceremony-app/src/components/sample.tsx',
  'apps/account-console/src/routes/sample.tsx',
  'apps/admin-console/src/components/sample.tsx',
];

/** Where a literal is a warning: the developer portal. */
const WARNED = ['apps/developer-portal/src/routes/sample.tsx'];

/** Where the guard does not look: tests, test helpers, the gallery, other apps. */
const UNGUARDED = [
  'apps/ceremony-app/src/routes/sample.test.tsx',
  'libs/ui/src/testing/sample.tsx',
  'libs/ui/gallery/src/sample.tsx',
  'apps/docs-site/src/sample.tsx',
];

interface Sample {
  readonly kind: 'refused' | 'allowed';
  readonly what: string;
  readonly code: string;
}

const HEAD = `declare const t: (key: string) => string;\ndeclare const ok: boolean;\ndeclare const n: number;\ndeclare const Card: (props: Record<string, unknown>) => null;\ndeclare const ui: { Card: typeof Card };\n`;

const SAMPLES: readonly Sample[] = [
  {
    kind: 'refused',
    what: 'text between tags',
    code: 'export const A = () => <p>Sign in</p>;\n',
  },
  {
    kind: 'refused',
    what: 'text spelled with character references',
    code: 'export const A = () => <p>&#83;&#x69;gn&nbsp;in</p>;\n',
  },
  {
    kind: 'refused',
    what: 'text beside an expression',
    code: "export const A = () => <p>Step: {t('ceremony.title')}</p>;\n",
  },
  {
    kind: 'refused',
    what: 'a string literal as a child',
    code: "export const A = () => <p>{'Sign in'}</p>;\n",
  },
  {
    kind: 'refused',
    what: 'a template literal as a child',
    code: 'export const A = () => <p>{`Sign in`}</p>;\n',
  },
  {
    kind: 'refused',
    what: 'a literal in a branch of ?:',
    code: "export const A = () => <p>{ok ? t('ui.copy-field.copied') : 'Copy'}</p>;\n",
  },
  {
    kind: 'refused',
    what: 'a literal after &&',
    code: "export const A = () => <p>{ok && 'Copied'}</p>;\n",
  },
  {
    kind: 'refused',
    what: 'a literal in a fragment',
    code: "export const A = () => <>{'Signed out'}</>;\n",
  },
  {
    kind: 'refused',
    what: 'an aria-label',
    code: 'export const A = () => <nav aria-label="Main" />;\n',
  },
  {
    kind: 'refused',
    what: 'an aria-label in braces',
    code: "export const A = () => <nav aria-label={'Main'} />;\n",
  },
  {
    kind: 'refused',
    what: "a component's title",
    code: 'export const A = () => <Card title="Welcome" />;\n',
  },
  {
    kind: 'refused',
    what: 'a placeholder and an alt',
    code: 'export const A = () => <><input placeholder="Email" /><img alt="Logo" src="/x.svg" /></>;\n',
  },
  {
    kind: 'refused',
    what: 'a side of a +',
    code: "export const A = () => <p>{'Step ' + n}</p>;\n",
  },
  {
    kind: 'refused',
    what: 'prose as a prop of a component',
    code: 'export const A = () => <Card description="It expired." action="Go back to the app" />;\n',
  },
  {
    kind: 'refused',
    what: 'a capitalized word as a prop of a component',
    code: 'export const A = () => <ui.Card traceIdLabel="Trace" />;\n',
  },
  {
    kind: 'refused',
    what: 'the value of a submit button',
    code: 'export const A = () => <input type="submit" value="Sign in" />;\n',
  },
  {
    kind: 'allowed',
    what: 'a prop of a component that names something',
    code: 'export const A = () => <Card variant="primary" layout="phone-first" kind="not-found" as="span" />;\n',
  },
  {
    kind: 'allowed',
    what: 'styling, addresses and ids on a component',
    code: 'export const A = () => <Card className="flex gap-4" href="/ui/Error page" id="Main" aria-labelledby="a b" data-note="Not text." />;\n',
  },
  {
    kind: 'allowed',
    what: 'the value of an input that is not a button',
    code: 'export const A = () => <input type="hidden" name="step" value="Consent given" />;\n',
  },
  {
    kind: 'allowed',
    what: 'text from the catalog',
    code: "export const A = () => <p title={t('ceremony.title')}>{t('ceremony.title')}</p>;\n",
  },
  {
    kind: 'allowed',
    what: 'punctuation and space between expressions',
    code: "export const A = () => <p>{t('a.b')}: {t('a.c')}{' '}&middot; ( ) — …</p>;\n",
  },
  {
    kind: 'allowed',
    what: 'attributes no person reads',
    code: 'export const A = () => <a href="/ui/error" id="x-1" className="flex gap-4" data-step="password" rel="noopener" />;\n',
  },
  {
    kind: 'allowed',
    what: 'a string outside the JSX',
    code: "export const title = 'Sign in';\nexport const A = () => <p>{title}</p>;\n",
  },
];

/** The path a sample is linted as: a numbered sibling. */
const samplePath = (path: string, index: number) =>
  path.replace(/sample((\.test)?\.tsx?)$/, `sample-${index}$1`);

let sandbox: string;
/** Diagnostics per `${sample index}|${path}`. */
const found = new Map<string, Diagnostic[]>();
const keyOf = new Map<string, string>();
const reportedRules = new Set<string>();

beforeAll(() => {
  const config = workspaceConfig();
  const sandboxConfig: OxlintConfig & { categories: Record<string, string> } = {
    plugins: config.plugins,
    jsPlugins: (config.jsPlugins ?? [])
      .filter((plugin) => plugin.startsWith('.'))
      .map((plugin) => join(WORKSPACE_ROOT, plugin)),
    categories: { correctness: 'off' },
    overrides: (config.overrides ?? []).filter((override) =>
      configures(override.rules)
    ),
  };
  sandbox = mkdtempSync(join(tmpdir(), 'qauth-jsx-no-literals-'));
  writeFileSync(join(sandbox, '.oxlintrc.json'), JSON.stringify(sandboxConfig));

  const paths: string[] = [];
  SAMPLES.forEach((sample, index) => {
    for (const path of [...GUARDED, ...WARNED, ...UNGUARDED].map((p) =>
      samplePath(p, index)
    )) {
      mkdirSync(dirname(join(sandbox, path)), { recursive: true });
      writeFileSync(join(sandbox, path), HEAD + sample.code);
      found.set(`${index}|${path}`, []);
      keyOf.set(path, `${index}|${path}`);
      paths.push(path);
    }
  });

  const run = spawnSync(
    process.execPath,
    [OXLINT, '-c', '.oxlintrc.json', '--format=json', ...paths],
    { cwd: sandbox, encoding: 'utf8' }
  );
  let report: { diagnostics: Diagnostic[] };
  try {
    report = JSON.parse(run.stdout) as { diagnostics: Diagnostic[] };
  } catch {
    throw new Error(`Oxlint did not report: ${run.stdout}${run.stderr}`);
  }
  for (const diagnostic of report.diagnostics) {
    const [, plugin, rule] = /^(.+)\((.+)\)$/.exec(diagnostic.code) ?? [];
    reportedRules.add(`${plugin}/${rule}`);
    found.get(keyOf.get(diagnostic.filename) ?? '')?.push(diagnostic);
  }
}, 180_000);

afterAll(() => {
  if (sandbox) rmSync(sandbox, { recursive: true, force: true });
});

/** `[path, what, key]` rows for `it.each`, for the samples of `kind` linted at `paths`. */
function cases(
  paths: readonly string[],
  kind: Sample['kind']
): [string, string, string][] {
  return paths.flatMap((path) =>
    SAMPLES.flatMap((sample, index) =>
      sample.kind === kind
        ? [
            [path, sample.what, `${index}|${samplePath(path, index)}`] as [
              string,
              string,
              string,
            ],
          ]
        : []
    )
  );
}

describe('the text-literal lint guard', () => {
  it('is two blocks of the workspace configuration: an error, and the portal’s warning', () => {
    const config = workspaceConfig();
    const blocks = (config.overrides ?? []).filter((override) =>
      configures(override.rules)
    );

    expect(configures(config.rules)).toBe(false);
    expect(
      blocks.map((block) => [block.files, block.rules?.[GUARD_RULE]])
    ).toEqual([
      [
        [
          'libs/ui/src/**',
          'apps/ceremony-app/src/**',
          'apps/account-console/src/**',
          'apps/admin-console/src/**',
        ],
        'error',
      ],
      [['apps/developer-portal/src/**'], 'warn'],
    ]);
  });

  it('reports through the guard rule only', () => {
    expect([...reportedRules]).toEqual([GUARD_RULE]);
  });

  it.each(cases(GUARDED, 'refused'))(
    'fails lint in %s for %s',
    (_p, _w, key) => {
      const diagnostics = found.get(key) ?? [];
      expect(diagnostics.length).toBeGreaterThan(0);
      for (const diagnostic of diagnostics) {
        expect(diagnostic.severity).toBe('error');
        expect(diagnostic.message).toContain('is text written into the JSX');
      }
    }
  );

  it.each(cases(WARNED, 'refused'))('warns in %s for %s', (_p, _w, key) => {
    const diagnostics = found.get(key) ?? [];
    expect(diagnostics.length).toBeGreaterThan(0);
    for (const diagnostic of diagnostics)
      expect(diagnostic.severity).toBe('warning');
  });

  it.each(cases([...GUARDED, ...WARNED], 'allowed'))(
    'lets %s have %s',
    (_p, _w, key) => {
      expect(found.get(key)).toEqual([]);
    }
  );

  it.each(cases(UNGUARDED, 'refused'))(
    'leaves %s alone for %s',
    (_p, _w, key) => {
      expect(found.get(key)).toEqual([]);
    }
  );
});
