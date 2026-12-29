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
 * The static-entry guard of `.oxlintrc.json` (ADR-020 §6, #747, #571): the
 * ceremony app imports `@qauth-labs/ui`, the static entry of the design
 * system, never `@qauth-labs/ui/interactive`, whose React Aria components need
 * hydration.
 *
 * Oxlint reads only files on disk, so the samples go to a temporary directory
 * laid out like the workspace, next to a configuration holding the guard's
 * block exactly as `.oxlintrc.json` has it and the local plugin that
 * implements the rule. The rest of the workspace configuration stays out: its
 * other plugins resolve only from the workspace, and the Nx boundaries rule
 * needs the project graph. The first test checks that nothing else in it
 * configures the guard's rule.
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

const GUARD_RULE = 'qauth/ui-static-entry';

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

/** Where the ceremony app's code lives, tests included. */
const GUARDED = [
  'apps/ceremony-app/src/routes/sample.tsx',
  'apps/ceremony-app/src/server/sample.ts',
  'apps/ceremony-app/src/sample.test.ts',
];

/** Other apps, which may use the interactive entry. */
const OTHERS = [
  'apps/developer-portal/src/routes/sample.tsx',
  'libs/ui/src/sample.ts',
];

interface Sample {
  readonly kind: 'refused' | 'allowed';
  readonly what: string;
  readonly code: string;
}

const SAMPLES: readonly Sample[] = [
  {
    kind: 'refused',
    what: 'a named import of the interactive entry',
    code: "import { Checkbox } from '@qauth-labs/ui/interactive';\nexport { Checkbox };\n",
  },
  {
    kind: 'refused',
    what: 'a namespace import of the interactive entry',
    code: "import * as ui from '@qauth-labs/ui/interactive';\nexport const x = ui;\n",
  },
  {
    kind: 'refused',
    what: 'a type-only import of the interactive entry',
    code: "import type { CheckboxProps } from '@qauth-labs/ui/interactive';\nexport type P = CheckboxProps;\n",
  },
  {
    kind: 'refused',
    what: 'a side-effect import of the interactive stylesheet',
    code: "import '@qauth-labs/ui/interactive.css';\n",
  },
  {
    kind: 'refused',
    what: 'a re-export of the interactive entry',
    code: "export { Select } from '@qauth-labs/ui/interactive';\n",
  },
  {
    kind: 'refused',
    what: 'export * from the interactive entry',
    code: "export * from '@qauth-labs/ui/interactive';\n",
  },
  {
    kind: 'refused',
    what: 'a dynamic import of the interactive entry',
    code: "export const load = () => import('@qauth-labs/ui/interactive');\n",
  },
  {
    kind: 'refused',
    what: 'a dynamic import in a template literal',
    code: 'export const load = () => import(`@qauth-labs/ui/interactive`);\n',
  },
  {
    kind: 'refused',
    what: 'a require of the interactive entry',
    code: "declare const require: (id: string) => unknown;\nexport const ui = require('@qauth-labs/ui/interactive');\n",
  },
  {
    kind: 'refused',
    what: "a type's import() of the interactive entry",
    code: "export type D = typeof import('@qauth-labs/ui/interactive');\n",
  },
  {
    kind: 'refused',
    what: 'a path into the sources of libs/ui',
    code: "import { Checkbox } from '@qauth-labs/ui/src/interactive/checkbox';\nexport { Checkbox };\n",
  },
  {
    kind: 'allowed',
    what: 'the static entry',
    code: "import { Button, ErrorPage } from '@qauth-labs/ui';\nexport { Button, ErrorPage };\n",
  },
  {
    kind: 'allowed',
    what: 'the design system stylesheet',
    code: "import '@qauth-labs/ui/styles.css';\n",
  },
  {
    kind: 'allowed',
    what: 'prose that names the interactive entry',
    code: "export const note = 'never @qauth-labs/ui/interactive here';\n",
  },
  {
    kind: 'allowed',
    what: 'a module whose name only starts alike',
    code: "import { x } from '@qauth-labs/ui-interactive';\nexport { x };\n",
  },
];

/** The path a sample is linted as: a numbered sibling. */
const samplePath = (path: string, index: number) =>
  path.replace(/sample((\.test)?\.tsx?)$/, `sample-${index}$1`);

let sandbox: string;
/** Messages per `${sample index}|${path}`. */
const messages = new Map<string, string[]>();
/** The `messages` key of each linted path. */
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
  sandbox = mkdtempSync(join(tmpdir(), 'qauth-ui-static-entry-guard-'));
  writeFileSync(join(sandbox, '.oxlintrc.json'), JSON.stringify(sandboxConfig));

  const paths: string[] = [];
  SAMPLES.forEach((sample, index) => {
    for (const path of [...GUARDED, ...OTHERS].map((p) =>
      samplePath(p, index)
    )) {
      mkdirSync(dirname(join(sandbox, path)), { recursive: true });
      writeFileSync(join(sandbox, path), sample.code);
      messages.set(`${index}|${path}`, []);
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
    // `qauth(ui-static-entry)`.
    const [, plugin, rule] = /^(.+)\((.+)\)$/.exec(diagnostic.code) ?? [];
    reportedRules.add(`${plugin}/${rule}`);
    messages
      .get(keyOf.get(diagnostic.filename) ?? '')
      ?.push(diagnostic.message);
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

describe('the static-entry lint guard of the ceremony app', () => {
  it('is one block of the workspace configuration, and nothing else sets its rule', () => {
    const config = workspaceConfig();
    const blocks = (config.overrides ?? []).filter((override) =>
      configures(override.rules)
    );

    expect(configures(config.rules)).toBe(false);
    expect(blocks).toHaveLength(1);
    expect(blocks[0]?.files).toEqual(['apps/ceremony-app/**']);
    expect(blocks[0]?.excludeFiles).toBeUndefined();
  });

  it('reports through the guard rule only', () => {
    expect([...reportedRules]).toEqual([GUARD_RULE]);
  });

  it.each(cases(GUARDED, 'refused'))(
    'fails lint in %s for %s',
    (_p, _w, key) => {
      const found = messages.get(key);
      expect(found).toHaveLength(1);
      expect(found?.[0]).toContain('is not the static entry of libs/ui');
    }
  );

  it.each(cases(GUARDED, 'allowed'))('lets %s use %s', (_p, _w, key) => {
    expect(messages.get(key)).toEqual([]);
  });

  it.each(cases(OTHERS, 'refused'))('leaves %s alone for %s', (_p, _w, key) => {
    expect(messages.get(key)).toEqual([]);
  });
});
