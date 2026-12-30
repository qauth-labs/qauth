/**
 * Guard for `scripts/dependency-checks/check.mjs`, the CLI of the
 * declared-dependencies rule (#370, #1560). It is run the way CI runs it,
 * spawned as a child process, in a small Nx workspace written for each case.
 * The assertions are on exit codes and on what it prints; the rule itself is
 * unit-tested in `lib.test.ts`.
 */
import { spawnSync } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, describe, expect, it } from 'vitest';

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), 'check.mjs');
const TIMEOUT = 60_000;

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

const workspaces: string[] = [];

afterAll(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

/** Run the CLI in `cwd`, with none of the Nx variables of a task that runs this test. */
function run(cwd: string, args: readonly string[] = []) {
  const env = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith('NX_'))
  );
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...env, NODE_OPTIONS: '' },
  });
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

const library = {
  exports: './src/index.ts',
  nx: { targets: { typecheck: { command: 'true' } } },
};

/**
 * A workspace of two libraries, `libs/a` and `libs/b`, where a source file of
 * `a` imports `b`; `a` has the given manifest fields.
 */
function workspace(manifest: object): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'dependency-checks-')));
  workspaces.push(dir);
  const write = (path: string, content: string | object) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(
      join(dir, path),
      typeof content === 'string' ? content : JSON.stringify(content, null, 2)
    );
  };
  write('nx.json', {
    neverConnectToCloud: true,
    analytics: false,
    // On by default only where the root package.json names an Nx plugin.
    pluginsConfig: { '@nx/js': { analyzeSourceFiles: true } },
  });
  write('package.json', {
    name: 'fixture',
    private: true,
    workspaces: ['libs/*'],
  });
  write('libs/a/package.json', { name: '@fixture/a', ...library, ...manifest });
  write('libs/a/src/index.ts', "export { b } from '@fixture/b';\n");
  write('libs/a/src/index.test.ts', "import '@fixture/c';\n");
  for (const name of ['b', 'c']) {
    write(`libs/${name}/package.json`, {
      name: `@fixture/${name}`,
      ...library,
    });
    write(`libs/${name}/src/index.ts`, `export const ${name} = 1;\n`);
  }
  return dir;
}

describe('dependency-checks on a workspace', () => {
  it(
    'passes when every import of shipped source is declared',
    () => {
      const result = run(
        workspace({ dependencies: { '@fixture/b': 'workspace:*' } })
      );

      expect(result.stderr).toBe('');
      expect(result.status).toBe(EXIT_OK);
      expect(result.stdout).toContain(
        'dependency-checks: 3 package.json files declare'
      );
    },
    TIMEOUT
  );

  it(
    'fails on an import that is only a devDependency, and names the file',
    () => {
      const result = run(
        workspace({
          devDependencies: {
            '@fixture/b': 'workspace:*',
            '@fixture/c': 'workspace:*',
          },
        })
      );

      expect(result.status).toBe(EXIT_REFUSED);
      expect(result.stderr).toMatch(
        /^::error file=libs\/a\/package\.json::"@fixture\/b" .* only in devDependencies/m
      );
      expect(result.stderr).toContain(
        'dependency-checks: 1 of 3 package.json files refused'
      );
    },
    TIMEOUT
  );

  it(
    'fails on a declared package that only a test imports',
    () => {
      const result = run(
        workspace({
          dependencies: {
            '@fixture/b': 'workspace:*',
            '@fixture/c': 'workspace:*',
          },
        })
      );

      expect(result.status).toBe(EXIT_REFUSED);
      expect(result.stderr).toContain(
        '"@fixture/c" is in dependencies but no shipped source'
      );
    },
    TIMEOUT
  );

  it(
    'fails on a project whose sources it cannot read',
    () => {
      const result = run(
        workspace({ nx: {}, dependencies: { '@fixture/b': 'workspace:*' } })
      );

      expect(result.status).toBe(EXIT_REFUSED);
      expect(result.stderr).toContain('"@fixture/a" has no typecheck target');
    },
    TIMEOUT
  );
});

it(
  'exits 2 on an argument',
  () => {
    const result = run(process.cwd(), ['libs/a']);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stderr).toContain('usage:');
  },
  TIMEOUT
);
