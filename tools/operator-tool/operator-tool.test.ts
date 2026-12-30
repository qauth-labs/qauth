/**
 * The operator tools' executor: what is typed after a target's name reaches the
 * script as it was typed.
 */
import { execFileSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '../..');

interface Target {
  readonly executor?: string;
  readonly options?: {
    readonly command?: string;
    readonly cwd?: string;
    readonly forwardAllArgs?: boolean;
    readonly script?: string;
    readonly tsconfig?: string;
  };
}

/** Every target of the workspace's project files, as `project:target`. */
function targets(): ReadonlyMap<string, Target> {
  const found = new Map<string, Target>();
  for (const file of globSync(
    ['apps/**/project.json', 'libs/**/project.json', 'examples/project.json'],
    {
      cwd: ROOT,
      exclude: ['**/node_modules/**'],
    }
  )) {
    const project = JSON.parse(readFileSync(join(ROOT, file), 'utf8')) as {
      name: string;
      targets?: Record<string, Target>;
    };
    for (const [name, target] of Object.entries(project.targets ?? {})) {
      found.set(`${project.name}:${name}`, target);
    }
  }
  return found;
}

describe('a target that runs through the operator-tool executor', () => {
  let workspace: string;

  // A workspace of its own: the test runs Nx itself, and nothing of this one.
  beforeEach(() => {
    workspace = mkdtempSync(join(tmpdir(), 'qauth-operator-tool-'));
    symlinkSync(join(ROOT, 'node_modules'), join(workspace, 'node_modules'));
    cpSync(import.meta.dirname, join(workspace, 'tools/operator-tool'), {
      recursive: true,
    });
    writeFileSync(
      join(workspace, 'package.json'),
      '{ "name": "sample", "private": true }'
    );
    writeFileSync(join(workspace, 'nx.json'), '{}');
    writeFileSync(
      join(workspace, 'project.json'),
      JSON.stringify({
        name: 'sample',
        targets: {
          show: {
            executor: './tools/operator-tool:run',
            options: { script: 'show.mjs', cwd: '.' },
          },
        },
      })
    );
    writeFileSync(
      join(workspace, 'show.mjs'),
      `import { writeFileSync } from 'node:fs';
       writeFileSync('argv.json', JSON.stringify(process.argv.slice(2)));
       process.exitCode = process.argv.includes('--fail') ? 3 : 0;`
    );
  });

  afterEach(() => rmSync(workspace, { recursive: true, force: true }));

  function nxRun(args: readonly string[]): readonly string[] {
    execFileSync(
      process.execPath,
      [
        join(ROOT, 'node_modules/nx/dist/bin/nx.js'),
        'run',
        'sample:show',
        '--',
        ...args,
      ],
      {
        cwd: workspace,
        env: {
          PATH: process.env['PATH'],
          HOME: workspace,
          NX_DAEMON: 'false',
          NX_NO_CLOUD: 'true',
          NX_WORKSPACE_ROOT_PATH: workspace,
        },
        stdio: 'pipe',
      }
    );
    return JSON.parse(
      readFileSync(join(workspace, 'argv.json'), 'utf8')
    ) as string[];
  }

  it('gets every argument as it was typed', () => {
    const args = [
      '--realm=two words',
      '--client-id=https://client.example/meta.json?$(touch${IFS}ran)&a=`touch${IFS}ran`;$HOME|"q"',
      "--name='it''s'",
      '--count=007',
      '--dotted.name=1',
      'positional *',
      '--lift',
    ];

    expect(nxRun(args)).toEqual(args);
    expect(existsSync(join(workspace, 'ran'))).toBe(false);
  }, 120_000);

  it('gives a TypeScript script the same arguments, through tsx', () => {
    writeFileSync(
      join(workspace, 'project.json'),
      JSON.stringify({
        name: 'sample',
        targets: {
          show: {
            executor: './tools/operator-tool:run',
            options: { script: 'show.ts', cwd: 'tool' },
          },
        },
      })
    );
    mkdirSync(join(workspace, 'tool'));
    symlinkSync(
      join(ROOT, 'libs/infra/db/node_modules'),
      join(workspace, 'tool/node_modules')
    );
    writeFileSync(
      join(workspace, 'tool/show.ts'),
      `import { writeFileSync } from 'node:fs';
       const args: string[] = process.argv.slice(2);
       writeFileSync('../argv.json', JSON.stringify(args));`
    );
    const args = [
      '--client-id=https://client.example/meta.json?$(touch${IFS}ran)',
      '--lift',
    ];

    expect(nxRun(args)).toEqual(args);
    expect(existsSync(join(workspace, 'tool/ran'))).toBe(false);
  }, 120_000);

  it('is told that Nx keeps what it prints', () => {
    writeFileSync(
      join(workspace, 'show.mjs'),
      `import { writeFileSync } from 'node:fs';
       console.log('PRINTED-BY-THE-TOOL');
       writeFileSync('argv.json', JSON.stringify([process.env.QAUTH_OUTPUT_IS_STORED ?? '']));`
    );

    expect(nxRun([])).toEqual(['true']);
    const kept = globSync('.nx/**/*', {
      cwd: workspace,
      withFileTypes: true,
    }).filter(
      (entry) =>
        entry.isFile() &&
        readFileSync(join(entry.parentPath, entry.name)).includes(
          'PRINTED-BY-THE-TOOL'
        )
    );
    expect(kept.length).toBeGreaterThan(0);
  }, 120_000);

  it('fails when the script fails', () => {
    expect(() => nxRun(['--fail'])).toThrow();
  }, 120_000);
});

describe("the workspace's targets", () => {
  it('forward arguments through a shell only to a test runner', () => {
    const testRunner =
      /^(vitest run |pnpm exec playwright test$|node scripts\/update-snapshots\.mjs$)/;
    const others = [...targets()].filter(
      ([, { options }]) =>
        options?.forwardAllArgs === true &&
        !testRunner.test(options.command ?? '')
    );

    expect(others.map(([name]) => name)).toEqual([]);
  });

  it('leave no script that reads its arguments to the default of nx:run-commands', () => {
    // Without `forwardAllArgs: false`, Nx forwards through a shell too.
    const others = [...targets()].filter(([, { executor, options }]) => {
      const script = /^tsx (?:--tsconfig \S+ )?(\S+)/.exec(
        options?.command ?? ''
      )?.[1];
      if (executor !== 'nx:run-commands' || options?.forwardAllArgs === false)
        return false;
      if (script === undefined) return false;
      return readFileSync(
        join(ROOT, options?.cwd ?? '', script),
        'utf8'
      ).includes('process.argv');
    });

    expect(others.map(([name]) => name)).toEqual([]);
  });

  it('name a script and a tsconfig that exist', () => {
    const tools = [...targets()].filter(
      ([, { executor }]) => executor === './tools/operator-tool:run'
    );

    expect(tools.length).toBeGreaterThan(0);
    for (const [name, { options }] of tools) {
      const cwd = join(ROOT, options?.cwd ?? '');
      // A built script (dist/) is there only after its build.
      if (!options?.script?.startsWith('dist/')) {
        expect(existsSync(join(cwd, options?.script ?? '')), name).toBe(true);
      }
      if (options?.tsconfig !== undefined) {
        expect(existsSync(join(cwd, options.tsconfig)), name).toBe(true);
      }
    }
  });
});
