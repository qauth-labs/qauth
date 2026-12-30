/**
 * Guard for `qauth/enforce-module-boundaries` (`module-boundaries.mjs`, and
 * its checks in `module-boundaries-check.mjs`): one case per check, on a small
 * project graph written here, the options it refuses, and when Nx is loaded.
 * The tests of the KEK adapters (`libs/keys/*`) and of the delivery
 * role (`libs/server/event-delivery`) run the rule through Oxlint on the
 * workspace's own graph with the options of `.oxlintrc.json`.
 */
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

import { describe, expect, it } from 'vitest';

import { importProblem } from './module-boundaries-check.mjs';

type Edge = { target: string; type?: 'static' | 'dynamic' };
type Project = {
  type?: 'lib' | 'app' | 'e2e';
  root?: string;
  tags?: string[];
  build?: string;
};

const NPM = { 'npm:react-aria': 'react-aria', 'npm:zod': 'zod' };

/** What the rule reads from Nx, for the given projects and their dependencies. */
function workspace(
  projects: Record<string, Project>,
  edges: Record<string, Edge[]> = {}
) {
  const nodes = Object.fromEntries(
    Object.entries(projects).map(
      ([name, { type = 'lib', root, tags = [], build }]) => [
        name,
        {
          name,
          type,
          data: {
            root: root ?? `libs/${name}`,
            tags,
            targets: build === undefined ? {} : { build: { executor: build } },
          },
        },
      ]
    )
  );
  const packages: Record<string, string> = {
    ...Object.fromEntries(
      Object.keys(projects).map((name) => [`@qauth-labs/${name}`, name])
    ),
    ...Object.fromEntries(
      Object.entries(NPM).map(([node, name]) => [name, node])
    ),
  };
  return {
    graph: {
      nodes,
      externalNodes: Object.fromEntries(
        Object.entries(NPM).map(([node, packageName]) => [
          node,
          { type: 'npm', name: node, data: { packageName, version: '1.0.0' } },
        ])
      ),
      dependencies: Object.fromEntries(
        Object.keys(nodes).map((source) => [
          source,
          (edges[source] ?? []).map((edge) => ({
            source,
            type: 'static',
            ...edge,
          })),
        ])
      ),
    },
    projectFiles: Object.fromEntries(
      Object.keys(nodes).map((source) => [
        source,
        (edges[source] ?? []).map(({ target, type = 'static' }) => ({
          file: `${nodes[source].data.root}/src/uses-${target}.ts`,
          deps: [[source, target, type]],
        })),
      ])
    ),
    projectRoots: new Map(
      Object.values(nodes).map(({ name, data }) => [data.root, name])
    ),
    locator: {
      // `@scope/name/sub/path` belongs to the package `@scope/name`, `name/sub` to `name`.
      findProjectFromImport: (specifier: string) =>
        packages[
          specifier
            .split('/')
            .slice(0, specifier.startsWith('@') ? 2 : 1)
            .join('/')
        ],
    },
  };
}

const importOf = (
  specifier: string,
  sourceFile = 'libs/a/src/index.ts',
  isStatic = true
) => ({
  sourceFile,
  specifier,
  isStatic,
});

const OPEN = { depConstraints: [{ sourceTag: '*' }] };

describe('imports by path', () => {
  const known = workspace({ a: {}, b: {} });

  it.each([
    ['a relative path into another project', '../../b/src/index'],
    ['a path from the workspace root', 'libs/b/src/index'],
    ['a path from the root with a leading slash', '/libs/b/src/index'],
    ['a path to no project below libs/', 'libs/missing/src/index'],
  ])('refuses %s', (_label, specifier) => {
    expect(importProblem(known, OPEN, importOf(specifier))).toEqual({
      messageId: 'noRelativeOrAbsoluteImportsAcrossLibraries',
    });
  });

  it.each([
    ['a relative path that leaves the workspace', '../../../../outside'],
    ['an absolute path', '/etc/module'],
  ])('refuses %s', (_label, specifier) => {
    expect(importProblem(known, OPEN, importOf(specifier))).toEqual({
      messageId: 'noRelativeOrAbsoluteExternals',
    });
  });

  it.each([
    ['a relative path inside the project', './lib/thing'],
    ['a Node module', 'node:fs'],
    ['another project by its package name', '@qauth-labs/b'],
  ])('allows %s', (_label, specifier) => {
    expect(importProblem(known, OPEN, importOf(specifier))).toBeUndefined();
  });

  it('checks nothing in a file of no project', () => {
    expect(
      importProblem(
        known,
        OPEN,
        importOf('libs/b/src/index', 'scripts/check.ts')
      )
    ).toBeUndefined();
  });
});

// infra-db publishes two entry points, `.` and `./migrations`. The rule reads
// its package.json and resolves the specifier, both from the workspace.
describe('imports of the own package by its name', () => {
  const known = workspace({ 'infra-db': { root: 'libs/infra/db' } });
  const from = (file: string, specifier: string) =>
    importProblem(
      known,
      OPEN,
      importOf(specifier, `libs/infra/db/src/${file}`)
    );

  it('refuses the entry point the importing file is reached through', () => {
    expect(from('lib/sample.ts', '@qauth-labs/infra-db')).toEqual({
      messageId: 'noSelfCircularDependencies',
      data: { imp: '@qauth-labs/infra-db' },
    });
  });

  it('allows another entry point', () => {
    expect(
      from('lib/sample.ts', '@qauth-labs/infra-db/migrations')
    ).toBeUndefined();
    expect(from('migrations.ts', '@qauth-labs/infra-db')).toBeUndefined();
  });
});

describe('npm packages', () => {
  const known = workspace({ a: { tags: ['type:static'] }, b: {} });
  const options = {
    depConstraints: [
      { sourceTag: '*' },
      {
        sourceTag: 'type:static',
        bannedExternalImports: ['react-aria', 'react-aria/*'],
      },
    ],
  };

  it.each(['react-aria', 'react-aria/focus'])(
    'refuses the banned %s',
    (specifier) => {
      expect(importProblem(known, options, importOf(specifier))).toEqual({
        messageId: 'bannedExternalImportsViolation',
        data: { sourceTag: 'type:static', imp: specifier },
      });
    }
  );

  it('allows any other package, and the banned one elsewhere', () => {
    expect(importProblem(known, options, importOf('zod'))).toBeUndefined();
    expect(
      importProblem(
        known,
        options,
        importOf('react-aria', 'libs/b/src/index.ts')
      )
    ).toBeUndefined();
  });
});

describe('the shape of the graph', () => {
  it('refuses an import that closes a cycle, and names the files that form it', () => {
    const known = workspace(
      { a: {}, b: {}, c: {} },
      { b: [{ target: 'c' }], c: [{ target: 'a' }] }
    );

    expect(importProblem(known, OPEN, importOf('@qauth-labs/b'))).toEqual({
      messageId: 'noCircularDependencies',
      data: {
        sourceProjectName: 'a',
        targetProjectName: 'b',
        path: 'a -> b -> c -> a',
        filePaths:
          '- libs/a/src/index.ts\n- libs/b/src/uses-c.ts\n- libs/c/src/uses-a.ts',
      },
    });
  });

  it.each([
    ['app', 'noImportsOfApps'],
    ['e2e', 'noImportsOfE2e'],
  ] as const)('refuses an import of an %s project', (type, messageId) => {
    const known = workspace({ a: {}, b: { type } });

    expect(importProblem(known, OPEN, importOf('@qauth-labs/b'))).toEqual({
      messageId,
    });
  });

  it('refuses a buildable library an import of one that is not, when told to', () => {
    const known = workspace({ a: { build: 'x' }, b: {}, c: { build: 'x' } });
    const options = { ...OPEN, enforceBuildableLibDependency: true };

    expect(importProblem(known, options, importOf('@qauth-labs/b'))).toEqual({
      messageId: 'noImportOfNonBuildableLibraries',
    });
    expect(
      importProblem(known, options, importOf('@qauth-labs/c'))
    ).toBeUndefined();
    expect(
      importProblem(known, OPEN, importOf('@qauth-labs/b'))
    ).toBeUndefined();
  });

  it('refuses a static import of a library that is loaded lazily', () => {
    const known = workspace(
      { a: {}, b: {} },
      { a: [{ target: 'b', type: 'dynamic' }] }
    );

    expect(importProblem(known, OPEN, importOf('@qauth-labs/b'))).toEqual({
      messageId: 'noImportsOfLazyLoadedLibraries',
      data: { targetProjectName: 'b', filePaths: '- libs/a/src/uses-b.ts' },
    });
    expect(
      importProblem(
        known,
        OPEN,
        importOf('@qauth-labs/b', 'libs/a/src/index.ts', false)
      )
    ).toBeUndefined();
  });
});

describe('tags', () => {
  const known = workspace(
    {
      a: { tags: ['scope:app'] },
      leaf: { tags: ['scope:leaf'] },
      shared: { tags: ['scope:shared'] },
      server: { tags: ['scope:server'] },
      adapter: { tags: ['type:adapter', 'scope:shared'] },
      wrapper: { tags: ['scope:shared'] },
    },
    { wrapper: [{ target: 'adapter' }] }
  );
  const options = {
    depConstraints: [
      {
        sourceTag: 'scope:app',
        onlyDependOnLibsWithTags: ['scope:shared', 'scope:ui'],
      },
      { sourceTag: 'scope:leaf', onlyDependOnLibsWithTags: [] },
      { sourceTag: '*', notDependOnLibsWithTags: ['type:adapter'] },
    ],
  };

  it('allows a target with one of the tags', () => {
    expect(
      importProblem(known, options, importOf('@qauth-labs/shared'))
    ).toBeUndefined();
  });

  it('refuses a target with none of them', () => {
    expect(
      importProblem(known, options, importOf('@qauth-labs/server'))
    ).toEqual({
      messageId: 'onlyTagsConstraintViolation',
      data: { sourceTag: 'scope:app', tags: '"scope:shared", "scope:ui"' },
    });
  });

  it('refuses a leaf every tagged target', () => {
    expect(
      importProblem(
        known,
        options,
        importOf('@qauth-labs/shared', 'libs/leaf/src/index.ts')
      )
    ).toEqual({
      messageId: 'emptyOnlyTagsConstraintViolation',
      data: { sourceTag: 'scope:leaf' },
    });
  });

  it('refuses a target with a tag no project may depend on, also through another', () => {
    expect(
      importProblem(known, options, importOf('@qauth-labs/adapter'))
    ).toEqual({
      messageId: 'notTagsConstraintViolation',
      data: { sourceTag: '*', tags: '"type:adapter"', projects: '- adapter' },
    });
    expect(
      importProblem(known, options, importOf('@qauth-labs/wrapper'))
    ).toMatchObject({
      data: { projects: '- wrapper -> adapter' },
    });
  });

  it('refuses a project that no constraint covers any workspace import', () => {
    const uncovered = { depConstraints: [{ sourceTag: 'scope:leaf' }] };

    expect(
      importProblem(known, uncovered, importOf('@qauth-labs/shared'))
    ).toEqual({
      messageId: 'projectWithoutTagsCannotHaveDependencies',
    });
  });
});

// An option the rule does not implement fails the run; it is never ignored.
describe('options', () => {
  const requireFromHere = createRequire(import.meta.url);
  const { RuleTester } = requireFromHere('oxlint/plugins-dev') as {
    RuleTester: {
      new (): { run(name: string, rule: unknown, tests: object): void };
      describe: (text: string, fn: () => void) => void;
      it: (text: string, fn: () => void) => void;
    };
  };
  const { enforceModuleBoundaries } = requireFromHere(
    './module-boundaries.mjs'
  ) as {
    enforceModuleBoundaries: unknown;
  };

  /** Run the rule on an empty file with `options`, outside a suite of its own. */
  function runWith(options: object) {
    RuleTester.describe = (_text, fn) => fn();
    RuleTester.it = (_text, fn) => fn();
    new RuleTester().run('enforce-module-boundaries', enforceModuleBoundaries, {
      valid: [
        { name: 'sample', code: '', filename: 'sample.ts', options: [options] },
      ],
      invalid: [],
    });
  }

  it('takes the options .oxlintrc.json sets', () => {
    expect(() =>
      runWith({
        enforceBuildableLibDependency: true,
        depConstraints: [
          { sourceTag: '*', notDependOnLibsWithTags: ['scope:a'] },
          {
            sourceTag: 'scope:a',
            onlyDependOnLibsWithTags: [],
            bannedExternalImports: ['x/*'],
          },
        ],
      })
    ).not.toThrow();
  });

  it.each([
    ['an exemption list', { allow: ['@qauth-labs/b'] }],
    [
      'a constraint on two tags',
      { depConstraints: [{ allSourceTags: ['scope:a', 'scope:b'] }] },
    ],
    [
      'an allowlist of packages',
      { depConstraints: [{ sourceTag: '*', allowedExternalImports: ['zod'] }] },
    ],
    ['a tag written as a glob', { depConstraints: [{ sourceTag: 'scope:*' }] }],
    [
      'a tag written as a regular expression',
      { depConstraints: [{ sourceTag: '/^scope/' }] },
    ],
  ])('refuses %s', (_label, options) => {
    expect(() => runWith(options)).toThrow();
  });
});

// Oxlint loads the plugin on every run, and Nx is most of what a run would
// then load: a lint guard's test that starts Oxlint once per sample ran out of
// time when the plugin loaded it at once.
it('loads Nx only when the rule runs', () => {
  const plugin = new URL('./qauth-plugin.mjs', import.meta.url).href;
  const check = new URL('./module-boundaries-check.mjs', import.meta.url).href;
  const script = `
    import { registerHooks } from 'node:module';
    let fromNx = 0;
    registerHooks({
      load(url, context, nextLoad) {
        if (/\\/node_modules\\/(?:nx|@nx\\/js)\\//.test(url)) fromNx += 1;
        return nextLoad(url, context);
      },
    });
    const count = async (module) => {
      await import(module);
      return fromNx;
    };
    console.log(JSON.stringify([await count('${plugin}'), await count('${check}')]));
  `;
  const run = spawnSync(
    process.execPath,
    ['--input-type=module', '--eval', script],
    {
      encoding: 'utf8',
    }
  );
  expect(run.stderr).toBe('');
  const [withPlugin, withChecks] = JSON.parse(run.stdout) as [number, number];

  expect(withPlugin).toBe(0);
  expect(withChecks).toBeGreaterThan(0);
}, 60_000);
