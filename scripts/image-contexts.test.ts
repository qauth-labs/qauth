/**
 * What the images are built from (#568). Each Dockerfile copies `apps/` and
 * `libs/`, less what its ignore file leaves out, and builds with Nx. Nx refuses
 * the whole project graph when a project names another one it cannot see in
 * `implicitDependencies`, so a project whose dependency is in no context, such
 * as `ui-checks` with `graphs`, has to be left out of it as well.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, matchesGlob } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');

const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');
const tracked = (...patterns: string[]) =>
  execFileSync('git', ['ls-files', ...patterns], {
    cwd: ROOT,
    encoding: 'utf8',
  })
    .split('\n')
    .filter((path) => path !== '');

const DOCKERFILES = tracked('*Dockerfile', '*Dockerfile.*').filter(
  (path) =>
    !path.endsWith('.dockerignore') && /^COPY apps \.\/apps$/m.test(read(path))
);

interface Project {
  readonly path: string;
  readonly name: string;
  readonly needs: readonly string[];
}

const PROJECTS = tracked('apps/*project.json', 'libs/*project.json').map(
  (path): Project => {
    const { name, implicitDependencies } = JSON.parse(read(path)) as {
      name: string;
      implicitDependencies?: string[];
    };
    return { path, name, needs: implicitDependencies ?? [] };
  }
);

/** The projects a Dockerfile's `COPY` brings in. Docker reads its own ignore file before the root's. */
function contextOf(dockerfile: string) {
  const own = `${dockerfile}.dockerignore`;
  const ignored = read(existsSync(join(ROOT, own)) ? own : '.dockerignore')
    .split('\n')
    .filter((line) => /^apps\/[\w-]+$/.test(line));
  return PROJECTS.filter(
    ({ path }) => !ignored.some((folder) => path.startsWith(`${folder}/`))
  );
}

describe('the build contexts of the images', () => {
  it('are those of the images a release publishes, and more', () => {
    expect(DOCKERFILES).toEqual(
      expect.arrayContaining([
        'apps/auth-server/Dockerfile',
        'apps/admin-console/Dockerfile',
      ])
    );
    expect(PROJECTS.some(({ needs }) => needs.length > 0)).toBe(true);
  });

  it.each(DOCKERFILES)(
    'hold every project that %s names in a dependency',
    (dockerfile) => {
      const projects = contextOf(dockerfile);
      const names = new Set(projects.map(({ name }) => name));
      const missing = projects.flatMap(({ name, needs }) =>
        needs.filter((on) => !names.has(on)).map((on) => `${name} needs ${on}`)
      );
      expect(missing).toEqual([]);
    }
  );
});

/**
 * The SDKs' examples and the mock hosts they run on (#1668) are for a plugin's
 * author and for tests. The image of the server is a bundle, which would hold one
 * under no name of its own, so they are not in what it is built from: a source of
 * the server that imported one would fail the build.
 */
describe('the examples of the SDKs', () => {
  const EXAMPLES = 'libs/sdk/*/examples';
  const lines = read('.dockerignore').split('\n');

  it('are all under the pattern that leaves them out', () => {
    const files = tracked('libs/sdk/*').filter((path) =>
      /\/(?:examples|mock-host)\//.test(path)
    );

    expect(files).toContain(
      'libs/sdk/plugin-sdk/examples/minimal-credential-adapter/src/mock-host/main.ts'
    );
    expect(
      files.filter((path) => !matchesGlob(path, `${EXAMPLES}/**`))
    ).toEqual([]);
  });

  it('are not in the context of the auth-server image', () => {
    // It has no ignore file of its own, so Docker reads the root's.
    expect(
      existsSync(join(ROOT, 'apps/auth-server/Dockerfile.dockerignore'))
    ).toBe(false);
    // The last line that matches a file decides, so none brings one back.
    expect(lines.lastIndexOf(EXAMPLES)).toBeGreaterThan(
      lines.findLastIndex((line) => line.startsWith('!'))
    );
  });
});

/**
 * The images share one store of packages between their builds, and Compose
 * builds them at the same time. Two installs that write it at once can leave a
 * file of a package incomplete (pnpm/pnpm#18433), so each waits for the store.
 * A mount that did not ask for it would share the store with the others again.
 */
describe('the package store the images share', () => {
  const mounts = tracked('*Dockerfile', '*Dockerfile.*').flatMap((path) =>
    [...read(path).matchAll(/^[^#\n]*--mount=(type=cache\S*)/gm)]
      .map(([, mount = '']) => mount.split(','))
      .filter((options) => options.includes('id=pnpm'))
      .map((options) => ({ path, options }))
  );

  it('is mounted by every image a release publishes', () => {
    expect(mounts.map(({ path }) => path).sort()).toEqual([
      'apps/account-console/Dockerfile',
      'apps/admin-console/Dockerfile',
      'apps/auth-server/Dockerfile',
      'apps/ceremony-app/Dockerfile',
      'apps/developer-portal/Dockerfile',
      'apps/migration-runner/Dockerfile',
    ]);
  });

  it.each(mounts)(
    'is written by one build at a time in $path',
    ({ options }) => {
      expect(options).toContain('sharing=locked');
    }
  );
});
