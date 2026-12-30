/**
 * What the images are built from (#568). Each Dockerfile copies `apps/` and
 * `libs/`, less what its ignore file leaves out, and builds with Nx. Nx refuses
 * the whole project graph when a project names another one it cannot see in
 * `implicitDependencies`, so a project whose dependency is in no context, such
 * as `ui-checks` with `graphs`, has to be left out of it as well.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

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
