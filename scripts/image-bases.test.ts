/**
 * What QAuth's images are built on (#1550), and the mode they run in (#1843).
 *
 * No image is built from Alpine:
 * native addons are built and tested mostly for glibc, so every Dockerfile
 * starts from Debian. An image whose program needs no shell runs on
 * distroless, which has none.
 *
 * A shell form left in such an image is not always a failed build: a
 * `HEALTHCHECK CMD node …` builds, and every container then reports unhealthy.
 * So the final stage of each is read here.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { dockerfileImages } from './image-refs/lib.mjs';

const ROOT = join(import.meta.dirname, '..');

/** What the images are built with, and what the auth server, which keeps a shell, runs on. */
const NODE = 'node:26-trixie-slim';
/** Node of the same major on the same Debian release (13, trixie), with no shell. */
const DISTROLESS = 'gcr.io/distroless/nodejs26-debian13:nonroot';

/** The images a release publishes, with the base each runs on. */
const RUNS_ON = {
  'auth-server': NODE,
  'migration-runner': DISTROLESS,
  'ceremony-app': DISTROLESS,
  'account-console': DISTROLESS,
  'admin-console': DISTROLESS,
  'developer-portal': DISTROLESS,
};

/**
 * The images that run a server. The migration runner is the one that does not:
 * it applies the migrations and exits, and reads no `NODE_ENV`.
 */
const SERVERS = Object.keys(RUNS_ON).filter(
  (app) => app !== 'migration-runner'
);

interface Stage {
  readonly base: string;
  /** Each instruction on one line, comments dropped. */
  readonly instructions: readonly string[];
}

/** The build stages of a Dockerfile, in order. */
function stagesOf(dockerfile: string): readonly Stage[] {
  const instructions = dockerfile
    .replace(/^\s*#.*\n/gm, '')
    .replace(/\\\n/g, ' ')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '');
  const stages: { base: string; instructions: string[] }[] = [];
  for (const instruction of instructions) {
    const base = /^FROM\s+(?:--\S+\s+)*(\S+)/i.exec(instruction)?.[1];
    if (base !== undefined) stages.push({ base, instructions: [] });
    else stages.at(-1)?.instructions.push(instruction);
  }
  return stages;
}

/** An image's name and tag, without the digest `scripts/image-refs` requires. */
const tagOf = (image: string | undefined) => image?.replace(/@.*$/, '');

const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

const DOCKERFILES = execFileSync(
  'git',
  ['ls-files', '*Dockerfile', '*Dockerfile.*'],
  {
    cwd: ROOT,
    encoding: 'utf8',
  }
)
  .split('\n')
  .filter((path) => path !== '' && !path.endsWith('.dockerignore'));

describe('the bases of the images (#1550)', () => {
  it('covers the Dockerfile of every published image', () => {
    expect(DOCKERFILES).toEqual(
      expect.arrayContaining(
        Object.keys(RUNS_ON).map((app) => `apps/${app}/Dockerfile`)
      )
    );
  });

  it.each(DOCKERFILES)('%s takes nothing from Alpine', (path) => {
    const images = dockerfileImages(read(path)).map(({ image }) => image);
    expect(images).not.toEqual([]);
    expect(images.filter((image) => /alpine|musl/i.test(image))).toEqual([]);
  });

  it.each(Object.entries(RUNS_ON))(
    '%s is built on Debian 13 and runs on %s',
    (app, base) => {
      const stages = stagesOf(read(`apps/${app}/Dockerfile`));
      expect(tagOf(stages.at(0)?.base)).toBe(NODE);
      expect(tagOf(stages.at(-1)?.base)).toBe(base);
    }
  );

  it.each(Object.keys(RUNS_ON))('%s runs as its unprivileged user', (app) => {
    const { instructions = [] } =
      stagesOf(read(`apps/${app}/Dockerfile`)).at(-1) ?? {};
    expect(instructions.filter((line) => /^USER\b/i.test(line)).at(-1)).toBe(
      'USER nodejs'
    );
  });

  it.each(
    Object.keys(RUNS_ON).filter(
      (app) => RUNS_ON[app as keyof typeof RUNS_ON] === DISTROLESS
    )
  )('%s runs nothing through a shell, which its base has not', (app) => {
    const { instructions = [] } =
      stagesOf(read(`apps/${app}/Dockerfile`)).at(-1) ?? {};
    const commands = instructions.filter((line) =>
      /^(RUN|HEALTHCHECK|ENTRYPOINT|CMD)\b/i.test(line)
    );
    expect(commands).not.toEqual([]);
    for (const command of commands) {
      expect(command).toMatch(/^(HEALTHCHECK\s.*\bCMD|ENTRYPOINT|CMD)\s+\[/);
      // An exec form that is not JSON is run through a shell as well.
      expect(
        () => JSON.parse(command.slice(command.indexOf('['))),
        command
      ).not.toThrow();
    }
    // The probe and any command of an operator's own name `node`.
    expect(instructions).toContain('ENV PATH=/nodejs/bin:${PATH}');
  });
});

describe('the mode the images run in (#1843)', () => {
  // Without it the auth server would run in development mode, where it starts
  // without a KEK and wraps its keys with the published development KEK.
  it.each(SERVERS)(
    '%s runs in production mode unless the container sets another',
    (app) => {
      const { instructions = [] } =
        stagesOf(read(`apps/${app}/Dockerfile`)).at(-1) ?? {};
      expect(
        instructions.filter((line) => /^(ENV|ARG)\b.*\bNODE_ENV\b/i.test(line))
      ).toEqual(['ENV NODE_ENV=production']);
    }
  );
});
