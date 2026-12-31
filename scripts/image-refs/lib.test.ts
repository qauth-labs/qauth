/**
 * Guard for the pinned images (#1547): every image a Dockerfile, a Compose
 * file or a workflow names carries a digest, the BuildKit that a workflow
 * builds with too (#1858), and Dependabot reads the
 * directory of every Dockerfile and Compose image, so no digest is left to
 * grow old unseen. The rule is driven on strings first, then on the
 * repository's own files.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  buildkitImages,
  dockerfileImages,
  isPinned,
  yamlImages,
} from './lib.mjs';

const ROOT = join(import.meta.dirname, '..', '..');
const DIGEST = `sha256:${'0123456789abcdef'.repeat(4)}`;

describe('isPinned', () => {
  it.each([
    `node:26-alpine@${DIGEST}`,
    `axllent/mailpit:v1.27.11@${DIGEST}`,
    `mcr.microsoft.com/playwright:v1.65.1-noble@${DIGEST}`,
    `registry.example:5000/team/tool:2.1@${DIGEST}`,
  ])('accepts %s', (image) => {
    expect(isPinned(image)).toBe(true);
  });

  it.each([
    ['a tag alone', 'node:26-alpine'],
    ['no tag', 'node'],
    [
      'a digest with no tag, which Dependabot would move to `latest`',
      `node@${DIGEST}`,
    ],
    ['a port and no tag', `registry.example:5000/tool@${DIGEST}`],
    ['a short digest', 'node:26-alpine@sha256:0123abcd'],
    ['a placeholder', 'node:26-alpine@sha256:<digest>'],
    ['a build argument', '${BASE}'],
    ['text after the digest', `node:26-alpine@${DIGEST}0`],
  ])('refuses %s', (_label, image) => {
    expect(isPinned(image)).toBe(false);
  });
});

describe('dockerfileImages', () => {
  it('reads FROM, --from and # syntax=, and skips scratch and the stages', () => {
    const text = [
      '# syntax=docker/dockerfile:1.7',
      '# FROM commented:1',
      'FROM --platform=$BUILDPLATFORM node:26-alpine AS builder',
      'RUN --mount=type=bind,from=busybox:1,target=/b true',
      'FROM scratch AS binding',
      'COPY --from=builder /a /a',
      'from Builder as runner',
      'COPY --chown=1:1 --from=0 /a /a',
      'COPY --from=alpine:3 /a /a',
      'FROM ${BASE}',
    ].join('\n');

    expect(dockerfileImages(text)).toEqual([
      { line: 1, image: 'docker/dockerfile:1.7' },
      { line: 3, image: 'node:26-alpine' },
      { line: 4, image: 'busybox:1' },
      { line: 9, image: 'alpine:3' },
      { line: 10, image: '${BASE}' },
    ]);
  });
});

describe('yamlImages', () => {
  it('reads every image: value, past quotes and comments, and a variable’s default', () => {
    const text = [
      'services:',
      '  a:',
      '    image: postgres:18-alpine # the database',
      "    image: 'redis:7-alpine'",
      '  - image: nginx:1.30-alpine',
      '    image: ${NGINX_IMAGE:-nginx:1.30-alpine}',
      '    "image": quoted-key:1',
      "    image: 'unclosed:1",
    ].join('\n');

    expect(yamlImages(text)).toEqual([
      { line: 3, image: 'postgres:18-alpine' },
      { line: 4, image: 'redis:7-alpine' },
      { line: 5, image: 'nginx:1.30-alpine' },
      { line: 6, image: 'nginx:1.30-alpine' },
      { line: 7, image: 'quoted-key:1' },
      { line: 8, image: "'unclosed:1" },
    ]);
  });

  it('reads the short form of a job container, and flow mappings', () => {
    const text = [
      '    container: node:26-alpine',
      '      redis: { image: redis:7-alpine, ports: [6379] }',
      "      - { name: db, 'image': 'postgres:18-alpine' }",
      '    container: { image: nginx:1.30-alpine } # the proxy',
    ].join('\n');

    expect(yamlImages(text)).toEqual([
      { line: 1, image: 'node:26-alpine' },
      { line: 2, image: 'redis:7-alpine' },
      { line: 3, image: 'postgres:18-alpine' },
      { line: 4, image: 'nginx:1.30-alpine' },
    ]);
  });

  it('skips what names no image of its own', () => {
    const text = [
      '# image: commented:1',
      'image: ${QAUTH_IMAGE:?set QAUTH_IMAGE, pinned by digest}',
      'image: ${QAUTH_IMAGE}',
      'image: ${{ env.IMAGE }}@${{ steps.push.outputs.digest }}',
      'image: true',
      'image:',
      'my-image: other:1',
      'container:',
      'container_name: qauth-postgres',
    ].join('\n');

    expect(yamlImages(text)).toEqual([]);
  });
});

describe('buildkitImages', () => {
  const PINNED = `moby/buildkit:v0.35.2@${DIGEST}`;
  const refused = (text: string) =>
    buildkitImages(text).filter(({ image }) => !isPinned(image));

  it('reads the image of each step, however its options are written', () => {
    const text = [
      '    steps:',
      '      - uses: docker/setup-buildx-action@v4.4.1',
      '        with:',
      `          driver-opts: image=${PINNED} # the version`,
      '      - name: Buildx',
      '        with:',
      '          driver-opts: |',
      '            network=host',
      `            image=${PINNED}`,
      "        uses: 'docker/setup-buildx-action@v4.4.1'",
      '      - uses: docker/setup-buildx-action@v4.4.1',
      '        with:',
      `          driver-opts: "image=${PINNED},network=host"`,
      '      - uses: docker/build-push-action@v7.4.0',
    ].join('\n');

    expect(buildkitImages(text)).toEqual([
      { line: 2, image: PINNED },
      { line: 10, image: PINNED },
      { line: 11, image: PINNED },
    ]);
    expect(refused(text)).toEqual([]);
  });

  it.each([
    ['no options', []],
    ['options that name no image', ['with:', '  driver-opts: network=host']],
    [
      'an image in a comment',
      ['with:', '  driver-opts: network=host', `  # image=${PINNED}`],
    ],
    [
      'an image in another input',
      ['with:', `  buildkitd-flags: image=${PINNED}`],
    ],
    [
      'a tag and no digest',
      ['with:', '  driver-opts: image=moby/buildkit:v0.35.2'],
    ],
    [
      'a digest and no tag',
      ['with:', `  driver-opts: image=moby/buildkit@${DIGEST}`],
    ],
    [
      'an expression',
      ['with:', '  driver-opts: image=${{ env.BUILDKIT_IMAGE }}'],
    ],
    [
      'a second image that is not pinned',
      [
        'with:',
        '  driver-opts: |',
        `    image=${PINNED}`,
        '    image=moby/buildkit:latest',
      ],
    ],
  ])('refuses a step with %s', (_label, below) => {
    const text = [
      '      - uses: docker/setup-buildx-action@v4.4.1',
      ...below.map((line) => `        ${line}`),
      // The next step's image is not this one's.
      '      - uses: docker/other-action@v1.0.0',
      '        with:',
      `          driver-opts: image=${PINNED}`,
    ].join('\n');

    expect(refused(text)).toHaveLength(1);
    expect(refused(text)[0].line).toBe(1);
  });
});

describe('the repository', () => {
  const tracked = (() => {
    const { status, stdout } = spawnSync('git', ['ls-files', '-z'], {
      cwd: ROOT,
      encoding: 'utf8',
      maxBuffer: 32 * 1024 * 1024,
    });
    expect(status).toBe(0);
    return stdout.split('\0').filter(Boolean);
  })();

  /** The files of one kind that name an image, each with its images. */
  const imagesOf = (
    matches: (file: string) => boolean,
    read: typeof yamlImages
  ) =>
    tracked
      .filter(matches)
      .map((file) => ({
        file,
        images: read(readFileSync(join(ROOT, file), 'utf8')),
      }))
      .filter(({ images }) => images.length > 0);

  const dockerfiles = imagesOf(
    (file) =>
      /^(Dockerfile|Containerfile)(?!.*\.dockerignore$)/.test(basename(file)),
    dockerfileImages
  );
  const composeFiles = imagesOf(
    (file) => /^(docker-)?compose\b.*\.ya?ml$/.test(basename(file)),
    yamlImages
  );
  const workflows = imagesOf(
    (file) => /^\.github\/workflows\/.*\.ya?ml$/.test(file),
    yamlImages
  );

  const buildkits = imagesOf(
    (file) => /^\.github\/.*\.ya?ml$/.test(file),
    buildkitImages
  );

  it('names no image without a digest', () => {
    // The six app images and the three dev images.
    expect(dockerfiles.length).toBeGreaterThanOrEqual(9);
    expect(composeFiles.length).toBeGreaterThanOrEqual(4);
    expect(workflows.length).toBeGreaterThanOrEqual(2);
    // The dry run of release-images.yml and its publish job.
    expect(
      buildkits.flatMap(({ images }) => images).length
    ).toBeGreaterThanOrEqual(2);

    const unpinned = [
      ...dockerfiles,
      ...composeFiles,
      ...workflows,
      ...buildkits,
    ].flatMap(({ file, images }) =>
      images
        .filter(({ image }) => !isPinned(image))
        .map(({ line, image }) => `${file}:${line}: ${image}`)
    );
    expect(unpinned, 'write the image as tag@sha256:…').toEqual([]);
  });

  it('lets Dependabot move the digest of every Dockerfile and Compose file', () => {
    const config = readFileSync(
      join(ROOT, '.github', 'dependabot.yml'),
      'utf8'
    );
    /** The directories the update entry of one ecosystem lists. */
    const listed = (ecosystem: string) => {
      const entry = config
        .split(/^ {2}- package-ecosystem: /m)
        .find((text) => text.startsWith(`${ecosystem}\n`));
      const block =
        /^ {4}directories:\n((?: {6}- .*\n)+)/m.exec(entry ?? '')?.[1] ?? '';
      return [...block.matchAll(/- (.*)/g)]
        .map(([, directory]) => directory)
        .sort();
    };
    const directoriesOf = (files: readonly { file: string }[]) =>
      [...new Set(files.map(({ file }) => join('/', dirname(file))))].sort();

    expect(listed('docker')).toEqual(directoriesOf(dockerfiles));
    expect(listed('docker-compose')).toEqual(directoriesOf(composeFiles));
  });
});
