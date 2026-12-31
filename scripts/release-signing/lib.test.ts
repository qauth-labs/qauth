/**
 * The jobs that sign a release (#1858) run no build: the rule on workflows
 * written here, then on the committed ones.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  commandsOf,
  RELEASE_WORKFLOWS,
  signingJobs,
  signingProblems,
} from './lib.mjs';

const WORKFLOWS = join(import.meta.dirname, '../../.github/workflows');
const read = (name: string) => readFileSync(join(WORKFLOWS, name), 'utf8');

const SIGNS = [
  '      - uses: actions/download-artifact@v8.0.2',
  '        with:',
  '          name: file',
  '      - name: The file is the one that was built',
  '        run: |',
  '          set -euo pipefail',
  '          # A comment; npm ci',
  '          if ! [[ "$SHA256" =~ ^[0-9a-f]{64}$ ]]; then',
  '            echo "::error::no digest; stop"',
  '            exit 1',
  '          fi',
  '          echo "$SHA256  file" | sha256sum --check --strict',
  '      - run: cosign sign --yes "$IMAGE@$DIGEST" # keyless',
  '      - uses: actions/attest-build-provenance@v4.2.2',
];

const PERMISSIONS = [
  '    permissions:',
  '      packages: write',
  '      id-token: write # keyless',
];

interface Parts {
  top?: string[];
  job?: string[];
  permissions?: string[];
  steps?: string[];
}

/** A workflow with one job that builds and one that signs. */
const workflow = ({
  top = ['permissions: {}'],
  job = [],
  permissions = PERMISSIONS,
  steps = SIGNS,
}: Parts = {}) =>
  [
    'name: release',
    ...top,
    'jobs:',
    '  build:',
    '    permissions:',
    '      contents: read',
    '    steps:',
    '      - uses: actions/checkout@v7.0.1',
    '      - run: npm ci && docker build .',
    '',
    '  # The next job.',
    '  sign:',
    '    needs: build',
    ...job,
    ...permissions,
    '    steps:',
    ...steps,
    '',
  ].join('\n');

const problems = (parts: Parts, name = 'release-images.yml') =>
  signingProblems(name, workflow(parts));

describe('a job with the signing identity', () => {
  it('is found by its permission, and may fetch, check, sign and attest', () => {
    expect(signingJobs(workflow())).toEqual(['sign']);
    expect(problems({})).toEqual([]);
  });

  it.each([
    ['a checkout', 'uses: actions/checkout@v7.0.1', 'uses actions/checkout'],
    [
      'a build action',
      'uses: docker/build-push-action@v7.4.0',
      'uses docker/build-push-action',
    ],
    [
      'an action that only starts like one it may use',
      'uses: actions/attest-sbom-tools@v1.0.0',
      'uses actions/attest-sbom-tools',
    ],
    ['a local action', 'uses: ./sign', 'uses ./sign'],
    [
      'an install',
      'run: npm install --global npm@11.21.0',
      'runs `npm install',
    ],
    ['a build', 'run: docker build .', 'runs `docker build'],
    ['a download', 'run: curl -fsSL https://example.com', 'runs `curl'],
    ['a clone', 'run: gh repo clone a/b', 'runs `gh repo'],
    [
      'a build after a command it may run',
      'run: echo ok && make',
      'runs `make`',
    ],
    ['a pipe into a shell', 'run: echo "$X" | sh', 'runs `sh`'],
    ['a substitution', 'run: echo $(make)', 'runs `make`'],
    ['a variable as a command', 'run: $TOOL --sign', 'runs `$TOOL'],
    ['a command behind an assignment', 'run: A=1 make', 'runs `A=1 make`'],
    [
      'a substitution inside a string',
      'run: echo "$(make)"',
      'a script that cannot be read',
    ],
    [
      'another job’s value in a script',
      'run: echo "${{ needs.build.outputs.x }}"',
      'a script that cannot be read',
    ],
    [
      'a program of its own on the path',
      'run: echo "$PWD" >> "$GITHUB_PATH"',
      'runs `echo "$PWD" >> "$GITHUB_PATH"`',
    ],
    ['a flow mapping of inputs', 'with: { a: b }', 'a `with` that cannot'],
    ['a folded script', 'run: >-', 'a script that cannot be read'],
    ['a quoted script', 'run: "make"', 'a script that cannot be read'],
    ['another shell', 'shell: python', 'a step with `shell`'],
    ['a quoted key', '"run": make', 'a step with `"run": make`'],
    ['a flow mapping', '{ run: make }', 'a step with `{ run: make }`'],
  ])('is refused %s', (_label, step, problem) => {
    const found = problems({ steps: [...SIGNS, `      - ${step}`] });
    expect(found).toEqual([expect.stringContaining(`the signing job sign`)]);
    expect(found[0]).toContain(problem);
  });

  it('is refused a build that a comment at the jobs’ own depth comes before', () => {
    const steps = [...SIGNS, '  # A comment.', '      - run: make'];
    expect(problems({ steps })).toEqual([expect.stringContaining('`make`')]);
  });

  it('is refused a cosign that is built from a branch', () => {
    const cosign = (release: string) =>
      problems({
        steps: [
          ...SIGNS,
          '      - uses: sigstore/cosign-installer@v4.1.2',
          '        with:',
          `          cosign-release: ${release}`,
        ],
      });
    expect(cosign('v3.1.3')).toEqual([]);
    expect(cosign('main')).toEqual([
      'the signing job sign installs cosign main, which is no release',
    ]);
  });

  it.each([
    ['a wide dash', ['      -   run: make']],
    ['a dash of its own', ['      -', '        run: make']],
  ])('is refused a step hidden behind %s', (_label, step) => {
    expect(problems({ steps: [...SIGNS, ...step] })).toContain(
      'the signing job sign has steps that cannot be read'
    );
  });

  it('is refused steps that are not written as the others are', () => {
    expect(problems({ steps: ['    - run: make'] })).toEqual([
      'the line `- run: make` cannot be read',
      'the signing job sign has `- run: make`',
      'the signing job sign has steps that cannot be read',
    ]);
    expect(problems({ steps: [] })).toEqual([
      'the signing job sign has steps that cannot be read',
    ]);
  });

  it.each(['container: node:26', 'services: *all', 'uses: $/.github/a.yml'])(
    'is refused the job key of `%s`',
    (line) => {
      expect(problems({ job: [`    ${line}`] })).toEqual([
        `the signing job sign has \`${line.split(':')[0]}\``,
      ]);
    }
  );

  it.each([
    ['all permissions', ['    permissions: write-all']],
    ['a flow mapping', ['    permissions: { id-token: write }']],
    ['an alias', ['    permissions: *signer']],
    ['a quoted value', ['    permissions:', "      id-token: 'write'"]],
  ])('cannot hide behind %s', (_label, permissions) => {
    expect(problems({ permissions })).toEqual([
      'the permissions of sign cannot be read',
    ]);
  });

  // Each is a job with the identity that builds, written so that its
  // permissions are not found where the others have them.
  it.each([
    ['a quoted key', ["    'permissions':", '      id-token: write']],
    ['a double-quoted key', ['    "permissions":', '      id-token: write']],
    [
      'a space before the colon',
      ['    permissions :', '      id-token: write'],
    ],
    ['a merge key', ['    <<: *signer']],
    ['a deeper indent', ['      permissions:', '        id-token: write']],
  ])('cannot be a job that hides them behind %s', (_label, permissions) => {
    const hidden = [
      '  hidden:',
      ...permissions,
      '    steps:',
      '      - run: make',
    ].join('\n');
    expect(
      signingProblems('release-images.yml', `${workflow()}${hidden}\n`)
    ).toContain(`the line \`${permissions[0].trim()}\` cannot be read`);
  });

  it.each([
    '  hidden: { permissions: { id-token: write }, steps: [{ run: make }] }',
    '  hidden: *signer',
    "  'hidden':",
    "'defaults': { run: { shell: python } }",
  ])('cannot hide in the line `%s`', (line) => {
    expect(
      signingProblems('release-images.yml', `${workflow()}${line}\n`)
    ).toEqual([`the line \`${line.trim()}\` cannot be read`]);
  });

  it('takes nothing from the workflow around it', () => {
    expect(problems({ top: [] })).toEqual([
      'the workflow itself must have `permissions: {}`',
    ]);
    expect(problems({ top: ['permissions:', '  id-token: write'] })).toEqual([
      'the workflow itself must have `permissions: {}`',
    ]);
    expect(
      problems({
        top: ['permissions: {}', 'defaults:', '  run:', '    shell: python'],
      })
    ).toEqual([expect.stringContaining('sets `defaults`')]);
  });

  it('is one job by name where npm needs an exact version of its own', () => {
    const steps = [
      '      - uses: actions/setup-node@v7.1.0',
      '      - run: npm install --global npm@11.21.0 # zizmor: ignore[x]',
      '      - run: npm stage publish ./*.tgz --access public',
    ];
    const publish = workflow({ steps }).replace('  sign:', '  publish:');
    expect(signingProblems('release-npm.yml', publish)).toEqual([]);
    expect(signingProblems('release-images.yml', publish)).toHaveLength(3);
    expect(problems({ steps }, 'release-npm.yml')).toHaveLength(3);

    for (const install of ['npm@latest', 'npm@11', 'npm@11.21.0 left-pad'])
      expect(
        signingProblems(
          'release-npm.yml',
          publish.replace('npm@11.21.0', install)
        )
      ).toEqual([expect.stringContaining(`runs \`npm install`)]);
  });
});

describe('commandsOf', () => {
  it('reads each command once, without strings’ and comments’ separators', () => {
    expect(
      commandsOf(
        [
          'set -e # a; b',
          'echo \'one; two\' "three | four" five\\;six',
          'if ! first \\',
          '  --long; then second & fi',
          '{',
          '  third',
          '} >> "$GITHUB_STEP_SUMMARY"',
          'fourth `fifth` <(sixth)',
        ].join('\n')
      )
    ).toEqual([
      'set -e',
      'echo \'one; two\' "three | four" five\\;six',
      'first --long',
      'second',
      'third',
      'fourth',
      'fifth',
      '<',
      'sixth',
    ]);
  });

  it.each([
    'echo "$(make)"',
    'echo "`make`"',
    'cat <<EOF',
    "echo 'open",
    "echo $'\\''; make; echo $'\\''",
  ])('gives up on %s', (script) => {
    expect(commandsOf(script)).toBeUndefined();
  });
});

describe('the release workflows', () => {
  it('are all the workflows that a tag starts', () => {
    const started = readdirSync(WORKFLOWS)
      .filter((name) => /\.ya?ml$/.test(name))
      .filter((name) =>
        /\btags\b/.test(
          read(name)
            .split(/^jobs:/m)[0]
            .replace(/^\s*#.*$/gm, '')
        )
      );
    expect(started.sort()).toEqual([...RELEASE_WORKFLOWS].sort());
  });

  it.each(RELEASE_WORKFLOWS)(
    '%s signs only in jobs that build nothing',
    (name) => {
      expect(signingProblems(name, read(name))).toEqual([]);
    }
  );

  it('are read: these jobs sign', () => {
    const [images, npm, native] = RELEASE_WORKFLOWS.map((name) =>
      signingJobs(read(name))
    );
    expect(images).toContain('sign');
    expect(npm).toEqual(expect.arrayContaining(['publish', 'cli-attest']));
    expect(native).toContain('attest');
  });

  it('attest every binding that crypto-native.yml builds', () => {
    const native = read('crypto-native.yml');
    const [, build, attest] =
      /^ {2}build:\n([\s\S]*?)^ {2}attest:\n([\s\S]*?)^ {2}\w/m.exec(native) ??
      [];
    const targets = [...build.matchAll(/^ {10}- target: (\S+)$/gm)].map(
      ([, target]) => target
    );
    expect(targets.length).toBeGreaterThanOrEqual(2);
    expect(
      [...attest.matchAll(/^ {10}- (\S+)$/gm)].map(([, target]) => target)
    ).toEqual(targets);
    for (const target of targets) {
      expect(build).toContain(
        `      ${target}: \${{ steps.digest.outputs.${target} }}\n`
      );
    }
  });
});
