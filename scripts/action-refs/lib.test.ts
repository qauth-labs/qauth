/**
 * Guard for the pinned-reference rule (#796, #1553, #1862): every `uses:` in a
 * workflow names an exact release or a full commit SHA, or a Docker image by
 * its digest, never a major tag, a branch or `latest`. The rule is driven on
 * strings here; the `actionlint` CI job runs it on the committed workflows
 * through `check.mjs`.
 */
import { describe, expect, it } from 'vitest';

import { referenceProblem, workflowReferences } from './lib.mjs';

const SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1';
const DIGEST = `sha256:${'0123456789abcdef'.repeat(4)}`;

describe('referenceProblem', () => {
  it.each([
    ['an exact release', 'actions/checkout@v7.0.1'],
    ['a release of major zero', 'some-org/some-action@v0.24.3'],
    [
      'a release of an action in a subdirectory',
      'actions/cache/restore@v6.1.0',
    ],
    ['a release whose tag has a path', 'some-org/some-tool@verify/v0.5.1'],
    ['a full commit SHA', `actions/checkout@${SHA}`],
    ['a local action', './tools/local-action'],
    ['an action of this repository', '$/tools/local-action'],
    ['a workflow of this repository', '$/.github/workflows/shared.yml'],
    ['an image at a digest', `docker://alpine@${DIGEST}`],
    ['an image at a tag and a digest', `docker://alpine:3.20.1@${DIGEST}`],
    [
      'an image at a digest, from a registry with a port',
      `docker://registry.example:5000/team/tool@${DIGEST}`,
    ],
  ])('accepts %s', (_label, reference) => {
    expect(referenceProblem(reference)).toBeNull();
  });

  it.each([
    [
      'a branch',
      'actions/checkout@main',
      /"main", which is neither an exact release nor/,
    ],
    [
      'a branch with a slash',
      'some-org/some-action@release/v1',
      /"release\/v1"/,
    ],
    ['latest', 'some-org/some-action@latest', /names "latest"/],
    ['no ref', 'actions/checkout', /names no ref/],
    ['an empty ref', 'actions/checkout@', /names no ref/],
    [
      'a major tag',
      'actions/checkout@v7',
      /names v7, which moves with every release under it/,
    ],
    [
      'a minor tag',
      'actions/checkout@v7.1',
      /names v7\.1, which moves with every release/,
    ],
    [
      'text after a release',
      'actions/checkout@v7.0.1-beta',
      /"v7\.0\.1-beta", which is neither/,
    ],
    [
      'an abbreviated SHA',
      'actions/checkout@3d3c42e',
      /full 40-character lower-case SHA/,
    ],
    [
      'an upper-case SHA',
      `actions/checkout@${SHA.toUpperCase()}`,
      /full 40-character/,
    ],
    [
      'a repository whose owner starts with a dollar sign',
      '$owner/action',
      /names no ref/,
    ],
    [
      'an image at a major version tag',
      'docker://node:26',
      /image tag "26", which can be pushed again; .*digest/,
    ],
    [
      'an image at an exact version tag',
      'docker://alpine:3.20.1',
      /image tag "3\.20\.1", which can be pushed again; .*digest/,
    ],
    [
      'an image at a v-prefixed version tag',
      'docker://koalaman/shellcheck:v0.10.0',
      /image tag "v0\.10\.0"/,
    ],
    [
      'an image at a version tag, from a registry with a port',
      'docker://registry.example:5000/team/tool:2.1',
      /image tag "2\.1"/,
    ],
    [
      'an image at a shortened digest',
      'docker://alpine:3.20.1@sha256:0123456789ab',
      /names a digest that is not sha256 and 64/,
    ],
    [
      'an image with no tag',
      'docker://rhysd/actionlint',
      /no image tag, .*digest/,
    ],
    [
      'an image at latest',
      'docker://rhysd/actionlint:latest',
      /image tag "latest"/,
    ],
    [
      'an image at a named tag',
      'docker://node:lts-alpine',
      /image tag "lts-alpine"/,
    ],
    [
      'an image at a rolling version tag',
      'docker://some/tool:1-nightly',
      /image tag "1-nightly"/,
    ],
    [
      'an image whose only colon is a port',
      'docker://registry.example:5000/tool',
      /no image tag/,
    ],
  ])('refuses %s', (_label, reference, message) => {
    expect(referenceProblem(reference)).toMatch(message);
  });
});

describe('workflowReferences', () => {
  it('reads every uses: line with its line number, past quotes and comments', () => {
    const text = [
      'jobs:',
      '  build:',
      '    steps:',
      `      - uses: actions/checkout@${SHA} # v7.0.1`,
      '      - name: Set up Node',
      "        uses: 'actions/setup-node@v7.2.0'",
      '      - uses: "pnpm/action-setup@v6.1.1"   # pinned',
      '  shared:',
      '    uses: ./workflows/shared.yml',
    ].join('\n');

    expect(workflowReferences(text)).toEqual([
      { line: 4, uses: `actions/checkout@${SHA}`, problem: null },
      { line: 6, uses: 'actions/setup-node@v7.2.0', problem: null },
      { line: 7, uses: 'pnpm/action-setup@v6.1.1', problem: null },
      { line: 9, uses: './workflows/shared.yml', problem: null },
    ]);
  });

  it('refuses a reference at a branch, on its own line', () => {
    const text = [
      'steps:',
      '  - uses: actions/checkout@v7.0.1',
      '  - uses: some-org/some-action@main',
    ].join('\n');

    expect(workflowReferences(text)).toEqual([
      { line: 2, uses: 'actions/checkout@v7.0.1', problem: null },
      {
        line: 3,
        uses: 'some-org/some-action@main',
        problem: expect.stringMatching(
          /neither an exact release nor a full commit SHA/
        ),
      },
    ]);
  });

  it('reads a file with CRLF line endings', () => {
    expect(
      workflowReferences('steps:\r\n  - uses: some-org/some-action@main\r\n')
    ).toEqual([
      {
        line: 2,
        uses: 'some-org/some-action@main',
        problem: expect.any(String),
      },
    ]);
  });

  it('skips keys that only end in uses, and comments', () => {
    const text = [
      'reuses: some-org/some-action@main',
      'pre-uses: some-org/some-action@main',
      'upload-artifact: false',
      '# uses: x@main',
      '  - name: Build # uses: x@main',
    ];

    expect(workflowReferences(text.join('\n'))).toEqual([]);
  });

  it.each([
    ['a value on the next line', '  - uses:'],
    ['a comment and no value', '  - uses: # later'],
    ['an unclosed quote', "  - uses: 'actions/checkout@v7.0.1"],
    ['text after a quoted value', "  - uses: 'actions/checkout@v7.0.1' extra"],
    ['a flow mapping', '  - { uses: actions/checkout@main }'],
    ['a quoted key', '  - "uses": actions/checkout@main'],
    ['a single-quoted key', "    'uses': actions/checkout@main"],
    ['an anchor before the key', '  - &step uses: actions/checkout@main'],
  ])('refuses a uses: line it cannot read: %s', (_label, line) => {
    expect(workflowReferences(line)).toEqual([
      {
        line: 1,
        uses: line.trim(),
        problem: expect.stringMatching(/cannot be read/),
      },
    ]);
  });
});
