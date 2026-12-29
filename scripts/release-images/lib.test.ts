/**
 * The rules of `check.mjs` (#1513), on a workflow and a page written here;
 * CI runs the check itself on the committed ones.
 */
import { describe, expect, it } from 'vitest';

import {
  documentedCommands,
  documentedImages,
  matrixImages,
  neededJobs,
  publishedOutputs,
  releaseImageProblems,
} from './lib.mjs';

const matrix = (images: readonly string[]) =>
  [
    '    strategy:',
    '      matrix:',
    '        image:',
    ...images.map((i) => `          - ${i}`),
  ].join('\n');

function workflow({
  dryRun = ['auth-server', 'ceremony-app'],
  publish = ['auth-server', 'ceremony-app'],
  verify = ['auth-server', 'ceremony-app'],
  outputs = ['auth-server', 'ceremony-app'],
  tagNeeds = ['publish', 'verify', 'deployment', 'scan'],
  signature = 'cosign verify "$REF" \\\n            --certificate-oidc-issuer https://issuer.example.com',
} = {}): string {
  return [
    'jobs:',
    '  dry-run:',
    matrix(dryRun),
    '    steps: []',
    '',
    '  publish:',
    matrix(publish),
    '    outputs:',
    ...outputs.map(
      (name) => `      ${name}: \${{ steps.digest.outputs.${name} }}`
    ),
    '    steps: []',
    '',
    '  # A comment of the next job.',
    '  verify:',
    matrix(verify),
    '    steps:',
    '      - run: |',
    `          ${signature}`,
    '      - run: |',
    '          gh attestation verify "oci://$REF" \\',
    '            --source-ref "refs/tags/v$VERSION"',
    '',
    '  tag:',
    `    needs: [${tagNeeds.join(', ')}]`,
    '    steps: []',
    '',
  ].join('\n');
}

const PAGE = [
  '| Image                                   | What it is |',
  '| --------------------------------------- | ---------- |',
  '| `ghcr.io/qauth-labs/qauth/auth-server`  | The server |',
  '| `ghcr.io/qauth-labs/qauth/ceremony-app` | The pages  |',
  '',
  '```bash',
  'cosign verify ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \\',
  '  --certificate-oidc-issuer https://issuer.example.com',
  '```',
  '',
  '```bash',
  'gh attestation verify oci://ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \\',
  '  --source-ref refs/tags/v<version>',
  '```',
  '',
  '```bash',
  'gh attestation verify qauth-crypto-native.node --repo qauth-labs/qauth',
  '```',
  '',
].join('\n');

describe('what is read of the workflow and the page', () => {
  it('is each job’s own matrix, the outputs, the table and the image commands', () => {
    const text = workflow({ dryRun: ['one'], publish: ['two', 'three'] });
    expect(matrixImages(text, 'dry-run')).toEqual(['one']);
    expect(matrixImages(text, 'publish')).toEqual(['two', 'three']);
    expect(matrixImages(text, 'absent')).toEqual([]);
    expect(publishedOutputs(text).map(({ name }) => name)).toEqual([
      'auth-server',
      'ceremony-app',
    ]);
    expect(neededJobs(text, 'tag')).toEqual([
      'publish',
      'verify',
      'deployment',
      'scan',
    ]);
    expect(documentedImages(PAGE)).toEqual(['auth-server', 'ceremony-app']);
    expect(documentedCommands(PAGE)).toEqual([
      'cosign verify $REF --certificate-oidc-issuer https://issuer.example.com',
      'gh attestation verify oci://$REF --source-ref refs/tags/v$VERSION',
    ]);
  });
});

describe('the workflow against the page', () => {
  it('passes when they agree, in any order', () => {
    expect(releaseImageProblems(workflow(), PAGE)).toEqual([]);
    expect(
      releaseImageProblems(
        workflow({ verify: ['ceremony-app', 'auth-server'] }),
        PAGE
      )
    ).toEqual([]);
  });

  it.each(['dryRun', 'publish', 'verify'] as const)(
    'fails an image the %s list misses',
    (list) => {
      expect(
        releaseImageProblems(workflow({ [list]: ['auth-server'] }), PAGE)
      ).toEqual([
        expect.stringContaining(
          'builds auth-server, and the docs page lists auth-server, ceremony'
        ),
      ]);
    }
  );

  it('fails an image whose digest the publish job does not hand on', () => {
    expect(
      releaseImageProblems(workflow({ outputs: ['auth-server'] }), PAGE)
    ).toEqual([
      expect.stringContaining(
        'hands on the digests of auth-server, and the docs page lists'
      ),
    ]);
  });

  it('fails an output that hands on another image’s digest', () => {
    const text = workflow().replace(
      'ceremony-app: ${{ steps.digest.outputs.ceremony-app }}',
      'ceremony-app: ${{ steps.digest.outputs.auth-server }}'
    );
    expect(releaseImageProblems(text, PAGE)).toEqual([
      expect.stringContaining('output ceremony-app is not that image'),
    ]);
  });

  it.each(['verify', 'deployment', 'scan'])(
    'fails a tag job that does not wait for %s',
    (job) => {
      const tagNeeds = ['publish', 'verify', 'deployment', 'scan'].filter(
        (name) => name !== job
      );
      expect(releaseImageProblems(workflow({ tagNeeds }), PAGE)).toEqual([
        `the tag job does not wait for the ${job} job`,
      ]);
    }
  );

  it('fails a command of the page the release does not run as it is written', () => {
    const text = workflow({ signature: 'cosign verify "$REF"' });
    expect(releaseImageProblems(text, PAGE)).toEqual([
      "the verify job does not run the docs page's command: cosign verify $REF --certificate-oidc-issuer https://issuer.example.com",
    ]);
  });

  it('fails a command the release runs for any version, where the page names one', () => {
    const text = workflow().replace(
      ' \\\n            --source-ref "refs/tags/v$VERSION"',
      ''
    );
    expect(releaseImageProblems(text, PAGE)).toEqual([
      expect.stringContaining(
        'command: gh attestation verify oci://$REF --source-ref'
      ),
    ]);
  });

  it('fails a page with no table and no command, so an empty reading cannot pass', () => {
    const problems = releaseImageProblems(workflow(), '# Images\n');
    expect(problems).toContain(
      'the docs page lists no ghcr.io/qauth-labs/qauth/ image'
    );
    expect(problems).toContain(
      'the docs page has no command that verifies an image'
    );
  });
});
