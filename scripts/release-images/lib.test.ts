/**
 * The rules of `check.mjs` (#1513), on a workflow and a page written here;
 * CI runs the check itself on the committed ones.
 */
import { describe, expect, it } from 'vitest';

import {
  documentedCommands,
  documentedImages,
  jobOutputs,
  matrixImages,
  neededJobs,
  releaseImageProblems,
} from './lib.mjs';

const matrix = (images: readonly string[]) =>
  [
    '    strategy:',
    '      matrix:',
    '        image:',
    ...images.map((i) => `          - ${i}`),
  ].join('\n');

const BOTH = ['auth-server', 'ceremony-app'];

const handsOn = (step: string, images: readonly string[]) =>
  [
    '    outputs:',
    ...images.map(
      (name) => `      ${name}: \${{ steps.${step}.outputs.${name} }}`
    ),
  ].join('\n');

function workflow({
  dryRun = BOTH,
  publish = BOTH,
  sbom = BOTH,
  sign = BOTH,
  verify = BOTH,
  publishOutputs = BOTH,
  sbomOutputs = BOTH,
  signOutputs = BOTH,
  verifyNeeds = '[plan, sign]',
  deploymentNeeds = '[plan, sign]',
  scanNeeds = '[plan, sign]',
  scanned = 'needs.sign.outputs',
  tagNeeds = ['sign', 'verify', 'deployment', 'scan'],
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
    handsOn('digest', publishOutputs),
    '    steps: []',
    '',
    '  sbom:',
    '    needs: publish',
    matrix(sbom),
    handsOn('sha256', sbomOutputs),
    '    steps: []',
    '',
    '  sign:',
    '    needs: [publish, sbom]',
    matrix(sign),
    handsOn('digest', signOutputs),
    '    steps: []',
    '',
    '  # A comment of the next job.',
    '  verify:',
    `    needs: ${verifyNeeds}`,
    matrix(verify),
    '    steps:',
    '      - run: |',
    `          ${signature}`,
    '      - run: |',
    '          gh attestation verify "oci://$REF" \\',
    '            --source-ref "refs/tags/v$VERSION"',
    '',
    '  deployment:',
    `    needs: ${deploymentNeeds}`,
    '    steps: []',
    '',
    '  scan:',
    `    needs: ${scanNeeds}`,
    '    with:',
    `      digests: \${{ toJSON(${scanned}) }}`,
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
    expect(jobOutputs(text, 'publish').map(({ name }) => name)).toEqual(BOTH);
    expect(jobOutputs(text, 'verify')).toEqual([]);
    expect(neededJobs(text, 'publish')).toEqual([]);
    expect(neededJobs(text, 'sbom')).toEqual(['publish']);
    expect(neededJobs(text, 'tag')).toEqual([
      'sign',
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

  it.each(['dryRun', 'publish', 'sbom', 'sign', 'verify'] as const)(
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

  it.each(['publish', 'sbom', 'sign'] as const)(
    'fails an image the %s job hands on no digest of',
    (job) => {
      const text = workflow({ [`${job}Outputs`]: ['auth-server'] });
      expect(releaseImageProblems(text, PAGE)).toEqual([
        `the ${job} job hands on the digests of auth-server, and the docs page lists auth-server, ceremony-app`,
      ]);
    }
  );

  it.each(['publish', 'sbom', 'sign'])(
    'fails an output of the %s job that is another image’s',
    (job) => {
      const [before, after] = workflow().split(`\n  ${job}:\n`);
      const swapped = after.replace(
        /(ceremony-app: \$\{\{ steps\.\w+\.outputs\.)ceremony-app/,
        '$1auth-server'
      );
      const text = `${before}\n  ${job}:\n${swapped}`;
      expect(releaseImageProblems(text, PAGE)).toEqual([
        expect.stringContaining(
          `the ${job} job's output ceremony-app is not that image`
        ),
      ]);
    }
  );

  it.each(['sign', 'verify', 'deployment', 'scan'])(
    'fails a tag job that does not wait for %s',
    (job) => {
      const tagNeeds = ['sign', 'verify', 'deployment', 'scan'].filter(
        (name) => name !== job
      );
      expect(releaseImageProblems(workflow({ tagNeeds }), PAGE)).toEqual([
        `the tag job does not wait for the ${job} job`,
      ]);
    }
  );

  it.each(['verify', 'deployment', 'scan'])(
    'fails a %s job that does not wait for the signature',
    (job) => {
      const text = workflow({ [`${job}Needs`]: '[plan, publish]' });
      expect(releaseImageProblems(text, PAGE)).toEqual([
        `the ${job} job does not wait for the sign job`,
      ]);
    }
  );

  it('fails a job that takes the digests from the job that builds', () => {
    const text = workflow({
      scanNeeds: '[plan, publish, sign]',
      scanned: 'needs.publish.outputs',
    });
    expect(releaseImageProblems(text, PAGE)).toEqual([
      'the scan job reads the publish job, whose digests are not signed yet',
    ]);
  });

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
