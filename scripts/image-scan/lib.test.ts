/**
 * The rules of the image scan (#1546): which images a run scans, and what of
 * Grype's report is reported and what stops a release. The reports are written
 * here in the shape Grype 0.124 prints; `cli.test.ts` runs the two CLIs.
 */
import { describe, expect, it } from 'vitest';

import {
  baseLayerCount,
  isBlocking,
  isReported,
  parseReport,
  pushedImages,
  releasedImages,
  renderSummary,
  ReportError,
} from './lib.mjs';
import {
  ADDED_LAYER,
  BASE_LAYER,
  finding,
  HISTORY,
  IMAGE_DIGEST,
  report,
  reportIgnoring,
} from './report-fixture';

const PAGE = [
  '| Image                                   | What it is |',
  '| --------------------------------------- | ---------- |',
  '| `ghcr.io/qauth-labs/qauth/auth-server`  | The server |',
  '| `ghcr.io/qauth-labs/qauth/ceremony-app` | The pages  |',
  '',
].join('\n');

const ONE = `sha256:${'1'.repeat(64)}`;
const TWO = `sha256:${'2'.repeat(64)}`;

describe('the images of a release that has just been pushed', () => {
  it('are the ones the docs page lists, each by its digest', () => {
    const digests = JSON.stringify({ 'ceremony-app': TWO, 'auth-server': ONE });

    expect(pushedImages(PAGE, digests)).toEqual([
      { image: 'auth-server', ref: `ghcr.io/qauth-labs/qauth/auth-server@${ONE}` },
      { image: 'ceremony-app', ref: `ghcr.io/qauth-labs/qauth/ceremony-app@${TWO}` },
    ]);
  });

  // An image left out here would be tagged without a scan.
  it.each([
    ['no digest for an image', { 'auth-server': ONE }, 'ceremony-app has no digest'],
    ['an empty digest', { 'auth-server': ONE, 'ceremony-app': '' }, 'ceremony-app has no digest'],
    ['a tag', { 'auth-server': 'latest', 'ceremony-app': TWO }, 'auth-server has no digest'],
    ['no digest at all', {}, 'auth-server has no digest'],
    [
      'an image the page does not list',
      { 'auth-server': ONE, 'ceremony-app': TWO, other: ONE },
      'the docs page does not list other',
    ],
    ['a list', [ONE, TWO], 'the digests are not a JSON object'],
  ])('refuse %s', (_label, digests, message) => {
    expect(() => pushedImages(PAGE, JSON.stringify(digests))).toThrow(message);
  });

  it('refuse an empty input, and a page with no image', () => {
    expect(() => pushedImages(PAGE, '')).toThrow('the digests are not JSON');
    expect(() => pushedImages('# Images\n', '{}')).toThrow('the docs page lists no');
  });
});

describe('the images of a published release', () => {
  it('are the ones its docs page lists, each by its version', () => {
    expect(releasedImages(PAGE, '0.3.1')).toEqual([
      { image: 'auth-server', ref: 'ghcr.io/qauth-labs/qauth/auth-server:0.3.1' },
      { image: 'ceremony-app', ref: 'ghcr.io/qauth-labs/qauth/ceremony-app:0.3.1' },
    ]);
  });

  it.each(['', 'v0.3.1', '0.3', '0.3.1-rc.0', '0.3.1 --x'])(
    'refuse the version "%s"',
    (version) => {
      expect(() => releasedImages(PAGE, version)).toThrow('is not a release version');
    }
  );
});

describe('the layers of the base image', () => {
  it('end at the last CMD before the image’s own layers', () => {
    expect(baseLayerCount(HISTORY)).toBe(2);
  });

  it('are read from a base image built without BuildKit', () => {
    expect(
      baseLayerCount([
        { created_by: '/bin/sh -c #(nop) ADD file:1 in / ' },
        { created_by: '/bin/sh -c #(nop)  CMD ["node"]', empty_layer: true },
        { created_by: 'COPY /deploy ./ # buildkit' },
      ])
    ).toBe(1);
  });

  // The migration runner, the ceremony app, the consoles and the portal (#1550).
  it('are the ones Bazel wrote, on a distroless base image, which sets no CMD', () => {
    expect(
      baseLayerCount([
        { created_by: 'bazel build @trixie//libc6/amd64:data_statusd' },
        { created_by: 'bazel build @nodejs26_amd64//:data' },
        { created_by: 'USER root', empty_layer: true },
        { created_by: 'WORKDIR /app' },
        { created_by: 'COPY /app/dist/apps/ceremony-app/server ./server # buildkit' },
        { created_by: 'CMD ["server/index.mjs"]', empty_layer: true },
      ])
    ).toBe(2);
  });

  // A RUN whose command names CMD is a layer of its own, not the end of a base image.
  it('do not end at a layer, nor at the image’s own CMD', () => {
    expect(
      baseLayerCount([
        { created_by: 'CMD-like layer' },
        { created_by: 'COPY /deploy ./ # buildkit' },
        { created_by: 'CMD ["node" "server/index.mjs"]', empty_layer: true },
      ])
    ).toBe(0);
  });

  it('are none where the history names no base image', () => {
    expect(baseLayerCount([{ created_by: 'COPY / / # buildkit' }])).toBe(0);
    expect(baseLayerCount([])).toBe(0);
  });
});

describe('what of a report counts', () => {
  const read = (options: Parameters<typeof finding>[0]) =>
    parseReport(report(finding(options))).findings[0];

  it('reads a finding, its package and its fix', () => {
    expect(read({ severity: 'High', fixedIn: ['2.0.0', '1.9.1'] })).toEqual({
      id: 'GHSA-aaaa-bbbb-cccc',
      url: 'https://example.test/GHSA-aaaa-bbbb-cccc',
      severity: 'High',
      packageName: 'example',
      version: '1.0.0',
      path: '/app/node_modules/example/package.json',
      isFixable: true,
      fixedIn: ['2.0.0', '1.9.1'],
      isInBase: false,
    });
  });

  it.each([
    ['added, with a fix', { layers: [ADDED_LAYER], state: 'fixed' }, true],
    ['added, with no fix', { layers: [ADDED_LAYER], state: 'not-fixed' }, true],
    ['of the base image, with a fix', { layers: [BASE_LAYER], state: 'fixed' }, true],
    ['of the base image, with no fix', { layers: [BASE_LAYER], state: 'not-fixed' }, false],
    ['of the base image, never to be fixed', { layers: [BASE_LAYER], state: 'wont-fix' }, false],
    ['of the base image, its fix not known', { layers: [BASE_LAYER], state: 'unknown' }, false],
    ['of the base image, nothing said of a fix', { layers: [BASE_LAYER], state: '' }, false],
    ['added, nothing said of a fix', { layers: [ADDED_LAYER], state: '' }, true],
    ['in both, with no fix', { layers: [BASE_LAYER, ADDED_LAYER], state: 'not-fixed' }, true],
    ['with no location, and no fix', { layers: [], state: 'not-fixed' }, true],
  ])('reports a finding %s: %#', (_label, options, expected) => {
    expect(isReported(read({ severity: 'Critical', ...options }))).toBe(expected);
  });

  // The acceptance criterion of #1546.
  it.each([
    ['a critical finding with a fix', { severity: 'Critical', state: 'fixed' }, true],
    ['one of the base image', { severity: 'Critical', state: 'fixed', layers: [BASE_LAYER] }, true],
    ['a critical finding with no fix', { severity: 'Critical', state: 'not-fixed' }, false],
    ['a high finding with a fix', { severity: 'High', state: 'fixed' }, false],
  ])('decides whether %s stops the release', (_label, options, expected) => {
    expect(isBlocking(read(options))).toBe(expected);
  });

  // Alpine's advisories may carry no severity; the CVE they are about has one.
  it('takes the highest related severity where the finding has none of its own', () => {
    const related = ['Medium', 'Critical', 'Unknown'];

    expect(read({ severity: 'Unknown', related }).severity).toBe('Critical');
    expect(read({ severity: undefined, related }).severity).toBe('Critical');
    expect(read({ severity: 'Unknown' }).severity).toBe('Unknown');
    expect(read({ severity: 'High', related }).severity).toBe('High');
  });

  // Go prints an empty list as `null`, and a record may name a fix with no version.
  it('reads an empty list and a blank version as nothing', () => {
    const match = finding({ state: 'fixed', fixedIn: [''] });
    const withNull = {
      ...finding({ state: '' }),
      artifact: { ...match.artifact, locations: null },
    } as unknown as typeof match;
    withNull.vulnerability.fix = { versions: null as unknown as string[], state: '' };

    const { findings } = parseReport(report(match, withNull));

    expect(findings).toMatchObject([
      { isFixable: true, fixedIn: [] },
      { isFixable: false, fixedIn: [], path: '', isInBase: false },
    ]);
    expect(renderSummary(parseReport(report(match)))).toContain('| `1.0.0` | a newer version |');
  });

  it('orders by severity, then what has a fix, then by package', () => {
    const { findings } = parseReport(
      report(
        finding({ id: 'A', severity: 'Low' }),
        finding({ id: 'B', severity: 'Critical', state: 'not-fixed' }),
        finding({ id: 'C', severity: 'Critical', name: 'zlib' }),
        finding({ id: 'D', severity: 'Critical', name: 'busybox' })
      )
    );

    expect(findings.map(({ id }) => id)).toEqual(['D', 'C', 'B', 'A']);
  });
});

describe('a report that cannot be read', () => {
  type Report = {
    matches: unknown;
    ignoredMatches?: unknown;
    source: { type: string; target: Record<string, unknown> };
  };
  const edited = (edit: (value: Report) => void) => {
    const value = JSON.parse(report(finding())) as Report;
    edit(value);
    return JSON.stringify(value);
  };
  const config = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64');

  // Each would otherwise read as an image with nothing to report.
  it.each([
    ['an empty file', '', /is not JSON/],
    ['a list', '[]', /is not a JSON object/],
    ['no matches', edited((r) => (r.matches = undefined)), /no "matches" list/],
    ['a report on a directory', edited((r) => (r.source.type = 'directory')), /not a report on/],
    ['no image name', edited((r) => (r.source.target.userInput = '')), /image and digest/],
    ['no digest', edited((r) => (r.source.target.manifestDigest = '')), /image and digest/],
    ['no list of what is ignored', edited((r) => (r.ignoredMatches = {})), /ignored matches/],
    ['no layers', edited((r) => (r.source.target.layers = [])), /no list of image layers/],
    ['no configuration', edited((r) => delete r.source.target.config), /that is not JSON/],
    ['no history', edited((r) => (r.source.target.config = config({}))), /no history/],
    [
      'a history of other layers',
      edited((r) => (r.source.target.config = config({ history: HISTORY.slice(0, 1) }))),
      /does not match its layers/,
    ],
    ['a finding that is no object', edited((r) => (r.matches = ['x'])), /not a vulnerability/],
    ['an unknown severity', report(finding({ severity: 'Severe' })), /unknown severity/],
    [
      'an unknown related one',
      report(finding({ severity: 'Unknown', related: ['x'] })),
      /severity/,
    ],
    ['an unknown state of the fix', report(finding({ state: 'patched' })), /state of the fix/],
    ['no id', report(finding({ id: '' })), /no id/],
    ['no package name', report(finding({ name: '' })), /no package name/],
  ])('is refused: %s', (_label, text, message) => {
    expect(() => parseReport(text)).toThrow(ReportError);
    expect(() => parseReport(text)).toThrow(message);
  });
});

describe('renderSummary', () => {
  const summary = (...findings: ReturnType<typeof finding>[]) =>
    renderSummary(parseReport(report(...findings)));

  it('says so when there is nothing to report', () => {
    expect(summary().split('\n')).toEqual([
      '## Image scan: `ghcr.io/qauth-labs/qauth/auth-server:0.4.0`',
      '',
      `Digest: \`${IMAGE_DIGEST}\``,
      '',
      'Nothing to report.',
      '',
    ]);
  });

  it('lists what counts, and only the number of what does not', () => {
    const lines = summary(
      finding({ severity: 'Critical', name: 'openssl', layers: [BASE_LAYER], fixedIn: ['3.5.8'] }),
      finding({ severity: 'Medium', state: 'not-fixed' }),
      finding({ severity: 'Critical', name: 'hidden', layers: [BASE_LAYER], state: 'not-fixed' })
    );

    expect(lines).toContain('2 findings: 1 critical, 1 medium.');
    expect(lines).toContain('1 critical with a fix: this job fails, and a release stops.');
    expect(lines).toContain(
      '| critical | `openssl` | `1.0.0` | `3.5.8` | the base image, `/app/node_modules/openssl/package.json` | [GHSA-aaaa-bbbb-cccc](https://example.test/GHSA-aaaa-bbbb-cccc) |'
    );
    expect(lines).toContain('| medium | `example` | `1.0.0` | no version | this image,');
    expect(lines).not.toContain('hidden');
    expect(lines).toContain('Left out: 1 finding of the base image that no version fixes.');
  });

  it('says that nothing fails the job when no critical finding has a fix', () => {
    const lines = summary(finding({ severity: 'High' }));

    expect(lines).toContain('1 finding: 1 high.');
    expect(lines).toContain('None is critical with a fix, so none fails this job.');
  });

  // A rule that takes out more than it was written for has to show.
  it('names what an ignore rule took out, less what would not count anyway', () => {
    const lines = renderSummary(
      parseReport(
        reportIgnoring([
          finding({ severity: 'Critical', id: 'GHSA-1', name: 'accepted' }),
          finding({ layers: [BASE_LAYER], state: 'not-fixed', name: 'uncounted' }),
        ])
      )
    );

    expect(lines).toContain('Nothing to report.');
    expect(lines).toContain('or of Grype itself: 1 finding.');
    expect(lines).toContain('- critical, `accepted`: [GHSA-1](https://example.test/GHSA-1)');
    expect(lines).not.toContain('uncounted');
  });

  // The names come from the packages in the image, and the summary renders as HTML.
  it('keeps text from the report inside its cell', () => {
    const row = summary(
      finding({ severity: 'High', id: '<b>|x', name: 'a|b`\n| c', fixedIn: ['1|2'] })
    )
      .split('\n')
      .filter((line) => line.startsWith('| high '));

    expect(row).toHaveLength(1);
    expect(row[0].match(/(?<!\\)(?:\\\\)*\|/g)).toHaveLength(7);
    expect(row[0]).toContain('\\<b\\>\\|x');
  });
});
