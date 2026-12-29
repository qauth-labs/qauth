/** Which images a run of the image scan (#1546) scans; `cli.test.ts` runs the CLI. */
import { describe, expect, it } from 'vitest';

import { pushedImages, releasedImages } from './lib.mjs';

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
      {
        image: 'auth-server',
        ref: `ghcr.io/qauth-labs/qauth/auth-server@${ONE}`,
      },
      {
        image: 'ceremony-app',
        ref: `ghcr.io/qauth-labs/qauth/ceremony-app@${TWO}`,
      },
    ]);
  });

  // An image left out here would be tagged without a scan.
  it.each([
    [
      'no digest for an image',
      { 'auth-server': ONE },
      'ceremony-app has no digest',
    ],
    [
      'an empty digest',
      { 'auth-server': ONE, 'ceremony-app': '' },
      'ceremony-app has no digest',
    ],
    [
      'a tag',
      { 'auth-server': 'latest', 'ceremony-app': TWO },
      'auth-server has no digest',
    ],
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
    expect(() => pushedImages('# Images\n', '{}')).toThrow(
      'the docs page lists no'
    );
  });
});

describe('the images of a published release', () => {
  it('are the ones its docs page lists, each by its version', () => {
    expect(releasedImages(PAGE, '0.3.1')).toEqual([
      {
        image: 'auth-server',
        ref: 'ghcr.io/qauth-labs/qauth/auth-server:0.3.1',
      },
      {
        image: 'ceremony-app',
        ref: 'ghcr.io/qauth-labs/qauth/ceremony-app:0.3.1',
      },
    ]);
  });

  it.each(['', 'v0.3.1', '0.3', '0.3.1-rc.0', '0.3.1 --x'])(
    'refuse the version "%s"',
    (version) => {
      expect(() => releasedImages(PAGE, version)).toThrow(
        'is not a release version'
      );
    }
  );
});
