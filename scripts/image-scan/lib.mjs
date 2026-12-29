/**
 * The scan of the release's images (#1546): which images a run scans.
 * `plan.mjs` is the CLI that image-scan.yml runs; this module holds the rules,
 * so the tests drive them on strings. What counts as a finding is not decided
 * here: ENOCSI's policy gives the verdict.
 */

import { documentedImages, REGISTRY } from '../release-images/lib.mjs';

const DIGEST = /^sha256:[0-9a-f]{64}$/;
const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const isRecord = (value) =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

/** The images of a docs page's table; a page that lists none is refused. */
function imagesOf(page) {
  const images = documentedImages(page);
  if (images.length === 0)
    throw new Error(`the docs page lists no ${REGISTRY} image`);
  return images;
}

/**
 * The images a release has just pushed, by digest. Every image the page lists
 * needs its digest, so an image that was not handed on cannot go unscanned.
 *
 * @param {string} page the docs page that lists the published images
 * @param {string} digests the publish job's outputs, as JSON: image to digest
 * @returns {{ image: string, ref: string }[]}
 */
export function pushedImages(page, digests) {
  let byImage;
  try {
    byImage = JSON.parse(digests);
  } catch {
    throw new Error('the digests are not JSON');
  }
  if (!isRecord(byImage)) throw new Error('the digests are not a JSON object');

  const images = imagesOf(page);
  const unlisted = Object.keys(byImage).filter(
    (image) => !images.includes(image)
  );
  if (unlisted.length > 0) {
    throw new Error(`the docs page does not list ${unlisted.join(', ')}`);
  }
  return images.map((image) => {
    const digest = Object.hasOwn(byImage, image) ? byImage[image] : undefined;
    if (typeof digest !== 'string' || !DIGEST.test(digest))
      throw new Error(`${image} has no digest`);
    return { image, ref: `${REGISTRY}${image}@${digest}` };
  });
}

/**
 * The images of a published release, by the tag that never moves.
 *
 * @param {string} page the docs page as that release has it
 * @param {string} version X.Y.Z
 * @returns {{ image: string, ref: string }[]}
 */
export function releasedImages(page, version) {
  if (!VERSION.test(version))
    throw new Error(`${version} is not a release version (X.Y.Z)`);
  return imagesOf(page).map((image) => ({
    image,
    ref: `${REGISTRY}${image}:${version}`,
  }));
}
