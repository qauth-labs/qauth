#!/usr/bin/env node
/**
 * image-scan plan — print the images a run of image-scan.yml scans, as the
 * JSON list its matrix takes: `[{ "image": …, "ref": … }]` (#1546). The rules
 * live in `lib.mjs`; the images are the ones the docs page lists, which CI
 * holds to the images a release publishes (scripts/release-images).
 *
 * Exit codes:
 *   0  the list is printed
 *   2  the arguments are wrong, the page cannot be read or lists no image, or
 *      an image has no digest
 *
 * Usage:
 *   node scripts/image-scan/plan.mjs <docs page> --digests <JSON, image to digest>
 *   node scripts/image-scan/plan.mjs <docs page> --version <X.Y.Z>
 */

import { readFileSync } from 'node:fs';

import { pushedImages, releasedImages } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_INPUT = 2;

const USAGE =
  'usage: node scripts/image-scan/plan.mjs <docs page> (--digests <JSON> | --version <X.Y.Z>)';

const PLANS = { '--digests': pushedImages, '--version': releasedImages };

function main(args) {
  const [path, option, value] = args;
  if (args.length !== 3 || !Object.hasOwn(PLANS, option)) {
    console.error(`image-scan: ${USAGE}`);
    return EXIT_INPUT;
  }
  let images;
  try {
    images = PLANS[option](readFileSync(path, 'utf8'), value);
  } catch (error) {
    console.error(`image-scan: ${error.message}`);
    return EXIT_INPUT;
  }
  console.log(JSON.stringify(images));
  return EXIT_OK;
}

process.exitCode = main(process.argv.slice(2));
