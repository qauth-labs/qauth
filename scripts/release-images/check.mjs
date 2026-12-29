#!/usr/bin/env node
/**
 * The images a release publishes, held to the docs page that lists them
 * (#1513). `release-images.yml` lists them once per matrix, since a matrix
 * takes no list from the file it is in, and `operate/images.md` tells people
 * what to pull and how to verify it. The rules live in `lib.mjs`: every list
 * names the same images, every image hands its digest on, and the release
 * runs each verification command of the page on every image.
 *
 * Exit codes:
 *   0  they agree
 *   1  they do not; each problem is printed
 *   2  the arguments are wrong, or a file cannot be read
 *
 * Usage:
 *   node scripts/release-images/check.mjs <workflow file> <docs page>
 */
import { readFileSync } from 'node:fs';

import { documentedImages, releaseImageProblems } from './lib.mjs';

function main(args) {
  if (args.length !== 2) {
    console.error(
      'usage: node scripts/release-images/check.mjs <workflow file> <docs page>'
    );
    return 2;
  }
  let workflow;
  let page;
  try {
    [workflow, page] = args.map((path) => readFileSync(path, 'utf8'));
  } catch (error) {
    console.error(`release-images: ${error.message}`);
    return 2;
  }
  const problems = releaseImageProblems(workflow, page);
  for (const problem of problems)
    console.error(`::error file=${args[0]}::${problem}`);
  if (problems.length > 0) return 1;
  console.log(
    `release-images: ${documentedImages(page).join(', ')}: workflow and docs agree`
  );
  return 0;
}

process.exitCode = main(process.argv.slice(2));
