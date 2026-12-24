#!/usr/bin/env node
/**
 * The step of CI's `ci-ok` job (#1543), the only check the ruleset of `main`
 * requires: every job of the workflow is in the gate's `needs`, and every one
 * succeeded. The rules live in `lib.mjs` and are unit-tested there.
 *
 * Exit codes:
 *   0  every job passed
 *   1  one did not, or the gate does not wait for it; each problem is printed
 *   2  the arguments or the environment are wrong
 *
 * Usage, in the gate's job, with `NEEDS` set to `toJSON(needs)`:
 *   node scripts/ci-gate/jobs.mjs <workflow file>
 */
import { readFileSync } from 'node:fs';

import { jobProblems, jobsOf } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

function main(args) {
  // GitHub sets GITHUB_JOB to the id of the job that runs this: the gate's.
  const { NEEDS, GITHUB_JOB } = process.env;
  if (args.length !== 1 || !NEEDS || !GITHUB_JOB) {
    console.error('ci-gate: usage: NEEDS=<json> node scripts/ci-gate/jobs.mjs <workflow file>');
    return EXIT_INPUT;
  }
  let problems;
  try {
    problems = jobProblems(JSON.parse(NEEDS), jobsOf(readFileSync(args[0], 'utf8')), GITHUB_JOB);
  } catch (error) {
    console.error(`ci-gate: ${error.message}`);
    return EXIT_INPUT;
  }
  for (const problem of problems) console.error(`::error::${problem}`);
  if (problems.length > 0) return EXIT_REFUSED;
  console.log('ci-gate: every job passed');
  return EXIT_OK;
}

process.exitCode = main(process.argv.slice(2));
