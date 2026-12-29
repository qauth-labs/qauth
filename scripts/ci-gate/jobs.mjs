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

import { jobProblems, jobsOf, REPORTED_ONLY } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

function main(args) {
  // Set in every job: the id of the job that runs this, the gate's, and the
  // name of the event that started the workflow.
  const { NEEDS, GITHUB_JOB, GITHUB_EVENT_NAME } = process.env;
  if (args.length !== 1 || !NEEDS || !GITHUB_JOB || !GITHUB_EVENT_NAME) {
    console.error(
      'ci-gate: usage: NEEDS=<json> node scripts/ci-gate/jobs.mjs <workflow file>'
    );
    return EXIT_INPUT;
  }
  let needs;
  let problems;
  try {
    const jobs = jobsOf(readFileSync(args[0], 'utf8'));
    needs = JSON.parse(NEEDS);
    problems = jobProblems(needs, jobs, GITHUB_JOB, GITHUB_EVENT_NAME);
  } catch (error) {
    console.error(`ci-gate: ${error.message}`);
    return EXIT_INPUT;
  }
  for (const problem of problems) console.error(`::error::${problem}`);
  if (problems.length > 0) return EXIT_REFUSED;
  // GitHub may call a failed job with `continue-on-error` a success here; then nothing is said, and
  // the job's own check shows it.
  const reported = REPORTED_ONLY.filter(
    (job) => needs[job]?.result === 'failure'
  );
  for (const job of reported) {
    console.log(
      `::warning::\`${job}\` failed; the gate reports it and does not count it`
    );
  }
  console.log(
    `ci-gate: every ${reported.length > 0 ? 'other ' : ''}job passed`
  );
  return EXIT_OK;
}

process.exitCode = main(process.argv.slice(2));
