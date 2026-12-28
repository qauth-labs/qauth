#!/usr/bin/env node
/**
 * The step of the `rerun when no runner was found` workflow: start a failed
 * run's jobs again when all that failed is a job no runner was found for.
 * Any other failure is left as it is. The rule lives in `lib.mjs` and is
 * unit-tested there; `other-workflows.mjs` waits for the new attempt by the
 * same rule.
 *
 * Exit codes:
 *   0  the jobs were started again, or the run is none to start again
 *   1  the API refused; the run stays failed
 *   2  the environment is wrong
 *
 * Environment: `RUN_ID`, `GITHUB_TOKEN` (with `actions: write`), and what
 * GitHub sets in every job.
 */
import { lackedRunner, MAX_RUN_ATTEMPTS } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

const REQUEST_TIMEOUT_MS = 30_000;
const REQUIRED = ['RUN_ID', 'GITHUB_TOKEN', 'GITHUB_API_URL', 'GITHUB_REPOSITORY'];

async function main(environment) {
  const missing = REQUIRED.filter((name) => !environment[name]);
  if (missing.length > 0) {
    console.error(`ci-gate: not set: ${missing.join(', ')}`);
    return EXIT_INPUT;
  }
  const { RUN_ID, GITHUB_TOKEN, GITHUB_API_URL, GITHUB_REPOSITORY } = environment;
  const request = async (path, method = 'GET') => {
    const url = `${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/actions/runs/${RUN_ID}${path}`;
    const response = await fetch(url, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${GITHUB_TOKEN}`,
        'x-github-api-version': '2022-11-28',
      },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`GitHub answered ${response.status} to ${method} ${url}`);
    return response;
  };
  try {
    // Read again rather than taken from the event: the run may have been
    // started again by hand since.
    const run = await (await request('')).json();
    const attempt = `/attempts/${run.run_attempt}`;
    const { jobs } = await (await request(`${attempt}/jobs?per_page=100`)).json();
    if (!lackedRunner(run, jobs)) {
      console.log('ci-gate: the run did not fail for want of a runner; it is left as it is');
      return EXIT_OK;
    }
    if (run.run_attempt >= MAX_RUN_ATTEMPTS) {
      console.log(`::warning::No runner was found in ${run.run_attempt} attempts; none follows`);
      return EXIT_OK;
    }
    await request('/rerun-failed-jobs', 'POST');
    console.log(`ci-gate: no runner was found in attempt ${run.run_attempt}; started again`);
    return EXIT_OK;
  } catch (error) {
    console.error(`::error::ci-gate: ${error.message}`);
    return EXIT_REFUSED;
  }
}

process.exitCode = await main(process.env);
