#!/usr/bin/env node
/**
 * The step of CI's `other-workflows` job (#1543): wait until every other
 * workflow that ran on the pull request's head commit has passed, or one has
 * failed. The gate's `needs` reaches the jobs of one workflow, and a workflow
 * with a path filter cannot be a required check of its own: a pull request
 * the filter leaves out would wait for it forever. The rules live in
 * `lib.mjs` and are unit-tested there.
 *
 * Exit codes:
 *   0  they all passed, or none ran
 *   1  one did not, or did not end in time; each problem is printed
 *   2  the environment is wrong
 *
 * Usage, in a job of a `pull_request` run:
 *   node scripts/ci-gate/other-workflows.mjs
 *
 * Environment: `HEAD_SHA` (the pull request's head commit), `GITHUB_TOKEN`
 * (with `actions: read`), and what GitHub sets in every job.
 */
import { setTimeout as sleep } from 'node:timers/promises';

import { waitForOtherWorkflows } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

/** Longer than the longest workflow takes; the job's own limit is above it. */
const MAX_WAIT_MS = 60 * 60_000;
const INTERVAL_MS = 30_000;
const REQUEST_TIMEOUT_MS = 30_000;
const PAGE_SIZE = 100;

const REQUIRED = [
  'HEAD_SHA',
  'GITHUB_TOKEN',
  'GITHUB_API_URL',
  'GITHUB_REPOSITORY',
  'GITHUB_RUN_ID',
];

/** Every run a pull request started on its head commit. */
async function readRuns({
  HEAD_SHA,
  GITHUB_TOKEN,
  GITHUB_API_URL,
  GITHUB_REPOSITORY,
}) {
  const runs = [];
  for (let page = 1; ; page += 1) {
    const query = new URLSearchParams({
      head_sha: HEAD_SHA,
      event: 'pull_request',
      per_page: String(PAGE_SIZE),
      page: String(page),
    });
    const url = `${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/actions/runs?${query}`;
    const response = await fetch(url, {
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${GITHUB_TOKEN}`,
        'x-github-api-version': '2022-11-28',
      },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`GitHub answered ${response.status}`);
    const { workflow_runs: listed } = await response.json();
    runs.push(...listed);
    if (listed.length < PAGE_SIZE) return runs;
  }
}

async function main(environment) {
  const missing = REQUIRED.filter((name) => !environment[name]);
  if (missing.length > 0) {
    console.error(`ci-gate: not set: ${missing.join(', ')}`);
    return EXIT_INPUT;
  }
  const problems = await waitForOtherWorkflows({
    list: () => readRuns(environment),
    ownRunId: Number(environment.GITHUB_RUN_ID),
    maxWaitMs: MAX_WAIT_MS,
    intervalMs: INTERVAL_MS,
    sleep,
    now: Date.now,
    log: (line) => console.log(`ci-gate: ${line}`),
  });
  for (const problem of problems) console.error(`::error::${problem}`);
  if (problems.length > 0) return EXIT_REFUSED;
  console.log('ci-gate: every other workflow of this commit passed');
  return EXIT_OK;
}

process.exitCode = await main(process.env);
