#!/usr/bin/env node
/**
 * The step of the `cancel closed pull request` workflow: end the runs a closed
 * pull request leaves queued or running. The choice of runs lives in `lib.mjs`
 * and is unit-tested there.
 *
 * Each run is cancelled, then force-cancelled if it has not ended: a cancelled
 * run still waits for a runner for every job under `if: always()`, and only
 * the second request drops those.
 *
 * While another open pull request has the same branch, the runs of the branch
 * may be that one's too, and only CodeQL's runs of the closed one, which carry
 * its number, are ended. The same holds for a pull request from the default
 * branch, whose runs are the branch's own.
 *
 * Exit codes:
 *   0  none is left
 *   1  one did not end; each is printed
 *   2  the environment is wrong, or GitHub's API refused to list the runs
 *
 * Environment: `PR_NUMBER`, `HEAD_REF`, `DEFAULT_BRANCH`, `CLOSED_AT`,
 * `GITHUB_TOKEN` (with `actions: write` and `pull-requests: read`), and what GitHub sets in every
 * job. `CANCEL_WAIT_MS` shortens the wait in tests.
 */
import { setTimeout as sleep } from 'node:timers/promises';

import { runsToCancel } from './lib.mjs';

const EXIT_OK = 0;
const EXIT_LEFT = 1;
const EXIT_INPUT = 2;

const DEFAULT_WAIT_MS = 15_000;
const FORCED_ROUNDS = 4;
const REQUEST_TIMEOUT_MS = 30_000;
const PAGE_SIZE = 100;

const REQUIRED = [
  'PR_NUMBER',
  'HEAD_REF',
  'DEFAULT_BRANCH',
  'CLOSED_AT',
  'GITHUB_TOKEN',
  'GITHUB_API_URL',
  'GITHUB_REPOSITORY',
  'GITHUB_RUN_ID',
];

function api({ GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_TOKEN }) {
  return (path, method = 'GET') =>
    fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}${path}`, {
      method,
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${GITHUB_TOKEN}`,
        'x-github-api-version': '2022-11-28',
      },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
}

async function read(request, path) {
  const response = await request(path);
  if (!response.ok)
    throw new Error(`GitHub answered ${response.status} to ${path}`);
  return response.json();
}

/** The names the pull request's runs carry as their branch, and no other pull request's. */
async function branchesOf(
  request,
  { PR_NUMBER, HEAD_REF, DEFAULT_BRANCH, GITHUB_REPOSITORY }
) {
  const own = `refs/pull/${PR_NUMBER}/head`;
  if (HEAD_REF === DEFAULT_BRANCH) return [own];
  const [owner] = GITHUB_REPOSITORY.split('/');
  const query = new URLSearchParams({
    state: 'open',
    head: `${owner}:${HEAD_REF}`,
  });
  const open = await read(request, `/pulls?${query}`);
  if (open.length === 0) return [own, HEAD_REF];
  console.log(
    `ci-gate: #${open[0].number} is open on the same branch, whose runs are left alone`
  );
  return [own];
}

async function runsOf(request, branches) {
  const runs = [];
  for (const branch of branches) {
    for (let page = 1; ; page += 1) {
      const query = new URLSearchParams({
        branch,
        per_page: String(PAGE_SIZE),
        page: String(page),
      });
      const { workflow_runs: listed } = await read(
        request,
        `/actions/runs?${query}`
      );
      runs.push(...listed);
      if (listed.length < PAGE_SIZE) break;
    }
  }
  return runs;
}

async function main(environment) {
  const missing = REQUIRED.filter((name) => !environment[name]);
  if (missing.length > 0) {
    console.error(`ci-gate: not set: ${missing.join(', ')}`);
    return EXIT_INPUT;
  }
  const waitMs = Number(environment.CANCEL_WAIT_MS ?? DEFAULT_WAIT_MS);
  const request = api(environment);
  try {
    const branches = await branchesOf(request, environment);
    const left = async () =>
      runsToCancel(await runsOf(request, branches), {
        branches,
        repository: environment.GITHUB_REPOSITORY,
        closedAt: environment.CLOSED_AT,
        ownRunId: Number(environment.GITHUB_RUN_ID),
      });
    const end = async (ids, how) => {
      for (const id of ids) {
        const { status } = await request(`/actions/runs/${id}/${how}`, 'POST');
        console.log(`ci-gate: ${how} of run ${id}: ${status}`);
      }
      await sleep(waitMs);
      return left();
    };

    let ids = await left();
    if (ids.length > 0) ids = await end(ids, 'cancel');
    for (let round = 0; round < FORCED_ROUNDS && ids.length > 0; round += 1) {
      ids = await end(ids, 'force-cancel');
    }
    for (const id of ids) console.error(`::error::run ${id} did not end`);
    if (ids.length > 0) return EXIT_LEFT;
  } catch (error) {
    console.error(`::error::ci-gate: ${error.message}`);
    return EXIT_INPUT;
  }
  console.log('ci-gate: no run of the closed pull request is left');
  return EXIT_OK;
}

process.exitCode = await main(process.env);
