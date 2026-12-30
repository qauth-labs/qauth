#!/usr/bin/env node
/**
 * The step of CI's `changes` job: does the pull request change prose alone?
 * It prints `docs-only=true` or `docs-only=false`, the job's output. The rules
 * live in `lib.mjs` and are unit-tested there.
 *
 * The difference is the one between the commit CI tests, the pull request
 * merged into its base, and that base, its first parent. Anything that keeps
 * it from being read (another event, a checkout that is not that merge, a git
 * error) prints `false`, so every job runs. The reasons go to stderr.
 *
 * Exit code: 0, whatever the answer.
 *
 * Usage, in a checkout of the merge commit with its two parents:
 *   HEAD_SHA=<the pull request's head commit> node scripts/ci-gate/docs-only.mjs
 */
import { execFileSync } from 'node:child_process';

import { DOCS_ONLY_OUTPUT, notProse } from './lib.mjs';

const MAX_DIFFERENCE_BYTES = 64 * 1024 * 1024;
const MAX_REASONS_SHOWN = 10;

const git = (...args) =>
  execFileSync('git', args, {
    encoding: 'utf8',
    maxBuffer: MAX_DIFFERENCE_BYTES,
  });

/** Why every job runs; empty when the pull request changes prose alone. */
function reasonsToRunAll({ GITHUB_EVENT_NAME, HEAD_SHA }) {
  if (GITHUB_EVENT_NAME !== 'pull_request') return ['this is no pull request'];
  try {
    if (
      !HEAD_SHA ||
      git('rev-parse', '--verify', 'HEAD^2').trim() !== HEAD_SHA
    ) {
      return [
        "the checkout is not the merge of the pull request's head commit",
      ];
    }
    return notProse(
      git('diff', '--raw', '-z', '--no-renames', 'HEAD^1', 'HEAD')
    );
  } catch (error) {
    return [`the difference cannot be read: ${error.message}`];
  }
}

const reasons = reasonsToRunAll(process.env);
for (const reason of reasons.slice(0, MAX_REASONS_SHOWN))
  console.error(`ci-gate: ${reason}`);
if (reasons.length > MAX_REASONS_SHOWN) {
  console.error(`ci-gate: and ${reasons.length - MAX_REASONS_SHOWN} more`);
}
console.error(
  reasons.length === 0
    ? 'ci-gate: prose alone, so the jobs that read none are skipped'
    : 'ci-gate: every job runs'
);
console.log(`${DOCS_ONLY_OUTPUT}=${reasons.length === 0}`);
