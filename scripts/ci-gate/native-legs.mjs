#!/usr/bin/env node
/**
 * The build matrix of crypto-native.yml: the platforms the native binding is
 * built on in this run. The rules live in `lib.mjs` and are unit-tested there.
 *
 * Prints `legs=<JSON>`, the line for `$GITHUB_OUTPUT`. When the difference
 * cannot be read, every platform is built.
 *
 * Usage, on a checkout of the pull request's merge commit and its parents:
 *   node scripts/ci-gate/native-legs.mjs
 *
 * Environment: `GITHUB_EVENT_NAME`, which GitHub sets in every job.
 */
import { execFileSync } from 'node:child_process';

import { nativeLegs } from './lib.mjs';

/** The files the pull request changes, or null when they cannot be read. */
function changedFiles() {
  try {
    const listed = execFileSync(
      'git',
      ['diff', '--name-only', '-z', '--no-renames', 'HEAD^1', 'HEAD'],
      { encoding: 'utf8' }
    );
    return listed.split('\0').filter((path) => path !== '');
  } catch (error) {
    console.error(`ci-gate: the difference cannot be read: ${error.message}`);
    return null;
  }
}

const isPullRequest = process.env.GITHUB_EVENT_NAME === 'pull_request';
const legs = nativeLegs(isPullRequest ? changedFiles() : null);
console.error(`ci-gate: building ${legs.map(({ target }) => target).join(', ')}`);
console.log(`legs=${JSON.stringify(legs)}`);
