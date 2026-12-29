#!/usr/bin/env node
/**
 * What a change must answer about the graphs (#569, ADR-021 §4), run by `nx run graphs:claims`: delurio
 * fails it when it adds a `pending` entry to graphs/claims.yaml, or when it changes code a graph names
 * with `source:` and no file of that graph. The description of the change answers the second with a
 * line `Graph: unchanged — <reason>`.
 *
 *   node scripts/graph-ci/claims.mjs [--base <revision>] [--description <file>]
 *
 * On a pull request in CI it takes both itself: the first parent of the merge commit CI checks out,
 * the base branch, and the description in the event file GitHub gives the job. On any other event of
 * CI there is no description to read, and the pull request was checked, so it checks nothing. By hand
 * the base is `origin/main` unless `--base` names another.
 *
 * It reads the repository of the folder it runs in, from its root.
 *
 * Exit: 0 nothing is left to answer, 2 something is, 1 the change could not be read.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';

const DELURIO = join(
  dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json')),
  'js/cli.js'
);
const EXIT_UNANSWERED = 2;
const EXIT_UNREADABLE = 1;

const commitOf = (revision) =>
  execFileSync(
    'git',
    ['rev-parse', '--verify', '--quiet', `${revision}^{commit}`],
    {
      encoding: 'utf8',
    }
  ).trim();

/**
 * The base branch of the pull request CI runs for. Any other checkout than the merge of its head
 * commit has another first parent, and would compare the wrong change.
 */
function pullRequestBase(eventFile) {
  const head = JSON.parse(readFileSync(eventFile, 'utf8')).pull_request?.head
    ?.sha;
  let merged;
  try {
    merged = commitOf('HEAD^2');
  } catch {
    // Not a merge: refused below, like the merge of another commit.
  }
  if (head === undefined || merged !== head) {
    throw new Error(
      "the checkout is not the merge of the pull request's head commit"
    );
  }
  return 'HEAD^1';
}

function changeOf(options, environment) {
  if (
    options.base !== undefined ||
    environment.GITHUB_EVENT_NAME === undefined
  ) {
    return {
      base: options.base ?? 'origin/main',
      description: options.description,
    };
  }
  if (environment.GITHUB_EVENT_NAME !== 'pull_request') return undefined;
  const eventFile = environment.GITHUB_EVENT_PATH;
  return {
    base: pullRequestBase(eventFile),
    description: options.description ?? eventFile,
  };
}

function main(environment) {
  const { values } = parseArgs({
    options: { base: { type: 'string' }, description: { type: 'string' } },
  });
  const change = changeOf(values, environment);
  if (change === undefined) {
    console.log(
      'graphs:claims: this is no pull request, so there is no change to hold'
    );
    return 0;
  }
  const { status, error } = spawnSync(
    process.execPath,
    [
      ...[DELURIO, 'claims', 'graphs', '--base', change.base],
      ...(change.description === undefined
        ? []
        : ['--description', change.description]),
    ],
    { stdio: 'inherit' }
  );
  if (error) throw error;
  if (
    status === EXIT_UNANSWERED &&
    environment.GITHUB_EVENT_NAME !== undefined
  ) {
    console.log(
      'graphs:claims: a run reads the description as it was when the run was started, and so does a ' +
        're-run. After you edit it, push, or close and reopen the pull request.'
    );
  }
  return status ?? EXIT_UNREADABLE;
}

try {
  process.exitCode = main(process.env);
} catch (error) {
  console.error(`graphs:claims: ${error.message}`);
  process.exitCode = EXIT_UNREADABLE;
}
