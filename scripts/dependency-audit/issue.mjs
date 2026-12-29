#!/usr/bin/env node
/**
 * dependency-audit issue — keep the one issue that lists the advisories open on
 * main (#1552). What to write is decided in `lib.mjs` and unit-tested there;
 * this file reads the `pnpm audit --json` report, finds the issue and sends the
 * requests. It prints the job summary on stdout.
 *
 * The issue is looked for among the open ones that the workflow's own account
 * wrote. The repository is public, so an issue anyone else opened with the same
 * marker in it is not ours to rewrite, nor to trust for what it lists.
 *
 * Environment, all set by GitHub Actions but the token: GITHUB_API_URL,
 * GITHUB_REPOSITORY and GITHUB_TOKEN, which needs `issues: write`.
 *
 * Exit codes:
 *   0  the issue says what the report says, or there is nothing to say
 *   1  GitHub refused or did not answer a request
 *   2  the arguments or the environment are wrong, or the report cannot be read
 *      or is not an audit report (a registry error, say)
 *
 * Usage:
 *   node scripts/dependency-audit/issue.mjs <report.json>
 */

import { readFileSync } from 'node:fs';

import {
  ISSUE_MARKER,
  issueWrites,
  parseReport,
  renderMain,
  renderUnread,
  ReportError,
} from './lib.mjs';

const EXIT_OK = 0;
const EXIT_GITHUB = 1;
const EXIT_INPUT = 2;

const USAGE = 'usage: node scripts/dependency-audit/issue.mjs <report.json>';
const AUTHOR = 'github-actions[bot]';
const TIMEOUT_MS = 30_000;

/** Send one request to the repository's REST API and return its answer's JSON. */
async function request({ apiUrl, repository, token }, method, path, body) {
  const response = await fetch(`${apiUrl}/repos/${repository}${path}`, {
    method,
    headers: {
      accept: 'application/vnd.github+json',
      authorization: `Bearer ${token}`,
      ...(body && { 'content-type': 'application/json' }),
    },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`${method} ${path} answered ${response.status}`);
  }
  return response.json();
}

async function openIssue(github) {
  const query = new URLSearchParams({
    state: 'open',
    creator: AUTHOR,
    per_page: '100',
  });
  const issues = await request(github, 'GET', `/issues?${query}`);
  return issues.find(
    (issue) =>
      issue.user?.login === AUTHOR && issue.body?.startsWith(ISSUE_MARKER)
  );
}

async function main(args, env) {
  if (args.length !== 1 || args[0].startsWith('-')) {
    console.error(`dependency-audit: ${USAGE}`);
    return EXIT_INPUT;
  }
  const [path] = args;
  const {
    GITHUB_API_URL: apiUrl,
    GITHUB_REPOSITORY: repository,
    GITHUB_TOKEN: token,
  } = env;
  if (!apiUrl || !repository || !token) {
    console.error(
      'dependency-audit: GITHUB_API_URL, GITHUB_REPOSITORY and GITHUB_TOKEN must be set'
    );
    return EXIT_INPUT;
  }

  let advisories;
  try {
    advisories = parseReport(readFileSync(path, 'utf8'));
  } catch (error) {
    const reason =
      error instanceof ReportError
        ? error.message
        : `cannot be read (${error.code ?? error})`;
    console.error(`::error::dependency-audit: ${path} ${reason}`);
    process.stdout.write(renderUnread(reason));
    return EXIT_INPUT;
  }
  process.stdout.write(renderMain(advisories));

  const github = { apiUrl, repository, token };
  try {
    const issue = await openIssue(github);
    const { create, comment, update } = issueWrites(
      advisories,
      issue?.body ?? null
    );
    if (create) await request(github, 'POST', '/issues', create);
    // The comment goes first: if it fails, the issue does not list the advisory
    // yet, and the next run sends it again.
    if (comment)
      await request(
        github,
        'POST',
        `/issues/${issue.number}/comments`,
        comment
      );
    if (update)
      await request(github, 'PATCH', `/issues/${issue.number}`, update);
  } catch (error) {
    const cause = error.cause
      ? ` (${error.cause.code ?? error.cause.message})`
      : '';
    console.error(
      `::error::dependency-audit: cannot write the issue: ${error.message}${cause}`
    );
    return EXIT_GITHUB;
  }
  return EXIT_OK;
}

process.exitCode = await main(process.argv.slice(2), process.env);
