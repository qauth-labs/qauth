#!/usr/bin/env node
/**
 * dependency-audit issue — keep the one issue that lists the advisories open on
 * main (#1552), and the one that lists those of its Rust lockfiles (#1812).
 * What to write is decided in `lib.mjs` and `rust.mjs` and unit-tested there;
 * this file reads the reports, finds the issue and sends the requests. It
 * prints the job summary on stdout.
 *
 * It is given the `pnpm audit --json` report or, after `--rust`, the list of
 * lockfiles and the directory `audit-rust.sh` saved their reports in. Each of
 * the two has an issue of its own, known by the first line of its text, and a
 * run touches no other.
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
 *   2  the arguments or the environment are wrong, or a report cannot be read
 *      or is not an audit report (a registry error, say)
 *
 * Usage:
 *   node scripts/dependency-audit/issue.mjs <report.json>
 *   node scripts/dependency-audit/issue.mjs --rust <list> <reports-directory>
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import {
  code,
  ISSUE_MARKER,
  issueWrites,
  parseReport,
  renderMain,
  renderUnread,
  ReportError,
} from './lib.mjs';
import {
  mergeFindings,
  parseCargoAudit,
  parseCargoDeny,
  renderRust,
  renderRustUnread,
  RUST_ISSUE_MARKER,
  rustIssueWrites,
} from './rust.mjs';

const EXIT_OK = 0;
const EXIT_GITHUB = 1;
const EXIT_INPUT = 2;

const USAGE =
  'usage: node scripts/dependency-audit/issue.mjs <report.json> | --rust <list> <reports-directory>';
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

async function openIssue(github, marker) {
  const query = new URLSearchParams({
    state: 'open',
    creator: AUTHOR,
    per_page: '100',
  });
  const issues = await request(github, 'GET', `/issues?${query}`);
  return issues.find(
    (issue) => issue.user?.login === AUTHOR && issue.body?.startsWith(marker)
  );
}

/** Read one file, and say why when it cannot be read or parsed. */
function read(path, parse) {
  try {
    return parse(readFileSync(path, 'utf8'));
  } catch (error) {
    if (error instanceof ReportError) throw error;
    throw new ReportError(`cannot be read (${error.code ?? error})`);
  }
}

/** The npm packages: one report, already read. */
function npmAudit(path) {
  const advisories = read(path, parseReport);
  return {
    marker: ISSUE_MARKER,
    summary: renderMain(advisories),
    writes: (body) => issueWrites(advisories, body),
  };
}

/** The Rust lockfiles of a list: the two reports of each, already read. */
function rustAudit(list, directory) {
  const from = (what, path, parse) => {
    try {
      return read(path, parse);
    } catch (error) {
      throw new ReportError(`${what} ${error.message}`);
    }
  };
  const lockfiles = from(`the list ${code(list)}`, list, (text) =>
    text.split('\n').filter((line) => line !== '')
  );
  // No lockfile is no answer, not a clean audit.
  if (lockfiles.length === 0)
    throw new ReportError(`the list ${code(list)} names no lockfile`);

  const audits = lockfiles.map((lockfile) => {
    const report = (tool, name, parse) =>
      from(
        `the report of \`${tool}\` on ${code(lockfile)}`,
        join(directory, dirname(lockfile), name),
        parse
      );
    const audit = report('cargo audit', 'audit.json', parseCargoAudit);
    const deny = report('cargo deny', 'deny.json', parseCargoDeny);
    return {
      lockfile,
      packages: audit.packages,
      findings: mergeFindings(audit.findings, deny),
    };
  });
  return {
    marker: RUST_ISSUE_MARKER,
    summary: renderRust(audits),
    writes: (body) => rustIssueWrites(audits, body),
  };
}

async function main(args, env) {
  const rust = args[0] === '--rust';
  const paths = rust ? args.slice(1) : args;
  if (
    paths.length !== (rust ? 2 : 1) ||
    paths.some((path) => path.startsWith('-'))
  ) {
    console.error(`dependency-audit: ${USAGE}`);
    return EXIT_INPUT;
  }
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

  let audit;
  try {
    audit = rust ? rustAudit(...paths) : npmAudit(...paths);
  } catch (error) {
    if (!(error instanceof ReportError)) throw error;
    const { message } = error;
    console.error(
      `::error::dependency-audit: ${rust ? message : `${paths[0]} ${message}`}`
    );
    process.stdout.write((rust ? renderRustUnread : renderUnread)(message));
    return EXIT_INPUT;
  }
  process.stdout.write(audit.summary);

  const github = { apiUrl, repository, token };
  try {
    const issue = await openIssue(github, audit.marker);
    const { create, comment, update } = audit.writes(issue?.body ?? null);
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
