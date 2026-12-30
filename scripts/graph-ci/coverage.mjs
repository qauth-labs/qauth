#!/usr/bin/env node
/**
 * CI's `graphs-coverage` job (#568, ADR-021 §3): every state and every transition of every flow is
 * reached by a walk of a replay that passed, or of one of QAuth's own tests where no replay can get
 * (`flow-tests.mjs`). There is no list of exceptions.
 *
 *   node scripts/graph-ci/coverage.mjs --http <folder> (--browser <folder> | --no-browser) [--tests <folder>] [--report-only]
 *
 * `--http` and `--browser` name the folders the two replays left their reports in, at any depth
 * (`coverage.json`). `--no-browser` is for a change that affects no browser replay, so none ran: only
 * the flows without screens are checked, and the summary says so. `--tests` names the folder of the
 * reports QAuth's own flow tests left.
 *
 * `--report-only` makes a state or transition nothing reached a warning and not a failure. CI passes it
 * while flows are still being bound, so the check is not red on every change until the last one is. A
 * report that is missing or malformed fails all the same.
 *
 * `--graphs <folder>`, once or more, reads the flows of other folders than QAuth's own, and `--output
 * <folder>` writes elsewhere than dist/graph-ci; the tests use both.
 *
 * It runs `delurio coverage`, prints what that said, writes it to dist/graph-ci/coverage.txt and the
 * summary to dist/graph-ci/coverage.md, and to the job's summary in CI.
 *
 * Exit: 0 everything is reached, 2 something is not (0 with `--report-only`), 1 a report is missing,
 * empty or malformed, or the check could not run.
 */
import { spawn } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { availableParallelism } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import { flowsOf, ROOT } from '../graph-bindings/flows.mjs';
import {
  flowsOfReport,
  missingFlows,
  readCoverage,
  shortened,
  summaryOf,
} from './lib.mjs';

const DELURIO = join(
  dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json')),
  'js/cli.js'
);
/** GitHub drops a step's summary over 1 MiB. */
const SUMMARY_LIMIT = 1_000_000;

/** The reports under a folder: the files that can be read, the flows they name, and what is wrong. */
function readReports(source, folder) {
  const files = existsSync(folder)
    ? readdirSync(folder, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile() && entry.name === 'coverage.json')
        .map((entry) => join(entry.parentPath, entry.name))
        .sort()
    : [];
  const read = { files: [], flows: new Set(), problems: [] };
  if (files.length === 0) {
    read.problems.push(`the ${source} left no coverage report in ${folder}`);
  }
  for (const file of files) {
    try {
      for (const id of flowsOfReport(readFileSync(file, 'utf8')))
        read.flows.add(id);
      read.files.push(file);
    } catch (error) {
      read.problems.push(
        `${relative(ROOT, file)} is no coverage report: ${error.message}`
      );
    }
  }
  return read;
}

/** Runs `delurio coverage` on the folders of some flows. A report names more flows than those. */
function coverageOf(folders, reports) {
  return new Promise((done, reject) => {
    const args = [
      DELURIO,
      'coverage',
      ...folders,
      ...reports.flatMap((file) => ['--report', file]),
    ];
    const child = spawn(process.execPath, args, {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (text) => (stdout += text));
    child.stderr.setEncoding('utf8').on('data', (text) => (stderr += text));
    child.on('error', reject);
    child.on('close', (code) => {
      // 0 is all reached and 2 is not; anything else said nothing of the flows.
      if (code === 0 || code === 2) done(stdout);
      else
        reject(
          new Error(`delurio coverage exited ${code}: ${stderr || stdout}`)
        );
    });
  });
}

async function main() {
  const { values } = parseArgs({
    options: {
      http: { type: 'string' },
      browser: { type: 'string' },
      tests: { type: 'string' },
      'no-browser': { type: 'boolean', default: false },
      'report-only': { type: 'boolean', default: false },
      graphs: { type: 'string', multiple: true },
      output: { type: 'string', default: join(ROOT, 'dist/graph-ci') },
    },
  });
  if (!values.http || !values.browser === !values['no-browser']) {
    throw new Error(
      'usage: coverage.mjs --http <folder> (--browser <folder> | --no-browser) [--tests <folder>] [--report-only]'
    );
  }
  const all = flowsOf(values.graphs?.map((folder) => resolve(folder)));
  if (all.length === 0) throw new Error('there is no flow to check');
  const flows = values['no-browser']
    ? all.filter(({ screens }) => !screens)
    : all;
  const replays = { http: readReports('http replay', values.http) };
  if (values.browser)
    replays.browser = readReports('browser replay', values.browser);
  if (values.tests) replays.tests = readReports('flow tests', values.tests);

  const read = Object.values(replays);
  const reports = read.flatMap(({ files }) => files);
  const reported = Object.fromEntries(
    Object.entries(replays).map(([key, { flows: ids }]) => [key, ids])
  );
  const problems = [
    ...read.flatMap((side) => side.problems),
    ...missingFlows(flows, reported),
  ];

  let printed = '';
  if (reports.length > 0) {
    // Every flow is walked again to count what it has, and the flows do not need each other.
    const parts = Array.from(
      { length: Math.min(availableParallelism(), flows.length) },
      () => []
    );
    flows.forEach(({ folder }, at) => parts[at % parts.length].push(folder));
    printed = (
      await Promise.all(parts.map((folders) => coverageOf(folders, reports)))
    ).join('');
  }
  const counted = new Map(readCoverage(printed).map((flow) => [flow.id, flow]));
  const results = [];
  for (const { id, replay } of flows) {
    const found = counted.get(id);
    if (found !== undefined)
      results.push({
        ...found,
        replay,
        tested: reported.tests?.has(id) === true,
      });
    else if (reports.length > 0)
      problems.push(`delurio coverage said nothing of ${id}`);
  }
  const left = results.reduce(
    (total, { notReached }) => total + notReached.length,
    0
  );
  const summary = summaryOf({
    flows: results,
    problems,
    skipped: all.length - flows.length,
  });

  mkdirSync(values.output, { recursive: true });
  writeFileSync(join(values.output, 'coverage.txt'), printed);
  writeFileSync(join(values.output, 'coverage.md'), summary);
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(
      process.env.GITHUB_STEP_SUMMARY,
      shortened(summary, SUMMARY_LIMIT)
    );
  }
  process.stdout.write(printed);
  if (values['no-browser']) {
    console.log(
      `UI flows were skipped: no browser replay ran, so ${all.length - flows.length} flows with screens are not checked`
    );
  }
  for (const problem of problems)
    console.error(`::error::graphs-coverage: ${problem}`);
  if (left > 0) {
    const open = results.filter(({ notReached }) => notReached.length > 0);
    console.error(
      `::${values['report-only'] ? 'warning' : 'error'}::graphs-coverage: ${left} states or transitions of ${open.length} flows are reached by no replay or flow test that passed`
    );
  }
  if (problems.length > 0) return 1;
  return left > 0 && !values['report-only'] ? 2 : 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (error) => {
    console.error(
      `::error::graphs-coverage: ${error instanceof Error ? error.message : error}`
    );
    process.exitCode = 1;
  }
);
