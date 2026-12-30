#!/usr/bin/env node
/**
 * What a change does to the graphs it touches (#568): `delurio diff` of each, against the revision the
 * change starts from. It writes Markdown to standard output, and to the job's summary in CI.
 *
 *   node scripts/graph-ci/diff.mjs --base <revision>
 *
 * It reads the repository of the folder it runs in, from its root.
 *
 * It is for the reader and decides nothing, so a graph delurio cannot compare is said and fails
 * nothing: a new one has nothing to be compared with, and a large one can take longer than the summary
 * is worth (`DIFF_TIMEOUT_MS`). All of them together take `TOTAL_MS` at most, as a job over its time
 * limit ends as cancelled, which the gate refuses.
 */
import { execFile, execFileSync } from 'node:child_process';
import { appendFileSync, existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative } from 'node:path';
import { parseArgs, promisify } from 'node:util';

import { GRAPHS_FOLDERS, ROOT } from '../graph-bindings/flows.mjs';
import { changedGraphs, shortened } from './lib.mjs';

const DELURIO = join(
  dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json')),
  'js/cli.js'
);
const REPOSITORY = process.cwd();
const DOMAIN = 'graphs/domain';
const DIFF_TIMEOUT_MS = 90_000;
const TOTAL_MS = 6 * 60_000;
/** One graph's part of the summary, and the whole: GitHub drops a step's summary over 1 MiB. */
const GRAPH_LIMIT = 60_000;
const SUMMARY_LIMIT = 1_000_000;

const run = promisify(execFile);
const git = (...args) =>
  execFileSync('git', args, { cwd: REPOSITORY, encoding: 'utf8' });

function existsAt(revision, path) {
  try {
    execFileSync('git', ['cat-file', '-e', `${revision}:${path}`], {
      cwd: REPOSITORY,
      stdio: 'ignore',
    });
    return true;
  } catch {
    return false;
  }
}

async function diffOf(folder, base, until) {
  const here = existsSync(join(REPOSITORY, folder));
  if (!here) return `### \`${folder}\`\n\nRemoved.\n`;
  const file = ['flow.yaml', 'nav.yaml'].find((name) =>
    existsSync(join(REPOSITORY, folder, name))
  );
  if (
    folder !== DOMAIN &&
    (file === undefined || !existsAt(base, `${folder}/${file}`))
  ) {
    return `### \`${folder}\`\n\nA new graph: \`pnpm exec delurio page ${folder}\` draws it.\n`;
  }
  const timeout = Math.min(DIFF_TIMEOUT_MS, until - Date.now());
  try {
    if (timeout <= 0)
      throw new Error(
        'the graphs before it took all the time there is for this'
      );
    const { stdout } = await run(
      process.execPath,
      [
        DELURIO,
        'diff',
        folder,
        '--base',
        base,
        ...(folder === DOMAIN ? [] : ['--without-domain']),
      ],
      { cwd: REPOSITORY, timeout, maxBuffer: 64 * 1024 * 1024 }
    );
    return shortened(stdout, GRAPH_LIMIT);
  } catch (error) {
    const why = error.killed
      ? `delurio took longer than ${Math.round(timeout / 1000)} seconds`
      : (error.stderr || error.message).trim().split('\n')[0];
    return `### \`${folder}\`\n\nNot compared: ${why}. \`pnpm exec delurio diff ${folder} --base <revision>\` compares it by hand.\n`;
  }
}

async function main() {
  const { base } = parseArgs({ options: { base: { type: 'string' } } }).values;
  if (!base) throw new Error('usage: diff.mjs --base <revision>');
  const trees = GRAPHS_FOLDERS.map((folder) => relative(ROOT, folder));
  const files = git(
    'diff',
    '--name-only',
    '--no-renames',
    '-z',
    base,
    '--',
    ...trees
  )
    .split('\0')
    .filter((path) => path !== '');
  const isGraph = (folder) =>
    folder === DOMAIN ||
    ['flow.yaml', 'nav.yaml'].some(
      (name) =>
        existsSync(join(REPOSITORY, folder, name)) ||
        existsAt(base, `${folder}/${name}`)
    );
  const parts = ['## What the change does to the graphs\n'];
  const folders = changedGraphs(files, isGraph);
  if (folders.length === 0) parts.push('It changes no graph.\n');
  // One at a time: a large graph takes gigabytes of memory.
  const until = Date.now() + TOTAL_MS;
  for (const folder of folders) parts.push(await diffOf(folder, base, until));
  const summary = shortened(`${parts.join('\n')}\n`, SUMMARY_LIMIT);
  process.stdout.write(summary);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
}

await main();
