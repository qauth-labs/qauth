/**
 * The check that a release tag is on `main` (#1858): the script on repositories
 * made here, then where the release workflows run it.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { jobsOf } from '../ci-gate/lib.mjs';
import { jobCondition, neededJobs } from '../release-images/lib.mjs';
import { RELEASE_WORKFLOWS, signingJobs } from '../release-signing/lib.mjs';

const SCRIPT = join(import.meta.dirname, 'on-main.sh');
const WORKFLOWS = join(import.meta.dirname, '../../.github/workflows');

const ON_MAIN = 0;
const NOT_ON_MAIN = 1;
const CANNOT_TELL = 2;

// A git hook sets these to the repository it runs in.
const env = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_'))
  ),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_SYSTEM: '/dev/null',
  GIT_AUTHOR_NAME: 'test',
  GIT_AUTHOR_EMAIL: 'test@example.test',
  GIT_COMMITTER_NAME: 'test',
  GIT_COMMITTER_EMAIL: 'test@example.test',
};

let root: string;
let upstream: string;

function git(cwd: string, ...args: string[]): string {
  const { status, stdout, stderr } = spawnSync('git', args, {
    cwd,
    env,
    encoding: 'utf8',
  });
  if (status !== 0) throw new Error(`git ${args.join(' ')}: ${stderr}`);
  return stdout.trim();
}

function commit(name: string): string {
  writeFileSync(join(upstream, name), name);
  git(upstream, 'add', '--all');
  git(upstream, 'commit', '--quiet', '--message', name);
  return git(upstream, 'rev-parse', 'HEAD');
}

/** A clone of the repository, as a checkout leaves it. */
function clone(name: string, ...options: string[]): string {
  const directory = join(root, name);
  git(root, 'clone', '--quiet', ...options, `file://${upstream}`, directory);
  return directory;
}

const check = (cwd: string, ...args: string[]) =>
  spawnSync('bash', [SCRIPT, ...args], { cwd, env, encoding: 'utf8' });

const commits = { first: '', merged: '', tip: '', other: '' };
let full: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'release-commit-'));
  upstream = join(root, 'upstream');
  git(root, 'init', '--quiet', '--initial-branch', 'main', upstream);
  // As GitHub does for a checkout without file contents.
  git(upstream, 'config', 'uploadpack.allowFilter', 'true');
  commits.first = commit('first');
  git(upstream, 'switch', '--quiet', '--create', 'feature');
  commits.merged = commit('merged');
  git(upstream, 'switch', '--quiet', 'main');
  commit('second');
  git(upstream, 'merge', '--quiet', '--no-ff', '--message', 'm', 'feature');
  commits.tip = git(upstream, 'rev-parse', 'HEAD');
  git(upstream, 'switch', '--quiet', '--create', 'other');
  commits.other = commit('other');
  git(upstream, 'tag', '--annotate', '--message', 'v0.1.0', 'v0.1.0', 'main');
  // A name that `origin/main` also reads as, and that git prefers.
  git(upstream, 'tag', 'origin/main', 'other');
  git(upstream, 'switch', '--quiet', 'main');
  full = clone('full', '--filter=tree:0');
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('on-main.sh', () => {
  it.each(['first', 'merged', 'tip'] as const)(
    'accepts a commit on main: the %s one',
    (name) => {
      const { status, stdout } = check(full, commits[name]);
      expect(stdout).toContain(`${commits[name]} is on main`);
      expect(status).toBe(ON_MAIN);
    }
  );

  it('accepts a tag object by the commit it names', () => {
    expect(check(full, 'v0.1.0').stdout).toContain(commits.tip);
    expect(check(full, 'v0.1.0').status).toBe(ON_MAIN);
  });

  it('refuses a commit that is only on another branch', () => {
    const { status, stderr } = check(full, commits.other);
    expect(stderr).toContain(`${commits.other} is not on main`);
    expect(status).toBe(NOT_ON_MAIN);
  });

  it('refuses every commit in a shallow clone, where it cannot tell', () => {
    const shallow = clone('shallow', '--depth=1', '--no-single-branch');
    for (const name of [commits.tip, commits.other]) {
      const { status, stderr } = check(shallow, name);
      expect(stderr).toContain('this clone is shallow');
      expect(status).toBe(CANNOT_TELL);
    }
  });

  it('refuses when there is no such commit, no main or no argument', () => {
    expect(check(full, '0'.repeat(40)).stderr).toContain('no commit 000');
    expect(check(full, '0'.repeat(40)).status).toBe(CANNOT_TELL);
    expect(check(full, '').status).toBe(CANNOT_TELL);
    expect(check(full).stderr).toContain('usage:');
    expect(check(full).status).toBe(CANNOT_TELL);

    const alone = clone('alone', '--branch=other', '--single-branch');
    expect(check(alone, commits.tip).stderr).toContain('has no refs/remotes/');
    expect(check(alone, commits.tip).status).toBe(CANNOT_TELL);
  });
});

describe('the release workflows', () => {
  const STEP = [
    '      - uses: actions/checkout@v7.0.1',
    '        with:',
    '          filter: tree:0',
    '          fetch-depth: 0',
    '          persist-credentials: false',
    '      - name: The tagged commit is on main',
    "        if: github.ref_type == 'tag'",
    '        run: bash scripts/release-commit/on-main.sh "$GITHUB_SHA"',
  ];

  it.each(RELEASE_WORKFLOWS)(
    '%s runs it first on a tag, and what it signs waits for it',
    (name) => {
      const workflow = readFileSync(join(WORKFLOWS, name), 'utf8');
      const [first] = jobsOf(workflow);
      const steps = workflow
        .slice(workflow.indexOf(`\n  ${first}:\n`))
        .replace(/^[\s\S]*?\n {4}steps:\n/, '')
        .split('\n')
        .filter((line) => !/^\s*(?:#.*)?$/.test(line));
      expect(steps.slice(0, STEP.length)).toEqual(STEP);

      const waitsFor = (job: string): string[] =>
        neededJobs(workflow, job).flatMap((one) => [one, ...waitsFor(one)]);
      const signing = signingJobs(workflow);
      expect(signing).not.toEqual([]);
      for (const job of signing) {
        expect(waitsFor(job)).toContain(first);
        // A condition with one of these runs a job after a failed one too.
        for (const one of [job, ...waitsFor(job)]) {
          expect(jobCondition(workflow, one)).not.toMatch(
            /\b(?:always|cancelled|failure)\s*\(/
          );
        }
      }
    }
  );
});
