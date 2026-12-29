/**
 * Guard for `scripts/dependency-audit/audit-change.sh`, the step that decides
 * whether a change passes the dependency audit (#1552): which trees it audits,
 * and what it passes to the gate. Each case is a pull request merged into its
 * base in a git repository of its own. A stand-in for `pnpm` answers with the
 * `report.json` of the tree it runs in; the gate itself is the real one.
 */
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'audit-change.sh');

const EXIT_OK = 0;
const EXIT_BROUGHT = 1;
const EXIT_INPUT = 2;

const advisory = (id: string) => ({
  findings: [{ version: '1.0.0', paths: ['.>left'] }],
  title: 'left: a defect',
  module_name: 'left',
  vulnerable_versions: '<2.0.0',
  patched_versions: '>=2.0.0',
  severity: 'high',
  github_advisory_id: id,
  url: `https://example.test/${id}`,
});
const OLD = 'GHSA-aaaa-aaaa-aaaa';
const NEW = 'GHSA-bbbb-bbbb-bbbb';

const report = (...ids: string[]) =>
  JSON.stringify({
    advisories: Object.fromEntries(ids.map(advisory).entries()),
    metadata: {},
  });

let root: string;
let repository: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'dependency-audit-change-'));
  repository = join(root, 'repository');
  const bin = join(root, 'bin');
  for (const dir of [repository, bin, join(root, 'work')]) mkdirSync(dir);
  writeFileSync(
    join(bin, 'pnpm'),
    `#!/bin/sh\necho "$@" >> "${join(root, 'calls')}"\ncat report.json\nexit 1\n`
  );
  chmodSync(join(bin, 'pnpm'), 0o755);
  env = {
    ...process.env,
    NODE_OPTIONS: '',
    PATH: `${bin}${delimiter}${process.env.PATH}`,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_SYSTEM: '/dev/null',
    GIT_AUTHOR_NAME: 'test',
    GIT_AUTHOR_EMAIL: 'test@example.test',
    GIT_COMMITTER_NAME: 'test',
    GIT_COMMITTER_EMAIL: 'test@example.test',
  };
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function git(...args: string[]) {
  const result = spawnSync('git', args, {
    cwd: repository,
    env,
    encoding: 'utf8',
  });
  if (result.status !== 0)
    throw new Error(`git ${args.join(' ')}: ${result.stderr}`);
}

function commit(files: Record<string, string>) {
  for (const [name, text] of Object.entries(files))
    writeFileSync(join(repository, name), text);
  git('add', '--all');
  git('commit', '--quiet', '--message', 'change');
}

/** Check out a pull request that writes `change`, merged into a base that holds `base`. */
function mergedPullRequest(
  base: Record<string, string>,
  change: Record<string, string>
) {
  git('init', '--quiet', '--initial-branch', 'base');
  commit({ 'pnpm-lock.yaml': 'base', 'pnpm-workspace.yaml': 'base', ...base });
  git('switch', '--quiet', '--create', 'pull-request');
  commit(change);
  git('switch', '--quiet', 'base');
  git('merge', '--quiet', '--no-ff', '--message', 'merge', 'pull-request');
}

function run(...trees: string[]) {
  const result = spawnSync(SCRIPT, [join(root, 'work'), ...trees], {
    cwd: repository,
    env,
    encoding: 'utf8',
  });
  const audits = readFileSync(join(root, 'calls'), 'utf8')
    .trimEnd()
    .split('\n');
  return { ...result, audits };
}

describe('audit-change', () => {
  // The acceptance criterion of #1552: main's advisory is in the pull request's
  // tree too, whenever it was published.
  it('passes a pull request that touches no audited file, and audits no base', () => {
    mergedPullRequest({ 'report.json': report(OLD) }, { 'README.md': 'words' });

    const result = run();

    expect(result.status).toBe(EXIT_OK);
    expect(result.audits).toHaveLength(1);
    expect(result.stdout).toContain('This change touches neither');
  });

  it('passes a pull request whose new lockfile brings no advisory', () => {
    mergedPullRequest(
      { 'report.json': report(OLD) },
      { 'pnpm-lock.yaml': 'change' }
    );

    const result = run();

    expect(result.status).toBe(EXIT_OK);
    expect(result.audits).toHaveLength(2);
  });

  it.each(['pnpm-lock.yaml', 'pnpm-workspace.yaml'])(
    'fails a pull request whose %s brings an advisory, and names that one alone',
    (file) => {
      mergedPullRequest(
        { 'report.json': report(OLD) },
        { [file]: 'change', 'report.json': report(OLD, NEW) }
      );

      const result = run();

      expect(result.status).toBe(EXIT_BROUGHT);
      expect(result.stderr).toContain(NEW);
      expect(result.stderr).not.toContain(OLD);
      expect(result.stdout).toMatch(/^## Dependency audit\n/);
    }
  );

  // A stacked pull request that took in main before its base did.
  it('passes an advisory that a further tree has and the base does not', () => {
    mergedPullRequest(
      { 'report.json': report() },
      { 'pnpm-lock.yaml': 'change', 'report.json': report(OLD) }
    );
    const main = join(root, 'main');
    mkdirSync(main);
    writeFileSync(join(main, 'report.json'), report(OLD));

    expect(run(main).status).toBe(EXIT_OK);
  });

  it('passes over a tree that does not exist', () => {
    mergedPullRequest(
      { 'report.json': report() },
      { 'pnpm-lock.yaml': 'change', 'report.json': report(NEW) }
    );

    expect(run(join(root, 'main')).status).toBe(EXIT_BROUGHT);
  });

  it('fails when the audit of the base does not run', () => {
    mergedPullRequest(
      { 'report.json': '' },
      { 'pnpm-lock.yaml': 'change', 'report.json': report() }
    );

    expect(run().status).toBe(EXIT_INPUT);
  });

  // pnpm would otherwise take the level from the change's own pnpm-workspace.yaml.
  it('asks for every severity', () => {
    mergedPullRequest(
      { 'report.json': report() },
      { 'pnpm-workspace.yaml': 'auditLevel: none' }
    );

    expect(new Set(run().audits)).toEqual(
      new Set(['audit --json --audit-level info'])
    );
  });
});
