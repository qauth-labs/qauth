/**
 * Guard for the CLIs of CI's gate (#1543), run the way their jobs run
 * them: a child process with the job's environment, and a stand-in for
 * GitHub's API. The rules themselves are unit-tested in `lib.test.ts`.
 */
import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_INPUT = 2;

/** Run a CLI with `environment` alone: on CI this test runs inside a job, whose own must not reach it. */
function run(
  script: string,
  args: readonly string[],
  environment: Record<string, string>,
  cwd?: string
) {
  const child = spawn(process.execPath, [join(import.meta.dirname, script), ...args], {
    env: environment,
    cwd,
  });
  let output = '';
  let stdout = '';
  child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
  for (const stream of [child.stdout, child.stderr]) {
    stream.on('data', (chunk: Buffer) => (output += chunk.toString()));
  }
  return new Promise<{ status: number | null; output: string; stdout: string }>(
    (resolve, reject) => {
      child.on('error', reject);
      child.on('close', (status) => resolve({ status, output, stdout }));
    }
  );
}

describe('jobs.mjs', () => {
  let directory = '';
  let workflow = '';

  beforeAll(() => {
    directory = mkdtempSync(join(tmpdir(), 'ci-gate-'));
    workflow = join(directory, 'ci.yml');
    const jobs = ['lint', 'gitleaks', 'ci-ok'];
    writeFileSync(workflow, `jobs:\n${jobs.map((job) => `  ${job}:\n    x: y\n`).join('')}`);
  });

  afterAll(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  const check = (
    needs: string,
    args: readonly string[] = [workflow],
    environment: Record<string, string> = {}
  ) =>
    run('jobs.mjs', args, {
      NEEDS: needs,
      GITHUB_JOB: 'ci-ok',
      GITHUB_EVENT_NAME: 'pull_request',
      ...environment,
    });

  it('passes when every job did', async () => {
    const { status, output } = await check(
      '{"lint":{"result":"success","outputs":{}},"gitleaks":{"result":"success"}}'
    );

    expect(status, output).toBe(EXIT_OK);
  });

  it('takes a job that runs on pull requests only as skipped on a push alone', async () => {
    const needs = '{"lint":{"result":"success"},"gitleaks":{"result":"skipped"}}';

    const push = await check(needs, undefined, { GITHUB_EVENT_NAME: 'push' });
    const pullRequest = await check(needs);

    expect(push.status, push.output).toBe(EXIT_OK);
    expect(pullRequest.status).toBe(EXIT_REFUSED);
    expect(pullRequest.output).toContain('::error::`gitleaks` ended as skipped');
  });

  it('refuses a cancelled job', async () => {
    const { status, output } = await check('{"lint":{"result":"cancelled"}}');

    expect(status).toBe(EXIT_REFUSED);
    expect(output).toContain('::error::`lint` ended as cancelled');
  });

  it('refuses a job the gate does not wait for', async () => {
    const { status, output } = await check('{}');

    expect(status).toBe(EXIT_REFUSED);
    expect(output).toContain('::error::`lint` is not in the `needs` of `ci-ok`');
  });

  it.each([
    ['no workflow file', '{}', []],
    ['a file that does not exist', '{}', ['no-such-workflow.yml']],
    ['no needs', '', undefined],
    ['needs that are not JSON', '{', undefined],
  ])('exits 2 on %s', async (_label, needs, args) => {
    expect((await check(needs, args)).status).toBe(EXIT_INPUT);
  });

  it('exits 2 without the name of the event', async () => {
    const { status } = await check('{}', undefined, { GITHUB_EVENT_NAME: '' });

    expect(status).toBe(EXIT_INPUT);
  });
});

describe('other-workflows.mjs', () => {
  const CI_RUN = { id: 7, workflow_id: 1, run_number: 1, path: 'ci.yml', status: 'in_progress' };
  const UPGRADE_RUN = {
    id: 8,
    workflow_id: 2,
    run_number: 1,
    path: 'upgrade-test.yml',
    status: 'completed',
  };
  let api: Server;
  let asked: { url: string | undefined; authorization: string | undefined }[] = [];
  let runs: unknown[] = [];
  let jobs: unknown[] = [];

  beforeAll(async () => {
    api = createServer((request, response) => {
      asked.push({ url: request.url, authorization: request.headers.authorization });
      const url = new URL(request.url ?? '', 'http://api');
      const page = Number(url.searchParams.get('page'));
      response.setHeader('content-type', 'application/json');
      if (url.pathname.endsWith('/jobs')) {
        response.end(JSON.stringify({ jobs }));
        return;
      }
      response.end(JSON.stringify({ workflow_runs: runs.slice((page - 1) * 100, page * 100) }));
    });
    await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  });

  beforeEach(() => {
    asked = [];
    runs = [CI_RUN];
  });

  afterAll(async () => {
    await new Promise((resolve) => api.close(resolve));
  });

  const check = (environment: Record<string, string> = {}) =>
    run('other-workflows.mjs', [], {
      HEAD_SHA: 'abc123',
      GITHUB_API_URL: `http://127.0.0.1:${(api.address() as AddressInfo).port}`,
      GITHUB_REPOSITORY: 'some-org/some-repo',
      GITHUB_RUN_ID: '7',
      GITHUB_TOKEN: 'a-token',
      ...environment,
    });

  it('passes when the others passed, asking for the runs of the head commit', async () => {
    runs = [CI_RUN, { ...UPGRADE_RUN, conclusion: 'success' }];

    const { status, output } = await check();

    expect(status, output).toBe(EXIT_OK);
    expect(output).toContain('upgrade-test.yml passed');
    expect(asked).toEqual([
      {
        url: '/repos/some-org/some-repo/actions/runs?head_sha=abc123&event=pull_request&per_page=100&page=1',
        authorization: 'Bearer a-token',
      },
    ]);
  });

  it('refuses a failed one, on whichever page of the list it is', async () => {
    const older = Array.from({ length: 99 }, (_, n) => ({ ...CI_RUN, id: 100 + n, run_number: 0 }));
    runs = [CI_RUN, ...older, { ...UPGRADE_RUN, conclusion: 'failure' }];

    const { status, output } = await check();

    expect(status).toBe(EXIT_REFUSED);
    expect(output).toContain('::error::upgrade-test.yml ended as failure');
    expect(asked).toHaveLength(2);
  });

  it('reads the jobs of the attempt that failed, and refuses one that ran', async () => {
    const path = '.github/workflows/crypto-native.yml';
    runs = [CI_RUN, { ...UPGRADE_RUN, path, run_attempt: 2, conclusion: 'failure' }];
    jobs = [{ conclusion: 'failure', runner_id: 4, steps: [{}] }];

    const { status, output } = await check();

    expect(status).toBe(EXIT_REFUSED);
    expect(output).toContain('crypto-native.yml ended as failure');
    expect(asked[1]?.url).toContain('/actions/runs/8/attempts/2/jobs');
  });

  it.each(['HEAD_SHA', 'GITHUB_TOKEN'])('exits 2 without %s', async (name) => {
    const { status, output } = await check({ [name]: '' });

    expect(status).toBe(EXIT_INPUT);
    expect(output).toContain(name);
    expect(asked).toEqual([]);
  });
});

describe('docs-only.mjs', () => {
  let repository = '';

  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
      cwd: repository,
      encoding: 'utf8',
    }).trim();

  function write(files: Record<string, string>) {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(join(repository, path, '..'), { recursive: true });
      writeFileSync(join(repository, path), text);
    }
    git('add', '--all');
    git('commit', '--quiet', '--no-verify', '--message', 'change');
  }

  /** The merge CI checks out: a pull request that changes `files`, on a base that moved on. */
  async function check(files: Record<string, string>, environment: Record<string, string> = {}) {
    git('switch', '--quiet', '--create', 'pull-request');
    write(files);
    const head = git('rev-parse', 'HEAD');
    git('switch', '--quiet', 'base');
    write({ 'libs/base.ts': 'moved' });
    git('merge', '--quiet', '--no-ff', '--message', 'merge', 'pull-request');
    return run(
      'docs-only.mjs',
      [],
      {
        PATH: process.env.PATH ?? '',
        GITHUB_EVENT_NAME: 'pull_request',
        HEAD_SHA: head,
        ...environment,
      },
      repository
    );
  }

  beforeEach(() => {
    repository = mkdtempSync(join(tmpdir(), 'ci-gate-docs-'));
    git('init', '--quiet', '--initial-branch', 'base');
    write({ 'README.md': 'one', 'docs/a.md': 'one', 'libs/a.ts': 'one' });
  });

  afterEach(() => {
    rmSync(repository, { recursive: true, force: true });
  });

  it('says so for prose alone, whatever the base brought', async () => {
    const { status, stdout, output } = await check({ 'README.md': 'two', 'docs/b.md': 'new' });

    expect(status, output).toBe(EXIT_OK);
    expect(stdout).toBe('docs-only=true\n');
  });

  it('does not for a code change beside the prose, and names it', async () => {
    const { status, stdout, output } = await check({ 'README.md': 'two', 'libs/a.ts': 'two' });

    expect(status).toBe(EXIT_OK);
    expect(stdout).toBe('docs-only=false\n');
    expect(output).toContain('libs/a.ts is not on the list of prose');
  });

  it.each([
    ['a push', { GITHUB_EVENT_NAME: 'push' }],
    ['a checkout of another commit', { HEAD_SHA: 'a'.repeat(40) }],
    ['no head commit', { HEAD_SHA: '' }],
    ['no git', { PATH: '/nonexistent' }],
  ])('does not for %s', async (_label, environment) => {
    const { status, stdout } = await check({ 'README.md': 'two' }, environment);

    expect(status).toBe(EXIT_OK);
    expect(stdout).toBe('docs-only=false\n');
  });

  it('does not where the merge has one parent only, as in a checkout one commit deep', async () => {
    const { stdout } = await run(
      'docs-only.mjs',
      [],
      {
        PATH: process.env.PATH ?? '',
        GITHUB_EVENT_NAME: 'pull_request',
        HEAD_SHA: git('rev-parse', 'HEAD'),
      },
      repository
    );

    expect(stdout).toBe('docs-only=false\n');
  });
});

describe('cancel-closed.mjs', () => {
  interface Run {
    id: number;
    event: string;
    status: string;
    created_at: string;
    head_branch: string;
    head_repository: { full_name: string };
    /** Ends only when forced, like a run with jobs under `always()`. */
    stubborn?: boolean;
  }
  const RUN: Run = {
    id: 20,
    event: 'pull_request',
    status: 'queued',
    created_at: '2026-12-25T09:00:00Z',
    head_branch: 'docs/a',
    head_repository: { full_name: 'some-org/some-repo' },
  };
  let api: Server;
  let runs: Run[] = [];
  let open: { number: number }[] = [];
  let posts: string[] = [];
  let deaf = false;

  beforeAll(async () => {
    api = createServer((request, response) => {
      const url = new URL(request.url ?? '', 'http://api');
      const post = /\/actions\/runs\/(\d+)\/(cancel|force-cancel)$/.exec(url.pathname);
      response.setHeader('content-type', 'application/json');
      if (request.method === 'POST' && post !== null) {
        posts.push(`${post[2]} ${post[1]}`);
        const run = runs.find(({ id }) => id === Number(post[1]));
        if (run && !deaf && (post[2] === 'force-cancel' || !run.stubborn)) run.status = 'completed';
        response.statusCode = 202;
        response.end('{}');
      } else if (url.pathname.endsWith('/pulls')) {
        response.end(JSON.stringify(open));
      } else {
        const listed = runs.filter((run) => run.head_branch === url.searchParams.get('branch'));
        response.end(JSON.stringify({ workflow_runs: listed }));
      }
    });
    await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  });

  beforeEach(() => {
    runs = [];
    open = [];
    posts = [];
    deaf = false;
  });

  afterAll(async () => {
    await new Promise((resolve) => api.close(resolve));
  });

  const check = (environment: Record<string, string> = {}) =>
    run('cancel-closed.mjs', [], {
      PR_NUMBER: '5',
      HEAD_REF: 'docs/a',
      CLOSED_AT: '2026-12-25T10:00:00Z',
      GITHUB_TOKEN: 'a-token',
      GITHUB_API_URL: `http://127.0.0.1:${(api.address() as AddressInfo).port}`,
      GITHUB_REPOSITORY: 'some-org/some-repo',
      GITHUB_RUN_ID: '7',
      CANCEL_WAIT_MS: '0',
      ...environment,
    });

  it('asks for nothing when no run is left', async () => {
    expect((await check()).status).toBe(EXIT_OK);
    expect(posts).toEqual([]);
  });

  it('cancels the runs, and forces only the one that stays', async () => {
    runs = [
      { ...RUN },
      { ...RUN, id: 21, stubborn: true },
      { ...RUN, id: 22, event: 'push', head_branch: 'main' },
      { ...RUN, id: 23, event: 'dynamic', head_branch: 'refs/pull/5/head' },
    ];

    const { status, output } = await check();

    expect(status, output).toBe(EXIT_OK);
    expect(posts).toEqual(['cancel 23', 'cancel 20', 'cancel 21', 'force-cancel 21']);
  });

  it('leaves the runs of a branch another open pull request has', async () => {
    runs = [{ ...RUN }, { ...RUN, id: 23, event: 'dynamic', head_branch: 'refs/pull/5/head' }];
    open = [{ number: 6 }];

    expect((await check()).status).toBe(EXIT_OK);
    expect(posts).toEqual(['cancel 23']);
  });

  it('fails when a run does not end', async () => {
    runs = [{ ...RUN }];
    deaf = true;

    const { status, output } = await check();

    expect(status).toBe(EXIT_REFUSED);
    expect(output).toContain('::error::run 20 did not end');
  });

  it('exits 2 without the time of the close, asking nothing', async () => {
    runs = [{ ...RUN }];

    expect((await check({ CLOSED_AT: '' })).status).toBe(EXIT_INPUT);
    expect(posts).toEqual([]);
  });
});

describe('rerun-no-runner.mjs', () => {
  const NO_RUNNER = { conclusion: 'cancelled', runner_id: 0, steps: [] };
  let api: Server;
  let attempt = 1;
  let jobs: unknown[] = [];
  let posts: string[] = [];

  beforeAll(async () => {
    api = createServer((request, response) => {
      const { pathname } = new URL(request.url ?? '', 'http://api');
      response.setHeader('content-type', 'application/json');
      if (request.method === 'POST') {
        posts.push(pathname);
        response.statusCode = 201;
        response.end('{}');
      } else if (pathname.endsWith(`/attempts/${attempt}/jobs`)) {
        response.end(JSON.stringify({ jobs }));
      } else {
        const run = { status: 'completed', conclusion: 'failure', run_attempt: attempt };
        response.end(JSON.stringify(run));
      }
    });
    await new Promise<void>((resolve) => api.listen(0, '127.0.0.1', resolve));
  });

  beforeEach(() => {
    attempt = 1;
    jobs = [NO_RUNNER];
    posts = [];
  });

  afterAll(async () => {
    await new Promise((resolve) => api.close(resolve));
  });

  const check = (environment: Record<string, string> = {}) =>
    run('rerun-no-runner.mjs', [], {
      RUN_ID: '20',
      GITHUB_TOKEN: 'a-token',
      GITHUB_API_URL: `http://127.0.0.1:${(api.address() as AddressInfo).port}`,
      GITHUB_REPOSITORY: 'some-org/some-repo',
      ...environment,
    });

  it('starts a run again whose job found no runner', async () => {
    const { status, output } = await check();

    expect(status, output).toBe(EXIT_OK);
    expect(posts).toEqual(['/repos/some-org/some-repo/actions/runs/20/rerun-failed-jobs']);
  });

  it('leaves a run whose job failed', async () => {
    jobs = [NO_RUNNER, { conclusion: 'failure', runner_id: 4, steps: [{}] }];

    expect((await check()).status).toBe(EXIT_OK);
    expect(posts).toEqual([]);
  });

  it('stops after the last attempt, and says so', async () => {
    attempt = 3;

    const { status, output } = await check();

    expect(status).toBe(EXIT_OK);
    expect(output).toContain('::warning::No runner was found in 3 attempts');
    expect(posts).toEqual([]);
  });

  it('exits 2 without the run', async () => {
    expect((await check({ RUN_ID: '' })).status).toBe(EXIT_INPUT);
  });
});
