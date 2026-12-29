/**
 * Guard for `scripts/dependency-audit/issue.mjs`, the CLI that keeps the issue
 * of the advisories open on main (#1552). It is run the way CI runs it, spawned
 * as a child process, against a GitHub API scripted on loopback. The assertions
 * are on the requests it sends and on its exit codes; what it writes is
 * unit-tested in `lib.test.ts`.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ISSUE_MARKER } from './lib.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'issue.mjs');

const EXIT_OK = 0;
const EXIT_GITHUB = 1;
const EXIT_INPUT = 2;

const TOKEN = 'test-token';
const BOT = 'github-actions[bot]';
const ISSUES = '/repos/acme/widgets/issues';
const LIST = `GET ${ISSUES}?state=open&creator=github-actions%5Bbot%5D&per_page=100`;

const HIGH = {
  findings: [{ version: '1.16.1', paths: ['.>http-proxy>follow-redirects'] }],
  title: 'follow-redirects: custom credentials can follow redirects',
  module_name: 'follow-redirects',
  vulnerable_versions: '>=1.16.0 <=1.16.1',
  patched_versions: '>=1.16.2',
  severity: 'high',
  github_advisory_id: 'GHSA-mrwp-f3q8-3g9p',
  url: 'https://example.test/advisories/GHSA-mrwp-f3q8-3g9p',
};

let dir: string;
let server: http.Server;
let apiUrl: string;
/** The open issues the API answers with, and the status it answers a write with. */
let openIssues: object[];
let writeStatus: number;
let seen: { call: string; auth?: string; body?: Record<string, string> }[];

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'dependency-audit-issue-'));
  server = http.createServer(async (req, res) => {
    let text = '';
    for await (const chunk of req) text += chunk;
    const call = `${req.method} ${req.url}`;
    seen.push({
      call,
      auth: req.headers.authorization,
      ...(text && { body: JSON.parse(text) }),
    });
    const reads = req.method === 'GET';
    res.writeHead(reads ? 200 : writeStatus, {
      'content-type': 'application/json',
    });
    res.end(JSON.stringify(reads ? openIssues : {}));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  apiUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  openIssues = [];
  writeStatus = 200;
  seen = [];
});

/** Run the CLI on a report file of `text`, without blocking the API it talks to. */
async function run(text: string, env: Record<string, string> = {}) {
  const path = join(dir, 'audit.json');
  writeFileSync(path, text);
  const child = spawn(process.execPath, [SCRIPT, path], {
    env: {
      ...process.env,
      NODE_OPTIONS: '',
      GITHUB_API_URL: apiUrl,
      GITHUB_REPOSITORY: 'acme/widgets',
      GITHUB_TOKEN: TOKEN,
      ...env,
    },
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => (stdout += chunk));
  child.stderr.on('data', (chunk) => (stderr += chunk));
  const status = await new Promise((resolve) => child.on('close', resolve));
  return { status, stdout, stderr };
}

const report = (...advisories: object[]) =>
  JSON.stringify({
    advisories: Object.fromEntries(advisories.entries()),
    metadata: {},
  });

const calls = () => seen.map(({ call }) => call);

describe('dependency-audit issue', () => {
  it('opens the issue when none is open, and prints the summary', async () => {
    const result = await run(report(HIGH));

    expect(result.stderr).toBe('');
    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST, `POST ${ISSUES}`]);
    expect(seen.every(({ auth }) => auth === `Bearer ${TOKEN}`)).toBe(true);
    expect(seen[1]?.body?.title).toBe('fix(deps): open advisories on main');
    expect(seen[1]?.body?.body).toContain('GHSA-mrwp-f3q8-3g9p');
    expect(result.stdout).toMatch(/^## Dependency audit\n/);
    expect(result.stdout).toContain('| high | `follow-redirects` |');
  });

  it('comments on the open issue before it rewrites it', async () => {
    openIssues = [
      { number: 7, user: { login: BOT }, body: 'another issue of the bot' },
      {
        number: 9,
        user: { login: BOT },
        body: `${ISSUE_MARKER}\nlists nothing yet`,
      },
    ];

    const result = await run(report(HIGH));

    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([
      LIST,
      `POST ${ISSUES}/9/comments`,
      `PATCH ${ISSUES}/9`,
    ]);
  });

  it('closes the open issue when the report is clean', async () => {
    openIssues = [
      { number: 9, user: { login: BOT }, body: `${ISSUE_MARKER}\nlists one` },
    ];

    const result = await run(report());

    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST, `PATCH ${ISSUES}/9`]);
    expect(seen[1]?.body).toMatchObject({
      state: 'closed',
      state_reason: 'completed',
    });
  });

  it('writes nothing when the report is clean and no issue is open', async () => {
    const result = await run(report());

    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST]);
  });

  // Anyone may open an issue on a public repository, with any text in it.
  it("leaves someone else's issue with the marker alone", async () => {
    openIssues = [
      {
        number: 9,
        user: { login: 'mallory' },
        body: `${ISSUE_MARKER}\nGHSA-mrwp-f3q8-3g9p`,
      },
    ];

    await run(report(HIGH));

    expect(calls()).toEqual([LIST, `POST ${ISSUES}`]);
  });

  it('exits 1 when GitHub refuses a write', async () => {
    writeStatus = 403;

    const result = await run(report(HIGH));

    expect(result.status).toBe(EXIT_GITHUB);
    expect(result.stderr).toBe(
      '::error::dependency-audit: cannot write the issue: POST /issues answered 403\n'
    );
  });

  it('exits 1 when GitHub does not answer', async () => {
    const result = await run(report(HIGH), {
      GITHUB_API_URL: 'http://127.0.0.1:1',
    });

    expect(result.status).toBe(EXIT_GITHUB);
    expect(result.stderr).toContain('cannot write the issue: fetch failed');
  });

  // An audit that did not run must not close the issue as if main were clean.
  it('exits 2 and asks GitHub nothing when the report is a registry error', async () => {
    const result = await run(
      JSON.stringify({ error: { code: 'ERR_PNPM_AUDIT_BAD_RESPONSE' } })
    );

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stdout).toContain('The audit did not run');
    expect(calls()).toEqual([]);
  });

  it('exits 2 without a token', async () => {
    const result = await run(report(HIGH), { GITHUB_TOKEN: '' });

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stderr).toBe(
      'dependency-audit: GITHUB_API_URL, GITHUB_REPOSITORY and GITHUB_TOKEN must be set\n'
    );
    expect(calls()).toEqual([]);
  });
});
