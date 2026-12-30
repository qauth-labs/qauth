/**
 * Guard for `scripts/dependency-audit/issue.mjs`, the CLI that keeps the issue
 * of the advisories open on main (#1552) and that of its Rust lockfiles
 * (#1812). It is run the way CI runs it, spawned as a child process, against a
 * GitHub API scripted on loopback. The assertions are on the requests it sends
 * and on its exit codes; what it writes is unit-tested in `lib.test.ts` and
 * `rust.test.ts`.
 */
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { ISSUE_MARKER } from './lib.mjs';
import { RUST_ISSUE_MARKER } from './rust.mjs';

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

/** Run the CLI on a report file of `text`. */
async function run(text: string, env: Record<string, string> = {}) {
  const path = join(dir, 'audit.json');
  writeFileSync(path, text);
  return runCli([path], env);
}

/** Run the CLI, without blocking the API it talks to. */
async function runCli(args: string[], env: Record<string, string> = {}) {
  const child = spawn(process.execPath, [SCRIPT, ...args], {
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

const RUST_LOCKFILE = 'libs/addon/Cargo.lock';
const DENY_CLEAN =
  '{"type":"summary","fields":{"advisories":{"errors":0,"warnings":0}}}\n';

/** A `cargo audit --json` report that lists these versions of the crate `cc`. */
const cargoAudit = (...versions: string[]) =>
  JSON.stringify({
    database: { 'advisory-count': 900 },
    lockfile: { 'dependency-count': 45 },
    vulnerabilities: {
      list: versions.map((version) => ({
        advisory: { id: 'RUSTSEC-2026-0101', title: 'cc: a defect' },
        versions: { patched: ['>=1.3.0'] },
        package: { name: 'cc', version },
      })),
    },
    warnings: {},
  });

/** Run the CLI on the two reports of one Rust lockfile. */
function runRust(audit: string, deny = DENY_CLEAN, list = RUST_LOCKFILE) {
  const reports = join(dir, 'reports');
  mkdirSync(join(reports, 'libs/addon'), { recursive: true });
  writeFileSync(join(reports, 'libs/addon/audit.json'), audit);
  writeFileSync(join(reports, 'libs/addon/deny.json'), deny);
  writeFileSync(join(dir, 'lockfiles.txt'), `${list}\n`);
  return runCli(['--rust', join(dir, 'lockfiles.txt'), reports]);
}

describe('dependency-audit issue --rust', () => {
  it('opens the issue, and prints a summary that names the lockfile', async () => {
    const result = await runRust(cargoAudit('1.2.67'));

    expect(result.stderr).toBe('');
    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST, `POST ${ISSUES}`]);
    const { title, body } = seen[1]?.body ?? {};
    expect(title).toBe('fix(deps): open Rust advisories on main');
    expect(body).toMatch(
      /^\| `libs\/addon\/Cargo\.lock` \| `cc` \|.*RUSTSEC-2026-0101.*`1\.2\.67`/m
    );
    expect(result.stdout).toContain('- `libs/addon/Cargo.lock`, 45 packages');
  });

  // `cargo audit` can miss a yanked crate without saying so.
  it('lists what `cargo deny` alone reports', async () => {
    const yanked = JSON.stringify({
      type: 'diagnostic',
      fields: {
        code: 'yanked',
        severity: 'error',
        graphs: [{ Krate: { name: 'once_cell', version: '1.20.0' } }],
      },
    });

    const result = await runRust(cargoAudit(), `${yanked}\n${DENY_CLEAN}`);

    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST, `POST ${ISSUES}`]);
    expect(seen[1]?.body?.body).toContain('| `once_cell` | yanked |');
  });

  it('closes the open issue when both reports are clean', async () => {
    openIssues = [
      { number: 9, user: { login: BOT }, body: `${RUST_ISSUE_MARKER}\none` },
    ];

    const result = await runRust(cargoAudit());

    expect(result.status).toBe(EXIT_OK);
    expect(calls()).toEqual([LIST, `PATCH ${ISSUES}/9`]);
    expect(seen[1]?.body?.state).toBe('closed');
  });

  // Neither audit may rewrite, or close, what the other keeps.
  it('writes to its own issue, and the npm audit to its own', async () => {
    openIssues = [
      { number: 8, user: { login: BOT }, body: `${RUST_ISSUE_MARKER}\nrust` },
      { number: 9, user: { login: BOT }, body: `${ISSUE_MARKER}\nnpm` },
    ];

    await runRust(cargoAudit());
    await run(report());

    expect(calls()).toEqual([
      LIST,
      `PATCH ${ISSUES}/8`,
      LIST,
      `PATCH ${ISSUES}/9`,
    ]);
    expect(seen[1]?.body?.body).toContain(RUST_ISSUE_MARKER);
    expect(seen[3]?.body?.body).toContain(ISSUE_MARKER);
  });

  it.each([
    [
      'the report of `cargo audit` is not JSON',
      ['error: no database', DENY_CLEAN],
      'the report of `cargo audit` on `libs/addon/Cargo.lock` is not JSON',
    ],
    [
      'the report of `cargo deny` is not JSON',
      [cargoAudit(), 'error: no database'],
      'the report of `cargo deny` on `libs/addon/Cargo.lock` has a line that is not JSON',
    ],
    [
      'a lockfile has no report',
      [cargoAudit(), DENY_CLEAN, `${RUST_LOCKFILE}\nlibs/other/Cargo.lock`],
      'the report of `cargo audit` on `libs/other/Cargo.lock` cannot be read (ENOENT)',
    ],
    ['the list is empty', [cargoAudit(), DENY_CLEAN, ''], 'names no lockfile'],
  ])(
    'exits 2 and asks GitHub nothing when %s',
    async (_label, files, reason) => {
      const [audit = '', deny, list] = files;
      const result = await runRust(audit, deny, list);

      expect(result.status).toBe(EXIT_INPUT);
      expect(result.stderr).toMatch(/^::error::dependency-audit: /);
      expect(result.stderr).toContain(reason);
      expect(result.stdout).toContain(reason);
      expect(calls()).toEqual([]);
    }
  );

  it('exits 2 without the directory of the reports', async () => {
    const result = await runCli(['--rust', 'lockfiles.txt']);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stderr).toContain('usage: ');
  });
});
