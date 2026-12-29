/**
 * Guard for `scripts/dependency-audit/gate.mjs`, the CLI that fails a change on
 * the advisories it brings (#1552). It is run the way CI runs it, spawned as a
 * child process, on report files written for each case. The assertions are on
 * exit codes and on what it prints; the comparison and the rendering are
 * unit-tested in `lib.test.ts`.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, describe, expect, it } from 'vitest';

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPT = join(HERE, 'gate.mjs');

const EXIT_OK = 0;
const EXIT_BROUGHT = 1;
const EXIT_INPUT = 2;

const workspaces: string[] = [];

afterAll(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

function run(args: readonly string[]) {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    env: { ...process.env, NODE_OPTIONS: '' },
  });
  return {
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

/** Write `text` to a report file in a fresh directory and return its path. */
function reportFile(text: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'dependency-audit-'));
  workspaces.push(dir);
  const path = join(dir, 'audit.json');
  writeFileSync(path, text);
  return path;
}

const advisoriesFile = (...advisories: object[]) =>
  reportFile(
    JSON.stringify({
      advisories: Object.fromEntries(advisories.entries()),
      metadata: {},
    })
  );

const HIGH = {
  findings: [
    {
      version: '1.16.1',
      paths: ['.>@nx/web>http-server>http-proxy>follow-redirects'],
    },
  ],
  title: 'follow-redirects: custom credentials can follow redirects',
  module_name: 'follow-redirects',
  vulnerable_versions: '>=1.16.0 <=1.16.1',
  patched_versions: '>=1.16.2',
  severity: 'high',
  github_advisory_id: 'GHSA-mrwp-f3q8-3g9p',
  url: 'https://example.test/advisories/GHSA-mrwp-f3q8-3g9p',
};
const ROW = '| high | `follow-redirects` | `1.16.1` | `>=1.16.2` |';

const REGISTRY_ERROR = JSON.stringify({
  error: { code: 'ERR_PNPM_AUDIT_BAD_RESPONSE' },
});

describe('dependency-audit gate on a change and its base', () => {
  it('passes an advisory the base has too, and lists it', () => {
    const result = run([advisoriesFile(HIGH), advisoriesFile(HIGH)]);

    expect(result.stderr).toBe('');
    expect(result.status).toBe(EXIT_OK);
    expect(result.stdout).toMatch(/^## Dependency audit\n/);
    expect(result.stdout).toContain(
      'This change brings no high or critical advisory'
    );
    expect(result.stdout).toContain(ROW);
  });

  it('fails an advisory the base does not have, with an annotation', () => {
    const result = run([advisoriesFile(HIGH), advisoriesFile()]);

    expect(result.status).toBe(EXIT_BROUGHT);
    expect(result.stderr).toBe(
      '::error::this change brings a high advisory in follow-redirects: GHSA-mrwp-f3q8-3g9p follow-redirects: custom credentials can follow redirects\n'
    );
    expect(result.stdout).toContain(
      'This change brings 1 advisory that its base does not have'
    );
    expect(result.stdout).toContain(ROW);
  });

  it('keeps a title from starting a workflow command of its own', () => {
    const title = '100%\n::set-output name=x::y';
    const result = run([advisoriesFile({ ...HIGH, title }), advisoriesFile()]);

    expect(result.stderr).toBe(
      '::error::this change brings a high advisory in follow-redirects: GHSA-mrwp-f3q8-3g9p 100%25%0A::set-output name=x::y\n'
    );
  });

  it('passes an advisory that any of the compared reports has', () => {
    const result = run([
      advisoriesFile(HIGH),
      advisoriesFile(),
      advisoriesFile(HIGH),
    ]);

    expect(result.status).toBe(EXIT_OK);
  });

  // No answer is not a clean audit, on either side.
  it.each([
    ["the change's", () => [reportFile(REGISTRY_ERROR), advisoriesFile()]],
    ["the base's", () => [advisoriesFile(), reportFile(REGISTRY_ERROR)]],
  ])('exits 2 when %s report is a registry error', (_label, files) => {
    const result = run(files());

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stderr).toMatch(
      /^::error::dependency-audit: .+ is an error, not an audit report\n$/
    );
    expect(result.stdout).toBe(
      [
        '## Dependency audit',
        '',
        "The audit did not run: the report of `pnpm audit --json` is an error, not an audit report. The step's log says why.",
        '',
      ].join('\n')
    );
  });

  it('exits 2 when the base report is empty, as when pnpm printed nothing', () => {
    const result = run([advisoriesFile(), reportFile('')]);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stdout).toContain('is not JSON.');
  });

  it('exits 2 when the base report does not exist', () => {
    const result = run([
      advisoriesFile(),
      join(tmpdir(), 'dependency-audit-missing', 'audit.json'),
    ]);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stdout).toContain('cannot be read (ENOENT)');
  });
});

describe('dependency-audit gate on a change that touches no audited file', () => {
  it('passes whatever the report holds, and lists it', () => {
    const result = run([advisoriesFile(HIGH)]);

    expect(result.stderr).toBe('');
    expect(result.status).toBe(EXIT_OK);
    expect(result.stdout).toContain('This change touches neither');
    expect(result.stdout).toContain(ROW);
  });

  it('passes with a warning when the audit did not run', () => {
    const result = run([reportFile(REGISTRY_ERROR)]);

    expect(result.status).toBe(EXIT_OK);
    expect(result.stderr).toMatch(/^::warning::dependency-audit: /);
    expect(result.stdout).toContain('The audit did not run');
  });
});

describe('dependency-audit gate arguments', () => {
  it.each([
    ['no argument', []],
    ['an option', ['--json']],
  ])('exits 2 with the usage on %s', (_label, args) => {
    const result = run(args);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stdout).toBe('');
    expect(result.stderr).toBe(
      'dependency-audit: usage: node scripts/dependency-audit/gate.mjs <change.json> [<base.json>...]\n'
    );
  });
});
