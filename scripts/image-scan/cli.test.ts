/**
 * Guard for the two CLIs of the image scan (#1546), run the way image-scan.yml
 * runs them: spawned as child processes, on files written for each case. The
 * assertions are on exit codes and on what they print; the rules are
 * unit-tested in `lib.test.ts`.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { finding, report } from './report-fixture';

const EXIT_OK = 0;
const EXIT_BLOCKED = 1;
const EXIT_INPUT = 2;

const workspaces: string[] = [];

afterAll(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

function run(script: 'plan.mjs' | 'report.mjs', ...args: string[]) {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [join(import.meta.dirname, script), ...args],
    { encoding: 'utf8', env: { ...process.env, NODE_OPTIONS: '' } }
  );
  return { status, stdout, stderr };
}

/** Write `text` to a file in a fresh directory and return its path. */
function file(text: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'image-scan-'));
  workspaces.push(dir);
  const path = join(dir, 'input');
  writeFileSync(path, text);
  return path;
}

describe('report.mjs', () => {
  it('fails on a critical finding with a fix, and still prints the summary', () => {
    const result = run('report.mjs', file(report(finding({ severity: 'Critical' }))));

    expect(result.status).toBe(EXIT_BLOCKED);
    expect(result.stdout).toContain('| critical | `example` | `1.0.0` | `2.0.0` |');
    expect(result.stderr).toBe(
      '::error::Critical findings with a fix: 1. The job summary lists them.\n'
    );
  });

  it('passes when no critical finding has a fix', () => {
    const findings = [
      finding({ severity: 'Critical', state: 'not-fixed' }),
      finding({ severity: 'High' }),
    ];
    const result = run('report.mjs', file(report(...findings)));

    expect(result).toMatchObject({ status: EXIT_OK, stderr: '' });
    expect(result.stdout).toContain('2 findings: 1 critical, 1 high.');
  });

  // Exit 2 and not 1: on a pull request the workflow forgives a finding, never this.
  it('refuses a report it cannot read, and says so in the summary', () => {
    const path = file('');
    const result = run('report.mjs', path);

    expect(result.status).toBe(EXIT_INPUT);
    expect(result.stderr).toBe(`image-scan: ${path} is not JSON\n`);
    expect(result.stdout).toContain("The scanner's report could not be read: it is not JSON.");
  });

  it('refuses a file that does not exist, and wrong arguments', () => {
    expect(run('report.mjs', join(tmpdir(), 'image-scan-missing', 'x')).stderr).toContain('ENOENT');
    for (const args of [[], [''], ['a', 'b'], ['--json']]) {
      expect(run('report.mjs', ...args).status).toBe(EXIT_INPUT);
    }
  });
});

describe('plan.mjs', () => {
  const page = '| `ghcr.io/qauth-labs/qauth/auth-server` | The server |\n';
  const digest = `sha256:${'1'.repeat(64)}`;

  it('prints the images of a release, by digest or by version, as one line of JSON', () => {
    const pushed = run('plan.mjs', file(page), '--digests', `{"auth-server":"${digest}"}`);
    const released = run('plan.mjs', file(page), '--version', '0.3.1');

    expect(pushed).toEqual({
      status: EXIT_OK,
      stdout: `[{"image":"auth-server","ref":"ghcr.io/qauth-labs/qauth/auth-server@${digest}"}]\n`,
      stderr: '',
    });
    expect(released.stdout).toBe(
      '[{"image":"auth-server","ref":"ghcr.io/qauth-labs/qauth/auth-server:0.3.1"}]\n'
    );
  });

  it('refuses a release that hands on no digest, and wrong arguments', () => {
    expect(run('plan.mjs', file(page), '--digests', '{}')).toEqual({
      status: EXIT_INPUT,
      stdout: '',
      stderr: 'image-scan: auth-server has no digest\n',
    });
    for (const args of [[], [file(page)], [file(page), '--tag', 'x'], [file(page), '--version']]) {
      expect(run('plan.mjs', ...args)).toMatchObject({ status: EXIT_INPUT, stdout: '' });
    }
  });
});
