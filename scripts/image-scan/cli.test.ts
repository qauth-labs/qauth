/**
 * Guard for the CLI of the image scan (#1546), run the way image-scan.yml runs
 * it: spawned as a child process, on files written for each case. The
 * assertions are on exit codes and on what it prints; the rules are
 * unit-tested in `lib.test.ts`.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

const EXIT_OK = 0;
const EXIT_INPUT = 2;

const workspaces: string[] = [];

afterAll(() => {
  for (const dir of workspaces) rmSync(dir, { recursive: true, force: true });
});

function plan(...args: string[]) {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [join(import.meta.dirname, 'plan.mjs'), ...args],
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

describe('plan.mjs', () => {
  const page = '| `ghcr.io/qauth-labs/qauth/auth-server` | The server |\n';
  const digest = `sha256:${'1'.repeat(64)}`;

  it('prints the images of a release, by digest or by version, as one line of JSON', () => {
    const pushed = plan(file(page), '--digests', `{"auth-server":"${digest}"}`);
    const released = plan(file(page), '--version', '0.3.1');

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
    expect(plan(file(page), '--digests', '{}')).toEqual({
      status: EXIT_INPUT,
      stdout: '',
      stderr: 'image-scan: auth-server has no digest\n',
    });
    for (const args of [
      [],
      [file(page)],
      [file(page), '--tag', 'x'],
      [file(page), '--version'],
    ]) {
      expect(plan(...args)).toMatchObject({ status: EXIT_INPUT, stdout: '' });
    }
  });
});
