/**
 * Guard for `scripts/dependency-audit/audit-rust.sh`, the step that audits the
 * Rust lockfiles of main (#1812): what it runs, where, and what it saves for
 * `issue.mjs`. A stand-in for `cargo` notes its directory and arguments, and
 * answers as the two tools do: a report, and an error exit when it lists
 * something.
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
import { delimiter, join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = join(import.meta.dirname, 'audit-rust.sh');
const COMMANDS = [
  '--version',
  'audit --json --deny warnings --file Cargo.lock',
  'deny --all-features --workspace --locked --format json check advisories',
];

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'dependency-audit-rust-'));
  mkdirSync(join(root, 'bin'));
  mkdirSync(join(root, 'tree/libs/addon'), { recursive: true });
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

/** Run the script on `list`, with `cargo` doing what the shell lines `cargo` say. */
function run(list: string, cargo: string) {
  const bin = join(root, 'bin/cargo');
  writeFileSync(
    bin,
    `#!/bin/sh\necho "\${PWD#"${root}/tree"}: $*" >> "${root}/calls"\n${cargo}\n`
  );
  chmodSync(bin, 0o755);
  writeFileSync(join(root, 'list'), list);
  const { status } = spawnSync(SCRIPT, [join(root, 'list'), '../work'], {
    cwd: join(root, 'tree'),
    env: {
      ...process.env,
      PATH: `${join(root, 'bin')}${delimiter}${process.env.PATH}`,
    },
    encoding: 'utf8',
  });
  return {
    status,
    calls: readFileSync(join(root, 'calls'), 'utf8').trimEnd().split('\n'),
  };
}

const saved = (path: string) => readFileSync(join(root, 'work', path), 'utf8');

const REPORTS = `case $1 in
  audit) echo "audit of $PWD"; echo 'a note' >&2; exit 1 ;;
  deny) echo "deny of $PWD" >&2; exit 1 ;;
esac`;

describe('audit-rust.sh', () => {
  it('saves both reports of every lockfile, the last line without an end too', () => {
    const { status, calls } = run('libs/addon/Cargo.lock\nCargo.lock', REPORTS);

    expect(status).toBe(0);
    expect(calls).toEqual([
      ...COMMANDS.map((command) => `/libs/addon: ${command}`),
      ...COMMANDS.map((command) => `: ${command}`),
    ]);
    const tree = join(root, 'tree');
    expect(saved('libs/addon/audit.json')).toBe(
      `audit of ${tree}/libs/addon\n`
    );
    expect(saved('libs/addon/deny.json')).toBe(`deny of ${tree}/libs/addon\n`);
    expect(saved('audit.json')).toBe(`audit of ${tree}\n`);
    expect(saved('deny.json')).toBe(`deny of ${tree}\n`);
  });

  it('fails when the toolchain cannot be had', () => {
    const { status, calls } = run('libs/addon/Cargo.lock\n', 'exit 1');

    expect(status).not.toBe(0);
    expect(calls).toEqual(['/libs/addon: --version']);
  });
});
