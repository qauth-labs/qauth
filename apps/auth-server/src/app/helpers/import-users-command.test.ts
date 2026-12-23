import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  IMPORT_EXIT,
  IMPORT_USAGE,
  importFailure,
  ImportUsageError,
  parseImportArguments,
  reportLines,
  runImportProcess,
} from './import-users-command';

/** The import command's arguments, its report's lines and its refusals, without a database (#648). */

const ARGUMENTS = ['--realm=master', '--file=users.jsonl', '--report=report.jsonl'];

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

/** Run the process and keep what it prints. */
async function runProcess(argv: readonly string[], environ: Record<string, string> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runImportProcess(argv, environ, {
    out: (line) => out.push(line),
    err: (line) => err.push(line),
  });
  return { code, out: out.join('\n'), err: err.join('\n') };
}

describe('parseImportArguments', () => {
  it('reads the realm, the two files and --dry-run', () => {
    const command = {
      realm: 'master',
      file: 'users.jsonl',
      report: 'report.jsonl',
      dryRun: false,
    };
    expect(parseImportArguments(ARGUMENTS)).toEqual(command);
    expect(parseImportArguments([...ARGUMENTS, '--dry-run'])).toEqual({ ...command, dryRun: true });
    expect(parseImportArguments(['-h'])).toBe('help');
  });

  it.each([
    [[]],
    [ARGUMENTS.slice(1)],
    [ARGUMENTS.slice(0, 2)],
    [['--realm=master', '--file=', '--report=r']],
    [[...ARGUMENTS, '--force']],
    [[...ARGUMENTS, 'more.jsonl']],
  ])('refuses %j', (argv) => {
    expect(() => parseImportArguments(argv)).toThrow(ImportUsageError);
  });
});

describe('reportLines', () => {
  it('writes one JSON object per record, the source subject beside its new sub', () => {
    const text = reportLines([
      { line: 1, status: 'imported', source_subject: 'src-1', sub: 'new-1' },
      { line: 2, status: 'refused', reason: 'unsupported_hash', source_subject: 'src-2' },
    ]);
    expect(text).toBe(
      '{"line":1,"status":"imported","source_subject":"src-1","sub":"new-1"}\n' +
        '{"line":2,"status":"refused","reason":"unsupported_hash","source_subject":"src-2"}\n'
    );
  });
});

describe('importFailure', () => {
  it('says the innermost message and code, never the parameters of a statement', () => {
    const driver = Object.assign(new Error('permission denied for table users'), { code: '42501' });
    const wrapped = Object.assign(
      new Error('Failed query: insert into users\nparams: $argon2id$v=19$…', { cause: driver }),
      { query: 'insert', params: ['$argon2id$v=19$…'] }
    );
    expect(importFailure(wrapped)).toBe('permission denied for table users (42501)');
    const uncaused = Object.assign(new Error('params: $argon2id$v=19$…'), { params: [] });
    expect(importFailure(uncaused)).not.toContain('argon2id');
  });
});

describe('runImportProcess', () => {
  it('prints the usage when asked, and exits 0', async () => {
    expect(await runProcess(['--help'])).toEqual({
      code: IMPORT_EXIT.done,
      out: IMPORT_USAGE,
      err: '',
    });
  });

  it('exits 2 on a usage error and without DATABASE_URL', async () => {
    expect((await runProcess(['--realm=master'])).code).toBe(IMPORT_EXIT.usage);
    expect(await runProcess(ARGUMENTS)).toMatchObject({
      code: IMPORT_EXIT.usage,
      err: 'DATABASE_URL must be set in the environment.',
    });
  });

  it('exits 2 for a file it cannot open, before it connects to anything', async () => {
    const result = await runProcess(
      ['--realm=master', '--file=/nonexistent/users.jsonl', '--report=/nonexistent/r.jsonl'],
      { DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none' }
    );
    expect(result).toMatchObject({
      code: IMPORT_EXIT.usage,
      err: 'Cannot open /nonexistent/users.jsonl: ENOENT.',
    });
  });

  it('exits 3 when the database cannot be reached, and leaves no report', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'qauth-import-'));
    directories.push(directory);
    const file = join(directory, 'users.jsonl');
    writeFileSync(file, '');
    const result = await runProcess(
      ['--realm=master', `--file=${file}`, `--report=${join(directory, 'report.jsonl')}`],
      { DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none' }
    );
    expect(result.code).toBe(IMPORT_EXIT.stopped);
    expect(result.err).toMatch(/^The import stopped: /);
    expect(result.err).not.toContain('--report');
  });
});
