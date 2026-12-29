import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { importUsers, type ReportEntry } from './import-users';
import {
  IMPORT_EXIT,
  IMPORT_USAGE,
  importFailure,
  ImportUsageError,
  parseImportArguments,
  readImportLines,
  reportLines,
  runImportProcess,
} from './import-users-command';

/** The import command's arguments, its report's lines and its refusals, without a database (#648). */

const ARGUMENTS = [
  '--realm=master',
  '--file=users.jsonl',
  '--report=report.jsonl',
];

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

/** A file of its own directory, which the test removes. */
function temporaryFile(content: string | Uint8Array): string {
  const directory = mkdtempSync(join(tmpdir(), 'qauth-import-'));
  directories.push(directory);
  const file = join(directory, 'users.jsonl');
  writeFileSync(file, content);
  return file;
}

/** The lines the command reads from a file with `content`. */
async function linesOf(content: string | Uint8Array): Promise<string[]> {
  const input = await open(temporaryFile(content), 'r');
  try {
    const lines: string[] = [];
    for await (const line of readImportLines(input)) lines.push(line);
    return lines;
  } finally {
    await input.close();
  }
}

/** Run the process and keep what it prints. */
async function runProcess(
  argv: readonly string[],
  environ: Record<string, string> = {}
) {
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
      action: 'import',
      realm: 'master',
      file: 'users.jsonl',
      report: 'report.jsonl',
      dryRun: false,
    };
    expect(parseImportArguments(ARGUMENTS)).toEqual(command);
    expect(parseImportArguments([...ARGUMENTS, '--dry-run'])).toEqual({
      ...command,
      dryRun: true,
    });
    expect(parseImportArguments(['-h'])).toBe('help');
  });

  it('reads --retire-imported-hashes, with or without --dry-run (#1342)', () => {
    const argv = ['--realm=master', '--retire-imported-hashes'];
    const command = { action: 'retire', realm: 'master', dryRun: false };
    expect(parseImportArguments(argv)).toEqual(command);
    expect(parseImportArguments([...argv, '--dry-run'])).toEqual({
      ...command,
      dryRun: true,
    });
  });

  it.each([
    [['--retire-imported-hashes']],
    [['--realm=master', '--retire-imported-hashes', '--file=users.jsonl']],
    [['--realm=master', '--retire-imported-hashes', '--report=report.jsonl']],
    [['--realm=master', '--retire-imported-hashes=yes']],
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

describe('readImportLines', () => {
  // A reader that starts at once has read all of a short file, and part of a
  // long one, before the database answers: those lines were lost.
  it.each([3, 3000])(
    'loses none of %i records while the database is asked first',
    async (count) => {
      const text = Array.from(
        { length: count },
        (_, index) =>
          `${JSON.stringify({
            email: `user-${index}@example.com`,
            identity_proved: true,
            password_hash:
              '$argon2id$v=19$m=64,t=1,p=1$BwcHBwcHBwc$DOHY2OccmBDHWfkela3ctQ',
          })}\n`
      ).join('');
      const input = await open(temporaryFile(text), 'r');
      const entries: ReportEntry[] = [];
      try {
        await importUsers({
          lines: readImportLines(input),
          store: {
            importedAccounts: () =>
              new Promise((answer) =>
                setTimeout(() => answer(new Map()), 1000)
              ),
            holdersOf: async () => new Map(),
            idsInUse: async () => new Set(),
            realm: () =>
              Promise.reject(
                new Error('no record names anything of the realm')
              ),
            identityHoldersOf: async () => new Map(),
            sealsTotp: async () => false,
            create: async (accounts) =>
              accounts.map(({ email }) => ({ sub: email })),
          },
          report: async (batch) => {
            entries.push(...batch);
          },
          dryRun: false,
        });
      } finally {
        await input.close();
      }
      expect(entries).toEqual(
        Array.from({ length: count }, (_, index) => ({
          line: index + 1,
          status: 'imported',
          sub: `user-${index}@example.com`,
        }))
      );
    }
  );

  it('splits at a line feed alone, and drops a byte order mark', async () => {
    expect(
      await linesOf('\uFEFF{"a":"x\u2028y\u2029z"}\n\n{"b":1}\r\n{"c":2}')
    ).toEqual(['{"a":"x\u2028y\u2029z"}', '', '{"b":1}\r', '{"c":2}']);
    expect(await linesOf('')).toEqual([]);
  });

  it('keeps a character that two reads share', async () => {
    // One byte first, so that a two-byte character lies across every even boundary.
    const text = `a${'\u00e9'.repeat(100_000)}`;
    expect(await linesOf(`${text}\n${text}`)).toEqual([text, text]);
  });

  it('refuses bytes that are not UTF-8', async () => {
    await expect(
      linesOf(Buffer.from([0x7b, 0xe9, 0x7d, 0x0a]))
    ).rejects.toThrow(TypeError);
  });
});

describe('reportLines', () => {
  it('writes one JSON object per record, the source subject beside its new sub', () => {
    const text = reportLines([
      { line: 1, status: 'imported', source_subject: 'src-1', sub: 'new-1' },
      {
        line: 2,
        status: 'refused',
        reason: 'unsupported_hash',
        source_subject: 'src-2',
      },
    ]);
    expect(text).toBe(
      '{"line":1,"status":"imported","source_subject":"src-1","sub":"new-1"}\n' +
        '{"line":2,"status":"refused","reason":"unsupported_hash","source_subject":"src-2"}\n'
    );
  });
});

describe('importFailure', () => {
  it('says the innermost message and code, never the parameters of a statement', () => {
    const driver = Object.assign(
      new Error('permission denied for table users'),
      { code: '42501' }
    );
    const wrapped = Object.assign(
      new Error('Failed query: insert into users\nparams: $argon2id$v=19$…', {
        cause: driver,
      }),
      { query: 'insert', params: ['$argon2id$v=19$…'] }
    );
    expect(importFailure(wrapped)).toBe(
      'permission denied for table users (42501)'
    );
    const uncaused = Object.assign(new Error('params: $argon2id$v=19$…'), {
      params: [],
    });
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

  it('exits 2 for a retirement with a hash cost that is none, before it connects (#1342)', async () => {
    const result = await runProcess(
      ['--realm=master', '--retire-imported-hashes'],
      {
        DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none',
        PASSWORD_MEMORY_COST: 'much',
        PASSWORD_TIME_COST: '0',
      }
    );
    expect(result).toEqual({
      code: IMPORT_EXIT.usage,
      out: '',
      err: 'Not a valid setting: PASSWORD_MEMORY_COST, PASSWORD_TIME_COST. Nothing was written.',
    });
  });

  it('exits 2 for a WEBAUTHN_ENABLED that is none, before it opens a file (#1343)', async () => {
    const result = await runProcess(ARGUMENTS, {
      DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none',
      WEBAUTHN_ENABLED: 'perhaps',
    });
    expect(result).toEqual({
      code: IMPORT_EXIT.usage,
      out: '',
      err: 'Not a valid setting: WEBAUTHN_ENABLED. Nothing was written.',
    });
  });

  it('exits 3 when a retirement cannot reach the database (#1342)', async () => {
    const result = await runProcess(
      ['--realm=master', '--retire-imported-hashes'],
      {
        DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none',
      }
    );
    expect(result.code).toBe(IMPORT_EXIT.stopped);
    expect(result.err).toMatch(/^The retirement stopped: /);
  });

  it('exits 2 for a file it cannot open, before it connects to anything', async () => {
    const result = await runProcess(
      [
        '--realm=master',
        '--file=/nonexistent/users.jsonl',
        '--report=/nonexistent/r.jsonl',
      ],
      { DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none' }
    );
    expect(result).toMatchObject({
      code: IMPORT_EXIT.usage,
      err: 'Cannot open /nonexistent/users.jsonl: ENOENT.',
    });
  });

  it('exits 3 when the database cannot be reached, and leaves no report', async () => {
    const file = temporaryFile('');
    const result = await runProcess(
      ['--realm=master', `--file=${file}`, `--report=${file}.report`],
      { DATABASE_URL: 'postgresql://nobody@127.0.0.1:1/none' }
    );
    expect(result.code).toBe(IMPORT_EXIT.stopped);
    expect(result.err).toMatch(/^The import stopped: /);
    expect(result.err).not.toContain('--report');
  });
});
