import { describe, expect, it } from 'vitest';

import {
  parseRunnerArgs,
  parseVerifyAccountArgs,
  RUNNER_EXIT,
  RUNNER_USAGE,
  runRunner,
} from './cli';

/**
 * The runner's command line without a database (issue #474). The container
 * suite, `runner.integration.test.ts`, runs the built program against one.
 */

const argv = (...args: string[]) => ['node', 'main.js', ...args];

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) },
  };
}

describe('parseRunnerArgs', () => {
  it('runs with no arguments', () => {
    expect(parseRunnerArgs(argv())).toEqual({ check: false, help: false });
  });

  it('reads --check, --help and --migrations-folder', () => {
    expect(parseRunnerArgs(argv('--check', '--migrations-folder=/m'))).toEqual({
      check: true,
      help: false,
      migrationsFolder: '/m',
    });
    expect(parseRunnerArgs(argv('-h'))?.help).toBe(true);
  });

  it('refuses an unknown flag and an empty folder', () => {
    expect(parseRunnerArgs(argv('--force'))).toBeNull();
    expect(parseRunnerArgs(argv('--migrations-folder='))).toBeNull();
    expect(parseRunnerArgs(argv('check'))).toBeNull();
  });
});

describe('runRunner without a database', () => {
  it('prints the usage and exits 2 on an unknown flag', async () => {
    const { err, io } = capture();
    await expect(runRunner(argv('--dry-run'), {}, '/m', io)).resolves.toBe(
      RUNNER_EXIT.usage
    );
    expect(err).toEqual([RUNNER_USAGE]);
  });

  it('prints the usage and exits 0 for --help', async () => {
    const { out, io } = capture();
    await expect(runRunner(argv('--help'), {}, '/m', io)).resolves.toBe(
      RUNNER_EXIT.current
    );
    expect(out).toEqual([RUNNER_USAGE]);
  });

  it('exits 2 without DATABASE_URL, in both modes', async () => {
    for (const args of [argv(), argv('--check')]) {
      const { err, io } = capture();
      await expect(runRunner(args, {}, '/m', io)).resolves.toBe(
        RUNNER_EXIT.usage
      );
      expect(err).toEqual(['DATABASE_URL must be set in the environment.']);
    }
  });

  it('exits 3 when the migrations folder cannot be read, naming it', async () => {
    const { err, io } = capture();
    const env = { DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db' };
    await expect(
      runRunner(argv(), env, '/nonexistent/drizzle', io)
    ).resolves.toBe(RUNNER_EXIT.cannotRun);
    expect(err).toEqual([
      'Cannot run the migrations: Cannot read the migration journal ' +
        '/nonexistent/drizzle/meta/_journal.json: ' +
        "ENOENT: no such file or directory, open '/nonexistent/drizzle/meta/_journal.json'",
    ]);
  });
});

describe('runRunner with time limits (#1548)', () => {
  it('exits 2 naming a limit it cannot read, before anything runs', async () => {
    const env = {
      DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db',
      DB_MIGRATION_LOCK_TIMEOUT: '2m',
    };
    const account = [
      '--realm=r',
      '--user=0192f1c4-4444-7000-8000-000000000004',
    ];
    for (const args of [
      argv(),
      argv('--check'),
      argv('verify-account', ...account),
    ]) {
      const { err, io } = capture();
      // The folder does not exist: reaching it would exit 3, not 2.
      await expect(
        runRunner(args, env, '/nonexistent/drizzle', io)
      ).resolves.toBe(RUNNER_EXIT.usage);
      expect(err).toEqual([
        'DB_MIGRATION_LOCK_TIMEOUT must be a whole number of milliseconds from 0 to 2147483647.',
        'Nothing was done.',
      ]);
    }
  });
});

describe('runRunner with a system client configuration (#631)', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db',
    ...extra,
  });

  it('exits 2 on a half-written configuration before reading anything, in both modes', async () => {
    for (const args of [argv(), argv('--check')]) {
      const halfWritten: Array<Record<string, string>> = [
        {
          SYSTEM_CLIENT_REDIRECT_URI:
            'https://portal.example.com/auth/callback',
        },
        { SYSTEM_CLIENT_JWKS_URI: 'https://portal.example.com/jwks.json' },
        {
          SYSTEM_CLIENT_REDIRECT_URI: 'http://portal.example.com/auth/callback',
          SYSTEM_CLIENT_JWKS_URI: 'https://portal.example.com/jwks.json',
        },
      ];
      for (const extra of halfWritten) {
        const { out, err, io } = capture();
        // The folder does not exist: reaching it would exit 3, not 2.
        await expect(
          runRunner(args, env(extra), '/nonexistent/drizzle', io)
        ).resolves.toBe(RUNNER_EXIT.usage);
        expect(out).toEqual([]);
        expect(err.at(-1)).toBe(
          'Set SYSTEM_CLIENT_REDIRECT_URI with exactly one of SYSTEM_CLIENT_JWKS_URI and ' +
            'SYSTEM_CLIENT_JWKS, or none of them. Nothing was done.'
        );
        expect(err[0]).toMatch(/^System client: SYSTEM_CLIENT_/);
      }
    }
  });

  it('does not provision when a migration cannot run', async () => {
    const { err, io } = capture();
    await expect(
      runRunner(
        argv(),
        env({
          SYSTEM_CLIENT_REDIRECT_URI:
            'https://portal.example.com/auth/callback',
          SYSTEM_CLIENT_JWKS_URI: 'https://portal.example.com/jwks.json',
        }),
        '/nonexistent/drizzle',
        io
      )
    ).resolves.toBe(RUNNER_EXIT.cannotRun);
    expect(err).toHaveLength(1);
    expect(err[0]).toMatch(/^Cannot run the migrations:/);
  });

  it('describes the variables and the new exit code in the usage', () => {
    expect(RUNNER_USAGE).toContain('SYSTEM_CLIENT_REDIRECT_URI');
    expect(RUNNER_USAGE).toContain('Exits 4 when the migrations are applied');
    expect(RUNNER_EXIT.systemClientFailed).toBe(4);
  });
});

describe('runRunner with an account console client configuration (#684)', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db',
    ...extra,
  });

  it('exits 2 on a half-written configuration before reading anything, in both modes', async () => {
    for (const args of [argv(), argv('--check')]) {
      const halfWritten: Array<Record<string, string>> = [
        {
          ACCOUNT_CONSOLE_CLIENT_JWKS_URI:
            'https://account.example.com/jwks.json',
        },
        {
          ACCOUNT_CONSOLE_URL: 'http://account.example.com',
          ACCOUNT_CONSOLE_CLIENT_JWKS_URI:
            'https://account.example.com/jwks.json',
        },
      ];
      for (const extra of halfWritten) {
        const { out, err, io } = capture();
        await expect(
          runRunner(args, env(extra), '/nonexistent/drizzle', io)
        ).resolves.toBe(RUNNER_EXIT.usage);
        expect(out).toEqual([]);
        expect(err.at(-1)).toBe(
          'Set ACCOUNT_CONSOLE_URL with exactly one of ACCOUNT_CONSOLE_CLIENT_JWKS_URI and ' +
            'ACCOUNT_CONSOLE_CLIENT_JWKS, or neither key. Nothing was done.'
        );
        expect(err[0]).toMatch(/^Account console client: ACCOUNT_CONSOLE_/);
      }
    }
  });

  it('reads the console’s URL alone as the console’s own setting, and provisions nothing', async () => {
    const { err, io } = capture();
    await expect(
      runRunner(
        argv(),
        env({ ACCOUNT_CONSOLE_URL: 'https://account.example.com' }),
        '/nonexistent/drizzle',
        io
      )
    ).resolves.toBe(RUNNER_EXIT.cannotRun);
    expect(err).toHaveLength(1);
    expect(err[0]).toMatch(/^Cannot run the migrations:/);
  });

  it('exits 2 when the account console client would be the system client', async () => {
    const { out, err, io } = capture();
    await expect(
      runRunner(
        argv(),
        env({
          SYSTEM_CLIENT_REDIRECT_URI:
            'https://portal.example.com/auth/callback',
          SYSTEM_CLIENT_JWKS_URI: 'https://portal.example.com/jwks.json',
          ACCOUNT_CONSOLE_URL: 'https://account.example.com',
          ACCOUNT_CONSOLE_CLIENT_JWKS_URI:
            'https://account.example.com/jwks.json',
          ACCOUNT_CONSOLE_CLIENT_ID: 'system',
        }),
        '/nonexistent/drizzle',
        io
      )
    ).resolves.toBe(RUNNER_EXIT.usage);
    expect(out).toEqual([]);
    expect(err).toEqual([
      'Account console client: ACCOUNT_CONSOLE_CLIENT_ID names the system client "system" in ' +
        'realm "master". Give the account console a client id of its own. Nothing was done.',
    ]);
  });

  it('exits 2 when the account console client would be the system client this run leaves alone', async () => {
    const { out, err, io } = capture();
    await expect(
      runRunner(
        argv(),
        env({
          SYSTEM_CLIENT_ID: 'portal',
          ACCOUNT_CONSOLE_URL: 'https://account.example.com',
          ACCOUNT_CONSOLE_CLIENT_JWKS_URI:
            'https://account.example.com/jwks.json',
          ACCOUNT_CONSOLE_CLIENT_ID: 'portal',
        }),
        '/nonexistent/drizzle',
        io
      )
    ).resolves.toBe(RUNNER_EXIT.usage);
    expect(out).toEqual([]);
    expect(err).toEqual([
      'Account console client: ACCOUNT_CONSOLE_CLIENT_ID names the system client "portal" in ' +
        'realm "master". Give the account console a client id of its own. Nothing was done.',
    ]);
  });

  it('describes the variables and the new exit code in the usage', () => {
    expect(RUNNER_USAGE).toContain('ACCOUNT_CONSOLE_CLIENT_JWKS_URI');
    expect(RUNNER_USAGE).toContain('Exits 7 when the migrations are applied');
    expect(RUNNER_EXIT.accountConsoleClientFailed).toBe(7);
  });
});

describe('runRunner with database users for the roles (#498)', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db',
    ...extra,
  });

  it('exits 2 when only some users are named, before reading anything, in both modes', async () => {
    for (const args of [argv(), argv('--check')]) {
      const { out, err, io } = capture();
      // The folder does not exist: reaching it would exit 3, not 2.
      await expect(
        runRunner(
          args,
          env({ DB_USER_WEB: 'qauth_web' }),
          '/nonexistent/drizzle',
          io
        )
      ).resolves.toBe(RUNNER_EXIT.usage);
      expect(out).toEqual([]);
      expect(err[0]).toMatch(
        /^Database users: DB_USER_API, DB_USER_ADMIN, .* are not set/
      );
      expect(err.at(-1)).toBe('Nothing was done.');
    }
  });

  it('exits 2 on a name Postgres would cut short', async () => {
    const { err, io } = capture();
    const users = {
      DB_USER_WEB: 'w'.repeat(64),
      DB_USER_API: 'a',
      DB_USER_ADMIN: 'b',
      DB_USER_SIGNER: 'c',
      DB_USER_DELIVERY: 'd',
    };
    await expect(
      runRunner(argv(), env(users), '/nonexistent/drizzle', io)
    ).resolves.toBe(RUNNER_EXIT.usage);
    expect(err[0]).toMatch(
      /^Database users: DB_USER_WEB is not a usable Postgres role name/
    );
  });

  it('does not grant when a migration cannot run', async () => {
    const { out, err, io } = capture();
    const users = {
      DB_USER_WEB: 'qauth_web',
      DB_USER_API: 'qauth_api',
      DB_USER_ADMIN: 'qauth_admin',
      DB_USER_SIGNER: 'qauth_signer',
      DB_USER_DELIVERY: 'qauth_delivery',
    };
    await expect(
      runRunner(argv(), env(users), '/nonexistent/drizzle', io)
    ).resolves.toBe(RUNNER_EXIT.cannotRun);
    expect(out).toEqual([]);
    expect(err).toHaveLength(1);
    expect(err[0]).toMatch(/^Cannot run the migrations:/);
  });

  it('describes the variables and the new exit code in the usage', () => {
    expect(RUNNER_USAGE).toContain('DB_USER_DELIVERY');
    expect(RUNNER_USAGE).toContain(
      'Exits 5 when the migrations are applied but the grants'
    );
    expect(RUNNER_EXIT.grantsFailed).toBe(5);
  });
});

describe('verify-account (#1052)', () => {
  const USER = '018F2D6E-8A8B-7C3D-9E0F-1A2B3C4D5E6F';

  it('reads --realm and --user, each with its value apart or after =', () => {
    const expected = {
      help: false,
      realm: 'master',
      userId: USER.toLowerCase(),
    };
    expect(
      parseVerifyAccountArgs(['--realm', 'master', '--user', USER])
    ).toEqual(expected);
    expect(
      parseVerifyAccountArgs(['--user=' + USER, '--realm=master'])
    ).toEqual(expected);
    expect(parseVerifyAccountArgs(['--help'])).toEqual({ help: true });
  });

  it('refuses a missing or repeated flag, a missing value, an unknown flag and a user that is no UUID', () => {
    for (const args of [
      [],
      ['--realm', 'master'],
      ['--user', USER],
      ['--realm', 'master', '--user'],
      ['--realm', '--user', USER],
      ['--realm=', '--user', USER],
      ['--realm', 'a', '--realm', 'b', '--user', USER],
      ['--realm', 'master', '--user', 'not-a-uuid'],
      ['--realm', 'master', '--user', USER, '--force'],
      ['master', USER],
    ]) {
      expect(parseVerifyAccountArgs(args), JSON.stringify(args)).toBeNull();
    }
  });

  it('prints the usage and exits 2 on bad arguments, and exits 2 without DATABASE_URL', async () => {
    const bad = capture();
    await expect(
      runRunner(argv('verify-account', '--realm', 'master'), {}, '/m', bad.io)
    ).resolves.toBe(RUNNER_EXIT.usage);
    expect(bad.err).toEqual([RUNNER_USAGE]);

    const unset = capture();
    await expect(
      runRunner(
        argv('verify-account', '--realm', 'master', '--user', USER),
        {},
        '/m',
        unset.io
      )
    ).resolves.toBe(RUNNER_EXIT.usage);
    expect(unset.err).toEqual(['DATABASE_URL must be set in the environment.']);
  });

  it('exits 3, changing nothing, when it cannot check the migrations first', async () => {
    const { out, err, io } = capture();
    const env = { DATABASE_URL: 'postgresql://u:p@127.0.0.1:1/db' };
    await expect(
      runRunner(
        argv('verify-account', '--realm', 'master', '--user', USER),
        env,
        '/nonexistent/drizzle',
        io
      )
    ).resolves.toBe(RUNNER_EXIT.cannotRun);
    expect(out).toEqual([]);
    expect(err).toHaveLength(1);
    expect(err[0]).toMatch(/^Cannot check the migrations:/);
  });

  it('describes the command and its exit code in the usage', () => {
    expect(RUNNER_USAGE).toContain(
      'node main.js verify-account --realm <name> --user <id>'
    );
    expect(RUNNER_USAGE).toContain(
      '6 when the realm holds no such account or it is disabled'
    );
    expect(RUNNER_EXIT.accountRefused).toBe(6);
  });
});
