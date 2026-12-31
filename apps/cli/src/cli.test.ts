import { describe, expect, it } from 'vitest';

import { CLI_VERSION, cliUsage, runCli } from './cli';
import { checkAuthorityTreeCommand } from './commands/realm/check-authority-tree';
import { diffCommand } from './commands/realm/diff';
import { exportCommand } from './commands/realm/export';
import { importCommand } from './commands/realm/import';
import { splitCommand } from './commands/realm/split';
import { EXIT } from './exit-codes';
import {
  ADMIN_URL,
  fakeServer,
  REALM_ID,
  realmFileOnDisk,
  serviceAccountKeyFile,
  testRuntime,
} from './testing/fake-server';

/**
 * The command line's parsing (#532): every argument error exits 2 with a
 * usage message, and sends nothing.
 */

function run(argv: string[], env: Record<string, string | undefined> = {}) {
  const server = fakeServer({});
  const io = testRuntime(server.fetch, env);
  return runCli(argv, io.runtime).then((code) => ({
    code,
    ...io,
    received: server.received,
  }));
}

const key = serviceAccountKeyFile();
const credentials = {
  QAUTH_KEY_FILE: key.path,
  QAUTH_CLIENT_ID: 'ci-realm-import',
};
const file = realmFileOnDisk({ realm: 'acme' });

describe('qauth usage', () => {
  it('prints the usage and exits 2 without arguments', async () => {
    const result = await run([]);
    expect(result.code).toBe(EXIT.usage);
    expect(result.stderr()).toContain('Usage: qauth <group> <command> [flags]');
  });

  it('prints the usage on stdout and exits 0 for --help, at each level', async () => {
    const top = await run(['--help']);
    expect(top.code).toBe(EXIT.ok);
    expect(top.stdout()).toBe(`${cliUsage()}\n`);

    const group = await run(['realm', '--help']);
    expect(group.code).toBe(EXIT.ok);
    expect(group.stdout()).toContain('Usage: qauth realm <command> [flags]');
    expect(group.stdout()).toMatch(
      /export .*\n.*diff .*\n.*import .*\n.*split .*\n.*check-authority-tree /
    );

    for (const command of [
      exportCommand,
      diffCommand,
      importCommand,
      splitCommand,
      checkAuthorityTreeCommand,
    ]) {
      const help = await run(['realm', command.name, '-h']);
      expect(help.code).toBe(EXIT.ok);
      expect(help.stdout()).toBe(`${command.usage}\n`);
      expect(help.received).toEqual([]);
    }
  });

  it('prints its version alone for --version, 0.0.0 in the repository', async () => {
    const result = await run(['--version']);
    expect(result.code).toBe(EXIT.ok);
    expect(result.stdout()).toBe(`${CLI_VERSION}\n`);
    expect(CLI_VERSION).toBe('0.0.0');
    expect(result.received).toEqual([]);
  });

  it('exits 2 for an unknown group or command, naming it', async () => {
    const group = await run(['realms', 'export']);
    expect(group.code).toBe(EXIT.usage);
    expect(group.stderr()).toContain('qauth: no command group realms.');

    const command = await run(['realm', 'apply']);
    expect(command.code).toBe(EXIT.usage);
    expect(command.stderr()).toContain('qauth: no command apply in realm.');
    expect(command.stderr()).toContain('Usage: qauth realm <command> [flags]');

    const missing = await run(['realm']);
    expect(missing.code).toBe(EXIT.usage);
  });

  it.each([
    [
      'an unknown flag',
      ['realm', 'export', '--realm', REALM_ID, '--force'],
      /Unknown option '--force'/,
    ],
    ['a flag without its value', ['realm', 'export', '--realm'], /--realm/],
    [
      'a positional argument',
      ['realm', 'export', '--realm', REALM_ID, 'extra'],
      /extra/,
    ],
    [
      'a value given to a switch',
      ['realm', 'diff', '--realm', REALM_ID, '--file', file, '--json=yes'],
      /--json/,
    ],
    ['no realm', ['realm', 'export'], /Give the realm's id: --realm\./],
    [
      'a realm that is not a UUID',
      ['realm', 'export', '--realm', 'master'],
      /--realm must be a UUID/,
    ],
    [
      'no file',
      ['realm', 'diff', '--realm', REALM_ID],
      /Give the realm file: --file\./,
    ],
    [
      'an approval that is not a UUID',
      [
        'realm',
        'import',
        '--realm',
        REALM_ID,
        '--file',
        file,
        '--approval',
        '42',
      ],
      /--approval must be a UUID/,
    ],
    [
      'a reason too long',
      [
        'realm',
        'import',
        '--realm',
        REALM_ID,
        '--file',
        file,
        '--reason',
        'x'.repeat(501),
      ],
      /--reason holds at most 500/,
    ],
  ])(
    'exits 2 with the usage for %s, and sends nothing',
    async (_name, argv, message) => {
      const result = await run(argv, credentials);
      expect(result.code).toBe(EXIT.usage);
      expect(result.stderr()).toMatch(message);
      expect(result.stderr()).toContain(
        `Usage: qauth realm ${argv[1]} --realm <id>`
      );
      expect(result.received).toEqual([]);
    }
  );

  it.each([
    [
      'no admin URL',
      { QAUTH_ADMIN_URL: undefined, ...credentials },
      /--admin-url, or QAUTH_ADMIN_URL/,
    ],
    [
      'no issuer',
      { QAUTH_ISSUER: undefined, ...credentials },
      /--issuer, or QAUTH_ISSUER/,
    ],
    ['no credential', {}, /Give a credential/],
    [
      'a key file without its client',
      { QAUTH_KEY_FILE: key.path },
      /--client-id, or QAUTH_CLIENT_ID/,
    ],
    [
      'two credentials',
      { ...credentials, QAUTH_WORKLOAD_TOKEN: 'eyJ.workload.token' },
      /not both/,
    ],
    [
      'a plain http admin URL off this machine',
      { ...credentials, QAUTH_ADMIN_URL: 'http://admin.example.test' },
      /must be an https URL/,
    ],
    [
      'a plain http issuer off this machine',
      { ...credentials, QAUTH_ISSUER: 'http://auth.example.test' },
      /must be an https URL/,
    ],
    [
      'an admin URL with a password',
      {
        ...credentials,
        QAUTH_ADMIN_URL: 'https://ops:secret@admin.example.test',
      },
      /no user name, password/,
    ],
    [
      'an admin URL that is not one',
      { ...credentials, QAUTH_ADMIN_URL: 'admin' },
      /not a URL/,
    ],
  ])('exits 2 for %s, and sends nothing', async (_name, env, message) => {
    const result = await run(['realm', 'export', '--realm', REALM_ID], env);
    expect(result.code).toBe(EXIT.usage);
    expect(result.stderr()).toMatch(message);
    expect(result.stderr()).toContain('Usage: qauth realm export');
    expect(result.received).toEqual([]);
  });

  it('takes plain http to a loopback address, and a flag over its environment variable', async () => {
    const server = fakeServer({});
    const io = testRuntime(server.fetch, {
      ...credentials,
      QAUTH_ADMIN_URL: 'http://admin.example.test',
    });
    const code = await runCli(
      [
        'realm',
        'export',
        '--realm',
        REALM_ID,
        '--admin-url',
        'http://127.0.0.1:3001/',
      ],
      io.runtime
    );
    // The fake server knows no such admin URL: the call was sent, and refused.
    expect(code).toBe(EXIT.error);
    expect(server.received.map((request) => request.url)).toContain(
      `http://127.0.0.1:3001/admin/v1-rc.0/realms/${REALM_ID}/realm-file`
    );
    expect(ADMIN_URL).not.toContain('127.0.0.1');
  });
});
