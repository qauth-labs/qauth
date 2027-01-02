import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, onTestFinished } from 'vitest';

import {
  hasAuthorityTree,
  readAuthorityTreeConfig,
  readWireConfig,
  requireAuthorityTree,
  serverPath,
  WireConfigError,
} from './config';
import setup from './global-setup';
import { startLoopbackServer } from './helpers/loopback-server';

const PROJECT_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** A complete environment; each test removes or changes what it is about. */
const COMPLETE = {
  QAUTH_WIRE_ALLOW_WRITES: '1',
  QAUTH_BASE_URL: 'http://localhost:3000',
  QAUTH_WIRE_CLIENT_ID: 'wire-confidential',
  QAUTH_WIRE_CLIENT_SECRET: 'secret',
} as const;

function without(name: keyof typeof COMPLETE): Record<string, string> {
  const env: Record<string, string> = { ...COMPLETE };
  delete env[name];
  return env;
}

describe('wire-suite configuration', () => {
  it('reads the base URL, the seeded client and an admin URL that defaults to the base URL', () => {
    expect(readWireConfig(COMPLETE)).toEqual({
      baseUrl: 'http://localhost:3000',
      adminUrl: 'http://localhost:3000',
      confidentialClient: { id: 'wire-confidential', secret: 'secret' },
      ssfTransmitter: false,
      mailUrl: undefined,
    });
    expect(
      readWireConfig({ ...COMPLETE, QAUTH_ADMIN_URL: 'http://localhost:3100' })
        .adminUrl
    ).toBe('http://localhost:3100');
  });

  it('expects the SSF transmitter only when QAUTH_WIRE_SSF_TRANSMITTER=1', () => {
    expect(
      readWireConfig({ ...COMPLETE, QAUTH_WIRE_SSF_TRANSMITTER: '1' })
        .ssfTransmitter
    ).toBe(true);
    expect(
      readWireConfig({ ...COMPLETE, QAUTH_WIRE_SSF_TRANSMITTER: '0' })
        .ssfTransmitter
    ).toBe(false);
    expect(() =>
      readWireConfig({ ...COMPLETE, QAUTH_WIRE_SSF_TRANSMITTER: 'yes' })
    ).toThrow(WireConfigError);
  });

  it('reads the mail sink URL only when QAUTH_WIRE_MAIL_URL is set, and refuses one that is not a URL', () => {
    expect(
      readWireConfig({
        ...COMPLETE,
        QAUTH_WIRE_MAIL_URL: 'http://localhost:8025',
      }).mailUrl
    ).toBe('http://localhost:8025');
    expect(
      readWireConfig({ ...COMPLETE, QAUTH_WIRE_MAIL_URL: '' }).mailUrl
    ).toBeUndefined();
    expect(() =>
      readWireConfig({ ...COMPLETE, QAUTH_WIRE_MAIL_URL: 'localhost:8025' })
    ).toThrow(WireConfigError);
  });

  it('keeps the base URL exactly as given, because discovery must report it exactly', () => {
    expect(
      readWireConfig({
        ...COMPLETE,
        QAUTH_BASE_URL: 'https://id.example/tenant',
      }).baseUrl
    ).toBe('https://id.example/tenant');
  });

  describe('refuses to start without QAUTH_WIRE_ALLOW_WRITES=1', () => {
    it.each([
      ['unset', undefined],
      ['empty', ''],
      ['"true"', 'true'],
      ['"yes"', 'yes'],
      ['"0"', '0'],
      ['" 1"', ' 1'],
    ])('when it is %s', (_label, value) => {
      const env: Record<string, string | undefined> = {
        ...COMPLETE,
        QAUTH_WIRE_ALLOW_WRITES: value,
      };
      expect(() => readWireConfig(env)).toThrow(WireConfigError);
      expect(() => readWireConfig(env)).toThrow(/QAUTH_WIRE_ALLOW_WRITES=1/);
    });

    it('before it reads anything else, so a run with nothing configured names the confirmation', () => {
      expect(() => readWireConfig({})).toThrow(/QAUTH_WIRE_ALLOW_WRITES=1/);
    });

    it('in the global setup, which runs before any test file is collected', async () => {
      const saved = process.env['QAUTH_WIRE_ALLOW_WRITES'];
      delete process.env['QAUTH_WIRE_ALLOW_WRITES'];
      try {
        // It stops before it reads the project it is given.
        await expect(setup(undefined as never)).rejects.toThrow(
          /refusing to start/
        );
      } finally {
        if (saved !== undefined) process.env['QAUTH_WIRE_ALLOW_WRITES'] = saved;
      }
    });

    it('as a whole run: the wire config exits non-zero and runs no test', () => {
      // The property the issue asks for, observed the way CI and a developer
      // would meet it. The base URL points at a closed port, so if the guard
      // were gone the suite would still fail, but on connection errors from
      // tests that ran; the assertions below tell the two apart.
      const require = createRequire(import.meta.url);
      const vitest = join(
        dirname(require.resolve('vitest/package.json')),
        'vitest.mjs'
      );
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        ...without('QAUTH_WIRE_ALLOW_WRITES'),
      };
      env['QAUTH_BASE_URL'] = 'http://127.0.0.1:9';
      delete env['QAUTH_WIRE_ALLOW_WRITES'];
      delete env['VITEST'];
      delete env['VITEST_POOL_ID'];
      delete env['VITEST_WORKER_ID'];

      const run = spawnSync(
        process.execPath,
        [vitest, 'run', '--config', 'vitest.wire.config.mts'],
        {
          cwd: PROJECT_ROOT,
          env,
          encoding: 'utf8',
          timeout: 60_000,
        }
      );
      const output = `${run.stdout}\n${run.stderr}`;

      expect(run.status, output).not.toBe(0);
      expect(output).toContain('wire-suite: refusing to start');
      expect(output).toContain('QAUTH_WIRE_ALLOW_WRITES=1');
      expect(output).not.toMatch(/Tests\s+\d+\s+(passed|failed)/);
    }, 60_000);
  });

  it.each([
    ['QAUTH_BASE_URL', 'QAUTH_BASE_URL is not set'],
    ['QAUTH_WIRE_CLIENT_ID', 'QAUTH_WIRE_CLIENT_ID is not set'],
    ['QAUTH_WIRE_CLIENT_SECRET', 'QAUTH_WIRE_CLIENT_SECRET is not set'],
  ] as const)('refuses to start without %s', (name, message) => {
    expect(() => readWireConfig(without(name))).toThrow(message);
  });

  it.each([
    ['a relative URL', 'localhost:3000'],
    ['a non-http scheme', 'ftp://localhost:3000'],
    ['a query', 'http://localhost:3000?tenant=a'],
    ['an empty query', 'http://localhost:3000?'],
    ['a fragment', 'http://localhost:3000#top'],
  ])('refuses a base URL with %s', (_label, value) => {
    expect(() =>
      readWireConfig({ ...COMPLETE, QAUTH_BASE_URL: value })
    ).toThrow(WireConfigError);
  });

  it('refuses an invalid QAUTH_ADMIN_URL instead of falling back to the base URL', () => {
    expect(() =>
      readWireConfig({ ...COMPLETE, QAUTH_ADMIN_URL: 'not a url' })
    ).toThrow(/QAUTH_ADMIN_URL/);
  });
});

const TREE = {
  QAUTH_WIRE_ALLOW_WRITES: '1',
  QAUTH_WIRE_AUTHORITY_TREE_BASE_URL: 'http://localhost:3001',
  QAUTH_WIRE_AUTHORITY_TREE_KEYS_FILE: '/run/client-keys.json',
  QAUTH_WIRE_MAIL_URL: 'http://localhost:8025',
} as const;

/** A server whose metadata is `members` beside its own issuer, until the test ends. */
async function metadataServer(
  members: Readonly<Record<string, unknown>>
): Promise<string> {
  const server = await startLoopbackServer((request, response) => {
    const found = request.url === '/.well-known/oauth-authorization-server';
    response
      .writeHead(found ? 200 : 404, { 'content-type': 'application/json' })
      .end(JSON.stringify({ issuer: server.url, ...members }));
  });
  onTestFinished(() => server.close());
  return server.url;
}

/** Run the project `authority-tree` alone, as CI does, with `settings` and no other of the suite's. */
function runAuthorityTree(
  settings: Readonly<Record<string, string>>
): Promise<{ status: number | null; output: string }> {
  const vitest = join(
    dirname(createRequire(import.meta.url).resolve('vitest/package.json')),
    'vitest.mjs'
  );
  const env = Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !/^(?:QAUTH_|VITEST)/.test(name)
    )
  );
  const run = spawn(
    process.execPath,
    [
      vitest,
      'run',
      '--config',
      'vitest.wire.config.mts',
      '--project',
      'authority-tree',
    ],
    { cwd: PROJECT_ROOT, env: { ...env, ...settings }, timeout: 60_000 }
  );
  let output = '';
  for (const stream of [run.stdout, run.stderr])
    stream.setEncoding('utf8').on('data', (text: string) => (output += text));
  return new Promise((resolve, reject) => {
    run.on('error', reject);
    run.on('close', (status) => resolve({ status, output }));
  });
}

describe('the server with the Authority Tree on', () => {
  it('is part of a run only when QAUTH_WIRE_AUTHORITY_TREE_BASE_URL names it', () => {
    expect(hasAuthorityTree(TREE)).toBe(true);
    expect(hasAuthorityTree(COMPLETE)).toBe(false);
    expect(hasAuthorityTree({ QAUTH_WIRE_AUTHORITY_TREE_BASE_URL: ' ' })).toBe(
      false
    );
  });

  it('is read with the keys of its clients and the mail sink', () => {
    expect(readAuthorityTreeConfig(TREE)).toEqual({
      baseUrl: 'http://localhost:3001',
      keysFile: '/run/client-keys.json',
      mailUrl: 'http://localhost:8025',
    });
  });

  it.each(Object.keys(TREE))('refuses to start without %s', (name) => {
    expect(() => readAuthorityTreeConfig({ ...TREE, [name]: '' })).toThrow(
      name
    );
  });

  it('is taken for one when its metadata lists authorization_details_types_supported', async () => {
    const url = await metadataServer({
      authorization_details_types_supported: [],
    });

    await expect(requireAuthorityTree(url)).resolves.toBeUndefined();
  });

  it('is refused when its metadata lists none, when it is another server and when nothing answers', async () => {
    await expect(
      requireAuthorityTree(await metadataServer({}))
    ).rejects.toThrow(
      /does not advertise authorization_details_types_supported/
    );
    await expect(
      requireAuthorityTree(
        await metadataServer({
          issuer: 'https://id.example',
          authorization_details_types_supported: [],
        })
      )
    ).rejects.toThrow(/the server there is https:\/\/id\.example/);
    // Port 9 is closed.
    await expect(requireAuthorityTree('http://127.0.0.1:9')).rejects.toThrow(
      WireConfigError
    );
  });

  it('is asked for by name: without it that run fails and says why, and so does one against a server with the tree off', async () => {
    const [unset, off] = await Promise.all([
      runAuthorityTree({ QAUTH_WIRE_ALLOW_WRITES: '1' }),
      metadataServer({}).then((url) =>
        runAuthorityTree({ ...TREE, QAUTH_WIRE_AUTHORITY_TREE_BASE_URL: url })
      ),
    ]);

    expect(unset.status, unset.output).not.toBe(0);
    expect(unset.output).toContain(
      'the project authority-tree is skipped: QAUTH_WIRE_AUTHORITY_TREE_BASE_URL is not set'
    );
    expect(off.status, off.output).not.toBe(0);
    expect(off.output).toContain(
      'does not advertise authorization_details_types_supported'
    );
    for (const { output } of [unset, off])
      expect(output).not.toMatch(/Tests\s+\d+\s+(passed|failed)/);
  }, 60_000);
});

describe('serverPath', () => {
  it('appends a path to a base with or without a terminating slash', () => {
    expect(serverPath('http://localhost:3000', '/health')).toBe(
      'http://localhost:3000/health'
    );
    expect(
      serverPath(
        'https://id.example/tenant/',
        '/.well-known/openid-configuration'
      )
    ).toBe('https://id.example/tenant/.well-known/openid-configuration');
  });

  it('rejects a relative path', () => {
    expect(() => serverPath('http://localhost:3000', 'health')).toThrow();
  });
});
