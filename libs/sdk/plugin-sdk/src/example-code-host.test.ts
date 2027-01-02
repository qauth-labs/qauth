import { execFile } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buffer } from 'node:stream/consumers';
import { promisify } from 'node:util';

import {
  afterAll,
  afterEach,
  assert,
  beforeAll,
  describe,
  expect,
  it,
} from 'vitest';

import { credentialAdapter } from '../examples/minimal-credential-adapter/src/index';
import { createAppKey } from '../examples/minimal-credential-adapter/src/scenario';
import {
  APP_PUBLIC_KEY,
  contextFor,
  type HostProgram,
  readJson,
  startHostProgram,
} from '../testing/example-host.fixture';

/**
 * The mock code host (`examples/minimal-credential-adapter/src/mock-host`) as the
 * program other suites start, with the example adapter as its client (#1668). It
 * needs no container, only the `git` and the `openssl` of the machine, so it runs
 * with the unit tests.
 */

let program: HostProgram;
let directory: string;

beforeAll(async () => {
  directory = await mkdtemp(join(tmpdir(), 'example-code-host-'));
  program = await startHostProgram();
  await writeFile(join(directory, 'host.pem'), program.certificate);
});

afterEach(() => program.control('set-fault', { kind: 'none' }));

afterAll(async () => {
  expect(await program.stop()).toBe(0);
  await rm(directory, { recursive: true, force: true });
});

let worlds = 0;

/** An app on an account of its own, with the repositories `one` and `two`. */
async function createWorld() {
  worlds += 1;
  const login = `acme-${worlds}`;
  const { control, origin } = program;
  const app = await control('add-app', {
    name: `example-${worlds}`,
    public_key: APP_PUBLIC_KEY,
  });
  const account = await control('add-account', { login });
  const add = (name: string) =>
    control('add-repository', { account_id: account['id'], name });
  const one = await add('one');
  const two = await add('two');
  const installation = await control('install', {
    app_id: app['id'],
    account_id: account['id'],
  });
  const upstreamId = app['id'] ?? '';
  const context = contextFor(upstreamId, { origin }, (request) =>
    program.ask(request)
  );
  const resolve = (path: string) =>
    credentialAdapter.resolveResource(`${origin}/${path}`, context);
  const vend = async (path: string, permissions: readonly string[]) =>
    credentialAdapter.vend(
      {
        resources: [await resolve(path)],
        permissions,
        identity: { upstreamId },
      },
      context
    );
  return {
    login,
    upstreamId,
    account,
    one,
    two,
    installation,
    context,
    resolve,
    vend,
  };
}

describe('the failures of the example host', () => {
  it.for([
    ['not-found', 'not_found'],
    ['forbidden', 'refused'],
    ['rate-limited', 'rate_limited'],
    ['silent', 'unavailable'],
  ] as const)(
    'gives %s as the contract’s %s, from each call',
    async ([kind, code]) => {
      const { login, upstreamId, resolve, vend } = await createWorld();
      const resource = await resolve(`${login}/one`);
      const { credential } = await vend(`${login}/one`, ['sources:read']);
      await program.control('set-fault', { kind });
      // A host that is silent is one the egress client gives up on.
      const context = contextFor(
        upstreamId,
        { origin: program.origin },
        (request) => program.ask(request, kind === 'silent' ? 200 : undefined)
      );

      const calls = [
        credentialAdapter.resolveResource(
          `${program.origin}/${login}/one`,
          context
        ),
        credentialAdapter.vend(
          {
            resources: [resource],
            permissions: ['sources:read'],
            identity: { upstreamId },
          },
          context
        ),
        credentialAdapter.deleteCredential(credential, context),
      ];

      await Promise.all(
        calls.map((call) => expect(call).rejects.toMatchObject({ code }))
      );
    }
  );

  it('grants more than it was asked for, and the adapter says so', async () => {
    const { login, one, two, vend } = await createWorld();
    await program.control('set-fault', {
      kind: 'wider',
      repository_ids: [two['id']],
      permissions: { tasks: 'write' },
    });

    const vended = await vend(`${login}/one`, ['sources:read']);

    expect(vended.resourceIds).toEqual([one['id'], two['id']]);
    expect(vended.permissions).toEqual([
      'sources:read',
      'tasks:write',
      'outline:read',
    ]);
  });

  it('refuses an assertion that another key signed', async () => {
    const { login, upstreamId } = await createWorld();
    const context = contextFor(
      upstreamId,
      { origin: program.origin },
      (request) => program.ask(request),
      createAppKey().privateKey
    );

    await expect(
      credentialAdapter.resolveResource(
        `${program.origin}/${login}/one`,
        context
      )
    ).rejects.toMatchObject({ code: 'refused' });
  });
});

describe('the names and the lists of the example host', () => {
  it('leads a former name to its repository until somebody takes it', async () => {
    const { login, account, one, resolve } = await createWorld();

    await program.control('rename-repository', { id: one['id'], name: 'uno' });
    expect((await resolve(`${login}/one`)).id).toBe(one['id']);

    const taken = await program.control('add-repository', {
      account_id: account['id'],
      name: 'one',
    });
    expect((await resolve(`${login}/one`)).id).toBe(taken['id']);
    expect((await resolve(`${login}/uno`)).id).toBe(one['id']);
  });

  it('leads a former login to its account until somebody takes it', async () => {
    const { login, account, one, resolve } = await createWorld();

    await program.control('rename-account', {
      id: account['id'],
      login: `${login}-labs`,
    });
    expect(await resolve(`${login}/one`)).toMatchObject({
      id: one['id'],
      account: { id: account['id'], login: `${login}-labs` },
    });

    // The stranger's repository is another one, and has no installation.
    const stranger = await program.control('add-account', { login });
    await program.control('add-repository', {
      account_id: stranger['id'],
      name: 'one',
    });
    await expect(resolve(`${login}/one`)).rejects.toMatchObject({
      code: 'not_found',
    });
  });

  it('reads a list that a request leaves out as everything', async () => {
    const { installation, one, two, context } = await createWorld();
    const assertion = await context.signAppAssertion({ lifetimeSeconds: 60 });

    const answer = await program.ask({
      method: 'POST',
      url: `${program.origin}/api/installations/${installation['id']}/tokens`,
      headers: { authorization: `Bearer ${assertion}` },
      body: '{}',
    });

    expect(readJson(answer.body)).toMatchObject({
      repository_ids: [one['id'], two['id']],
      permissions: { sources: 'write', tasks: 'write' },
    });
  });

  it('says what it received', async () => {
    const { login, installation, one, vend } = await createWorld();
    await vend(`${login}/one`, ['tasks:read', 'tasks:write']);

    const { body } = await program.ask({
      method: 'GET',
      url: `${program.origin}/control/requests`,
    });
    const { requests } = readJson(body) as {
      requests: { method: string; path: string; body: string }[];
    };

    const last = requests.at(-1);
    expect(last).toMatchObject({
      method: 'POST',
      path: `/api/installations/${installation['id']}/tokens`,
    });
    expect(JSON.parse(last?.body ?? '')).toEqual({
      repository_ids: [one['id']],
      permissions: { tasks: 'write' },
    });
  });
});

describe('the control path of the example host', () => {
  it.for(['add-nothing', 'toString', 'constructor', '__proto__'])(
    'has no action %s',
    async (action) => {
      const { status } = await program.ask({
        method: 'POST',
        url: `${program.origin}/control/${action}`,
        body: '{}',
      });

      expect(status).toBe(404);
    }
  );
});

describe('git on the example host', () => {
  const run = promisify(execFile);
  let clones = 0;

  const git = (...args: string[]) =>
    run('git', args, {
      // Nothing of the machine's configuration, and no helper that keeps a token.
      env: {
        PATH: process.env['PATH'],
        HOME: directory,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_TERMINAL_PROMPT: '0',
        GIT_SSL_CAINFO: join(directory, 'host.pem'),
      },
    });

  /** Clone `path` as the holder of a token does, and answer where to. */
  async function clone(
    path: string,
    {
      credential,
      usage,
    }: Pick<
      Awaited<ReturnType<typeof credentialAdapter.vend>>,
      'credential' | 'usage'
    >
  ): Promise<string> {
    clones += 1;
    const target = join(directory, `clone-${clones}`);
    const url = new URL(`${program.origin}/${path}.git`);
    url.username = usage.gitUsername ?? '';
    url.password = credential;
    await git('clone', '--quiet', url.href, target);
    return target;
  }

  it('clones the repository a token was made for, until the token is deleted', async () => {
    const { login, context, vend } = await createWorld();
    const vended = await vend(`${login}/one`, ['sources:read']);

    const target = await clone(`${login}/one`, vended);
    expect(await readFile(join(target, 'README.md'), 'utf8')).toBe('# one\n');
    await expect(clone(`${login}/two`, vended)).rejects.toThrow(/not found/);

    await credentialAdapter.deleteCredential(vended.credential, context);
    await expect(clone(`${login}/one`, vended)).rejects.toThrow(
      /Authentication failed/
    );
  });

  it('clones a repository by a former name', async () => {
    const { login, one, vend } = await createWorld();
    const vended = await vend(`${login}/one`, ['sources:read']);
    await program.control('rename-repository', { id: one['id'], name: 'uno' });

    const target = await clone(`${login}/one`, vended);

    expect(await readFile(join(target, 'README.md'), 'utf8')).toBe('# uno\n');
  });

  it('takes a push only with a token that may write', async () => {
    const { login, vend } = await createWorld();
    const pushWith = async (permission: string) => {
      const vended = await vend(`${login}/one`, [permission]);
      const target = await clone(`${login}/one`, vended);
      const author = ['user.name=Agent', 'user.email=agent@code.example'];
      await git(
        ...['-C', target, ...author.flatMap((value) => ['-c', value])],
        ...['commit', '--quiet', '--allow-empty', '-m', 'Second commit']
      );
      await git('-C', target, 'push', '--quiet');
    };

    await expect(pushWith('sources:read')).rejects.toThrow(/403/);
    await pushWith('sources:write');

    const again = await clone(
      `${login}/one`,
      await vend(`${login}/one`, ['sources:read'])
    );
    const { stdout } = await git('-C', again, 'log', '--format=%s');
    expect(stdout).toBe('Second commit\nFirst commit\n');
  });

  it('takes no token without the permission for the sources', async () => {
    const { login, vend } = await createWorld();
    const vended = await vend(`${login}/one`, ['tasks:write']);

    await expect(clone(`${login}/one`, vended)).rejects.toThrow(/not found/);
  });
});

describe('the notices of the example host', () => {
  it('signs a notice of a new installation as the adapter says', async () => {
    const received: { headers: IncomingHttpHeaders; body: Buffer }[] = [];
    const receiver = createServer((request, response) => {
      void buffer(request).then((body) => {
        received.push({ headers: request.headers, body });
        response.writeHead(202).end();
      });
    });
    receiver.listen(0, '127.0.0.1');
    await once(receiver, 'listening');
    const { port } = receiver.address() as AddressInfo;
    const { installation } = await createWorld();

    const sent = await program.control('notify', {
      installation_id: installation['id'],
      url: `http://127.0.0.1:${port}/notices`,
      secret: 'unit-tests-only-not-a-secret',
    });
    receiver.close();

    expect(sent['status']).toBe('202');
    const how = credentialAdapter.ownIdentities?.installationNotice;
    const [notice] = received;
    assert.isDefined(how);
    assert.isDefined(notice);
    const signature = createHmac('sha256', 'unit-tests-only-not-a-secret')
      .update(notice.body)
      .digest('hex');
    expect(notice.headers[how.signatureHeader]).toBe(
      `${how.signaturePrefix}${signature}`
    );
    const named = how.installationIdMember
      .split('.')
      .reduce<unknown>(
        (value, member) => (value as Record<string, unknown>)[member],
        readJson(notice.body)
      );
    expect(named).toBe(installation['id']);
  });
});
