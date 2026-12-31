import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { egressPlugin } from '@qauth-labs/fastify-plugin-egress';
import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import {
  MAX_STATUS_LIST_TOKEN_BYTES,
  STATUS_LIST_TOKEN_MEDIA_TYPE,
} from '@qauth-labs/fastify-plugin-federation';
import Fastify, { type FastifyBaseLogger, type FastifyInstance } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { fetchStatusList } from './status-list-fetch';

/**
 * The status-list fetch over the production egress client (#1860).
 *
 * Only the network edges are replaced, as in `egress-allowlist.integration.test.ts`:
 * a DNS table, and a dialler that takes a checked address to a local HTTPS
 * server. The address checks, the deployment's allowlist file, TLS and HTTP are
 * what a deployment runs.
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

vi.mock(
  '../../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => ({
    ...(await importOriginal<Record<string, unknown>>()),
    NODE_TRANSPORT: {
      resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
        (network.current as EgressTransport).resolveHost(...args),
      exchange: (...args: Parameters<EgressTransport['exchange']>) =>
        (network.current as EgressTransport).exchange(...args),
    },
  })
);

const HOST = 'status.egress.test';
const URI = `https://${HOST}/lists/1?shard=2`;
const PUBLIC_ADDRESS = '93.184.215.14';
const PRIVATE_ADDRESS = '10.0.0.7';

const FAILED = { outcome: 'failed' };
const NOT_SENT = { outcome: 'not-sent' };
const REALMS = [
  { id: 'realm-1', name: 'master' },
  { id: 'realm-2', name: 'other' },
];

let net: FixtureNetwork;
let publicHost: FixtureServer;
let privateHost: FixtureServer;
let dir: string;
let app: FastifyInstance;
const logged = vi.fn();
const findRealm = vi.fn();

/** A server with the production egress client and this deployment allowlist. */
async function server(allowlist?: unknown): Promise<FastifyInstance> {
  const fastify = Fastify({
    loggerInstance: {
      info: vi.fn(),
      warn: logged,
      error: logged,
      debug: vi.fn(),
      trace: vi.fn(),
      fatal: logged,
      child() {
        return this;
      },
    } as unknown as FastifyBaseLogger,
  });
  fastify.decorate('repositories', {
    realms: { findById: findRealm },
  } as unknown as FastifyInstance['repositories']);
  let allowlistPath: string | undefined;
  if (allowlist !== undefined) {
    allowlistPath = join(dir, 'egress-allowlist.json');
    writeFileSync(allowlistPath, JSON.stringify(allowlist));
    chmodSync(allowlistPath, 0o600);
  }
  await fastify.register(egressPlugin, {
    ...(allowlistPath === undefined ? {} : { allowlistPath }),
  });
  await fastify.ready();
  return fastify;
}

/** Answer every request to `host` this way. */
function answer(
  host: FixtureServer,
  body: string | Buffer,
  init: { status?: number; headers?: Record<string, string> } = {}
): void {
  host.handler = (_req, _body, res) => {
    res.writeHead(init.status ?? 200, {
      'content-type': STATUS_LIST_TOKEN_MEDIA_TYPE,
      ...init.headers,
    });
    res.end(body);
  };
}

const fetchList = (realmId = 'realm-1', timeoutMs = 3_000) =>
  fetchStatusList(app, realmId, { uri: URI, timeoutMs });

beforeAll(async () => {
  net = await createFixtureNetwork();
  publicHost = await net.serve(PUBLIC_ADDRESS, () => undefined);
  privateHost = await net.serve(PRIVATE_ADDRESS, () => undefined);
  dir = mkdtempSync(join(tmpdir(), 'qauth-status-list-'));
  network.current = net.transport;
});

afterAll(async () => {
  await net.close();
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(async () => {
  logged.mockReset();
  findRealm.mockReset();
  findRealm.mockImplementation(async (id: string) =>
    REALMS.find((realm) => realm.id === id)
  );
  net.dns.clear();
  net.dns.set(HOST, [PUBLIC_ADDRESS]);
  net.dialled.length = 0;
  for (const host of [publicHost, privateHost]) {
    host.requests.length = 0;
    host.connections = 0;
    answer(host, 'a.b.c');
  }
  app = await server();
});

afterEach(async () => {
  await app.close();
});

describe('fetchStatusList — a list on a public address', () => {
  it('fetches the token, asking for its media type and for gzip', async () => {
    expect(await fetchList()).toEqual({ outcome: 'ok', token: 'a.b.c' });

    expect(publicHost.requests).toHaveLength(1);
    expect(publicHost.requests[0]).toMatchObject({
      method: 'GET',
      url: '/lists/1?shard=2',
      headers: {
        host: HOST,
        accept: STATUS_LIST_TOKEN_MEDIA_TYPE,
        'accept-encoding': 'gzip',
      },
    });
    expect(app.egress.keyExchanges()).toHaveProperty('status_list');
  });

  it('gets the body as it came, and undoes gzip', async () => {
    answer(publicHost, gzipSync('a.b.c'), {
      headers: { 'content-encoding': 'gzip' },
    });
    expect(await fetchList()).toEqual({ outcome: 'ok', token: 'a.b.c' });
  });
});

describe('fetchStatusList — where the host resolves to', () => {
  it('does not connect to a private address, and says so in the log', async () => {
    net.dns.set(HOST, [PRIVATE_ADDRESS]);

    expect(await fetchList()).toEqual(FAILED);

    expect(net.dialled).toEqual([]);
    expect(privateHost.connections).toBe(0);
    expect(logged).toHaveBeenCalledExactlyOnceWith(
      {
        purpose: 'status_list',
        source: 'operator',
        realm: 'master',
        host: HOST,
        reason: 'address',
        outcome: 'blocked',
      },
      'egress call blocked'
    );
  });

  it('does not connect when only one of several addresses is private', async () => {
    net.dns.set(HOST, [PUBLIC_ADDRESS, PRIVATE_ADDRESS]);
    expect(await fetchList()).toEqual(FAILED);
    expect(net.dialled).toEqual([]);
  });

  it('fetches from a private address the egress allowlist opens, for the realm it names only', async () => {
    await app.close();
    app = await server({ entries: [{ host: HOST, realms: ['master'] }] });
    net.dns.set(HOST, [PRIVATE_ADDRESS]);

    expect(await fetchList('realm-2')).toEqual(FAILED);
    expect(privateHost.connections).toBe(0);

    expect(await fetchList('realm-1')).toEqual({
      outcome: 'ok',
      token: 'a.b.c',
    });
    expect(privateHost.connections).toBe(1);
  });
});

describe('fetchStatusList — what is refused', () => {
  it('a redirect, which is not followed', async () => {
    // The cheapest way out of the operator's URI allowlist.
    answer(publicHost, '', {
      status: 302,
      headers: { location: `https://${HOST}/lists/2` },
    });
    expect(await fetchList()).toEqual(FAILED);
    expect(publicHost.requests).toHaveLength(1);
  });

  it.each([
    ['a 404', { status: 404 }],
    ['a 500', { status: 500 }],
    ['the wrong media type', { headers: { 'content-type': 'text/html' } }],
    ['a coding nobody asked for', { headers: { 'content-encoding': 'br' } }],
  ])('%s, also with a large body', async (_label, init) => {
    answer(publicHost, 'x'.repeat(256 * 1024), init);
    expect(await fetchList()).toEqual(FAILED);
  });

  it('a body over the limit, declared or not', async () => {
    answer(publicHost, Buffer.alloc(MAX_STATUS_LIST_TOKEN_BYTES + 1, 'x'), {
      headers: { 'content-length': String(MAX_STATUS_LIST_TOKEN_BYTES + 1) },
    });
    expect(await fetchList()).toEqual(FAILED);

    // No length, and no end: reading it all first would never stop.
    let sent = 0;
    publicHost.handler = (_req, _body, res) => {
      const chunk = Buffer.alloc(1024 * 1024, 'x');
      res.writeHead(200, { 'content-type': STATUS_LIST_TOKEN_MEDIA_TYPE });
      const stream = (): void => {
        if (res.destroyed) return;
        sent += chunk.byteLength;
        res.write(chunk, (error) => {
          if (!error) stream();
        });
      };
      stream();
    };
    expect(await fetchList('realm-1', 20_000)).toEqual(FAILED);
    expect(sent).toBeLessThan(8 * MAX_STATUS_LIST_TOKEN_BYTES);
    expect(logged).toHaveBeenLastCalledWith(
      expect.objectContaining({ purpose: 'status_list', reason: 'size' }),
      'egress call failed'
    );
  });

  it('a gzip body that grows over the limit', async () => {
    const bomb = gzipSync(Buffer.alloc(MAX_STATUS_LIST_TOKEN_BYTES + 1, 'x'));
    expect(bomb.byteLength).toBeLessThan(MAX_STATUS_LIST_TOKEN_BYTES / 100);
    answer(publicHost, bomb, { headers: { 'content-encoding': 'gzip' } });
    expect(await fetchList()).toEqual(FAILED);
  });

  it('an endpoint that drips its body past the deadline', async () => {
    publicHost.handler = (_req, _body, res) => {
      res.writeHead(200, { 'content-type': STATUS_LIST_TOKEN_MEDIA_TYPE });
      const drip = setInterval(() => res.write('x'), 20);
      res.once('close', () => clearInterval(drip));
    };
    expect(await fetchList('realm-1', 300)).toEqual(FAILED);
    expect(logged).toHaveBeenCalledWith(
      expect.objectContaining({ purpose: 'status_list', reason: 'timeout' }),
      'egress call failed'
    );
  });

  it('a host that does not resolve', async () => {
    net.dns.clear();
    expect(await fetchList()).toEqual(FAILED);
  });
});

describe('fetchStatusList — an egress client without room for the call', () => {
  afterEach(() => {
    network.current = net.transport;
  });

  it.each(['busy', 'timeout'] as const)(
    'says that nothing was sent (%s)',
    async (reason) => {
      network.current = {
        ...net.transport,
        exchange: async () => ({
          kind: 'failed',
          reason,
          message: 'egress to the host failed: no room',
          unsent: true,
        }),
      };
      expect(await fetchList()).toEqual(NOT_SENT);
      expect(logged).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({ purpose: 'status_list', reason }),
        'egress call failed'
      );
    }
  );
});

describe('fetchStatusList — a realm that cannot be named', () => {
  it('fetches nothing for a realm that is gone', async () => {
    expect(await fetchList('realm-3')).toEqual(NOT_SENT);
    expect(net.dialled).toEqual([]);
  });

  it('fetches nothing when the realm cannot be read, and logs it', async () => {
    findRealm.mockRejectedValue(new Error('db down'));
    expect(await fetchList()).toEqual(NOT_SENT);
    expect(net.dialled).toEqual([]);
    expect(logged).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ realmId: 'realm-1' }),
      'failed to fetch a status list; refusing the credential'
    );
  });
});
