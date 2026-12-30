import type { AddressInfo } from 'node:net';
import { connect, type ConnectionOptions, createServer } from 'node:tls';

import { negotiatedTlsGroup } from '@qauth-labs/core-crypto';
import { internalListenerEnvSchema } from '@qauth-labs/server-config';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    REQUEST_TIMEOUT_MS: 60_000,
    REQUEST_ID_HEADER: 'x-request-id',
  },
}));

import {
  createInternalPki,
  eventually,
  type InternalPki,
  type IssuedCredentials,
  type TlsFileDirectory,
  writeTlsFiles,
} from '../../testing/internal-pki';
import {
  createInternalClient,
  type InternalClient,
  InternalClientError,
} from './client';
import { createInternalServer } from './listener';
import {
  internalSecureContextOptions,
  internalTlsGroups,
  readInternalTlsFiles,
} from './tls-files';

/**
 * THE KEY EXCHANGE OF INTERNAL TRAFFIC, over real TLS on loopback (#1188).
 *
 * Both ends of internal traffic are QAuth, so the internal listener and its
 * client pin the hybrid post-quantum X25519MLKEM768: the pair negotiates it,
 * and a peer that offers only the classical X25519 fails the handshake,
 * unless INTERNAL_TLS_ALLOW_X25519_DOWNGRADE lets it in. Node.js reports the
 * negotiated group on the client side only (`getEphemeralKeyInfo`), so each
 * assertion reads it there.
 */

const SIGNER_URI = 'spiffe://qauth.test/signer';
const PROBE_PATH = '/internal/probe';

const PEER_ROLES = internalListenerEnvSchema.parse({
  INTERNAL_PEER_ROLES: JSON.stringify({ 'spiffe://qauth.test/web': 'web' }),
}).INTERNAL_PEER_ROLES;

let pki: InternalPki;
let signer: IssuedCredentials;
let web: IssuedCredentials;
let tlsDirectory: TlsFileDirectory;
const clients: InternalClient[] = [];
const listeners: FastifyInstance[] = [];

/** A listener with the internal TLS files, the downgrade as asked, and one route that names the caller's role. */
async function listener(allowX25519Downgrade: boolean): Promise<{
  readonly server: FastifyInstance;
  readonly url: string;
  readonly port: number;
  readonly warnings: string[];
}> {
  const warnings: string[] = [];
  const logger = {
    level: 'warn',
    fatal: () => undefined,
    error: () => undefined,
    warn: (...args: unknown[]) => {
      warnings.push(
        args
          .map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg)))
          .join(' ')
      );
    },
    info: () => undefined,
    debug: () => undefined,
    trace: () => undefined,
    silent: () => undefined,
    child: () => logger,
  };
  const server = createInternalServer({
    loggerInstance: logger as never,
    peerRoles: PEER_ROLES,
    tls: {
      files: tlsDirectory.files,
      material: readInternalTlsFiles(tlsDirectory.files),
      allowX25519Downgrade,
    },
  });
  server.get(PROBE_PATH, async (request) => ({ peerRole: request.peerRole }));
  await server.listen({ host: '127.0.0.1', port: 0 });
  listeners.push(server);
  const { port } = server.server.address() as AddressInfo;
  return { server, url: `https://127.0.0.1:${port}`, port, warnings };
}

/** The internal client of `url`, as the web role, recording each connection's group. */
function client(
  url: string,
  overrides: Partial<Parameters<typeof createInternalClient>[0]> = {}
): {
  readonly client: InternalClient;
  readonly groups: (string | undefined)[];
} {
  const groups: (string | undefined)[] = [];
  const made = createInternalClient({
    url,
    cert: web.cert,
    key: web.key,
    ca: pki.caPem,
    expectedServerSan: SIGNER_URI,
    onSecureConnection: (socket) => groups.push(negotiatedTlsGroup(socket)),
    ...overrides,
  });
  clients.push(made);
  return { client: made, groups };
}

/**
 * A raw TLS connection to the listener as the web role, with `options` on
 * top, that sends one request: the group it negotiated, read on the client
 * side, what came back, and the handshake errors the listener reported.
 */
async function rawHandshake(
  target: { readonly server: FastifyInstance; readonly port: number },
  options: ConnectionOptions
): Promise<{
  readonly group?: string;
  readonly received: string;
  readonly refusals: string[];
}> {
  const refusals: string[] = [];
  const onRefusal = (error: NodeJS.ErrnoException) =>
    refusals.push(`${error.code ?? ''} ${error.message}`);
  target.server.server.on('tlsClientError', onRefusal);
  try {
    const outcome = await new Promise<{ group?: string; received: string }>(
      (resolve) => {
        let group: string | undefined;
        let received = '';
        const socket = connect({
          host: '127.0.0.1',
          port: target.port,
          ca: pki.caPem,
          cert: web.cert,
          key: web.key,
          checkServerIdentity: () => undefined,
          ...options,
        });
        socket.on('secureConnect', () => {
          group = negotiatedTlsGroup(socket);
          socket.write(
            `GET ${PROBE_PATH} HTTP/1.1\r\nHost: internal\r\nConnection: close\r\n\r\n`
          );
        });
        socket.on('data', (chunk: Buffer) => {
          received += chunk.toString('latin1');
        });
        socket.on('error', () => undefined);
        socket.on('close', () =>
          resolve({ ...(group === undefined ? {} : { group }), received })
        );
      }
    );
    if (outcome.received === '')
      await eventually(async () => refusals.length > 0);
    return { ...outcome, refusals };
  } finally {
    target.server.server.off('tlsClientError', onRefusal);
  }
}

beforeAll(() => {
  pki = createInternalPki();
  signer = pki.issue({ uris: [SIGNER_URI] });
  web = pki.issue({ uris: ['spiffe://qauth.test/web'] });
  tlsDirectory = writeTlsFiles(signer, pki.caPem);
});

afterAll(async () => {
  for (const made of clients) made.close();
  for (const server of listeners) await server.close();
  tlsDirectory.remove();
});

describe('the internal TLS groups', () => {
  it('pin X25519MLKEM768 alone, and rank it first under the downgrade', () => {
    expect(internalTlsGroups()).toBe('X25519MLKEM768');
    expect(internalTlsGroups(false)).toBe('X25519MLKEM768');
    expect(internalTlsGroups(true)).toBe('X25519MLKEM768/X25519');
  });

  it('are the secure context options of internal traffic', () => {
    const material = readInternalTlsFiles(tlsDirectory.files);
    expect(internalSecureContextOptions(material).ecdhCurve).toBe(
      'X25519MLKEM768'
    );
    expect(
      internalSecureContextOptions(material, internalTlsGroups(true)).ecdhCurve
    ).toBe('X25519MLKEM768/X25519');
  });
});

describe('the internal listener and its client', () => {
  it('negotiate X25519MLKEM768', async () => {
    const target = await listener(false);
    const { client: made, groups } = client(target.url);

    const response = await made.request({ method: 'GET', path: PROBE_PATH });

    expect(response.status).toBe(200);
    expect(JSON.parse(response.body.toString())).toEqual({ peerRole: 'web' });
    expect(groups).toEqual(['X25519MLKEM768']);
  });

  it('refuse a client that offers only X25519, and say why', async () => {
    const target = await listener(false);

    const { received, refusals } = await rawHandshake(target, {
      ecdhCurve: 'X25519',
    });

    expect(received).toBe('');
    expect(refusals.join(' ')).toMatch(
      /NO_SUITABLE_KEY_SHARE|no suitable key share/i
    );
    await eventually(async () =>
      target.warnings.some((line) =>
        line.includes('the peer offers no X25519MLKEM768 key exchange')
      )
    );
  });

  it('negotiate X25519MLKEM768 with a client whose first key share is X25519', async () => {
    const target = await listener(false);

    const { group, received } = await rawHandshake(target, {
      ecdhCurve: 'X25519:X25519MLKEM768',
    });

    expect(received).toMatch(/^HTTP\/1\.1 200/);
    expect(group).toBe('X25519MLKEM768');
  });

  it('leave a client pinned to X25519MLKEM768 unable to reach a classical-only server', async () => {
    const classical = createServer({
      cert: signer.cert,
      key: signer.key,
      ca: pki.caPem,
      requestCert: true,
      minVersion: 'TLSv1.3',
      ecdhCurve: 'X25519',
    });
    await new Promise<void>((resolve) =>
      classical.listen(0, '127.0.0.1', resolve)
    );
    try {
      const { port } = classical.address() as AddressInfo;
      const { client: made } = client(`https://127.0.0.1:${port}`);

      const refused = await made
        .request({ method: 'GET', path: PROBE_PATH })
        .catch((caught: unknown) => caught);

      expect(refused).toBeInstanceOf(InternalClientError);
      expect((refused as InternalClientError).code).toBe('unreachable');
    } finally {
      await new Promise<void>((resolve) => classical.close(() => resolve()));
    }
  });
});

describe('INTERNAL_TLS_ALLOW_X25519_DOWNGRADE', () => {
  it('lets a client that offers only X25519 in, over X25519', async () => {
    const target = await listener(true);

    const { group, received } = await rawHandshake(target, {
      ecdhCurve: 'X25519',
    });

    expect(received).toMatch(/^HTTP\/1\.1 200/);
    expect(group).toBe('X25519');
  });

  it('still gives X25519MLKEM768 to a peer that can do it, its first key share X25519 or not', async () => {
    const target = await listener(true);
    const { client: made, groups } = client(target.url, {
      allowX25519Downgrade: true,
    });

    const response = await made.request({ method: 'GET', path: PROBE_PATH });
    const second = await rawHandshake(target, {
      ecdhCurve: 'X25519:X25519MLKEM768',
    });

    expect(response.status).toBe(200);
    expect(groups).toEqual(['X25519MLKEM768']);
    expect(second.group).toBe('X25519MLKEM768');
  });
});
