import { afterEach, describe, expect, it, vi } from 'vitest';

import type { CacheClient, Logger } from '../types';
import { closeRedis, createRedisConnection } from './redis';

function createSpyLogger(): Logger {
  return {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn(),
  };
}

describe('createRedisConnection logger injection (F-13)', () => {
  let client: CacheClient | undefined;

  afterEach(() => {
    // lazyConnect keeps the socket closed, but disconnect() is safe regardless
    // and prevents background reconnect timers from leaking between tests.
    client?.disconnect();
    client = undefined;
  });

  it('routes connection-event diagnostics through the injected logger', () => {
    const logger = createSpyLogger();
    // lazyConnect (default) means no socket is opened by construction.
    client = createRedisConnection({ host: '127.0.0.1', port: 6379, logger });

    client.emit('connect');
    client.emit('ready');
    client.emit('reconnecting');
    client.emit('close');
    client.emit('end');
    client.emit('error', new Error('boom'));

    expect(logger.info).toHaveBeenCalled();
    expect(logger.error).toHaveBeenCalledWith(
      'Redis: Connection error:',
      expect.any(Error)
    );
  });
});

describe('createRedisConnection reply shapes (#799)', () => {
  it('keeps the RESP2 reply shapes over RESP3, from a URL or from separate settings', () => {
    const fromUrl = createRedisConnection({
      url: 'redis://cache.example.test:6379/0',
    });
    const fromHost = createRedisConnection({ host: '127.0.0.1', port: 6379 });

    expect(fromUrl.options.replyMapping).toBe('legacy');
    expect(fromHost.options.replyMapping).toBe('legacy');
    fromUrl.disconnect();
    fromHost.disconnect();
  });
});

describe('closeRedis (#799)', () => {
  it('drops a client that cannot reach Redis at once, failing what it queued', async () => {
    // Port 1 refuses: the client keeps reconnecting, its commands queued.
    const client = createRedisConnection({
      host: '127.0.0.1',
      port: 1,
      logger: createSpyLogger(),
    });
    const queued = client.get('key').then(
      () => 'answered',
      (error: Error) => error.message
    );
    await new Promise((resolve) => client.once('reconnecting', resolve));

    await closeRedis(client);

    expect(client.status).toBe('end');
    expect(await queued).toBe('Connection is closed.');
  });

  it('closes a client that never connected, without connecting it', async () => {
    const client = createRedisConnection({
      host: '127.0.0.1',
      port: 1,
      logger: createSpyLogger(),
    });

    await closeRedis(client);

    expect(client.status).toBe('end');
  });
});

describe('createRedisConnection TLS key exchange (#1188)', () => {
  let client: CacheClient | undefined;

  afterEach(() => {
    client?.disconnect();
    client = undefined;
  });

  it('prefers X25519MLKEM768 on a rediss:// URL, and leaves TLS off on redis://', () => {
    const tls = createRedisConnection({
      url: 'rediss://cache.example.test:6380/0',
    });
    const plain = createRedisConnection({
      url: 'redis://cache.example.test:6379/0',
    });

    expect(tls.options.tls).toEqual({
      ecdhCurve: '*X25519MLKEM768:*X25519:P-256:P-384:P-521',
    });
    expect(plain.options.tls).toBeUndefined();
    tls.disconnect();
    plain.disconnect();
  });

  it('logs the group each connection negotiated, warning of a classical one', () => {
    const logger = createSpyLogger();
    client = createRedisConnection({
      url: 'rediss://cache.example.test:6380/0',
      logger,
    });
    const connectOver = (info: unknown) => {
      Object.defineProperty(client, 'stream', {
        value: { getEphemeralKeyInfo: () => info },
        configurable: true,
      });
      client?.emit('connect');
    };

    connectOver({ type: 'TLSGroup', name: 'X25519MLKEM768' });
    connectOver({ type: 'TLSGroup', name: 'X25519MLKEM768' });
    connectOver({ type: 'ECDH', name: 'X25519', size: 253 });

    expect(logger.info).toHaveBeenCalledWith(
      'Redis: TLS key exchange X25519MLKEM768, hybrid post-quantum'
    );
    expect(
      vi
        .mocked(logger.info)
        .mock.calls.filter(([line]) => String(line).includes('key exchange'))
    ).toHaveLength(1);
    expect(logger.warn).toHaveBeenCalledTimes(1);
    expect(String(vi.mocked(logger.warn).mock.calls[0]?.[0])).toMatch(
      /^Redis: TLS key exchange X25519, classical only/
    );
  });
});
