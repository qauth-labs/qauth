import {
  createTlsKeyExchangeRecorder,
  PREFERRED_TLS_GROUPS,
} from '@qauth-labs/core-crypto';
import Redis, { type RedisOptions } from 'ioredis';

import type { CacheClient, Logger, RedisConfig } from '../types';

export type { CacheClient, Logger, RedisConfig };

/**
 * Default Redis configuration values
 */
export const DEFAULT_REDIS_CONFIG: Partial<RedisConfig> = {
  host: 'localhost',
  port: 6379,
  db: 0,
  maxRetriesPerRequest: 3,
  connectTimeout: 10000,
  commandTimeout: 5000,
  lazyConnect: true,
};

/**
 * Create a new Redis connection instance with the given configuration
 *
 * @param config - Redis configuration with connection settings
 * @returns Redis client instance
 *
 * @example
 * ```typescript
 * const redis = createRedisConnection({
 *   url: 'redis://localhost:6379/0',
 *   lazyConnect: true,
 * });
 *
 * // Or with individual settings
 * const redis = createRedisConnection({
 *   host: 'localhost',
 *   port: 6379,
 *   password: 'secret',
 *   db: 0,
 * });
 *
 * // Use the client
 * await redis.set('key', 'value');
 * const value = await redis.get('key');
 *
 * // Close when done
 * await redis.quit();
 * ```
 */
export function createRedisConnection(config: RedisConfig): CacheClient {
  // Merge with defaults (url takes precedence if provided)
  const mergedConfig: RedisConfig = {
    ...DEFAULT_REDIS_CONFIG,
    ...config,
  };

  // Logger defaults to `console` so existing callers keep working unchanged.
  const logger: Logger = mergedConfig.logger ?? console;

  // Build ioredis options
  const redisOptions: RedisOptions = {};

  // If URL is provided, use it
  if (mergedConfig.url) {
    // ioredis accepts URL as the first argument to constructor
    // We'll pass it through the options
    Object.assign(redisOptions, {
      host: undefined,
      port: undefined,
    });
  } else {
    // Use individual connection settings
    redisOptions.host = mergedConfig.host;
    redisOptions.port = mergedConfig.port;
    if (mergedConfig.password) {
      redisOptions.password = mergedConfig.password;
    }
    redisOptions.db = mergedConfig.db;
  }

  // Connection settings
  redisOptions.maxRetriesPerRequest = mergedConfig.maxRetriesPerRequest;
  redisOptions.connectTimeout = mergedConfig.connectTimeout;
  redisOptions.commandTimeout = mergedConfig.commandTimeout;
  redisOptions.lazyConnect = mergedConfig.lazyConnect;
  // Reconnection keeps ioredis's own strategy: since 6.0 an exponential
  // backoff from 50 ms capped at 5 s, with up to 199 ms of jitter, and TCP
  // keep-alive probes after 30 s of quiet (#799).

  // ioredis 6 opens each connection with `HELLO 3`, which carries the
  // credentials, and falls back to RESP2 when the server answers NOPROTO or
  // an unknown command; the Redis 7 QAuth needs speaks RESP3. The replies
  // keep their RESP2 shapes, which every reader here assumes: a map as a flat
  // `[key, value, …]` list, a double such as a ZSCORE as a string. Pinned, so
  // a later default cannot change them. One shape still differs: a script
  // that returns a Lua `false` answers 0 over RESP3 where RESP2 answered nil.
  // The scripts QAuth runs return numbers, strings and lists of them, never a
  // Lua boolean, so their replies do not depend on the protocol.
  redisOptions.replyMapping = 'legacy';

  // A `rediss://` URL speaks TLS: the key exchange prefers the hybrid
  // post-quantum X25519MLKEM768 (#1188). Set only then, as a `tls` option
  // turns TLS on whatever the URL says.
  if (mergedConfig.url?.startsWith('rediss://') === true) {
    redisOptions.tls = { ecdhCurve: PREFERRED_TLS_GROUPS };
  }

  // Create Redis instance
  const redis = mergedConfig.url
    ? new Redis(mergedConfig.url, redisOptions)
    : new Redis(redisOptions);

  // Over TLS, the group each connection's key exchange negotiated: logged
  // once, and again only when the server's answer changes; a classical one
  // is a warning.
  const recordKeyExchange = createTlsKeyExchangeRecorder('Redis', {
    info: (message) => logger.info(message),
    warn: (message) => logger.warn(message),
  });

  // Connection event handlers for logging
  redis.on('connect', () => {
    logger.info('Redis: Connected');
    recordKeyExchange(redis.stream);
  });

  redis.on('ready', () => {
    logger.info('Redis: Ready to accept commands');
  });

  redis.on('error', (error) => {
    logger.error('Redis: Connection error:', error);
  });

  redis.on('close', () => {
    logger.info('Redis: Connection closed');
  });

  redis.on('reconnecting', () => {
    logger.info('Redis: Reconnecting...');
  });

  redis.on('end', () => {
    logger.info('Redis: Connection ended');
  });

  return redis;
}

/**
 * Test Redis connection
 *
 * @param redis - Redis client instance to test
 * @param logger - Optional logger for diagnostics (defaults to `console`)
 * @returns true if connection is successful, false otherwise
 */
export async function testRedisConnection(
  redis: CacheClient,
  logger: Logger = console
): Promise<boolean> {
  try {
    // Connect if not already connected (lazyConnect: true)
    if (redis.status === 'wait') {
      await redis.connect();
    }
    await redis.ping();
    return true;
  } catch (error) {
    logger.error('Redis connection test failed:', error);
    return false;
  }
}

/**
 * Check if Redis is connected
 *
 * @param redis - Redis client instance to check
 * @returns true if connected and ready, false otherwise
 */
export function isRedisConnected(redis: CacheClient): boolean {
  return redis.status === 'ready';
}

/**
 * Close Redis connection
 *
 * A ready client sends `QUIT`, so the replies still due arrive first. Any
 * other client (reconnecting to a Redis that went away, or never connected)
 * is dropped at once, failing the commands it queued meanwhile: its `QUIT`
 * would wait behind them for the reconnect backoff and then fail with them
 * once the client gives up on them (`MaxRetriesPerRequestError`), failing
 * the shutdown that called it (#799).
 *
 * @param redis - Redis client instance to close
 */
export async function closeRedis(redis: CacheClient): Promise<void> {
  if (redis.status !== 'ready') {
    redis.disconnect();
    return;
  }
  try {
    await redis.quit();
  } catch {
    // The connection went down while `QUIT` waited: drop it.
    redis.disconnect();
  }
}
