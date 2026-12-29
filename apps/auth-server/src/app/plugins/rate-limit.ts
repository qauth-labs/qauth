import rateLimit, { type FastifyRateLimitStoreCtor } from '@fastify/rate-limit';
import RedisStore from '@fastify/rate-limit/store/RedisStore.js';
import { CACHE_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-cache';
import type {
  FastifyInstance,
  FastifyPluginOptions,
  RouteOptions,
} from 'fastify';
import fp from 'fastify-plugin';

import { env } from '../../config/env';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';

declare module 'fastify' {
  interface FastifyContextConfig {
    /**
     * Whether every method of the route's path spends one count of its rate
     * limit: for an endpoint that takes the same request as a `GET` or a
     * `POST`, whose limit is one limit. Set it on each of the path's routes.
     */
    countMethodsTogether?: boolean;
  }
}

/** What the plugin passes a store for a route with a limit of its own: its options, and the route. */
interface RouteLimitOptions {
  readonly routeInfo: Partial<Pick<RouteOptions, 'config' | 'method' | 'url'>>;
}

/** The name a route's requests are counted under: its method, unless it shares a count. */
function countedMethod({
  config,
  method,
}: RouteLimitOptions['routeInfo']): string {
  if (config?.countMethodsTogether === true) return 'ANY';
  // Fastify adds a HEAD route to each GET one, which runs the same handler.
  return method === 'HEAD' ? 'GET' : String(method);
}

/**
 * The package's Redis store, but for what a route's limit counts together. The
 * package counts each method of a path apart, so a limit was one limit for
 * the `GET`, another for the `HEAD` that runs the same handler, and another
 * for the `POST` form of the same endpoint.
 */
function routeCountingStore(
  redis: FastifyInstance['redis']
): FastifyRateLimitStoreCtor {
  return class extends RedisStore {
    constructor() {
      // Neither of the package's options for a caller past its limit is on.
      super(false, false, redis);
    }

    override child(options: object) {
      const { routeInfo } = options as RouteLimitOptions;
      return super.child({
        ...options,
        routeInfo: { ...routeInfo, method: countedMethod(routeInfo) },
      });
    }
  };
}

/**
 * Rate limiting plugin configuration
 * Uses Redis store for distributed rate limiting
 * Applied globally, but can be overridden per-route via config.rateLimit
 * Can be disabled via RATE_LIMIT_ENABLED=false environment variable
 */
export const rateLimitPlugin = fp<FastifyPluginOptions>(
  async (fastify: FastifyInstance) => {
    if (!env.RATE_LIMIT_ENABLED) {
      fastify.log.warn(
        'Rate limiting is DISABLED via RATE_LIMIT_ENABLED=false'
      );
      return;
    }

    const defaultMax = env.RATE_LIMIT_MAX;
    const defaultTimeWindow = env.RATE_LIMIT_WINDOW;

    await fastify.register(rateLimit, {
      max: defaultMax,
      timeWindow: defaultTimeWindow * 1000,
      store: routeCountingStore(fastify.redis),
      // `request.ip` is the TCP peer unless TRUST_PROXY names the proxies
      // allowed to report the client address (see main.ts). Rate-limit and
      // lockout keys use the client's /64 for IPv6 so one allocation shares
      // one bucket, and carry the request's realm (#487), so an address has a
      // bucket per realm; every per-route limit uses the same key.
      keyGenerator: realmRateLimitKey,
    });

    fastify.log.info('Rate limiting plugin registered');
  },
  {
    name: '@qauth-labs/rate-limit',
    dependencies: [CACHE_PLUGIN_NAME],
  }
);
