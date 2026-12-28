/** The package's Redis store, which `rate-limit.ts` extends: shipped without types of its own. */
declare module '@fastify/rate-limit/store/RedisStore.js' {
  import type { FastifyRateLimitStore } from '@fastify/rate-limit';
  import type { FastifyInstance } from 'fastify';

  export default class RedisStore implements FastifyRateLimitStore {
    constructor(
      continueExceeding: boolean,
      exponentialBackoff: boolean,
      redis: FastifyInstance['redis'],
      key?: string
    );
    incr: FastifyRateLimitStore['incr'];
    read: NonNullable<FastifyRateLimitStore['read']>;
    decr: NonNullable<FastifyRateLimitStore['decr']>;
    /** `options.routeInfo` is the route: its method and URL name the count. */
    child(options: object): FastifyRateLimitStore;
  }
}
