import type { FastifySwaggerUiOptions } from '@fastify/swagger-ui';

import {
  probeRateLimitHook,
  type ProbeRateLimitSettings,
} from './helpers/probe-routes';
import { SWAGGER_PREFIX } from './plugins/security-headers';

/**
 * How `main.ts` registers the Swagger UI: under `/docs`, whose routes get the
 * relaxed policy of `plugins/security-headers.ts`, and with a rate limit per
 * client address (#1854).
 *
 * The UI registers on the root server, outside the app, so the app's limiter
 * never sees its routes. Its limit counts in the process's memory, as that of
 * `/health` and `/ready` does, and one count covers every route of the UI: the
 * page, its files and the document it reads.
 */
export function swaggerUiOptions(
  rateLimit: ProbeRateLimitSettings
): FastifySwaggerUiOptions {
  return {
    routePrefix: SWAGGER_PREFIX,
    uiConfig: { docExpansion: 'list', filter: true },
    uiHooks: { onRequest: probeRateLimitHook(rateLimit) },
  };
}
