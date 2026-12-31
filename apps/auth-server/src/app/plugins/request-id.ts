import { randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';

import { isTraceId } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyPluginOptions } from 'fastify';
import fp from 'fastify-plugin';

import { env } from '../../config/env';

/**
 * The public listener's `genReqId` (#1863): the id the caller sent in
 * `headerName`, when it is one a `trace_id` may be (`isTraceId`), and
 * otherwise a UUID. So one id covers a proxy and the server, and it is the same
 * in the answer, the log, the events and the pages: an event has no room for a
 * longer id, and a page shows no other.
 *
 * An id from the caller proves nothing about who sent the request. The admin
 * and internal listeners take none.
 *
 * @param headerName - `REQUEST_ID_HEADER`, in any case
 */
export function callerRequestId(
  headerName: string
): (request: IncomingMessage) => string {
  const name = headerName.toLowerCase();
  return (request) => {
    const sent = request.headers[name];
    return isTraceId(sent) ? sent : randomUUID();
  };
}

/**
 * Request-id propagation plugin (#128).
 *
 * `request.id` comes from the server's `genReqId`: {@link callerRequestId} on
 * the public listener, a UUID on the admin and internal ones. Fastify attaches
 * it to the request-scoped logger as `reqId`, so it appears on every log line
 * for the request automatically.
 *
 * This plugin closes the loop on the response side: it echoes the id back on
 * the outgoing `REQUEST_ID_HEADER` so a caller (and any downstream proxy or log
 * aggregator) can correlate the response — and its logs — with the request.
 */
export const requestIdPlugin = fp<FastifyPluginOptions>(
  async (fastify: FastifyInstance) => {
    const headerName = env.REQUEST_ID_HEADER;

    fastify.addHook('onRequest', async (request, reply) => {
      // `request.id` is the propagated-or-generated id. Setting it early means
      // the header is present even on responses produced by error handlers.
      reply.header(headerName, request.id);
    });

    fastify.log.debug({ headerName }, 'Request-id plugin registered');
  },
  {
    name: '@qauth-labs/request-id',
  }
);

export default requestIdPlugin;
