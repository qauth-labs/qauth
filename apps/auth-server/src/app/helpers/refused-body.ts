import {
  InvalidClientError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { clientAuthenticationFields } from '../schemas/oauth';
import { authenticateClientRequest } from './client-authentication';
import { requestRealm } from './request-realm';
import type { UnauthenticatedRequests } from './unauthenticated-requests';

/** The client authentication fields of a body the route's schema refused. */
const refusedBodyClientSchema = z.object(clientAuthenticationFields);

/**
 * Count a request whose body the schema refused by who sent it, as any other
 * request: a backend passes on values its visitors chose (a `code`, a token to
 * exchange or to revoke), so a client that proves its credential is not counted
 * for one. The answer is the schema's own either way. Without such a client the
 * request is left to the route's `onError`, which counts it once. A check the
 * server could not make (a full queue, a fault) says nothing of the caller, and
 * counts nothing. A refused credential leaves its event, through
 * `recordRefusal`, as in the handler.
 */
export async function countRefusedBody(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  unauthenticated: UnauthenticatedRequests,
  recordRefusal: (err: InvalidClientError) => Promise<void>
): Promise<void> {
  const presented = refusedBodyClientSchema.safeParse(request.body);
  if (!presented.success) return;
  let checked = false;
  try {
    const client = await authenticateClientRequest(
      fastify,
      requestRealm(request),
      request,
      presented.data,
      {
        allowPublic: false,
        beforeUnprovenClient: () => unauthenticated.count(request, reply),
        beforeCredentialCheck: async (found) => {
          await unauthenticated.beforeCredentialCheck(request, reply, found);
          checked = true;
        },
      }
    );
    await unauthenticated.authenticated(request, reply, client);
  } catch (err) {
    // Past the count: refused as such.
    if (err instanceof TooManyRequestsError) throw err;
    if (!(err instanceof InvalidClientError)) {
      unauthenticated.leaveOut(request);
      return;
    }
    if (checked) await recordRefusal(err);
  }
}
