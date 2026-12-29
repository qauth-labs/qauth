import { JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

/**
 * The token's `sub`: a user of the request's realm once the account API's
 * guard passed. A missing one is an invariant broken, refused as a bad token
 * rather than trusted.
 */
export function tokenUserIdOf(request: FastifyRequest): string {
  const sub = request.jwtPayload?.sub;
  if (!sub) throw new JWTInvalidError('Missing JWT payload');
  return sub;
}

/** A browser session's id, as `sid` carries it: a lowercase UUID. */
const SESSION_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The session the token came through: its `sid`, when it names one. */
export function tokenSessionIdOf(request: FastifyRequest): string | undefined {
  const sid = request.jwtPayload?.sid;
  if (typeof sid !== 'string') return undefined;
  const normalised = sid.toLowerCase();
  return SESSION_ID.test(normalised) ? normalised : undefined;
}
