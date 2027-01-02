import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import { JWTExpiredError, JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { decodeProtectedHeader } from 'jose';

import { assertSubjectOfRealm } from './family-token';
import { requestRealm } from './request-realm';
import { isJtiRevoked } from './token-revocation';

/**
 * Whether the key that signed the request's token is still not denied. `false`
 * too while this node's copy of the denylist is not current.
 */
function signingKeyStands(request: FastifyRequest): boolean {
  const { keyDenylist, jwtUtils } = request.server;
  if (!keyDenylist) return true;
  const credential = jwtUtils.extractCredentialFromHeader(
    request.headers.authorization
  );
  const kid = credential && decodeProtectedHeader(credential.token).kid;
  return (
    typeof kid === 'string' &&
    keyDenylist.isCurrent() &&
    !keyDenylist.isDenied(requestRealm(request).id, kid)
  );
}

/**
 * Refuse a user's token that the family guard accepted before the body of its
 * request was read, and that holds no more: for a route whose guard runs in
 * `preParsing`, right before it writes (#1675). A body takes as long to arrive as
 * its sender likes, so the token may have expired or been revoked since, its
 * signing key denied, its account disabled or its client suspended. Each is refused
 * as the guard refuses it. The DPoP proof is single use and was spent there, so
 * it is not checked again. The admin API does the same for its own callers
 * (`adminAuthorityAgain`).
 *
 * @throws JWTExpiredError or JWTInvalidError
 */
export async function assertFamilyTokenStands(
  request: FastifyRequest
): Promise<void> {
  const claims = request.jwtPayload;
  if (claims?.sub === undefined)
    throw new Error('a token is checked again only after its guard');
  if (claims.exp === undefined || claims.exp * 1000 <= Date.now())
    throw new JWTExpiredError();
  if (
    !signingKeyStands(request) ||
    (await isJtiRevoked(request.server, claims.jti))
  ) {
    throw new JWTInvalidError('Token has been revoked');
  }
  await assertSubjectOfRealm(
    request,
    claims as JWTPayload & { sub: string },
    new Set(['user'])
  );
}
