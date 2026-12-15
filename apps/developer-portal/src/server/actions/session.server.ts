import { getRequest } from '@tanstack/react-start/server';

import { portalAuth } from '../portal-auth';

/**
 * The developer's access token for this request (#710): the token of the
 * portal session the request's cookie names, read from the server's session
 * store and refreshed there when it is due. `null` when the cookie names no
 * live session, the realm refused its refresh token, or sign-in is not set
 * up. The cookie carries a session id alone: the token never leaves the
 * server, and every developer API call is made from these server functions
 * with `Authorization: Bearer <token>`.
 */
export async function readAccessToken(): Promise<string | null> {
  const auth = portalAuth();
  if (auth === undefined) return null;
  return (await auth.accessToken(getRequest())) ?? null;
}
