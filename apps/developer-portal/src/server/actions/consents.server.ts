import { setResponseHeader } from '@tanstack/react-start/server';

import { authServerClient, type ConsentListData, type Result } from '../auth-server-client';
import { UNAUTHENTICATED } from './consents';
import { readAccessToken } from './session.server';

/**
 * Server-only half of the consent screen (issue #366).
 *
 * The page this backs used to `fetch()` the auth-server straight from the
 * browser with `credentials: 'include'`, betting on a `__Host-qauth_session`
 * cookie a portal user never has — and which `SameSite=Lax` would not have sent
 * cross-origin anyway, behind a production CORS policy that refuses the request
 * outright. Routing it through a server function puts consents on the same
 * footing as every other portal feature: the developer's access token is read
 * from the portal's server-side session here and never reaches the browser.
 */
export async function listConsentsHandler(): Promise<Result<ConsentListData>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  // Which applications a developer has authorized is per-user data; keep it out
  // of any shared or proxy cache, matching the client-management handlers.
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listConsents(token);
}

export async function revokeConsentHandler({
  data,
}: {
  data: { id: string };
}): Promise<Result<null>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.revokeConsent(token, data.id);
}
