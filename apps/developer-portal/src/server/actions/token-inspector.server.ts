import type { TokenInspectorAnswer } from '@qauth-labs/ui/interactive';
import { setResponseHeader } from '@tanstack/react-start/server';

import { authServerClient } from '../auth-server-client';
import { readAccessToken } from './session.server';

/**
 * What the portal's server answers an inspection: the inspector's own answer,
 * or that the developer's session is over, which the page answers by sending
 * them to sign in.
 */
export type InspectionAnswer =
  | TokenInspectorAnswer
  | { readonly kind: 'unauthenticated' };

/**
 * Server-only half of the token inspector (#607): the developer's access
 * token is read from the portal's server-side session here and never reaches
 * the browser, and the pasted token goes to the developer API in a request
 * body and nowhere else.
 *
 * The answer is the inspector's, and says no more of a failure than its kind:
 * the API's one 404 is "not issued", a 429 is "limited", and every other
 * failure is "failed", whatever its words, so no message of a failed call
 * reaches the page.
 */
export async function inspectTokenHandler({
  data,
}: {
  data: { token: string };
}): Promise<InspectionAnswer> {
  const accessToken = await readAccessToken();
  if (!accessToken) return { kind: 'unauthenticated' };
  setResponseHeader('Cache-Control', 'no-store');
  const result = await authServerClient.inspectToken(accessToken, data.token);
  if (result.ok) return { kind: 'inspected', inspection: result.data };
  switch (result.error.code) {
    case 'NOT_FOUND':
      return { kind: 'not-issued' };
    case 'RATE_LIMITED':
      return { kind: 'limited' };
    case 'UNAUTHENTICATED':
      return { kind: 'unauthenticated' };
    default:
      return { kind: 'failed' };
  }
}
