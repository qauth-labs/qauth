import { setResponseHeader } from '@tanstack/react-start/server';

import { authServerClient, type CimdValidation, type Result } from '../auth-server-client';
import { UNAUTHENTICATED } from './consents';
import { readAccessToken } from './session.server';

/**
 * Server-only half of the CIMD validator page (#604): the developer's access
 * token is read from the portal's server-side session here and never reaches
 * the browser. The answer depends on the document as it is now, so it is
 * never cached.
 */
export async function validateCimdHandler({
  data,
}: {
  data: { url: string };
}): Promise<Result<CimdValidation>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.validateCimd(token, data.url);
}
