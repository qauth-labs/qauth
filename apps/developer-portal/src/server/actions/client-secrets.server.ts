import { getRequestHeader, setResponseHeader } from '@tanstack/react-start/server';

import {
  type AddClientSecretInput,
  authServerClient,
  type ClientSecretListData,
  type ClientSecretWithValue,
  type Result,
} from '../auth-server-client';
import { readSessionCookie } from '../session-cookie';
import { UNAUTHENTICATED } from './clients';

/**
 * Read the developer's access token from the signed, HttpOnly session cookie.
 * Identical to the helper in `actions/clients.server.ts`; kept local so this
 * module is self-contained.
 */
function readAccessToken(): string | null {
  const session = readSessionCookie(getRequestHeader('cookie'));
  if (!session || Date.now() >= session.expiresAt) return null;
  return session.accessToken;
}

export async function listClientSecretsHandler({
  data,
}: {
  data: { clientId: string };
}): Promise<Result<ClientSecretListData>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  // Per-developer data: keep it out of any shared or proxy cache.
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClientSecrets(token, data.clientId);
}

export async function addClientSecretHandler({
  data,
}: {
  data: { clientId: string; input: AddClientSecretInput };
}): Promise<Result<ClientSecretWithValue>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  const result = await authServerClient.addClientSecret(token, data.clientId, data.input);
  // The value is carried once: the browser must never cache it.
  if (result.ok) setResponseHeader('Cache-Control', 'no-store');
  return result;
}

export async function retireClientSecretHandler({
  data,
}: {
  data: { clientId: string; secretId: string };
}): Promise<Result<null>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.retireClientSecret(token, data.clientId, data.secretId);
}
