import { setResponseHeader } from '@tanstack/react-start/server';

import {
  type AddClientSecretInput,
  authServerClient,
  type ClientSecretListData,
  type ClientSecretWithValue,
  type Result,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

export async function listClientSecretsHandler({
  data,
}: {
  data: { clientId: string };
}): Promise<Result<ClientSecretListData>> {
  const token = await readAccessToken();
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
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  const result = await authServerClient.addClientSecret(
    token,
    data.clientId,
    data.input
  );
  // The value is carried once: the browser must never cache it.
  if (result.ok) setResponseHeader('Cache-Control', 'no-store');
  return result;
}

export async function retireClientSecretHandler({
  data,
}: {
  data: { clientId: string; secretId: string };
}): Promise<Result<null>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.retireClientSecret(
    token,
    data.clientId,
    data.secretId
  );
}
