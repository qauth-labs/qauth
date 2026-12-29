import { setResponseHeader } from '@tanstack/react-start/server';

import {
  authServerClient,
  type ClientWithSecret,
  type CreateClientInput,
  type OAuthClient,
  type Result,
  type UpdateClientInput,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

export async function listClientsHandler(): Promise<
  Result<{ clients: OAuthClient[] }>
> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  // Client config is not secret, but it is per-developer; keep it out of any
  // shared/proxy cache for consistency with the secret-bearing responses.
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClients(token);
}

// ---------------------------------------------------------------------------
// Get one
// ---------------------------------------------------------------------------

export async function getClientHandler({
  data,
}: {
  data: { id: string };
}): Promise<Result<OAuthClient>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.getClient(token, data.id);
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

export async function createClientHandler({
  data,
}: {
  data: CreateClientInput;
}): Promise<Result<ClientWithSecret>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  const result = await authServerClient.createClient(token, data);
  // Secret-bearing responses are no-store; the browser must never cache them.
  if (result.ok) setResponseHeader('Cache-Control', 'no-store');
  return result;
}

// ---------------------------------------------------------------------------
// Update (PATCH)
// ---------------------------------------------------------------------------

export async function updateClientHandler({
  data,
}: {
  data: { id: string; patch: UpdateClientInput; ifMatch?: string };
}): Promise<Result<OAuthClient>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.updateClient(
    token,
    data.id,
    data.patch,
    data.ifMatch
  );
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

export async function deleteClientHandler({
  data,
}: {
  data: { id: string };
}): Promise<Result<null>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.deleteClient(token, data.id);
}
