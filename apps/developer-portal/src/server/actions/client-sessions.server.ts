import { setResponseHeader } from '@tanstack/react-start/server';

import {
  authServerClient,
  type ClientAccessRevocation,
  type ClientRefreshFamily,
  type ClientSession,
  type ClientSessionsPage,
  type Result,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

export async function listClientRefreshFamiliesHandler({
  data,
}: {
  data: { clientId: string; cursor?: string };
}): Promise<Result<ClientSessionsPage<ClientRefreshFamily>>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  // Per-developer data: keep it out of any shared or proxy cache.
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClientRefreshFamilies(
    token,
    data.clientId,
    data.cursor
  );
}

export async function revokeClientRefreshFamilyHandler({
  data,
}: {
  data: { clientId: string; familyId: string };
}): Promise<Result<null>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.revokeClientRefreshFamily(
    token,
    data.clientId,
    data.familyId
  );
}

export async function listClientSessionsHandler({
  data,
}: {
  data: { clientId: string; cursor?: string };
}): Promise<Result<ClientSessionsPage<ClientSession>>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClientSessions(token, data.clientId, data.cursor);
}

export async function endClientSessionHandler({
  data,
}: {
  data: { clientId: string; sessionId: string };
}): Promise<Result<null>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.endClientSession(
    token,
    data.clientId,
    data.sessionId
  );
}

export async function revokeAllClientAccessHandler({
  data,
}: {
  data: { clientId: string; confirm: string };
}): Promise<Result<ClientAccessRevocation>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.revokeAllClientAccess(
    token,
    data.clientId,
    data.confirm
  );
}
