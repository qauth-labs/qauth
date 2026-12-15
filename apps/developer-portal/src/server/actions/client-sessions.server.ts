import { getRequestHeader, setResponseHeader } from '@tanstack/react-start/server';

import {
  authServerClient,
  type ClientAccessRevocation,
  type ClientRefreshFamily,
  type ClientSession,
  type ClientSessionsPage,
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

export async function listClientRefreshFamiliesHandler({
  data,
}: {
  data: { clientId: string; cursor?: string };
}): Promise<Result<ClientSessionsPage<ClientRefreshFamily>>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  // Per-developer data: keep it out of any shared or proxy cache.
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClientRefreshFamilies(token, data.clientId, data.cursor);
}

export async function revokeClientRefreshFamilyHandler({
  data,
}: {
  data: { clientId: string; familyId: string };
}): Promise<Result<null>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.revokeClientRefreshFamily(token, data.clientId, data.familyId);
}

export async function listClientSessionsHandler({
  data,
}: {
  data: { clientId: string; cursor?: string };
}): Promise<Result<ClientSessionsPage<ClientSession>>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listClientSessions(token, data.clientId, data.cursor);
}

export async function endClientSessionHandler({
  data,
}: {
  data: { clientId: string; sessionId: string };
}): Promise<Result<null>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.endClientSession(token, data.clientId, data.sessionId);
}

export async function revokeAllClientAccessHandler({
  data,
}: {
  data: { clientId: string; confirm: string };
}): Promise<Result<ClientAccessRevocation>> {
  const token = readAccessToken();
  if (!token) return UNAUTHENTICATED;
  return authServerClient.revokeAllClientAccess(token, data.clientId, data.confirm);
}
