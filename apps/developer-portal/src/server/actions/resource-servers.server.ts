import { setResponseHeader } from '@tanstack/react-start/server';

import {
  authServerClient,
  type CreateResourceServerInput,
  type ResourceServer,
  type ResourceServerListData,
  type Result,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

/**
 * Server-only half of the resource server pages (#605): the developer's
 * access token is read from the portal's server-side session here and never
 * reaches the browser. The answers are the developer's own, so no shared
 * cache keeps them.
 */

export async function listResourceServersHandler(): Promise<
  Result<ResourceServerListData>
> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.listResourceServers(token);
}

export async function getResourceServerHandler({
  data,
}: {
  data: { id: string };
}): Promise<Result<ResourceServer>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.getResourceServer(token, data.id);
}

export async function createResourceServerHandler({
  data,
}: {
  data: CreateResourceServerInput;
}): Promise<Result<ResourceServer>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  return authServerClient.createResourceServer(token, data);
}
