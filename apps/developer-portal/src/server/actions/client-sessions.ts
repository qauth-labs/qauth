import { createServerFn } from '@tanstack/react-start';

import {
  endClientSessionHandler,
  listClientRefreshFamiliesHandler,
  listClientSessionsHandler,
  revokeAllClientAccessHandler,
  revokeClientRefreshFamilyHandler,
} from './client-sessions.server';

/**
 * Server functions for a client's sessions and refresh families (#625): list
 * them a page at a time, revoke one, or revoke all once the developer typed
 * the client's `client_id`. Like `actions/client-secrets.ts`, the developer
 * access token is read from the signed HttpOnly session cookie server-side
 * and never leaves the server.
 */

/** The longest cursor the developer API hands out is far shorter: anything longer is refused here. */
const CURSOR_MAX = 1024;

function stringMember(data: unknown, name: string): string {
  const value =
    typeof data === 'object' && data !== null
      ? (data as Record<string, unknown>)[name]
      : undefined;
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`Invalid input: expected ${name} as text`);
  }
  return value;
}

/** A list's input: the client, and the cursor of the page after the first. */
export function normalizeListInput(data: unknown): {
  clientId: string;
  cursor?: string;
} {
  const clientId = stringMember(data, 'clientId');
  const cursor = (data as { cursor?: unknown }).cursor;
  if (cursor === undefined || cursor === null) return { clientId };
  if (
    typeof cursor !== 'string' ||
    cursor.length === 0 ||
    cursor.length > CURSOR_MAX
  ) {
    throw new Error('Invalid input: expected cursor as text');
  }
  return { clientId, cursor };
}

export function normalizeRevokeFamilyInput(data: unknown): {
  clientId: string;
  familyId: string;
} {
  return {
    clientId: stringMember(data, 'clientId'),
    familyId: stringMember(data, 'familyId'),
  };
}

export function normalizeEndSessionInput(data: unknown): {
  clientId: string;
  sessionId: string;
} {
  return {
    clientId: stringMember(data, 'clientId'),
    sessionId: stringMember(data, 'sessionId'),
  };
}

/**
 * A revocation of all: the client, and its `client_id` as the developer typed
 * it, sent as typed. The developer API compares it with the client's.
 */
export function normalizeRevokeAllInput(data: unknown): {
  clientId: string;
  confirm: string;
} {
  return {
    clientId: stringMember(data, 'clientId'),
    confirm: stringMember(data, 'confirm'),
  };
}

export const listClientRefreshFamiliesFn = createServerFn({ method: 'GET' })
  .validator(normalizeListInput)
  .handler(listClientRefreshFamiliesHandler);

export const revokeClientRefreshFamilyFn = createServerFn({ method: 'POST' })
  .validator(normalizeRevokeFamilyInput)
  .handler(revokeClientRefreshFamilyHandler);

export const listClientSessionsFn = createServerFn({ method: 'GET' })
  .validator(normalizeListInput)
  .handler(listClientSessionsHandler);

export const endClientSessionFn = createServerFn({ method: 'POST' })
  .validator(normalizeEndSessionInput)
  .handler(endClientSessionHandler);

export const revokeAllClientAccessFn = createServerFn({ method: 'POST' })
  .validator(normalizeRevokeAllInput)
  .handler(revokeAllClientAccessHandler);
