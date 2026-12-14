import { createServerFn } from '@tanstack/react-start';

import type { AddClientSecretInput } from '../auth-server-client';
import {
  addClientSecretHandler,
  listClientSecretsHandler,
  retireClientSecretHandler,
} from './client-secrets.server';

/**
 * Server functions for a confidential client's secrets (#606): one or two at
 * a time, so a secret rotates with no downtime. Like `actions/api-keys.ts`, the
 * developer access token is read from the signed HttpOnly session cookie
 * server-side and never leaves the server. The value of a new secret is
 * returned to the browser once and is never persisted here.
 */

/** The auth server's cap on a secret's label (1..64, no control characters). */
const LABEL_MAX = 64;

/** Control characters, which a label may not hold. */
// eslint-disable-next-line no-control-regex
const CONTROL = /\p{Cc}/u;

export class SecretInputError extends Error {}

function normalizeClientId(data: unknown): { clientId: string } {
  if (
    typeof data !== 'object' ||
    data === null ||
    typeof (data as { clientId?: unknown }).clientId !== 'string'
  ) {
    throw new Error('Invalid input: expected { clientId: string }');
  }
  return { clientId: (data as { clientId: string }).clientId };
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------

export const listClientSecretsFn = createServerFn({ method: 'GET' })
  .validator(normalizeClientId)
  .handler(listClientSecretsHandler);

// ---------------------------------------------------------------------------
// Add (one-time value)
// ---------------------------------------------------------------------------

export function normalizeAddClientSecretInput(data: unknown): {
  clientId: string;
  input: AddClientSecretInput;
} {
  const { clientId } = normalizeClientId(data);
  const label = (data as { label?: unknown }).label;
  if (label === undefined || label === null) return { clientId, input: {} };
  if (typeof label !== 'string') throw new SecretInputError('The label must be text.');
  const trimmed = label.trim();
  // An empty label leaves the naming to the server: `Secret` and the day.
  if (trimmed.length === 0) return { clientId, input: {} };
  if (trimmed.length > LABEL_MAX) {
    throw new SecretInputError(`The label must be at most ${LABEL_MAX} characters.`);
  }
  if (CONTROL.test(trimmed)) {
    throw new SecretInputError('The label may not hold control characters.');
  }
  return { clientId, input: { label: trimmed } };
}

export const addClientSecretFn = createServerFn({ method: 'POST' })
  .validator(normalizeAddClientSecretInput)
  .handler(addClientSecretHandler);

// ---------------------------------------------------------------------------
// Retire
// ---------------------------------------------------------------------------

export function normalizeRetireClientSecretInput(data: unknown): {
  clientId: string;
  secretId: string;
} {
  const { clientId } = normalizeClientId(data);
  const secretId = (data as { secretId?: unknown }).secretId;
  if (typeof secretId !== 'string') {
    throw new Error('Invalid input: expected { clientId: string, secretId: string }');
  }
  return { clientId, secretId };
}

export const retireClientSecretFn = createServerFn({ method: 'POST' })
  .validator(normalizeRetireClientSecretInput)
  .handler(retireClientSecretHandler);
