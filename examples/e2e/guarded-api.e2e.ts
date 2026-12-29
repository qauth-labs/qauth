import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';

import { buildGuardedApi } from '../guarded-api/src/app.js';
import { clientCredentialsToken } from './http.js';

/**
 * examples/guarded-api against the stack: a service gets a token for the API
 * with client_credentials, and the API answers by the token's scopes.
 */
const stack = inject('stack');
let app: FastifyInstance;

beforeAll(async () => {
  app = await buildGuardedApi({ issuer: stack.issuer, resource: stack.apiUrl });
  await app.listen({
    host: '127.0.0.1',
    port: Number(new URL(stack.apiUrl).port),
  });
});

afterAll(async () => {
  await app?.close();
});

const token = (scope: string) =>
  clientCredentialsToken({
    issuer: stack.issuer,
    clientId: stack.apiCaller.clientId,
    clientSecret: stack.apiCaller.clientSecret,
    resource: stack.apiUrl,
    scope,
  });

const call = (path: string, accessToken?: string, init: RequestInit = {}) =>
  fetch(`${stack.apiUrl}${path}`, {
    ...init,
    headers: {
      ...(accessToken === undefined
        ? {}
        : { authorization: `Bearer ${accessToken}` }),
      ...(init.body === undefined
        ? {}
        : { 'content-type': 'application/json' }),
    },
  });

describe('the guarded API', () => {
  it('serves its protected resource metadata (RFC 9728)', async () => {
    const response = await fetch(
      `${stack.apiUrl}/.well-known/oauth-protected-resource`
    );
    expect(response.status).toBe(200);
    const metadata = (await response.json()) as Record<string, unknown>;
    expect(metadata['resource']).toBe(stack.apiUrl);
    expect(metadata['authorization_servers']).toEqual([stack.issuer]);
    expect(metadata['scopes_supported']).toEqual(['notes:read', 'notes:write']);
  });

  it('answers a request without a token with a challenge that names its metadata', async () => {
    const response = await call('/notes');
    expect(response.status).toBe(401);
    const challenge = response.headers.get('www-authenticate') ?? '';
    expect(challenge).toMatch(/^(Bearer|DPoP) /);
    expect(challenge).toContain(
      `resource_metadata="${stack.apiUrl}/.well-known/oauth-protected-resource"`
    );
  });

  it('refuses a token that is not QAuth’s', async () => {
    const response = await call('/notes', 'not-a-token');
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('invalid_token');
  });

  it('reads with notes:read and refuses a write without notes:write', async () => {
    const accessToken = await token('notes:read');
    const read = await call('/notes', accessToken);
    expect(read.status).toBe(200);
    expect(await read.json()).toEqual({ notes: [] });

    const write = await call('/notes', accessToken, {
      method: 'POST',
      body: JSON.stringify({ text: 'refused' }),
    });
    expect(write.status).toBe(403);
    expect(write.headers.get('www-authenticate')).toContain(
      'error="insufficient_scope"'
    );
  });

  it('writes with notes:write, and names the caller', async () => {
    const accessToken = await token('notes:read notes:write');
    const write = await call('/notes', accessToken, {
      method: 'POST',
      body: JSON.stringify({ text: 'hello from client_credentials' }),
    });
    expect(write.status).toBe(201);

    const notes = (await (await call('/notes', accessToken)).json()) as {
      notes: { text: string }[];
    };
    expect(notes.notes.map((note) => note.text)).toEqual([
      'hello from client_credentials',
    ]);

    const whoami = (await (
      await call('/whoami', accessToken)
    ).json()) as Record<string, unknown>;
    expect(whoami['clientId']).toBe(stack.apiCaller.clientId);
    expect(whoami['actors']).toEqual([]);
    expect(whoami['dpopBound']).toBe(false);
  });
});
