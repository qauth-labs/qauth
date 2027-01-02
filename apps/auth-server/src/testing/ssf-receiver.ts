import { randomUUID } from 'node:crypto';

import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect, vi } from 'vitest';

import { E2E_REALM_NAME } from './e2e-harness';

/**
 * TEST SUPPORT: a receiver of the Shared Signals transmitter that polls its
 * stream (RFC 8936, #1659), on a server booted with SSF_TRANSMITTER_ENABLED.
 */

export const SSF_ISSUER = 'https://auth.example.com';
export const SSF_VERIFICATION =
  'https://schemas.openid.net/secevent/ssf/event-type/verification';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** A receiver's client and the access token it got with its own credentials. */
export interface PollReceiver {
  readonly id: string;
  readonly clientId: string;
  readonly token: string;
}

/** Turn the default realm's transmitter on, and return the realm's id. */
export async function runTransmitter(app: FastifyInstance): Promise<string> {
  const { rows } = await app.dbPool.query<{ id: string }>(
    'UPDATE realms SET ssf_transmitter_enabled = true WHERE name = $1 RETURNING id::text AS id',
    [E2E_REALM_NAME]
  );
  // The resolver caches realm rows; a test must not wait out its cache.
  app.realmHostCache.clear();
  return defined(rows[0]).id;
}

export async function newPollReceiver(
  app: FastifyInstance,
  realmId: string,
  scopes: string[] = ['ssf:stream']
): Promise<PollReceiver> {
  const clientId = `receiver-${randomUUID()}`;
  const secret = `secret-${randomUUID()}`;
  const client = await app.repositories.oauthClients.create({
    realmId,
    clientId,
    clientSecretHash: await app.passwordHasher.hashPassword(secret),
    tokenEndpointAuthMethod: 'client_secret_post',
    name: 'SSF receiver',
    redirectUris: [],
    scopes,
    grantTypes: ['client_credentials'],
    audience: [SSF_ISSUER],
    enabled: true,
    requirePkce: false,
  });
  const response = await app.inject({
    method: 'POST',
    url: '/oauth/token',
    headers: FORM,
    payload: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: secret,
      scope: scopes.join(' '),
    }).toString(),
  });
  expect(response.statusCode, response.body).toBe(200);
  return {
    clientId,
    id: client.id,
    token: response.json<{ access_token: string }>().access_token,
  };
}

/** A request of the receiver's to `/ssf/`; with no receiver, one without a token. */
export function askSsf(
  app: FastifyInstance,
  who: Pick<PollReceiver, 'token'> | undefined,
  method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE',
  url: string,
  payload?: Record<string, unknown>
): Promise<LightMyRequestResponse> {
  return app.inject({
    method,
    url,
    headers: who === undefined ? {} : { authorization: `Bearer ${who.token}` },
    ...(payload === undefined ? {} : { payload }),
  });
}

/** Create the receiver's stream, a poll stream unless `delivery` says otherwise. */
export async function newPollStream(
  app: FastifyInstance,
  who: PollReceiver,
  delivery?: Record<string, unknown>,
  events: readonly string[] = [SSF_VERIFICATION]
): Promise<string> {
  const response = await askSsf(app, who, 'POST', '/ssf/stream', {
    events_requested: events,
    ...(delivery === undefined ? {} : { delivery }),
  });
  expect(response.statusCode, response.body).toBe(201);
  return response.json<{ stream_id: string }>().stream_id;
}

/** Ask for a verification event on the stream, however recently one was asked for. */
export async function askForEvent(
  app: FastifyInstance,
  realmId: string,
  who: PollReceiver,
  streamId: string,
  state?: string
): Promise<void> {
  // The key of REDIS_KEYS.SSF_VERIFICATION: the interval between two requests.
  await app.redis.del(`ssf:verification:${realmId}:${who.id}`);
  const response = await askSsf(app, who, 'POST', '/ssf/verify', {
    stream_id: streamId,
    ...(state === undefined ? {} : { state }),
  });
  expect(response.statusCode, response.body).toBe(204);
}

/**
 * Resolves once `count` more polls have asked for a place to wait, with what
 * each was told. Call it before the polls: a `wait` holds its place from then
 * on. That a poll has read the stream's SETs is not enough, since it asks for
 * its place only once the read returns.
 */
export async function placesAsked(
  app: Pick<FastifyInstance, 'ssf'>,
  count: number
): Promise<string[]> {
  if (app.ssf === null) throw new Error('the transmitter is off');
  const take = vi.spyOn(app.ssf.polls, 'take');
  try {
    await vi.waitFor(() => expect(take).toHaveBeenCalledTimes(count), {
      timeout: 10_000,
      interval: 20,
    });
    return take.mock.results.map(({ value }) => value.kind);
  } finally {
    take.mockRestore();
  }
}

/** The `jti` of each SET that waits on the stream, oldest event first. */
export async function waitingSets(
  app: Pick<FastifyInstance, 'dbPool'>,
  streamId: string
): Promise<string[]> {
  const { rows } = await app.dbPool.query<{ jti: string }>(
    'SELECT jti::text AS jti FROM ssf_poll_sets WHERE stream_id = $1 ORDER BY jti',
    [streamId]
  );
  return rows.map((row) => row.jti);
}

/** Resolves with the SETs that wait once there are `count`. */
export async function waitForSets(
  app: Pick<FastifyInstance, 'dbPool'>,
  streamId: string,
  count: number
): Promise<string[]> {
  let jtis: string[] = [];
  await vi.waitFor(
    async () => {
      jtis = await waitingSets(app, streamId);
      expect(jtis).toHaveLength(count);
    },
    { timeout: 15_000, interval: 50 }
  );
  return jtis;
}
