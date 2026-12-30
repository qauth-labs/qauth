import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';

import rateLimit from '@fastify/rate-limit';
import { SsfPollWaits } from '@qauth-labs/fastify-plugin-ssf';
import Fastify, {
  type FastifyInstance,
  type FastifyRequest,
  type LightMyRequestResponse,
} from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The error handler's logger imports `config/env`, which validates the
// required environment at module load.
vi.mock('../../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    DEFAULT_REALM_NAME: 'master',
  },
}));

import { SSF_POLL_RECEIVER_LIMIT } from '../../helpers/ssf-poll';
import errorHandler from '../../plugins/error-handler';
import ssfRoutes from './index';

/**
 * THE POLL ENDPOINT (RFC 8936, #1659) over a repository in memory: what a poll
 * is answered with, when it waits and what ends the wait. The SQL, the signing
 * and the whole way from an event are held by `ssf-poll.integration.test.ts`.
 */

const REALM_ID = '0192a000-0000-7000-8000-000000000001';
const STREAM_ID = '0192a000-0000-7000-8000-0000000000aa';
const ISSUER = 'https://auth.example.com';
const POLL = 'urn:ietf:rfc:8936';
const URL_OF_STREAM = `/ssf/poll/${STREAM_ID}`;

interface StoredSet {
  readonly jti: string;
  readonly compactSet: string;
  readonly pqcSignatures: Record<string, string> | null;
}

const set = (jti: string, signatures: StoredSet['pqcSignatures'] = null) => ({
  jti,
  compactSet: `h.${jti}.s`,
  pqcSignatures: signatures,
});

const apps: FastifyInstance[] = [];

afterEach(async () => {
  vi.useRealTimers();
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

async function buildApp(
  options: {
    sets?: StoredSet[];
    maxWaiting?: number;
    deliveryMethod?: string;
  } = {}
) {
  const app = Fastify({ logger: false });
  apps.push(app);
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  await app.register(errorHandler);
  await app.register(rateLimit, { max: 10_000, timeWindow: 60_000 });

  /** What waits on the stream. */
  const waiting = [...(options.sets ?? [])];
  const end = (jtis: readonly string[]) => {
    const before = waiting.length;
    for (const jti of jtis) {
      const at = waiting.findIndex((entry) => entry.jti === jti);
      if (at >= 0) waiting.splice(at, 1);
    }
    return before - waiting.length;
  };
  const pollSets = {
    read: vi.fn(async (_key: unknown, limit: number) => ({
      sets: waiting
        .slice(0, limit)
        .map(({ jti, compactSet, pqcSignatures }) => ({
          jti,
          compactSet,
          hybrid: pqcSignatures !== null,
        })),
      moreAvailable: waiting.length > limit,
    })),
    signatures: vi.fn(
      async (_streamId: string, jtis: readonly string[]) =>
        new Map(
          waiting
            .filter(({ jti }) => jtis.includes(jti))
            .map(({ jti, pqcSignatures }) => [jti, pqcSignatures])
        )
    ),
    acknowledge: vi.fn(async (_streamId: string, jtis: readonly string[]) =>
      end(jtis)
    ),
    fail: vi.fn(async (_streamId: string, errors: readonly { jti: string }[]) =>
      end(errors.map((error) => error.jti))
    ),
    streamsWithSets: vi.fn(async (streamIds: readonly string[]) =>
      waiting.length > 0 ? streamIds : []
    ),
  };
  const polls = new SsfPollWaits({
    streamsWithSets: pollSets.streamsWithSets,
    maxWaiting: options.maxWaiting ?? 10,
    log: { warn: vi.fn() },
  });
  app.addHook('preClose', async () => polls.close());
  const setex = vi.fn(async () => 'OK');
  // Redis answers -2 for a key it does not hold.
  const ttl = vi.fn(async (_key: string) => -2);
  app.decorate('redis', { setex, ttl } as never);
  app.decorate('ssf', { eventsSupported: [], polls } as never);
  app.decorate('repositories', {
    ssfPollSets: pollSets,
    ssfStreams: {
      find: vi.fn(async ({ streamId }: { streamId: string }) =>
        streamId === STREAM_ID
          ? { id: STREAM_ID, deliveryMethod: options.deliveryMethod ?? POLL }
          : undefined
      ),
    },
    realms: { anotherRealmHasIssuer: vi.fn(async () => false) },
    oauthClients: {
      findByClientId: vi.fn(async () => ({
        id: 'receiver-row',
        clientId: 'receiver',
        enabled: true,
        suspended: false,
        scopes: ['ssf:stream'],
      })),
    },
  } as unknown as never);
  app.decorate('requireJwt', (async (request: FastifyRequest) => {
    request.jwtPayload = {
      sub: 'receiver',
      clientId: 'receiver',
      scope: 'ssf:stream',
      aud: ISSUER,
    } as never;
  }) as never);
  app.decorateRequest('realm', null);
  app.addHook('onRequest', async (request) => {
    request.realm = {
      id: REALM_ID,
      issuer: ISSUER,
      ssfTransmitterEnabled: true,
    } as never;
  });
  await app.register(ssfRoutes, { prefix: '/ssf' });
  await app.ready();
  const poll = (payload: Record<string, unknown> = {}, url = URL_OF_STREAM) =>
    app.inject({ method: 'POST', url, payload });
  /** Resolves once `count` polls wait. */
  const waitingPolls = (count: number) =>
    vi.waitFor(() => expect(pollSets.read).toHaveBeenCalledTimes(count));
  return { app, poll, polls, pollSets, waiting, setex, ttl, waitingPolls };
}

/** The `jti`s of an answer, in its order. */
function jtisOf(response: LightMyRequestResponse): string[] {
  expect(response.statusCode, response.body).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  return Object.keys(response.json<{ sets: object }>().sets);
}

describe('POST /ssf/poll/:stream_id', () => {
  it('gives the SETs that wait again with every poll, until each is acknowledged', async () => {
    const { poll } = await buildApp({ sets: [set('b'), set('a')] });

    const first = await poll({ returnImmediately: true });
    expect(first.json()).toEqual({
      sets: { b: 'h.b.s', a: 'h.a.s' },
      moreAvailable: false,
    });
    expect(jtisOf(first)).toEqual(['b', 'a']);
    expect(jtisOf(await poll())).toEqual(['b', 'a']);
    expect(jtisOf(await poll({ ack: ['b', 'unknown'] }))).toEqual(['a']);
    expect(jtisOf(await poll({ ack: ['a'], returnImmediately: true }))).toEqual(
      []
    );
  });

  it('returns at most maxEvents and at most 100, and says whether more wait', async () => {
    const sets = Array.from({ length: 120 }, (_, n) => set(`j${n}`));
    const { poll } = await buildApp({ sets });

    const one = await poll({ maxEvents: 1 });
    expect(one.json()).toEqual({
      sets: { j0: 'h.j0.s' },
      moreAvailable: true,
    });
    for (const body of [{}, { maxEvents: 5000 }])
      expect(jtisOf(await poll(body))).toHaveLength(100);
    // An acknowledgement alone (RFC 8936 §2.4.2).
    const none = await poll({ maxEvents: 0, ack: ['j0'] });
    expect(none.json()).toEqual({ sets: {}, moreAvailable: true });
    expect(jtisOf(await poll({ maxEvents: 1 }))).toEqual(['j1']);
  });

  it('takes the SETs the receiver refuses out, each with the class of its error', async () => {
    const { poll, pollSets } = await buildApp({ sets: [set('a'), set('b')] });

    const response = await poll({
      ack: ['a'],
      setErrs: {
        a: { err: 'invalid_key', description: 'unknown kid' },
        b: { err: 'of the receiver’s own making' },
      },
      returnImmediately: true,
    });

    expect(jtisOf(response)).toEqual([]);
    expect(pollSets.fail).toHaveBeenCalledExactlyOnceWith(
      STREAM_ID,
      [
        { jti: 'a', errorClass: 'set_invalid_key' },
        { jti: 'b', errorClass: 'set_refused' },
      ],
      expect.any(Number)
    );
    // The error is recorded before the acknowledgement could end the SET.
    expect(pollSets.fail.mock.invocationCallOrder[0]).toBeLessThan(
      pollSets.acknowledge.mock.invocationCallOrder[0] ?? 0
    );
  });

  it('writes a hybrid SET’s signatures to the signature store again before it hands the SET out', async () => {
    const { poll, pollSets, setex } = await buildApp({
      sets: [set('a', { pqcSignature: 'ml', pqcAlg: 'ML-DSA-87' }), set('b')],
    });

    const before = Math.floor(Date.now() / 1000);
    expect(jtisOf(await poll())).toEqual(['a', 'b']);

    expect(pollSets.signatures).toHaveBeenCalledExactlyOnceWith(STREAM_ID, [
      'a',
    ]);
    expect(setex).toHaveBeenCalledExactlyOnceWith(
      expect.stringMatching(/^pqc-signature:/),
      86_400,
      expect.any(String)
    );
    const [, , entry] = setex.mock.lastCall as unknown as [
      string,
      number,
      string,
    ];
    const kept = JSON.parse(entry);
    expect(kept).toEqual({
      pqcSignature: 'ml',
      pqcAlg: 'ML-DSA-87',
      realmId: REALM_ID,
      exp: expect.any(Number),
    });
    expect(kept.exp).toBeGreaterThanOrEqual(before + 86_400);

    // A SET no verifier could check is not handed out: it waits on.
    setex.mockRejectedValueOnce(new Error('no cache'));
    expect((await poll()).statusCode).toBe(500);
    expect(jtisOf(await poll())).toEqual(['a', 'b']);
  });

  it('leaves the signatures the store keeps for twelve hours more as they are', async () => {
    const { poll, pollSets, setex, ttl } = await buildApp({
      sets: [
        set('a', { pqcSignature: 'ml-a', pqcAlg: 'ML-DSA-87' }),
        set('b', { pqcSignature: 'ml-b', pqcAlg: 'ML-DSA-87' }),
      ],
    });

    ttl.mockResolvedValue(43_200);
    expect(jtisOf(await poll())).toEqual(['a', 'b']);
    expect(pollSets.signatures).not.toHaveBeenCalled();
    expect(setex).not.toHaveBeenCalled();

    ttl.mockResolvedValueOnce(43_200).mockResolvedValueOnce(43_199);
    expect(jtisOf(await poll())).toEqual(['a', 'b']);
    expect(pollSets.signatures).toHaveBeenCalledExactlyOnceWith(STREAM_ID, [
      'b',
    ]);
    expect(setex).toHaveBeenCalledExactlyOnceWith(
      expect.stringMatching(/^pqc-signature:/),
      86_400,
      expect.stringContaining('ml-b')
    );
  });

  it('waits for a SET, and answers when one comes', async () => {
    const { poll, polls, waiting, waitingPolls } = await buildApp();
    const waited = poll();
    await waitingPolls(1);

    waiting.push(set('late'));
    polls.wake(STREAM_ID);

    expect(jtisOf(await waited)).toEqual(['late']);
  });

  it('waits on when another poll took the SET that woke it', async () => {
    const { poll, polls, waiting, waitingPolls } = await buildApp();
    const waited = poll();
    await waitingPolls(1);
    polls.wake(STREAM_ID);
    await waitingPolls(2);

    waiting.push(set('second'));
    polls.wake(STREAM_ID);

    expect(jtisOf(await waited)).toEqual(['second']);
  });

  it('answers with no SET after twenty seconds', async () => {
    vi.useFakeTimers({
      toFake: [
        'setTimeout',
        'clearTimeout',
        'setInterval',
        'clearInterval',
        'Date',
      ],
    });
    const { poll, pollSets } = await buildApp();
    let answered: LightMyRequestResponse | undefined;
    void poll().then((response) => {
      answered = response;
    });
    // The request reaches its handler on real turns of the event loop.
    const turns = async () => {
      for (let n = 0; n < 50; n += 1)
        await new Promise((resolve) => setImmediate(resolve));
    };
    await turns();
    expect(pollSets.read).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(19_000);
    await turns();
    expect(answered).toBeUndefined();

    await vi.advanceTimersByTimeAsync(1_500);
    await turns();
    expect(answered?.json()).toEqual({ sets: {}, moreAvailable: false });
  });

  it('answers 429 with Retry-After to a third poll that would wait, and keeps what it acknowledged', async () => {
    const { app, poll, pollSets, waiting, waitingPolls } = await buildApp();
    const two = [poll(), poll()];
    await waitingPolls(2);

    const third = await poll({ ack: ['x'] });
    expect(third.statusCode, third.body).toBe(429);
    expect(third.headers['retry-after']).toBe('20');
    expect(third.json()).toMatchObject({ code: 'too_many_requests' });
    expect(pollSets.acknowledge).toHaveBeenLastCalledWith(STREAM_ID, ['x']);
    // One that does not wait is answered, and so is one a SET waits for.
    expect(jtisOf(await poll({ returnImmediately: true }))).toEqual([]);
    waiting.push(set('a'));
    expect(jtisOf(await poll())).toEqual(['a']);

    await app.close();
    await Promise.all(two);
  });

  it('answers at once, and refuses nobody, when the process holds as many as it may', async () => {
    const { app, poll, waiting, waitingPolls } = await buildApp({
      maxWaiting: 2,
    });
    const two = [poll(), poll()];
    await waitingPolls(2);

    expect(jtisOf(await poll())).toEqual([]);
    waiting.push(set('a'));
    expect(jtisOf(await poll())).toEqual(['a']);

    await app.close();
    await Promise.all(two);
  });

  it('answers the polls that wait when the server stops', async () => {
    const { app, poll, waitingPolls } = await buildApp();
    const waited = poll();
    await waitingPolls(1);

    await app.close();

    expect(jtisOf(await waited)).toEqual([]);
  });

  it('gives up the wait of a client that disconnects', async () => {
    const { app, polls, waitingPolls } = await buildApp({ maxWaiting: 1 });
    await app.listen({ port: 0, host: '127.0.0.1' });
    const { port } = app.server.address() as AddressInfo;
    const client = httpRequest({
      port,
      method: 'POST',
      path: URL_OF_STREAM,
      headers: { 'content-type': 'application/json' },
    });
    client.on('error', () => undefined);
    client.end('{}');
    await waitingPolls(1);
    expect(polls.take(STREAM_ID)).toEqual({ kind: 'full' });

    client.destroy();

    await vi.waitFor(() => {
      const place = polls.take(STREAM_ID);
      expect(place.kind).toBe('wait');
    });
  });

  it('answers 404 for a stream that is not the receiver’s, and for a push stream', async () => {
    const { poll, pollSets } = await buildApp();
    const other = await poll({ ack: ['a'] }, `/ssf/poll/${REALM_ID}`);
    expect(other.statusCode).toBe(404);
    const push = await buildApp({ deliveryMethod: 'urn:ietf:rfc:8935' });
    const pushed = await push.poll({ ack: ['a'] });
    expect(pushed.statusCode).toBe(404);
    expect(pushed.json()).toMatchObject({
      code: 'not_found',
      detail: other.json<{ detail: string }>().detail,
    });
    expect(pollSets.acknowledge).not.toHaveBeenCalled();
    expect(push.pollSets.acknowledge).not.toHaveBeenCalled();
  });

  it('answers 400 to a body it does not take, and ends nothing', async () => {
    const { poll, pollSets } = await buildApp({ sets: [set('a')] });
    for (const body of [
      { ack: ['a'], maxEvents: -1 },
      { ack: 'a' },
      { ack: ['a'], setErrs: { a: 'invalid_key' } },
      { ack: ['a'], returnImmediately: 'yes' },
    ]) {
      const response = await poll(body);
      expect(response.statusCode, JSON.stringify(body)).toBe(400);
      expect(response.json()).toMatchObject({ code: 'validation_error' });
    }
    expect(pollSets.acknowledge).not.toHaveBeenCalled();
    expect(pollSets.fail).not.toHaveBeenCalled();
  });

  it('counts a receiver’s polls and an address’s apart from everything else', async () => {
    const { poll } = await buildApp();
    const answers: LightMyRequestResponse[] = [];
    for (let n = 0; n <= SSF_POLL_RECEIVER_LIMIT; n += 1)
      answers.push(await poll({ returnImmediately: true }));

    expect(answers[0]?.headers['x-ratelimit-limit']).toBe('600');
    expect(answers.at(-2)?.statusCode).toBe(200);
    const last = answers.at(-1);
    expect(last?.statusCode).toBe(429);
    expect(Number(last?.headers['retry-after'])).toBeGreaterThan(0);
  });
});
