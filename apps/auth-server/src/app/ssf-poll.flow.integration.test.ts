import { request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';
import {
  askForEvent,
  askSsf,
  newPollReceiver,
  newPollStream,
  runTransmitter,
  SSF_ISSUER,
  waitForSets,
  waitingSets,
} from '../testing/ssf-receiver';

/**
 * The walks of `core.ssf-poll` (graphs/flows/core/ssf-poll, #1659), each on the
 * real server with its delivery role, on Postgres and Redis. The end to end
 * suite beside it, ssf-poll.integration.test.ts, checks what the SETs hold.
 */

const { id, walk } = flowWalks('core/ssf-poll');

// outside replay: a poll that waits is ended by an event, a disconnect or the server's stop, which no request causes
describe(`${id}, a receiver polls its stream`, () => {
  let infra: E2eInfrastructure | undefined;
  let environment: Record<string, string> = {};
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId = '';

  async function boot(settings: Record<string, string> = {}): Promise<void> {
    await server?.close();
    server = await bootAuthServer({ ...environment, ...settings });
    app = server.app;
    realmId = await runTransmitter(app);
  }

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      SSF_TRANSMITTER_ENABLED: 'true',
    };
    await boot();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (infra === undefined) context.skip();
  });

  /** A receiver with a stream, and its polls. */
  async function receiver(delivery?: Record<string, unknown>) {
    const who = await newPollReceiver(app, realmId);
    const streamId = await newPollStream(app, who, delivery);
    return {
      who,
      streamId,
      event: () => askForEvent(app, realmId, who, streamId),
      poll: (body: Record<string, unknown> = {}) =>
        askSsf(app, who, 'POST', `/ssf/poll/${streamId}`, body),
    };
  }

  /** A receiver for whom one SET waits. */
  async function receiverWithSet() {
    const stream = await receiver();
    await stream.event();
    const [jti = ''] = await waitForSets(app, stream.streamId, 1);
    return { ...stream, jti };
  }

  /** Resolves once `count` more polls have read the stream's SETs: they wait. */
  function readings(count: number): Promise<void> {
    const read = vi.spyOn(app.repositories.ssfPollSets, 'read');
    return vi
      .waitFor(() => expect(read).toHaveBeenCalledTimes(count), {
        timeout: 10_000,
        interval: 20,
      })
      .finally(() => read.mockRestore());
  }

  it('hands out what waits', () =>
    walk({ events: ['POLL'], ends: 'answered.sets' }, async () => {
      const stream = await receiverWithSet();
      const answer = await stream.poll();
      expect(Object.keys(answer.json<{ sets: object }>().sets)).toEqual([
        stream.jti,
      ]);
      return httpAnswer(answer);
    }));

  it('says that SETs wait to a receiver that asks for none', () =>
    walk(
      {
        given: { asksFor: 'nothing' },
        events: ['POLL'],
        ends: 'answered.more_available',
      },
      async () =>
        httpAnswer(await (await receiverWithSet()).poll({ maxEvents: 0 }))
    ));

  it('says at once that none waits', () =>
    walk(
      {
        given: { sets: 'none', returnImmediately: true },
        events: ['POLL'],
        ends: 'answered.nothing_waits',
      },
      async () => {
        const stream = await receiverWithSet();
        const answer = await stream.poll({
          ack: [stream.jti],
          returnImmediately: true,
        });
        expect(await waitingSets(app, stream.streamId)).toEqual([]);
        return httpAnswer(answer);
      }
    ));

  it('waits, and waits on when another poll took the SET that woke it', () =>
    walk(
      {
        given: { sets: 'none' },
        events: [
          'POLL',
          { event: 'SET_STORED', then: { sets: 'none' } },
          { event: 'SET_STORED', then: { sets: 'waiting' } },
        ],
        ends: 'answered.sets',
      },
      async () => {
        const stream = await receiver();
        const first = readings(1);
        const waiting = stream.poll();
        await first;
        // The SET that wakes it is gone when it reads again.
        const read = vi
          .spyOn(app.repositories.ssfPollSets, 'read')
          .mockResolvedValueOnce({ sets: [], moreAvailable: false });
        try {
          await stream.event();
          const answer = await waiting;
          expect(read.mock.calls.length).toBeGreaterThanOrEqual(2);
          return httpAnswer(answer);
        } finally {
          read.mockRestore();
        }
      }
    ));

  it(
    'answers with none after twenty seconds',
    () =>
      walk(
        {
          given: { sets: 'none' },
          events: ['POLL', 'TIME_UP'],
          ends: 'answered.time_up',
        },
        async () => httpAnswer(await (await receiver()).poll())
      ),
    40_000
  );

  it('gives the place back when the receiver disconnects', () =>
    walk(
      {
        given: { sets: 'none' },
        events: ['POLL', 'DISCONNECT'],
        ends: 'clientGone',
      },
      async () => {
        const stream = await receiver();
        await app.listen({ port: 0, host: '127.0.0.1' });
        const { port } = app.server.address() as AddressInfo;
        const reading = readings(2);
        // Both places of the stream, one of them a real connection's.
        const connection = httpRequest({
          port,
          host: '127.0.0.1',
          method: 'POST',
          path: `/ssf/poll/${stream.streamId}`,
          headers: {
            host: new URL(SSF_ISSUER).host,
            authorization: `Bearer ${stream.who.token}`,
            'content-type': 'application/json',
          },
        });
        connection.on('error', () => undefined);
        connection.end('{}');
        const other = stream.poll();
        await reading;
        expect((await stream.poll()).statusCode).toBe(429);

        connection.destroy();

        // Its place is free again: a third poll waits, and gets the event.
        let third: ReturnType<typeof stream.poll> | undefined;
        await vi.waitFor(
          async () => {
            const next = readings(1);
            third = stream.poll();
            await next;
            const outcome = await Promise.race([
              third.then((answer) => answer.statusCode),
              new Promise((resolve) =>
                setTimeout(() => resolve('waits'), 1000)
              ),
            ]);
            expect(outcome).toBe('waits');
          },
          { timeout: 10_000, interval: 100 }
        );
        await stream.event();
        for (const answer of [await third, await other])
          expect(answer?.statusCode).toBe(200);
      }
    ));

  it('refuses a third poll that would wait on the stream', () =>
    walk(
      {
        given: { sets: 'none', places: 'streamTaken' },
        events: ['POLL'],
        ends: 'too_many_requests.stream',
      },
      async () => {
        const stream = await receiver();
        const reading = readings(2);
        const two = [stream.poll(), stream.poll()];
        await reading;
        const third = await stream.poll();
        await stream.event();
        for (const answer of await Promise.all(two))
          expect(answer.statusCode).toBe(200);
        return httpAnswer(third);
      }
    ));

  it('refuses a body of the wrong form, and ends nothing', () =>
    walk(
      {
        given: { body: 'invalid' },
        events: ['POLL'],
        ends: 'validation_error.body',
      },
      async () => {
        const stream = await receiverWithSet();
        const answer = await stream.poll({ ack: [stream.jti], maxEvents: -1 });
        expect(await waitingSets(app, stream.streamId)).toEqual([stream.jti]);
        return httpAnswer(answer);
      }
    ));

  it.each([
    ['anonymous', 'unauthorized.token'],
    ['withoutScope', 'forbidden.scope'],
    ['delegated', 'invalid_access_token.delegated'],
  ] as const)('refuses a caller that is %s', (caller, ends) =>
    walk({ given: { caller }, events: ['POLL'], ends }, async () => {
      const { who, streamId, jti } = await receiverWithSet();
      const callers = {
        anonymous: async () => undefined,
        withoutScope: () => newPollReceiver(app, realmId, ['reports:read']),
        delegated: async () => ({
          token: await signTestAccessToken(
            app,
            { id: realmId },
            {
              sub: who.clientId,
              clientId: who.clientId,
              aud: SSF_ISSUER,
              scope: 'ssf:stream',
              act: { sub: 'an-agent' },
            }
          ),
        }),
      };
      const answer = await askSsf(
        app,
        await callers[caller](),
        'POST',
        `/ssf/poll/${streamId}`,
        { ack: [jti] }
      );
      expect(await waitingSets(app, streamId)).toEqual([jti]);
      return httpAnswer(answer);
    })
  );

  it('refuses a stream of another receiver', () =>
    walk(
      {
        given: { stream: 'notTheirs' },
        events: ['POLL'],
        ends: 'not_found.stream',
      },
      async () => {
        const theirs = await receiverWithSet();
        const answer = await askSsf(
          app,
          await newPollReceiver(app, realmId),
          'POST',
          `/ssf/poll/${theirs.streamId}`,
          { ack: [theirs.jti] }
        );
        expect(await waitingSets(app, theirs.streamId)).toEqual([theirs.jti]);
        return httpAnswer(answer);
      }
    ));

  it('refuses to poll a push stream', () =>
    walk(
      {
        given: { stream: 'pushed' },
        events: ['POLL'],
        ends: 'not_found.push_stream',
      },
      async () =>
        httpAnswer(
          await (
            await receiver({
              method: 'urn:ietf:rfc:8935',
              endpoint_url: 'https://93.184.215.14/events',
            })
          ).poll()
        )
    ));

  it.each([
    ['the SETs it reports on', 'acknowledge', ['FAIL.server'], 'report'],
    ['the SETs that wait', 'read', ['DONE', 'FAIL.server'], 'sets'],
  ] as const)('fails when it cannot reach %s', (_what, method, steps, cause) =>
    walk(
      { events: ['POLL', ...steps], ends: `server_error.${cause}` },
      async () => {
        const stream = await receiverWithSet();
        const failing = vi
          .spyOn(app.repositories.ssfPollSets, method)
          .mockRejectedValueOnce(new Error('the flow test took Postgres away'));
        try {
          return httpAnswer(await stream.poll());
        } finally {
          failing.mockRestore();
        }
      }
    )
  );

  it('hands out no SET whose signatures it cannot serve', () =>
    walk(
      {
        events: ['POLL', 'DONE', 'DONE', 'FAIL.server'],
        ends: 'server_error.signatures',
      },
      async () => {
        const stream = await receiverWithSet();
        // As the delivery role stores a hybrid SET.
        await app.dbPool.query(
          'UPDATE ssf_poll_sets SET pqc_signatures = $2 WHERE stream_id = $1',
          [
            stream.streamId,
            JSON.stringify({ pqcSignature: 'ml', pqcAlg: 'ML-DSA-87' }),
          ]
        );
        const failing = vi
          .spyOn(app.redis, 'setex')
          .mockRejectedValueOnce(new Error('the flow test took Redis away'));
        try {
          const answer = await stream.poll();
          expect(await waitingSets(app, stream.streamId)).toEqual([stream.jti]);
          return httpAnswer(answer);
        } finally {
          failing.mockRestore();
        }
      }
    ));

  // The last two end the server they run on.
  it('answers the polls that wait when the server stops', () =>
    walk(
      {
        given: { sets: 'none' },
        events: ['POLL', 'SERVER_STOPS'],
        ends: 'answered.server_stops',
      },
      async () => {
        const stream = await receiver();
        const reading = readings(1);
        const waiting = stream.poll();
        await reading;
        await server?.close();
        server = undefined;
        return httpAnswer(await waiting);
      }
    ));

  it('answers at once when the process holds no more waiting polls', async () => {
    await boot({ SSF_POLL_MAX_WAITING: '0' });
    await walk(
      {
        given: { sets: 'none', places: 'processTaken' },
        events: ['POLL'],
        ends: 'answered.process_full',
      },
      async () => httpAnswer(await (await receiver()).poll())
    );
  });
});
