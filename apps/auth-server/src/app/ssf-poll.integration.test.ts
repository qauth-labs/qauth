import { randomUUID } from 'node:crypto';

import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  createLocalJWKSet,
  decodeProtectedHeader,
  type JSONWebKeySet,
  jwtVerify,
} from 'jose';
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
import {
  askForEvent,
  askSsf,
  newPollReceiver,
  newPollStream,
  placesAsked,
  type PollReceiver,
  runTransmitter,
  SSF_ISSUER,
  SSF_VERIFICATION,
  waitForSets,
  waitingSets,
} from '../testing/ssf-receiver';

/**
 * POLL DELIVERY OF THE SSF TRANSMITTER, END TO END (RFC 8936, #1659).
 *
 * The real app with Postgres, Redis, the in-process signer and the delivery
 * role: an event is asked for, the delivery role signs its SET, and the
 * receiver polls for it. What each poll is answered with is walked by
 * `ssf-poll.flow.integration.test.ts`; the roles apart, each on its own
 * database user, by `ssf-security-events.integration.test.ts`; and a hybrid
 * SET that waited for days by `hybrid-token-kinds.integration.test.ts`.
 */

const PUSH = 'urn:ietf:rfc:8935';
const POLL = 'urn:ietf:rfc:8936';
/** How long a test waits for the delivery role to record what it did. */
const SOON = { timeout: 10_000, interval: 50 };

interface PollAnswer {
  readonly sets: Record<string, string>;
  readonly moreAvailable: boolean;
}

function answerOf(response: LightMyRequestResponse): PollAnswer {
  expect(response.statusCode, response.body).toBe(200);
  expect(response.headers['cache-control']).toBe('no-store');
  return response.json<PollAnswer>();
}

describe('SSF poll delivery (real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let environment: Record<string, string> = {};
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId = '';

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      SSF_TRANSMITTER_ENABLED: 'true',
    };
    server = await bootAuthServer(environment);
    app = server.app;
    realmId = await runTransmitter(app);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  const poll = (
    who: PollReceiver,
    streamId: string,
    body: Record<string, unknown> = {}
  ) => askSsf(app, who, 'POST', `/ssf/poll/${streamId}`, body);

  /** A receiver with a poll stream. */
  async function receiver() {
    const who = await newPollReceiver(app, realmId);
    const streamId = await newPollStream(app, who);
    return {
      who,
      streamId,
      event: (state?: string) =>
        askForEvent(app, realmId, who, streamId, state),
      poll: (body?: Record<string, unknown>) => poll(who, streamId, body),
      now: async (body: Record<string, unknown> = {}) =>
        answerOf(
          await poll(who, streamId, { ...body, returnImmediately: true })
        ),
      status: async () =>
        (
          await askSsf(app, who, 'GET', `/ssf/status?stream_id=${streamId}`)
        ).json<{
          status: string;
          delivery_status: {
            pending: number;
            last_failure?: Record<string, unknown>;
          };
        }>(),
      setStatus: async (status: string) =>
        expect(
          (
            await askSsf(app, who, 'POST', '/ssf/status', {
              stream_id: streamId,
              status,
            })
          ).statusCode
        ).toBe(200),
    };
  }

  it('gives a SET that verifies with the transmitter’s keys with every poll until it is acknowledged', async () => {
    const who = await newPollReceiver(app, realmId);
    // A request that names no delivery means poll (SSF 1.0 §8.1.1.1).
    const created = await askSsf(app, who, 'POST', '/ssf/stream', {
      events_requested: [SSF_VERIFICATION],
    });
    expect(created.statusCode, created.body).toBe(201);
    const { stream_id: streamId, delivery } = created.json<{
      stream_id: string;
      delivery: { method: string; endpoint_url: string };
    }>();
    expect(delivery).toEqual({
      method: POLL,
      endpoint_url: `${SSF_ISSUER}/ssf/poll/${streamId}`,
    });
    const address = new URL(delivery.endpoint_url).pathname;
    await askForEvent(app, realmId, who, streamId, 'check-1');

    const first = answerOf(await askSsf(app, who, 'POST', address, {}));
    expect(first.moreAvailable).toBe(false);
    const [[jti, set] = ['', '']] = Object.entries(first.sets);
    expect(jti).not.toBe('');
    const keys = await app.inject({ method: 'GET', url: '/ssf/jwks.json' });
    const { payload } = await jwtVerify(
      set,
      createLocalJWKSet(keys.json<JSONWebKeySet>()),
      { issuer: SSF_ISSUER, audience: who.clientId, typ: 'secevent+jwt' }
    );
    expect(payload).toMatchObject({
      jti,
      sub_id: { format: 'opaque', id: streamId },
      events: { [SSF_VERIFICATION]: { state: 'check-1' } },
    });
    expect(decodeProtectedHeader(set).kid).toEqual(expect.any(String));

    // The same SET, to the byte, until it is acknowledged.
    expect(answerOf(await askSsf(app, who, 'POST', address, {}))).toEqual(
      first
    );
    const status = async () =>
      (
        await askSsf(app, who, 'GET', `/ssf/status?stream_id=${streamId}`)
      ).json();
    await vi.waitFor(
      async () =>
        expect(await status()).toMatchObject({
          delivery_status: { pending: 1 },
        }),
      SOON
    );
    const after = await askSsf(app, who, 'POST', address, {
      ack: [jti],
      returnImmediately: true,
    });
    expect(answerOf(after)).toEqual({ sets: {}, moreAvailable: false });
    expect(await status()).toEqual({
      stream_id: streamId,
      status: 'enabled',
      delivery_status: { pending: 0 },
    });
  });

  it('gives one of two SETs with maxEvents 1, the older, and says that more wait', async () => {
    const stream = await receiver();
    await stream.event('one');
    await waitForSets(app, stream.streamId, 1);
    await stream.event('two');
    const [older = '', newer = ''] = await waitForSets(app, stream.streamId, 2);

    const one = answerOf(await stream.poll({ maxEvents: 1 }));
    expect(Object.keys(one.sets)).toEqual([older]);
    expect(one.moreAvailable).toBe(true);
    const other = answerOf(await stream.poll({ maxEvents: 1, ack: [older] }));
    expect(Object.keys(other.sets)).toEqual([newer]);
    expect(other.moreAvailable).toBe(false);
  });

  it('answers a poll that waits within two seconds after an event', async () => {
    const stream = await receiver();
    const place = placesAsked(app, 1);
    const waiting = stream.poll();
    // It waits before the event is asked for.
    expect(await place).toEqual(['wait']);
    await stream.event();
    const asked = Date.now();

    expect(Object.keys(answerOf(await waiting).sets)).toHaveLength(1);
    expect(Date.now() - asked).toBeLessThan(2000);
  });

  it('answers a poll that waits with no SET after twenty seconds', async () => {
    const stream = await receiver();
    const asked = Date.now();
    expect(answerOf(await stream.poll())).toEqual({
      sets: {},
      moreAvailable: false,
    });
    const waited = Date.now() - asked;
    expect(waited).toBeGreaterThan(19_000);
    expect(waited).toBeLessThan(22_000);
  }, 40_000);

  it('answers another receiver’s stream with 404, and refuses a token that is not a receiver’s own', async () => {
    const stream = await receiver();
    await stream.event();
    const [jti = ''] = await waitForSets(app, stream.streamId, 1);
    const other = await newPollReceiver(app, realmId);
    const noScope = await newPollReceiver(app, realmId, ['reports:read']);
    const withActor = async (act: ActClaim) => ({
      ...stream.who,
      token: await signTestAccessToken(
        app,
        { id: realmId },
        {
          sub: stream.who.clientId,
          clientId: stream.who.clientId,
          aud: SSF_ISSUER,
          scope: 'ssf:stream',
          act,
        }
      ),
    });
    const delegated = await withActor({ sub: 'an-agent' });
    // As the root of an Authority Tree names its own agent (#1700).
    const root = await withActor({
      iss: SSF_ISSUER,
      sub: stream.who.clientId,
      sub_profile: 'ai_agent',
    });

    for (const [who, status] of [
      [other, 404],
      [noScope, 403],
      [delegated, 401],
      [root, 401],
    ] as const) {
      const refused = await poll(who, stream.streamId, { ack: [jti] });
      expect(refused.statusCode, refused.body).toBe(status);
    }
    const unknown = await poll(stream.who, randomUUID());
    expect(unknown.statusCode).toBe(404);
    expect(await waitingSets(app, stream.streamId)).toEqual([jti]);
  });

  it('deletes no SET of another stream, and none for a body it refuses', async () => {
    const mine = await receiver();
    const theirs = await receiver();
    await mine.event();
    await theirs.event();
    const [own = ''] = await waitForSets(app, mine.streamId, 1);
    const [foreign = ''] = await waitForSets(app, theirs.streamId, 1);

    expect(
      Object.keys(
        (await mine.now({ ack: [foreign, 'no-such-jti', randomUUID()] })).sets
      )
    ).toEqual([own]);
    await mine.now({ setErrs: { [foreign]: { err: 'invalid_key' } } });
    expect(await waitingSets(app, theirs.streamId)).toEqual([foreign]);
    expect((await theirs.status()).delivery_status).toEqual({ pending: 1 });

    for (const body of [{ ack: [own], maxEvents: -1 }, { ack: own }]) {
      const refused = await mine.poll(body);
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json()).toMatchObject({ code: 'validation_error' });
    }
    expect(await waitingSets(app, mine.streamId)).toEqual([own]);
  });

  it('shows the error of a SET the receiver refused, and of one nobody acknowledged in seven days, on the status', async () => {
    const stream = await receiver();
    await stream.event();
    const [refused = ''] = await waitForSets(app, stream.streamId, 1);
    await vi.waitFor(
      async () =>
        expect(
          (await app.repositories.eventDeliveries.listForEvent(refused))[0]
        ).toMatchObject({ status: 'delivered' }),
      SOON
    );

    await stream.now({
      setErrs: {
        [refused]: { err: 'invalid_key', description: 'no such kid' },
      },
    });
    expect(await waitingSets(app, stream.streamId)).toEqual([]);
    expect((await stream.status()).delivery_status).toEqual({
      pending: 0,
      last_failure: {
        event_id: refused,
        attempts: 1,
        error: 'set_invalid_key',
        time: expect.any(String),
        state: 'failed',
      },
    });

    await stream.event();
    const [late = ''] = await waitForSets(app, stream.streamId, 1);
    await vi.waitFor(
      async () =>
        expect(
          (await app.repositories.eventDeliveries.listForEvent(late))[0]
        ).toMatchObject({ status: 'delivered' }),
      SOON
    );
    // Seven days pass.
    await app.dbPool.query(
      'UPDATE ssf_poll_sets SET expires_at = $2 WHERE stream_id = $1',
      [stream.streamId, Date.now()]
    );
    expect(await stream.now()).toEqual({ sets: {}, moreAvailable: false });
    expect(
      await app.repositories.ssfPollSets.expire(
        'not_acknowledged',
        1000,
        Date.now()
      )
    ).toEqual([{ realmId, streamId: stream.streamId, count: 1 }]);
    expect(await waitingSets(app, stream.streamId)).toEqual([]);
    expect((await stream.status()).delivery_status).toMatchObject({
      pending: 0,
      last_failure: { event_id: late, error: 'not_acknowledged' },
    });
  });

  it('gives nothing while the stream is paused, and everything again once it is enabled', async () => {
    const stream = await receiver();
    await stream.event();
    const [before = ''] = await waitForSets(app, stream.streamId, 1);
    await vi.waitFor(
      async () =>
        expect(
          (await app.repositories.eventDeliveries.listForEvent(before))[0]
        ).toMatchObject({ status: 'delivered' }),
      SOON
    );

    await stream.setStatus('paused');
    await stream.event();
    expect(await stream.now()).toEqual({ sets: {}, moreAvailable: false });
    // Both wait as a paused push stream's events do: held, with no attempt spent.
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query(
          `SELECT attempt_count, last_error_class FROM event_deliveries
            WHERE destination_id = $1 AND status = 'pending' AND locked_until IS NULL
              AND next_attempt_at > $2`,
          [stream.streamId, Date.now()]
        );
        expect(rows).toEqual([
          { attempt_count: 0, last_error_class: null },
          { attempt_count: 0, last_error_class: null },
        ]);
      },
      { timeout: 15_000, interval: 100 }
    );
    expect((await stream.status()).delivery_status).toEqual({ pending: 2 });

    await stream.setStatus('enabled');
    // A held delivery is looked at every 30 seconds: here at once.
    await app.dbPool.query(
      'UPDATE event_deliveries SET next_attempt_at = 0 WHERE destination_id = $1',
      [stream.streamId]
    );
    const [first] = await waitForSets(app, stream.streamId, 2);
    expect(first).toBe(before);
    expect(Object.keys((await stream.now()).sets)).toHaveLength(2);
  });

  it('holds the deliveries of a stream with 10,000 waiting SETs until some are acknowledged', async () => {
    const stream = await receiver();
    await app.dbPool.query(
      `INSERT INTO ssf_poll_sets (stream_id, jti, compact_set, expires_at)
       SELECT $1, uuidv7(), 'h.p.s', $2 FROM generate_series(1, 10000)`,
      [stream.streamId, Date.now() + 3_600_000]
    );
    await stream.event();
    const delivery = async () =>
      (
        await app.dbPool.query<{ status: string; attempts: number }>(
          `SELECT status, attempt_count AS attempts FROM event_deliveries
            WHERE destination_id = $1 AND next_attempt_at > $2 AND locked_until IS NULL`,
          [stream.streamId, Date.now()]
        )
      ).rows[0];
    await vi.waitFor(
      async () =>
        expect(await delivery()).toEqual({ status: 'pending', attempts: 0 }),
      { timeout: 15_000, interval: 100 }
    );

    const { sets, moreAvailable } = await stream.now();
    expect(Object.keys(sets)).toHaveLength(100);
    expect(moreAvailable).toBe(true);
    await stream.now({ ack: Object.keys(sets), maxEvents: 0 });
    await app.dbPool.query(
      'UPDATE event_deliveries SET next_attempt_at = 0 WHERE destination_id = $1',
      [stream.streamId]
    );
    await waitForSets(app, stream.streamId, 9901);
  });

  it('switches between push and poll, and deletes what waits with the stream', async () => {
    const stream = await receiver();
    const change = (body: Record<string, unknown>) =>
      askSsf(app, stream.who, 'PATCH', '/ssf/stream', {
        stream_id: stream.streamId,
        ...body,
      });
    const read = await askSsf(
      app,
      stream.who,
      'GET',
      `/ssf/stream?stream_id=${stream.streamId}`
    );
    const { delivery } = read.json<{ delivery: Record<string, unknown> }>();
    // What a read returned may be sent back; an address or a header may not be chosen.
    expect((await change({ delivery })).statusCode).toBe(200);
    for (const chosen of [
      { ...delivery, endpoint_url: 'https://receiver.example.com/events' },
      { ...delivery, authorization_header: 'Bearer x' },
    ]) {
      const refused = await change({ delivery: chosen });
      expect(refused.statusCode, refused.body).toBe(400);
    }

    const pushed = await change({
      delivery: { method: PUSH, endpoint_url: 'https://93.184.215.14/events' },
    });
    expect(pushed.statusCode, pushed.body).toBe(200);
    expect((await stream.poll()).statusCode).toBe(404);
    // A replacement that names no delivery is a poll stream again.
    const replaced = await askSsf(app, stream.who, 'PUT', '/ssf/stream', {
      stream_id: stream.streamId,
      events_requested: [SSF_VERIFICATION],
    });
    expect(replaced.json()).toMatchObject({ delivery });

    await stream.event();
    await waitForSets(app, stream.streamId, 1);
    const removed = await askSsf(
      app,
      stream.who,
      'DELETE',
      `/ssf/stream?stream_id=${stream.streamId}`
    );
    expect(removed.statusCode).toBe(204);
    expect(await waitingSets(app, stream.streamId)).toEqual([]);
    expect((await stream.poll()).statusCode).toBe(404);
  });

  // Last: it boots a server of its own in place of the suite's.
  it('answers a poll over SSF_POLL_MAX_WAITING at once, with its SET or none, and never an error', async () => {
    await server?.close();
    server = await bootAuthServer({
      ...environment,
      SSF_POLL_MAX_WAITING: '2',
    });
    app = server.app;
    await runTransmitter(app);
    const holder = await receiver();
    const other = await receiver();
    await other.event();
    const [jti = ''] = await waitForSets(app, other.streamId, 1);
    const places = placesAsked(app, 2);
    const waiting = [holder.poll(), holder.poll()];
    expect(await places).toEqual(['wait', 'wait']);

    const asked = Date.now();
    expect(Object.keys(answerOf(await other.poll()).sets)).toEqual([jti]);
    expect(answerOf(await other.poll({ ack: [jti] }))).toEqual({
      sets: {},
      moreAvailable: false,
    });
    // The stream that holds both places is refused nothing either.
    expect(answerOf(await holder.poll())).toEqual({
      sets: {},
      moreAvailable: false,
    });
    expect(Date.now() - asked).toBeLessThan(5000);

    await holder.event();
    for (const answer of await Promise.all(waiting))
      expect(Object.keys(answerOf(answer).sets)).toHaveLength(1);
  }, 60_000);
});
