/**
 * Real-Postgres integration tests for the SETs that wait on SSF poll streams
 * (RFC 8936, #1659).
 *
 * What only a database can prove: a SET is kept once, and only for an enabled
 * poll stream; a receiver reads its own stream's SETs, oldest event first, and
 * none while the stream may give none; an acknowledgement and an error reach
 * the named stream alone; an error and an expiry show on the delivery; a pause
 * and a change to push give the SETs back to the queue, whatever the delivery
 * role is at; and each role's database user can do exactly its part.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import type { Database, SsfPollSetsRepository } from '../../types';
import { applyDatabaseUserGrants } from '../database-users/apply';
import { uuidv7 } from '../events/uuidv7';
import { createEventDeliveriesRepository } from './event-deliveries.repository';
import { createEventsRepository } from './events.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createSsfPollSetsRepository } from './ssf-poll-sets.repository';
import {
  createSsfStreamsRepository,
  SSF_DELIVERY_KIND,
} from './ssf-streams.repository';

const VERIFICATION =
  'urn:qauth:event:ssf.stream.verification_requested:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const NOW = 1_800_000_000_000;
const LATER = NOW + 1000;
const PUSH = 'urn:ietf:rfc:8935';
const POLL = 'urn:ietf:rfc:8936';
const SIGNATURES = {
  pqcSignature: 'ml',
  pqcAlg: 'ML-DSA-87',
  pqcHbsSignature: 'slh',
  pqcHbsAlg: 'SLH-DSA-SHA2-128f',
};
const USERS = {
  web: 'qauth_poll_web',
  api: 'qauth_poll_api',
  admin: 'qauth_poll_admin',
  signer: 'qauth_poll_signer',
  delivery: 'qauth_poll_delivery',
} as const;

function repositoriesOn(db: Database) {
  return {
    streams: createSsfStreamsRepository(db),
    pollSets: createSsfPollSetsRepository(db),
    store: createEventsRepository(db),
    queue: createEventDeliveriesRepository(db),
  };
}

describe('SSF poll SETs integration (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  /** As the tables' owner. */
  let owner: ReturnType<typeof repositoriesOn>;
  /** As the roles' own database users. */
  let api: ReturnType<typeof repositoriesOn>;
  let delivery: ReturnType<typeof repositoriesOn>;
  const rolePools = new Map<string, Pool>();

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    // A container of its own: the suite creates roles, which are cluster-wide.
    ctx = await setupIntegrationDb({ privateContainer: true });
    owner = repositoriesOn(ctx.database.db);
    for (const user of Object.values(USERS)) {
      await ctx.database.pool.query(
        `CREATE ROLE ${user} LOGIN PASSWORD '${user}'`
      );
      const url = new URL(ctx.connectionString);
      url.username = user;
      url.password = user;
      rolePools.set(
        user,
        new Pool({ connectionString: url.toString(), max: 2 })
      );
    }
    await applyDatabaseUserGrants(
      { connectionString: ctx.connectionString },
      USERS
    );
    const as = (user: string) =>
      repositoriesOn(drizzle(rolePool(user)) as unknown as Database);
    api = as(USERS.api);
    delivery = as(USERS.delivery);
  }, 180_000);

  afterAll(async () => {
    await Promise.all([...rolePools.values()].map((pool) => pool.end()));
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  const rolePool = (user: string): Pool => defined(rolePools.get(user));
  const pool = (): Pool => defined(ctx).database.pool;

  /** A receiver with a stream in a realm that runs the transmitter. */
  async function receiver(deliveryMethod: typeof PUSH | typeof POLL = POLL) {
    const name = `realm-${randomUUID()}`;
    const realm = await pool().query<{ id: string }>(
      `INSERT INTO realms (name, ssf_transmitter_enabled, issuer) VALUES ($1, true, $2) RETURNING id`,
      [name, `https://${name}.example.com`]
    );
    const realmId = defined(realm.rows[0]).id;
    const client = await pool().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, scopes)
       VALUES ($1, $2, 'x', 'receiver', '[]', '["ssf:stream"]') RETURNING id`,
      [realmId, `receiver-${randomUUID()}`]
    );
    const receiverClientId = defined(client.rows[0]).id;
    const stream = defined(
      (await owner.streams.create({
        realmId,
        receiverClientId,
        audience: 'receiver',
        eventsRequested: [],
        deliveryMethod,
        endpointUrl:
          deliveryMethod === PUSH ? 'https://receiver.example/events' : null,
        authorizationHeader: null,
        description: null,
      })) ?? undefined
    );
    return {
      realmId,
      streamId: stream.id,
      key: { realmId, receiverClientId, streamId: stream.id },
    };
  }

  const keep = (
    streamId: string,
    jti = uuidv7(),
    pollSets: SsfPollSetsRepository = owner.pollSets
  ) =>
    pollSets.store({
      streamId,
      jti,
      compactSet: `h.${jti}.s`,
      pqcSignatures: null,
      now: NOW,
      expiresAt: LATER,
    });

  /**
   * An event whose SET the delivery role kept and whose delivery it has not
   * recorded yet, each on its own user. `record` stores the outcome.
   */
  async function kept(
    stream: Awaited<ReturnType<typeof receiver>>,
    subject:
      | { type: 'ssf_stream'; id: string }
      | { type: 'user'; id: string } = {
      type: 'ssf_stream',
      id: stream.streamId,
    }
  ) {
    const eventId = await defined(ctx).database.db.transaction(async (tx) => {
      const about = { realm: stream.realmId, subject, data: {} };
      // A verification event is about a stream alone.
      const id =
        subject.type === 'user'
          ? await owner.store.emit(tx, {
              ...about,
              type: SIGNED_OUT,
              actor: subject,
            })
          : await owner.store.emit(tx, { ...about, type: VERIFICATION });
      await owner.streams.enqueueForEvent(tx, {
        streamId: stream.streamId,
        eventId: id,
        now: NOW,
      });
      return id;
    });
    const [claim] = await delivery.queue.claim({
      picks: [{ kind: SSF_DELIVERY_KIND, id: stream.streamId, limit: 1 }],
      now: NOW,
      leaseMs: 60_000,
      maxAttempts: 12,
    });
    expect(await keep(stream.streamId, eventId, delivery.pollSets)).toBe(true);
    const record = () =>
      delivery.queue.record(defined(claim), { result: 'delivered' }, NOW);
    return { eventId, record };
  }

  /** An event whose delivery the role made, its SET kept and its outcome recorded. */
  async function delivered(...of: Parameters<typeof kept>) {
    const { eventId, record } = await kept(...of);
    expect(await record()).toBe(true);
    return eventId;
  }

  const rowOf = async (eventId: string) =>
    (await owner.queue.listForEvent(eventId))[0];

  const waiting = async (key: Parameters<SsfPollSetsRepository['read']>[0]) =>
    (await owner.pollSets.read(key, 100, NOW)).sets.map((set) => set.jti);

  it('keeps a SET once, and only for an enabled poll stream', async () => {
    const { streamId, key } = await receiver();
    const jti = uuidv7(NOW);
    const first = {
      streamId,
      jti,
      compactSet: 'first',
      pqcSignatures: SIGNATURES,
      now: NOW,
      expiresAt: LATER,
    };
    expect(await owner.pollSets.store(first)).toBe(true);
    // Stored again after a crash: the first SET stands.
    expect(await owner.pollSets.store({ ...first, compactSet: 'second' })).toBe(
      true
    );
    const classical = uuidv7(NOW + 1);
    await keep(streamId, classical);
    expect((await owner.pollSets.read(key, 100, NOW)).sets).toEqual([
      { jti, compactSet: 'first', hybrid: true },
      { jti: classical, compactSet: `h.${classical}.s`, hybrid: false },
    ]);
    expect(
      await owner.pollSets.signatures(streamId, [jti, classical, 'no-uuid'])
    ).toEqual(new Map([[jti, SIGNATURES]]));
    expect(await owner.pollSets.signatures(randomUUID(), [jti])).toEqual(
      new Map()
    );

    const push = await receiver(PUSH);
    expect(await keep(push.streamId)).toBe(false);
    const paused = await receiver();
    await owner.streams.setStatus(paused.key, 'paused', null, NOW);
    expect(await keep(paused.streamId)).toBe(false);
    expect(await keep(randomUUID())).toBe(false);
  });

  it('is full once as many wait as may, those past their time left out', async () => {
    const { streamId } = await receiver();
    await keep(streamId);
    await keep(streamId);
    expect(await owner.pollSets.isFull(streamId, 2, NOW)).toBe(true);
    expect(await owner.pollSets.isFull(streamId, 3, NOW)).toBe(false);
    expect(await owner.pollSets.isFull(streamId, 1, LATER)).toBe(false);
  });

  it('reads the oldest event first, up to the limit, and says whether more wait', async () => {
    const { streamId, key } = await receiver();
    const jtis = [3, 1, 2].map((n) => uuidv7(NOW + n));
    for (const jti of jtis) await keep(streamId, jti);
    const [third, first, second] = jtis;

    const read = async (limit: number, now = NOW) => {
      const { sets, moreAvailable } = await owner.pollSets.read(
        key,
        limit,
        now
      );
      return [sets.map((set) => set.jti), moreAvailable];
    };
    expect(await read(2)).toEqual([[first, second], true]);
    expect(await read(3)).toEqual([[first, second, third], false]);
    expect(await read(0)).toEqual([[], true]);
    expect(await read(3, LATER)).toEqual([[], false]);
  });

  it('hands a SET to its stream’s receiver alone, and only while the stream may receive events', async () => {
    const { streamId, key, realmId } = await receiver();
    const other = await receiver();
    const jti = uuidv7();
    await keep(streamId, jti);
    const ready = () => owner.pollSets.streamsWithSets([streamId], NOW);

    expect(await waiting(key)).toEqual([jti]);
    expect(await ready()).toEqual([streamId]);
    expect(
      await owner.pollSets.streamsWithSets(
        [other.streamId, 'no-uuid', randomUUID()],
        NOW
      )
    ).toEqual([]);
    for (const foreign of [
      { ...key, receiverClientId: other.key.receiverClientId },
      { ...key, realmId: other.realmId },
      { ...key, streamId: other.streamId },
      { ...key, streamId: 'no-uuid' },
    ]) {
      expect(await waiting(foreign)).toEqual([]);
    }

    const switches: [string, string][] = [
      [
        `UPDATE realms SET ssf_transmitter_enabled = false WHERE id = '${realmId}'`,
        `UPDATE realms SET ssf_transmitter_enabled = true WHERE id = '${realmId}'`,
      ],
      ...[
        ['suspended = true', 'suspended = false'],
        ['enabled = false', 'enabled = true'],
        [`scopes = '[]'`, `scopes = '["ssf:stream"]'`],
      ].map(([off, on]): [string, string] => [
        `UPDATE oauth_clients SET ${off} WHERE id = '${key.receiverClientId}'`,
        `UPDATE oauth_clients SET ${on} WHERE id = '${key.receiverClientId}'`,
      ]),
    ];
    for (const [off, on] of switches) {
      await pool().query(off);
      expect(await waiting(key), off).toEqual([]);
      await pool().query(on);
      expect(await waiting(key), on).toEqual([jti]);
    }
    await pool().query(
      `UPDATE ssf_streams SET status = 'disabled' WHERE id = $1`,
      [streamId]
    );
    expect(await waiting(key)).toEqual([]);
    expect(await ready()).toEqual([]);
  });

  it('acknowledges the named stream’s SETs alone', async () => {
    const mine = await receiver();
    const theirs = await receiver();
    const jti = uuidv7();
    await keep(mine.streamId, jti);
    await keep(theirs.streamId, jti);

    expect(
      await owner.pollSets.acknowledge(mine.streamId, [
        jti,
        uuidv7(),
        'not a uuid',
      ])
    ).toBe(1);
    expect(await waiting(mine.key)).toEqual([]);
    expect(await waiting(theirs.key)).toEqual([jti]);
    expect(await owner.pollSets.acknowledge(theirs.streamId, [])).toBe(0);
  });

  it('counts what waits as pending, and shows a refused SET as the stream’s last failure', async () => {
    const stream = await receiver();
    const other = await receiver();
    const eventId = await delivered(stream);
    const status = () => owner.streams.deliveryStatus(stream.streamId, NOW);
    expect(await status()).toEqual({ pending: 1 });

    const error = { jti: eventId, errorClass: 'set_invalid_key' };
    expect(await api.pollSets.fail(other.streamId, [error], NOW)).toBe(0);
    expect(await rowOf(eventId)).toMatchObject({ status: 'delivered' });
    expect(
      await api.pollSets.fail(
        stream.streamId,
        [error, { jti: uuidv7(), errorClass: 'set_refused' }],
        NOW + 5
      )
    ).toBe(1);

    expect(await status()).toEqual({
      pending: 0,
      lastFailure: {
        eventId,
        attempts: 1,
        statusCode: null,
        errorClass: 'set_invalid_key',
        at: NOW + 5,
        state: 'failed',
      },
    });
  });

  it('gives up the SETs whose time ran out, batch by batch, and shows it', async () => {
    const stream = await receiver();
    const other = await receiver();
    const eventId = await delivered(stream);
    await keep(stream.streamId);
    await keep(other.streamId);
    const expire = (limit: number, now: number) =>
      api.pollSets.expire('not_acknowledged', limit, now);

    expect(await expire(10, NOW)).toEqual([]);
    const given = [...(await expire(2, LATER)), ...(await expire(2, LATER))];
    expect(given.reduce((sum, { count }) => sum + count, 0)).toBe(3);
    expect(new Set(given.map(({ streamId }) => streamId))).toEqual(
      new Set([stream.streamId, other.streamId])
    );
    expect(await expire(2, LATER)).toEqual([]);
    expect(await rowOf(eventId)).toMatchObject({
      status: 'failed',
      lastErrorClass: 'not_acknowledged',
    });
  });

  it('gives what waits back to the queue when the stream is paused, or changes to push', async () => {
    const changes = {
      paused: (key: Awaited<ReturnType<typeof receiver>>['key']) =>
        api.streams.setStatus(key, 'paused', null, NOW + 5),
      push: (key: Awaited<ReturnType<typeof receiver>>['key']) =>
        api.streams.update(
          key,
          { deliveryMethod: PUSH, endpointUrl: 'https://receiver.example/' },
          NOW + 5
        ),
    };
    for (const [name, change] of Object.entries(changes)) {
      const stream = await receiver();
      const other = await receiver();
      const eventId = await delivered(stream);
      const elsewhere = await delivered(other);
      // Its event is gone, so nothing could send it again: it stays.
      const orphan = uuidv7();
      await keep(stream.streamId, orphan);

      expect(await change(stream.key), name).toBeDefined();

      expect(await rowOf(eventId), name).toMatchObject({
        status: 'pending',
        attemptCount: 0,
        nextAttemptAt: NOW + 5,
        lockedUntil: null,
        finishedAt: null,
        lastErrorClass: null,
      });
      const { rows } = await pool().query<{ jti: string }>(
        'SELECT jti::text AS jti FROM ssf_poll_sets WHERE stream_id = $1',
        [stream.streamId]
      );
      expect(rows, name).toEqual([{ jti: orphan }]);
      expect(await waiting(other.key), name).toEqual([elsewhere]);
    }
  });

  it('leaves a SET whose time ran out to the expiry job when the stream is paused', async () => {
    const stream = await receiver();
    const eventId = await delivered(stream);

    await api.streams.setStatus(stream.key, 'paused', null, LATER);

    // Given back, it would be signed again and wait another seven days.
    expect(await rowOf(eventId)).toMatchObject({ status: 'delivered' });
    expect(await api.pollSets.expire('not_acknowledged', 10, LATER)).toEqual([
      { realmId: stream.realmId, streamId: stream.streamId, count: 1 },
    ]);
    expect(await rowOf(eventId)).toMatchObject({
      status: 'failed',
      lastErrorClass: 'not_acknowledged',
    });
  });

  it('ends or gives back a SET whose delivery is not recorded yet, and the late record counts for nothing', async () => {
    const paused = await receiver();
    const held = await kept(paused);
    await api.streams.setStatus(paused.key, 'paused', null, NOW + 5);
    expect(await waiting(paused.key)).toEqual([]);
    expect(await held.record()).toBe(false);
    expect(await rowOf(held.eventId)).toMatchObject({
      status: 'pending',
      attemptCount: 0,
      nextAttemptAt: NOW + 5,
      lockedUntil: null,
    });

    const refusing = await receiver();
    const refused = await kept(refusing);
    expect(
      await api.pollSets.fail(
        refusing.streamId,
        [{ jti: refused.eventId, errorClass: 'set_invalid_key' }],
        NOW + 5
      )
    ).toBe(1);
    expect(await refused.record()).toBe(false);
    expect(await rowOf(refused.eventId)).toMatchObject({
      status: 'failed',
      lastErrorClass: 'set_invalid_key',
      lockedUntil: null,
    });
  });

  it('keeps no SET on a stream whose pause commits while it waits, and strands none', async () => {
    const stream = await receiver();
    const pausing = await pool().connect();
    try {
      await pausing.query('BEGIN');
      await pausing.query(
        `UPDATE ssf_streams SET status = 'paused' WHERE id = $1`,
        [stream.streamId]
      );
      const keeping = keep(stream.streamId, uuidv7(), delivery.pollSets);
      await vi.waitFor(
        async () => {
          const { rows } = await pool().query(
            `SELECT 1 FROM pg_stat_activity
             WHERE usename = $1 AND wait_event_type = 'Lock'`,
            [USERS.delivery]
          );
          expect(rows).toHaveLength(1);
        },
        { timeout: 10_000, interval: 50 }
      );
      await pausing.query('COMMIT');
      expect(await keeping).toBe(false);
    } finally {
      pausing.release(true);
    }
    const { rows } = await pool().query('SELECT 1 FROM ssf_poll_sets');
    expect(rows).toEqual([]);
  });

  it('keeps a subject the sweep would end while a SET about it waits, so a requeued SET can be sent again', async () => {
    const stream = await receiver();
    // No such user, so the receiver is not related to it.
    const user = { type: 'user' as const, id: randomUUID() };
    await owner.streams.addSubject(
      stream.streamId,
      {
        subjectKey: 'user',
        subject: { format: 'opaque', id: user.id },
        eventSubject: user,
        verified: true,
      },
      10
    );
    const eventId = await delivered(stream, user);

    expect(await api.streams.sweepUserSubjects(NOW)).toBe(0);
    await api.streams.setStatus(stream.key, 'paused', null, NOW + 5);
    expect(await rowOf(eventId)).toMatchObject({ status: 'pending' });
    expect(await api.streams.sweepUserSubjects(NOW)).toBe(0);
    expect(await delivery.streams.hasSubject(stream.streamId, user)).toBe(true);

    await api.streams.setStatus(stream.key, 'disabled', null, NOW + 6);
    await pool().query(
      `UPDATE event_deliveries SET status = 'failed', finished_at = $1`,
      [NOW]
    );
    expect(await api.streams.sweepUserSubjects(NOW)).toBe(1);
  });

  it('keeps what waits through any other change, and deletes it with a disabled or deleted stream', async () => {
    const stream = await receiver();
    const jti = uuidv7();
    await keep(stream.streamId, jti);
    await api.streams.update(stream.key, { description: 'changed' }, LATER);
    await api.streams.update(
      stream.key,
      { deliveryMethod: POLL, endpointUrl: null },
      LATER
    );
    await api.streams.setStatus(stream.key, 'enabled', null, LATER);
    expect(await waiting(stream.key)).toEqual([jti]);

    await api.streams.setStatus(stream.key, 'disabled', null, LATER);
    await api.streams.setStatus(stream.key, 'enabled', null, LATER);
    expect(await waiting(stream.key)).toEqual([]);

    await keep(stream.streamId, jti);
    await api.streams.remove(stream.key);
    const { rows } = await pool().query('SELECT 1 FROM ssf_poll_sets');
    expect(rows).toEqual([]);
  });

  it('refuses a push stream without an endpoint, and a poll stream with one', async () => {
    const { key } = await receiver();
    await expect(
      owner.streams.update(key, { deliveryMethod: PUSH }, LATER)
    ).rejects.toMatchObject({
      cause: { constraint: 'ssf_streams_endpoint_url_of_push' },
    });
    await expect(
      owner.streams.update(key, { endpointUrl: 'https://x.example/' }, LATER)
    ).rejects.toMatchObject({
      cause: { constraint: 'ssf_streams_endpoint_url_of_push' },
    });
  });

  it('lets delivery keep SETs through its function and count them, but read none, and api end them through its own grants alone', async () => {
    const { streamId, key } = await receiver();
    const jti = uuidv7();
    expect(await keep(streamId, jti, delivery.pollSets)).toBe(true);
    expect(await keep(streamId, jti, delivery.pollSets)).toBe(true);
    expect(await delivery.pollSets.isFull(streamId, 1, NOW)).toBe(true);
    const denied = { code: '42501' };
    for (const statement of [
      'SELECT compact_set FROM ssf_poll_sets',
      'SELECT pqc_signatures FROM ssf_poll_sets',
      'SELECT jti FROM ssf_poll_sets',
      'DELETE FROM ssf_poll_sets',
      `INSERT INTO ssf_poll_sets (stream_id, jti, compact_set, expires_at) VALUES ('${streamId}', uuidv7(), 'x', 1)`,
      `UPDATE ssf_poll_sets SET compact_set = 'x'`,
    ]) {
      await expect(
        rolePool(USERS.delivery).query(statement),
        statement
      ).rejects.toMatchObject(denied);
    }

    expect(await api.pollSets.streamsWithSets([streamId], NOW)).toEqual([
      streamId,
    ]);
    expect((await api.pollSets.read(key, 1, NOW)).sets).toHaveLength(1);
    for (const statement of [
      `INSERT INTO ssf_poll_sets (stream_id, jti, compact_set, expires_at) VALUES ('${streamId}', uuidv7(), 'x', 1)`,
      `UPDATE event_deliveries SET status = 'failed'`,
    ]) {
      await expect(
        rolePool(USERS.api).query(statement),
        statement
      ).rejects.toMatchObject(denied);
    }
    for (const user of [USERS.web, USERS.admin, USERS.signer, USERS.delivery]) {
      for (const call of [
        `SELECT ssf_poll_sets_fail('${streamId}', '{}', '{}', 1)`,
        `SELECT ssf_poll_sets_requeue('${streamId}', 1)`,
      ]) {
        await expect(
          rolePool(user).query(call),
          `${call} as ${user}`
        ).rejects.toMatchObject(denied);
      }
    }
    for (const user of [USERS.web, USERS.api, USERS.admin, USERS.signer]) {
      await expect(
        rolePool(user).query(
          `SELECT ssf_poll_sets_store('${streamId}', uuidv7(), 'x', NULL, 1, 2)`
        ),
        user
      ).rejects.toMatchObject(denied);
    }
    expect(await api.pollSets.acknowledge(streamId, [jti])).toBe(1);
  });
});
