/**
 * Seed-then-migrate test for migration 0143: SSF poll delivery (#1659).
 *
 * A push stream made before it is still listed and delivered to as it was, its
 * waiting delivery included; the previous release's insert still works; and a
 * stream may be polled from then on.
 *
 * Requires Docker; self-skips without it.
 */
import { randomUUID } from 'node:crypto';
import { rmSync } from 'node:fs';

import {
  applyQauthMigrations,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { Database } from '../../types';
import { createEventDeliveriesRepository } from '../repositories/event-deliveries.repository';
import { createEventsRepository } from '../repositories/events.repository';
import { createSsfStreamsRepository } from '../repositories/ssf-streams.repository';

const MIGRATION_IDX = 143;
const PUSH = 'urn:ietf:rfc:8935';
const POLL = 'urn:ietf:rfc:8936';
const ENDPOINT = 'https://receiver.example/events';
const NOW = 1_800_000_000_000;

describe('migration 0143 — SSF poll delivery (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
    await applyQauthMigrations(container.connectionString, before);
  }, 180_000);

  afterAll(async () => {
    if (container !== undefined) await pool.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach((testCtx) => {
    if (container === undefined) testCtx.skip();
  });

  /** A receiver's stream, as the previous release inserts one. */
  async function insertStream(
    realmId: string,
    method: string,
    endpoint: string | null
  ): Promise<string> {
    const client = await pool.query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris, scopes)
       VALUES ($1, $2, 'x', 'receiver', '[]', '["ssf:stream"]') RETURNING id`,
      [realmId, `receiver-${randomUUID()}`]
    );
    const stream = await pool.query<{ id: string }>(
      `INSERT INTO ssf_streams (realm_id, receiver_client_id, audience, delivery_method, endpoint_url, authorization_header)
       VALUES ($1, $2, 'receiver', $3, $4, $5) RETURNING id`,
      [
        realmId,
        defined(client.rows[0]).id,
        method,
        endpoint,
        endpoint === null ? null : 'v1.k.i.c',
      ]
    );
    return defined(stream.rows[0]).id;
  }

  it('delivers to a push stream made before it, and takes poll streams after', async () => {
    const db = drizzle(pool) as unknown as Database;
    const streams = createSsfStreamsRepository(db);
    const queue = createEventDeliveriesRepository(db);
    const realm = await pool.query<{ id: string }>(
      `INSERT INTO realms (name, ssf_transmitter_enabled, issuer)
       VALUES ('r', true, 'https://r.example.com') RETURNING id`
    );
    const realmId = defined(realm.rows[0]).id;
    const old = await insertStream(realmId, PUSH, ENDPOINT);
    await expect(insertStream(realmId, POLL, null)).rejects.toMatchObject({
      code: expect.stringMatching(/^23/),
    });
    // A delivery to it waits while the migration runs.
    const eventId = await db.transaction(async (tx) => {
      const id = await createEventsRepository(db).emit(tx, {
        type: 'urn:qauth:event:ssf.stream.verification_requested:v1-rc.0',
        realm: realmId,
        subject: { type: 'ssf_stream', id: old },
        data: {},
      });
      await streams.enqueueForEvent(tx, {
        streamId: old,
        eventId: id,
        now: NOW,
      });
      return id;
    });

    await applyQauthMigrations(defined(container).connectionString, through);

    expect((await streams.listDestinations()).map(({ id }) => id)).toEqual([
      old,
    ]);
    expect(await streams.findForDelivery(old)).toMatchObject({
      active: true,
      status: 'enabled',
      deliveryMethod: PUSH,
      endpointUrl: ENDPOINT,
      authorizationHeader: 'v1.k.i.c',
    });
    const claimed = await queue.claim({
      picks: [{ kind: 'ssf', id: old, limit: 1 }],
      now: NOW,
      leaseMs: 60_000,
      maxAttempts: 12,
    });
    expect(claimed.map((claim) => claim.eventId)).toEqual([eventId]);
    expect(
      await queue.record(
        defined(claimed[0]),
        { result: 'delivered', statusCode: 202 },
        NOW
      )
    ).toBe(true);

    // A node of the previous release goes on making push streams.
    await insertStream(realmId, PUSH, ENDPOINT);
    const polled = await insertStream(realmId, POLL, null);
    expect(await streams.findForDelivery(polled)).toMatchObject({
      deliveryMethod: POLL,
      endpointUrl: null,
    });
  });
});
