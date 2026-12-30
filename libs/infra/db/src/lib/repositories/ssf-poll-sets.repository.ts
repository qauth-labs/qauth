import { and, eq, gt, inArray, sql } from 'drizzle-orm';

import type { Database, SsfPollSet, SsfPollSetsRepository } from '../../types';
import { oauthClients, realms } from '../schema/core';
import { ssfPollSets, ssfStreams } from '../schema/ssf';
import { returnedRow } from './returned-row';
import { SSF_RECEIVER_SCOPE } from './ssf-streams.repository';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id that is not a UUID before it reaches Postgres (22P02 → 500). */
const isUuid = (value: string): boolean => UUID_PATTERN.test(value);

/** The delivery method of a poll stream (`SSF_DELIVERY_METHODS`). */
const POLL_METHOD = 'urn:ietf:rfc:8936';

/**
 * Factory for the SETs that wait on poll streams (#1659). See
 * {@link SsfPollSetsRepository} for the guarantees.
 *
 * @param db - The server's database. `isFull` and `store` also run as the
 *   delivery role's user, which may insert a SET and read which ones wait, but
 *   never a SET itself (`EVENT_DELIVERY_COLUMNS`).
 */
export function createSsfPollSetsRepository(
  db: Database
): SsfPollSetsRepository {
  return {
    async isFull(streamId, limit, now) {
      if (!isUuid(streamId)) return false;
      const rows = await db
        .select({ jti: ssfPollSets.jti })
        .from(ssfPollSets)
        .where(
          and(
            eq(ssfPollSets.streamId, streamId),
            gt(ssfPollSets.expiresAt, now)
          )
        )
        .limit(1)
        .offset(limit - 1);
      return rows.length > 0;
    },

    async store(set) {
      if (!isUuid(set.streamId) || !isUuid(set.jti)) {
        throw new TypeError(
          'ssfPollSets.store: the stream id and the jti must be UUIDs'
        );
      }
      const signatures =
        set.pqcSignatures === null ? null : JSON.stringify(set.pqcSignatures);
      // The conflict names no target: that would need SELECT on it.
      const inserted = await db.execute(sql`
        insert into ${ssfPollSets} (stream_id, jti, compact_set, pqc_signatures, created_at, expires_at)
        select ${ssfStreams.id}, ${set.jti}::uuid, ${set.compactSet}::text, ${signatures}::jsonb,
          ${set.now}::bigint, ${set.expiresAt}::bigint
        from ${ssfStreams}
        where ${ssfStreams.id} = ${set.streamId}
          and ${ssfStreams.deliveryMethod} = ${POLL_METHOD}
          and ${ssfStreams.status} = 'enabled'
        on conflict do nothing
      `);
      if ((inserted.rowCount ?? 0) > 0) return true;
      const kept = await db
        .select({ jti: ssfPollSets.jti })
        .from(ssfPollSets)
        .where(
          and(
            eq(ssfPollSets.streamId, set.streamId),
            eq(ssfPollSets.jti, set.jti)
          )
        );
      return kept.length > 0;
    },

    async streamsWithSets(streamIds, now) {
      const ids = streamIds.filter(isUuid);
      if (ids.length === 0) return [];
      const { rows } = await db.execute<{ id: string }>(sql`
        select ${ssfStreams.id} as "id" from ${ssfStreams}
        where ${ssfStreams.id} = any(${sql.param(ids)}::uuid[])
          and ${ssfStreams.status} = 'enabled'
          and exists (
            select 1 from ${ssfPollSets}
            where ${ssfPollSets.streamId} = ${ssfStreams.id}
              and ${ssfPollSets.expiresAt} > ${now}
          )
      `);
      return rows.map((row) => row.id);
    },

    async read(key, limit, now) {
      if (
        ![key.streamId, key.realmId, key.receiverClientId].every(isUuid) ||
        limit < 0
      ) {
        return { sets: [], moreAvailable: false };
      }
      // One more than asked for says whether more wait.
      const rows: SsfPollSet[] = await db
        .select({
          jti: ssfPollSets.jti,
          compactSet: ssfPollSets.compactSet,
          pqcSignatures: ssfPollSets.pqcSignatures,
        })
        .from(ssfPollSets)
        .innerJoin(ssfStreams, eq(ssfStreams.id, ssfPollSets.streamId))
        .innerJoin(realms, eq(realms.id, ssfStreams.realmId))
        .innerJoin(
          oauthClients,
          eq(oauthClients.id, ssfStreams.receiverClientId)
        )
        .where(
          and(
            eq(ssfPollSets.streamId, key.streamId),
            gt(ssfPollSets.expiresAt, now),
            eq(ssfStreams.realmId, key.realmId),
            eq(ssfStreams.receiverClientId, key.receiverClientId),
            eq(ssfStreams.status, 'enabled'),
            // As `findForDelivery` reads whether a stream may receive events.
            sql`${realms.ssfTransmitterEnabled} and ${oauthClients.enabled}
              and not ${oauthClients.suspended}
              and ${oauthClients.scopes} ? ${SSF_RECEIVER_SCOPE}`
          )
        )
        .orderBy(ssfPollSets.jti)
        .limit(limit + 1);
      return {
        sets: rows.slice(0, limit),
        moreAvailable: rows.length > limit,
      };
    },

    async acknowledge(streamId, jtis) {
      const known = jtis.filter(isUuid);
      if (!isUuid(streamId) || known.length === 0) return 0;
      const result = await db
        .delete(ssfPollSets)
        .where(
          and(
            eq(ssfPollSets.streamId, streamId),
            inArray(ssfPollSets.jti, known)
          )
        );
      return result.rowCount ?? 0;
    },

    async fail(streamId, errors, now) {
      const known = errors.filter((error) => isUuid(error.jti));
      if (!isUuid(streamId) || known.length === 0) return 0;
      const { rows } = await db.execute<{ count: number }>(sql`
        select ssf_poll_sets_fail(
          ${streamId}::uuid,
          ${sql.param(known.map((error) => error.jti))}::uuid[],
          ${sql.param(known.map((error) => error.errorClass))}::text[],
          ${now}::bigint
        ) as "count"
      `);
      return returnedRow(rows, 'ssfPollSets: failing the reported SETs').count;
    },

    async expire(errorClass, limit, now) {
      const { rows } = await db.execute<{
        realm_id: string;
        stream_id: string;
        count: number;
      }>(sql`
        with "late" as (
          select ${ssfPollSets.streamId} as "stream_id", ${ssfPollSets.jti} as "jti"
          from ${ssfPollSets}
          where ${ssfPollSets.expiresAt} <= ${now}
          order by ${ssfPollSets.expiresAt}
          limit ${limit}
        ), "by_stream" as (
          select "stream_id", array_agg("jti") as "jtis",
            array_agg(${errorClass}::text) as "classes"
          from "late" group by "stream_id"
        )
        select ${ssfStreams.realmId} as "realm_id", "by_stream"."stream_id" as "stream_id",
          ssf_poll_sets_fail("by_stream"."stream_id", "by_stream"."jtis",
            "by_stream"."classes", ${now}::bigint) as "count"
        from "by_stream" join ${ssfStreams} on ${ssfStreams.id} = "by_stream"."stream_id"
      `);
      return rows.map((row) => ({
        realmId: row.realm_id,
        streamId: row.stream_id,
        count: row.count,
      }));
    },
  };
}
