import { and, eq, inArray, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { agentAvatars } from '../schema/agents';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';

/**
 * The avatars of a realm's agents (`agent_avatars`, ADR-014 §13, #1654): at
 * most one per agent, a PNG that was re-encoded from an upload. The repository
 * stores what it is given; the table's CHECKs refuse dimensions, a size or a
 * digest of the wrong form, and its foreign key an agent of another realm.
 *
 * `find` answers what an avatar is and never its bytes: only `findImage` reads
 * the image.
 */

/** What an agent's avatar is, without its bytes. */
export interface AgentAvatarSummary {
  readonly width: number;
  readonly height: number;
  /** The stored PNG's length in bytes. */
  readonly size: number;
  /** The lower-case hex SHA-256 of the stored PNG. */
  readonly sha256: string;
  /** When it was last stored, in epoch ms. */
  readonly updatedAt: number;
}

/** What {@link AgentAvatarsRepository.put} stores. */
export interface NewAgentAvatar {
  readonly width: number;
  readonly height: number;
  /** The re-encoded PNG. */
  readonly image: Buffer;
  readonly sha256: string;
}

/** The agent avatar repository (#1654). Every method takes the realm first. */
export interface AgentAvatarsRepository {
  /** What the avatar of the agent `agentId` is, or `undefined`. */
  find(
    realmId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<AgentAvatarSummary | undefined>;
  /** What the avatar of each of `agentIds` is, by agent; one without an avatar is left out (#1730). */
  findForAgents(
    realmId: string,
    agentIds: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlyMap<string, AgentAvatarSummary>>;
  /** The PNG of the agent's avatar and its SHA-256, or `undefined`. */
  findImage(
    realmId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<{ readonly image: Buffer; readonly sha256: string } | undefined>;
  /**
   * Store the agent's avatar and stamp `updated_at`, while the agent has the
   * one with the SHA-256 `expectedSha256`, or has none when that is `null`.
   * One statement, so the condition and the write cannot be split by another
   * writer.
   *
   * @returns what was stored, or `undefined` when the condition does not hold
   *   and nothing was written
   */
  put(
    realmId: string,
    agentId: string,
    avatar: NewAgentAvatar,
    expectedSha256: string | null,
    tx?: DbClient
  ): Promise<AgentAvatarSummary | undefined>;
  /** Delete the agent's avatar. Answers what it was, or `undefined` when there was none. */
  delete(
    realmId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<AgentAvatarSummary | undefined>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

/** The columns of a summary: never the image, only its length. */
const SUMMARY = {
  width: agentAvatars.width,
  height: agentAvatars.height,
  size: sql<number>`octet_length(${agentAvatars.image})`.mapWith(Number),
  sha256: agentAvatars.sha256,
  updatedAt: agentAvatars.updatedAt,
};

/**
 * Factory for the agent avatar repository (#1654).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAgentAvatarsRepository(
  defaultDb: DbClient
): AgentAvatarsRepository {
  const ofAgent = (realmId: string, agentId: string) =>
    and(eq(agentAvatars.realmId, realmId), eq(agentAvatars.agentId, agentId));

  return {
    async find(realmId, agentId, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select(SUMMARY)
        .from(agentAvatars)
        .where(ofAgent(realmId, agentId))
        .limit(1);
      return row;
    },

    async findForAgents(realmId, agentIds, tx) {
      const ids = agentIds.filter(isUuid);
      if (!isUuid(realmId) || ids.length === 0) return new Map();
      const rows = await (tx ?? defaultDb)
        .select({ agentId: agentAvatars.agentId, ...SUMMARY })
        .from(agentAvatars)
        .where(
          and(
            eq(agentAvatars.realmId, realmId),
            inArray(agentAvatars.agentId, ids)
          )
        );
      return new Map(rows.map(({ agentId, ...avatar }) => [agentId, avatar]));
    },

    async findImage(realmId, agentId, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({ image: agentAvatars.image, sha256: agentAvatars.sha256 })
        .from(agentAvatars)
        .where(ofAgent(realmId, agentId))
        .limit(1);
      return row;
    },

    async put(realmId, agentId, avatar, expectedSha256, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return undefined;
      const db = tx ?? defaultDb;
      const content = {
        width: avatar.width,
        height: avatar.height,
        image: avatar.image,
        sha256: avatar.sha256,
      };
      const [row] = await (expectedSha256 === null
        ? db
            .insert(agentAvatars)
            .values({ realmId, agentId, ...content })
            .onConflictDoNothing({ target: agentAvatars.agentId })
            .returning(SUMMARY)
        : db
            .update(agentAvatars)
            .set({ ...content, updatedAt: EPOCH_MS_NOW })
            .where(
              and(
                ofAgent(realmId, agentId),
                eq(agentAvatars.sha256, expectedSha256)
              )
            )
            .returning(SUMMARY));
      return row;
    },

    async delete(realmId, agentId, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .delete(agentAvatars)
        .where(ofAgent(realmId, agentId))
        .returning(SUMMARY);
      return row;
    },
  };
}
