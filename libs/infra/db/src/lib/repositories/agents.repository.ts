import {
  extractConstraintName,
  isUniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  type AgentRootCeiling,
  agentRootCeilingSchema,
} from '@qauth-labs/shared-validation';
import { and, desc, eq, type InferSelectModel, lt, or, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { agents } from '../schema/agents';
import { users } from '../schema/core';
import type { AgentProfileVisibility } from '../schema/enums';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { returnedRow } from './returned-row';

/**
 * The agents of a realm (`agents`, ADR-014 §13, #1654). The database holds the
 * rules of a handle and keeps an agent and its owner in one realm. Who may own
 * an agent, and whether a ceiling only shrinks, is the caller's to check.
 *
 * Nothing here deletes an agent: it is retired with `active: false`, so its id
 * and its handle stay taken. Nothing here changes its owner either.
 */

/** One agent. */
export type AgentRecord = InferSelectModel<typeof agents>;

/** What anybody may find of an agent by its handle, and the id of its owner. */
export type PublicAgent = Pick<
  AgentRecord,
  'id' | 'handle' | 'displayName' | 'description' | 'active' | 'ownerUserId'
>;

/** What creating an agent sets. It starts active, at version 1. */
export interface NewAgent {
  readonly handle: string;
  readonly displayName: string;
  readonly description?: string | null;
  /** `public` when left out. */
  readonly profileVisibility?: AgentProfileVisibility;
  /** When left out, a ceiling that lets no root name the agent. */
  readonly rootCeiling?: AgentRootCeiling;
  /** A user of the same realm. */
  readonly ownerUserId: string;
}

/** What changing an agent may set; what is left out stays. */
export interface AgentChanges {
  readonly handle?: string;
  readonly displayName?: string;
  readonly description?: string | null;
  readonly active?: boolean;
  readonly profileVisibility?: AgentProfileVisibility;
  readonly rootCeiling?: AgentRootCeiling;
}

/**
 * Why a handle was not written:
 *
 * - `handle_taken`: an agent of the realm has it, or had it and is gone. The
 *   two are one answer, so that nobody learns of an agent that is gone.
 * - `handle_fixed`: the agent is bound, or was, and keeps the handle it has.
 */
export type AgentHandleRefusal = 'handle_taken' | 'handle_fixed';

/** The agents repository (#1654). Every method takes the realm first. */
export interface AgentsRepository {
  /** The agent `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<AgentRecord | undefined>;
  /** The agent of the realm with that handle, matched exactly, or `undefined`. */
  findByHandle(
    realmId: string,
    handle: string,
    tx?: DbClient
  ): Promise<AgentRecord | undefined>;
  /**
   * The agent of the realm with that handle while anybody may see its profile: it
   * is `public`, and its owner's account is enabled (#1666). Any other is
   * `undefined`, as a handle that no agent has, and the database answers no row
   * for the one as for the other.
   */
  findPublicByHandle(
    realmId: string,
    handle: string,
    tx?: DbClient
  ): Promise<PublicAgent | undefined>;
  /** The agents of the realm that the user owns, newest first. */
  listByOwner(
    realmId: string,
    ownerUserId: string,
    tx?: DbClient
  ): Promise<AgentRecord[]>;
  /**
   * One page of {@link listByOwner}'s rows, by `created_at` and then `id`, both
   * descending.
   */
  pageByOwner(
    realmId: string,
    ownerUserId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<AgentRecord[]>;
  /**
   * The agent `id` of the realm while the user owns it. Another person's agent
   * is `undefined`, as one that does not exist.
   */
  findOwned(
    realmId: string,
    ownerUserId: string,
    id: string,
    tx?: DbClient
  ): Promise<AgentRecord | undefined>;
  /**
   * {@link findOwned}, with the agent's row locked in `tx`: until it ends, no
   * other change of the agent lands, and no first binding fixes its handle.
   */
  lockOwned(
    realmId: string,
    ownerUserId: string,
    id: string,
    tx: DbClient
  ): Promise<AgentRecord | undefined>;
  /** Whether the user owns an agent of the realm, active or not. */
  ownsAny(
    realmId: string,
    ownerUserId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /** How many agents of the realm the user owns, active or not. */
  countByOwner(
    realmId: string,
    ownerUserId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Create an agent. Answers the new agent, or `'handle_taken'`, after which
   * `tx` holds a failed statement and must be rolled back. An owner of another
   * realm, a handle in another form and a ceiling in another shape throw.
   */
  create(
    realmId: string,
    agent: NewAgent,
    tx?: DbClient
  ): Promise<AgentRecord | 'handle_taken'>;
  /**
   * Change the agent `id` while it is at `expectedVersion`, raising its
   * version by one. Answers the written agent; `undefined` when it is gone or
   * at another version; or why its handle was refused, after which `tx` holds
   * a failed statement and must be rolled back.
   */
  update(
    realmId: string,
    id: string,
    changes: AgentChanges,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<AgentRecord | undefined | AgentHandleRefusal>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

/** What two agents of a realm never share, now (the key) or over time (the trigger). */
const HANDLE_TAKEN: ReadonlySet<string | undefined> = new Set([
  'agents_realm_handle_unique',
  'agents_handle_not_retired',
]);

const isHandleTaken = (error: unknown): boolean =>
  isUniqueConstraintError(error) &&
  HANDLE_TAKEN.has(extractConstraintName(error));

/** A stored ceiling is one the schema took: what reads it compares strings and nothing else. */
const checkedCeiling = (ceiling: AgentRootCeiling | undefined) =>
  ceiling === undefined ? undefined : agentRootCeilingSchema.parse(ceiling);

/**
 * Factory for the agents repository (#1654).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAgentsRepository(defaultDb: DbClient): AgentsRepository {
  const ownedBy = (realmId: string, ownerUserId: string) =>
    and(eq(agents.realmId, realmId), eq(agents.ownerUserId, ownerUserId));
  const selectOwned = (
    db: DbClient,
    realmId: string,
    ownerUserId: string,
    id: string
  ) =>
    db
      .select()
      .from(agents)
      .where(and(ownedBy(realmId, ownerUserId), eq(agents.id, id)))
      .limit(1);

  return {
    async findById(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(agents)
        .where(and(eq(agents.realmId, realmId), eq(agents.id, id)))
        .limit(1);
      return row;
    },

    async findByHandle(realmId, handle, tx) {
      if (!isUuid(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(agents)
        .where(and(eq(agents.realmId, realmId), eq(agents.handle, handle)))
        .limit(1);
      return row;
    },

    async findPublicByHandle(realmId, handle, tx) {
      if (!isUuid(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({
          id: agents.id,
          handle: agents.handle,
          displayName: agents.displayName,
          description: agents.description,
          active: agents.active,
          ownerUserId: agents.ownerUserId,
        })
        .from(agents)
        .innerJoin(
          users,
          and(eq(users.id, agents.ownerUserId), eq(users.realmId, realmId))
        )
        .where(
          and(
            eq(agents.realmId, realmId),
            eq(agents.handle, handle),
            eq(agents.profileVisibility, 'public'),
            eq(users.enabled, true)
          )
        )
        .limit(1);
      return row;
    },

    async listByOwner(realmId, ownerUserId, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(agents)
        .where(ownedBy(realmId, ownerUserId))
        .orderBy(desc(agents.createdAt), desc(agents.id));
    },

    async pageByOwner(realmId, ownerUserId, { limit, after }, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(agents)
        .where(
          and(
            ownedBy(realmId, ownerUserId),
            after === undefined
              ? undefined
              : or(
                  lt(agents.createdAt, after.at),
                  and(eq(agents.createdAt, after.at), lt(agents.id, after.id))
                )
          )
        )
        .orderBy(desc(agents.createdAt), desc(agents.id))
        .limit(limit);
    },

    async findOwned(realmId, ownerUserId, id, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId) || !isUuid(id))
        return undefined;
      const [row] = await selectOwned(
        tx ?? defaultDb,
        realmId,
        ownerUserId,
        id
      );
      return row;
    },

    async lockOwned(realmId, ownerUserId, id, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId) || !isUuid(id))
        return undefined;
      const [row] = await selectOwned(tx, realmId, ownerUserId, id).for(
        'update'
      );
      return row;
    },

    async ownsAny(realmId, ownerUserId, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return false;
      const rows = await (tx ?? defaultDb)
        .select({ id: agents.id })
        .from(agents)
        .where(ownedBy(realmId, ownerUserId))
        .limit(1);
      return rows.length > 0;
    },

    async countByOwner(realmId, ownerUserId, tx) {
      if (!isUuid(realmId) || !isUuid(ownerUserId)) return 0;
      const [row] = await (tx ?? defaultDb)
        .select({ count: sql<number>`count(*)::int` })
        .from(agents)
        .where(ownedBy(realmId, ownerUserId));
      return row?.count ?? 0;
    },

    async create(realmId, agent, tx) {
      const values = {
        realmId,
        handle: agent.handle,
        displayName: agent.displayName,
        description: agent.description,
        profileVisibility: agent.profileVisibility,
        rootCeiling: checkedCeiling(agent.rootCeiling),
        ownerUserId: agent.ownerUserId,
      };
      try {
        const rows = await (tx ?? defaultDb)
          .insert(agents)
          .values(values)
          .returning();
        return returnedRow(rows, 'agents.create');
      } catch (error) {
        if (isHandleTaken(error)) return 'handle_taken';
        throw error;
      }
    },

    async update(realmId, id, changes, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return undefined;
      // Named one by one: a caller's object never sets the owner or the realm.
      const values = {
        handle: changes.handle,
        displayName: changes.displayName,
        description: changes.description,
        active: changes.active,
        profileVisibility: changes.profileVisibility,
        rootCeiling: checkedCeiling(changes.rootCeiling),
      };
      try {
        const [row] = await (tx ?? defaultDb)
          .update(agents)
          .set({
            ...values,
            version: sql`${agents.version} + 1`,
            updatedAt: EPOCH_MS_NOW,
          })
          .where(
            and(
              eq(agents.realmId, realmId),
              eq(agents.id, id),
              eq(agents.version, expectedVersion)
            )
          )
          .returning();
        return row;
      } catch (error) {
        if (isHandleTaken(error)) return 'handle_taken';
        if (extractConstraintName(error) === 'agents_handle_fixed')
          return 'handle_fixed';
        throw error;
      }
    },
  };
}
