import {
  extractConstraintName,
  isUniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  type AgentRootCeiling,
  agentRootCeilingSchema,
} from '@qauth-labs/shared-validation';
import {
  and,
  desc,
  eq,
  type InferSelectModel,
  lt,
  ne,
  or,
  type SQL,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import { agents } from '../schema/agents';
import type { AgentProfileVisibility } from '../schema/enums';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import { returnedRow } from './returned-row';

/**
 * The agents of a realm (`agents`, ADR-014 §13, #1654). The database holds the
 * rules of a handle and keeps an agent and its owner in one realm. Who may own
 * an agent, and whether a ceiling only shrinks, is the caller's to check.
 *
 * Nothing here deletes an agent: it is retired with `active: false`, so its id
 * and its handle stay taken. It goes only with its owner's account, by the functions
 * that delete one (migration 0163, `users.repository.ts`), and its handle stays taken
 * then too. Nothing here changes its owner.
 */

/** One agent. */
export type AgentRecord = InferSelectModel<typeof agents>;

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
   * Whether `id` is an agent of another realm than `realmId`. For the record of
   * a refusal alone (#1696): what asks for it is answered as for an unknown id.
   */
  isOfAnotherRealm(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<boolean>;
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
  /**
   * {@link findById}, with the agent's row locked in `tx` as {@link lockOwned}
   * locks it, through the function `agents_lock` (#1704), and whoever owns it: the
   * roles `admin` and `web` may read an agent and not change it.
   */
  lock(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<AgentRecord | undefined>;
  /** How many agents of the realm the user owns, active or not. */
  countByOwner(
    realmId: string,
    ownerUserId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * How many active agents of the realm the user owns. A person who owns one does not
   * delete their own account (#1715).
   */
  countActiveByOwner(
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

/**
 * Lock every agent of the realm the user owns until `tx` ends, in id order, for the
 * deletion of the account (#1715). The account's row comes first, so that nobody
 * creates one meanwhile, and the token locks after it: whoever changes an agent or
 * issues a code for it holds its row as it waits for those (the lock order of the auth
 * server's `agent-token-ledger.ts`). Through `agents_lock`, as the role `admin` may not
 * change an agent.
 */
export async function lockAgentsOfOwner(
  tx: DbClient,
  realmId: string,
  ownerUserId: string
): Promise<void> {
  // OFFSET keeps the order from being lost with the subquery.
  await tx.execute(
    sql`select "agents_lock"("owned"."realm_id", "owned"."id") from (select "realm_id", "id" from "agents" where "realm_id" = ${realmId}::uuid and "owner_user_id" = ${ownerUserId}::uuid order by "id" offset 0) "owned"`
  );
}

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

  /** How many agents of the user there are that `which` holds for. */
  const countOwned = async (
    tx: DbClient | undefined,
    realmId: string,
    ownerUserId: string,
    which?: SQL
  ): Promise<number> => {
    if (!isUuid(realmId) || !isUuid(ownerUserId)) return 0;
    const [row] = await (tx ?? defaultDb)
      .select({ count: sql<number>`count(*)::int` })
      .from(agents)
      .where(and(ownedBy(realmId, ownerUserId), which));
    return row?.count ?? 0;
  };

  const findById = async (
    realmId: string,
    id: string,
    tx: DbClient = defaultDb
  ): Promise<AgentRecord | undefined> => {
    if (!isUuid(realmId) || !isUuid(id)) return undefined;
    const [row] = await tx
      .select()
      .from(agents)
      .where(and(eq(agents.realmId, realmId), eq(agents.id, id)))
      .limit(1);
    return row;
  };

  return {
    findById,

    async findByHandle(realmId, handle, tx) {
      if (!isUuid(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(agents)
        .where(and(eq(agents.realmId, realmId), eq(agents.handle, handle)))
        .limit(1);
      return row;
    },

    async isOfAnotherRealm(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return false;
      const rows = await (tx ?? defaultDb)
        .select({ id: agents.id })
        .from(agents)
        .where(and(ne(agents.realmId, realmId), eq(agents.id, id)))
        .limit(1);
      return rows.length > 0;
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

    async lock(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      await tx.execute(
        sql`select "agents_lock"(${realmId}::uuid, ${id}::uuid)`
      );
      // Read after the wait, so it is what the change before left.
      return findById(realmId, id, tx);
    },

    countByOwner: (realmId, ownerUserId, tx) =>
      countOwned(tx, realmId, ownerUserId),

    countActiveByOwner: (realmId, ownerUserId, tx) =>
      countOwned(tx, realmId, ownerUserId, eq(agents.active, true)),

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
