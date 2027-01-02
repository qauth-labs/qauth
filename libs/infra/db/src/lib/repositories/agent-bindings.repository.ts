import { and, asc, eq, type InferSelectModel } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { agentBindings } from '../schema/agents';

/**
 * The platform identities a realm's agents act as (`agent_bindings`, ADR-014
 * §13, ADR-016 §1, #1654): at most one per agent and platform. Whether the
 * agent's owner may use the identity is the caller's to check, here and at
 * every later use: a row says what was bound, not what is still allowed.
 *
 * A binding is made and removed, never changed.
 */

/** One binding. */
export type AgentBindingRecord = InferSelectModel<typeof agentBindings>;

/** What a binding holds. What the platform's adapter has no use for is `null`. */
export interface NewAgentBinding {
  /** The name of the platform's credential adapter. */
  readonly platform: string;
  /** The platform's id of the identity that acts. */
  readonly externalId: string;
  readonly upstreamId: string | null;
  readonly externalLogin: string | null;
  readonly externalEmail: string | null;
  /** Which upstream identity and key the adapter mints from. */
  readonly adapterRef: string;
  /** What the platform answered, without a secret. */
  readonly proof: Record<string, unknown>;
}

/** What an agent is publicly called on another platform. */
export interface AgentPlatformName {
  readonly platform: string;
  /** The name the platform gave the identity the agent acts as there. */
  readonly name: string;
}

/** The agent bindings repository (#1654). Every method takes the realm first. */
export interface AgentBindingsRepository {
  /** The bindings of the agent, by platform. */
  listByAgent(
    realmId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<AgentBindingRecord[]>;
  /**
   * The agent's public name on each platform that gave it one, by platform (#1730). It
   * reads no other column than the role `admin` may: neither which upstream identity
   * and key a binding mints from nor what the platform answered.
   */
  listPublicNames(
    realmId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<AgentPlatformName[]>;
  /** The agent's binding on the platform, or `undefined`. */
  find(
    realmId: string,
    agentId: string,
    platform: string,
    tx?: DbClient
  ): Promise<AgentBindingRecord | undefined>;
  /**
   * Bind the agent, which fixes its handle for good. Answers the new binding, or
   * `undefined` when the agent has one on the platform already, or another
   * agent has the identity: by `adapterRef` in the realm, by `externalId` in
   * any realm. An agent of another realm throws.
   */
  create(
    realmId: string,
    agentId: string,
    binding: NewAgentBinding,
    tx?: DbClient
  ): Promise<AgentBindingRecord | undefined>;
  /** Remove the agent's binding `id`; its handle stays fixed. Answers whether it was there. */
  delete(
    realmId: string,
    agentId: string,
    id: string,
    tx?: DbClient
  ): Promise<boolean>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

/**
 * Factory for the agent bindings repository (#1654).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAgentBindingsRepository(
  defaultDb: DbClient
): AgentBindingsRepository {
  const ofAgent = (realmId: string, agentId: string) =>
    and(eq(agentBindings.realmId, realmId), eq(agentBindings.agentId, agentId));

  return {
    async listByAgent(realmId, agentId, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return [];
      return (tx ?? defaultDb)
        .select()
        .from(agentBindings)
        .where(ofAgent(realmId, agentId))
        .orderBy(asc(agentBindings.platform));
    },

    async listPublicNames(realmId, agentId, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return [];
      const rows = await (tx ?? defaultDb)
        .select({
          platform: agentBindings.platform,
          name: agentBindings.externalLogin,
        })
        .from(agentBindings)
        .where(ofAgent(realmId, agentId))
        .orderBy(asc(agentBindings.platform));
      return rows.flatMap(({ platform, name }) =>
        name === null || name === '' ? [] : [{ platform, name }]
      );
    },

    async find(realmId, agentId, platform, tx) {
      if (!isUuid(realmId) || !isUuid(agentId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(agentBindings)
        .where(
          and(ofAgent(realmId, agentId), eq(agentBindings.platform, platform))
        )
        .limit(1);
      return row;
    },

    async create(realmId, agentId, binding, tx) {
      const [row] = await (tx ?? defaultDb)
        .insert(agentBindings)
        .values({
          realmId,
          agentId,
          platform: binding.platform,
          externalId: binding.externalId,
          upstreamId: binding.upstreamId,
          externalLogin: binding.externalLogin,
          externalEmail: binding.externalEmail,
          adapterRef: binding.adapterRef,
          proof: binding.proof,
        })
        .onConflictDoNothing()
        .returning();
      return row;
    },

    async delete(realmId, agentId, id, tx) {
      if (!isUuid(realmId) || !isUuid(agentId) || !isUuid(id)) return false;
      const removed = await (tx ?? defaultDb)
        .delete(agentBindings)
        .where(and(ofAgent(realmId, agentId), eq(agentBindings.id, id)))
        .returning({ id: agentBindings.id });
      return removed.length > 0;
    },
  };
}
