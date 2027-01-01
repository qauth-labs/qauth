/**
 * What an agent type is, and what the Authority Tree lets it use (ADR-014 §1,
 * ADR-015 Decision 4, issue #1673).
 *
 * An agent type is an agent client whose `max_agent_mode` an operator set.
 * `is_agent` alone is self-asserted: anyone may register a client that says
 * it is an agent, and such a client is no agent type.
 */

/**
 * The agent modes, lowest to highest privilege (ADR-007 §2, #184). The
 * database's `agent_mode` enum is made of this list.
 */
export const AGENT_MODES = ['readonly', 'admin', 'exec'] as const;

export type AgentMode = (typeof AGENT_MODES)[number];

/** The two settings that say whether a client is an agent type. */
export interface AgentTypeSettings {
  /** Whether the client is an agent. Self-asserted. */
  readonly isAgent?: boolean;
  /** The highest agent mode an operator allowed the client, or null. */
  readonly maxAgentMode?: string | null;
}

/**
 * Whether `client` is an agent type: `isAgent` is `true` and `maxAgentMode`
 * is a mode this release knows. Any other value of either, and no client, is
 * no agent type, so a value nobody can read never gives a client a place in a
 * tree.
 */
export function isAgentType(
  client: AgentTypeSettings | null | undefined
): boolean {
  return (
    client?.isAgent === true &&
    (AGENT_MODES as readonly unknown[]).includes(client.maxAgentMode)
  );
}

/**
 * Every grant an agent type may use while the Authority Tree is on (ADR-014
 * §1): the two of a root a person consented to, and the token exchange that
 * spawns from it. The list is what is allowed, so a grant added to the server
 * is refused to an agent type until it is added here.
 */
export const AGENT_TYPE_GRANT_TYPES: readonly string[] = Object.freeze([
  'authorization_code',
  'refresh_token',
  'urn:ietf:params:oauth:grant-type:token-exchange',
]);

/** Whether an agent type may use the grant `grantType` while the Authority Tree is on. */
export function isAgentTypeGrant(grantType: string): boolean {
  return AGENT_TYPE_GRANT_TYPES.includes(grantType);
}

/**
 * How many agent types one agent type may list as those it may start
 * (`spawn_allowlist`, ADR-014 §11, #1687). Each one joins the `aud` of its
 * roots, and the consent step shows at most 20 audience values.
 */
export const SPAWN_ALLOWLIST_MAX_ENTRIES = 16;
