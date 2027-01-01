/**
 * What turning the Authority Tree on would stop (ADR-014, issue #1660).
 *
 * `AUTHORITY_TREE_ENABLED` asks more of an agent client than QAuth does
 * without it. An operator should learn which clients would stop before the
 * switch is on, so the rules are here, in one pure function of a client's
 * settings, and everything that applies them calls it: the operator's report
 * (`qauth realm check-authority-tree`) and the auth server's boot warning. A
 * check of a client that is written calls it too, once there is a rule to
 * check, so the report never disagrees with what the server refuses.
 *
 * The settings carry the names the admin API and the database rows give them.
 */

/** The settings of a client the rules read. A rule that reads another adds it. */
export interface AuthorityTreeClient {
  /** Whether the client is an agent. Self-asserted. */
  readonly isAgent: boolean;
  /** The highest agent mode an operator allowed the client, or null. */
  readonly maxAgentMode: string | null;
  /** The grant types the client is registered for. */
  readonly grantTypes: readonly string[];
  /** The scopes the client is registered for. */
  readonly scopes: readonly string[];
}

/** One reason the Authority Tree would stop a client. */
export interface AuthorityTreeProblem {
  /** A stable kebab-case name. */
  readonly name: string;
  /** What is wrong and how the operator mends it, in one line. */
  readonly message: string;
}

/** A rule: the problem of a client that breaks it, or null. */
export type AuthorityTreeRule = (
  client: AuthorityTreeClient
) => AuthorityTreeProblem | null;

/** The grant type of a token exchange (RFC 8693). */
const TOKEN_EXCHANGE_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:token-exchange';

/**
 * An agent that may exchange tokens and is registered for no scope (#753). With
 * the tree on, a delegated token holds only scopes the agent is registered for
 * (GATE 4d, ADR-014 §4(d)), so its exchange of a token with scopes is refused.
 * A scope that a registered resource defines is the exception: the resource
 * decides it, and the client's settings do not say which resources are open to
 * it.
 */
const exchangeWithoutScopes: AuthorityTreeRule = ({ grantTypes, scopes }) =>
  grantTypes.includes(TOKEN_EXCHANGE_GRANT_TYPE) && scopes.length === 0
    ? {
        name: 'exchange-without-scopes',
        message:
          'it may exchange tokens and is registered for no scope, so an exchange of a token with scopes would be refused: if you know the client, add the scopes it delegates to its scopes, unless registered resources define all of them',
      }
    : null;

/**
 * Every rule of the Authority Tree, for an agent client. Each part of the tree
 * that would stop a client adds its rule here (#1673 and #1691 are to come).
 */
export const AUTHORITY_TREE_RULES: readonly AuthorityTreeRule[] = [
  exchangeWithoutScopes,
];

/**
 * What an agent client is to the tree. An agent type is an agent client whose
 * `max_agent_mode` an operator set (ADR-014 §1). An agent client without one
 * is no agent type, and keeps the grants it has.
 */
export type AuthorityTreeClientKind = 'agent-type' | 'agent-without-mode';

/** What the Authority Tree means for one agent client. */
export interface AuthorityTreeReadiness {
  readonly kind: AuthorityTreeClientKind;
  /** What would stop the client; empty for one that is ready. */
  readonly problems: readonly AuthorityTreeProblem[];
}

/**
 * What turning the Authority Tree on means for `client`, or null for a client
 * that is no agent, for which it changes nothing. Being listed is not a
 * problem: only a broken rule is.
 */
export function authorityTreeReadiness(
  client: AuthorityTreeClient,
  rules: readonly AuthorityTreeRule[] = AUTHORITY_TREE_RULES
): AuthorityTreeReadiness | null {
  if (client.isAgent !== true) return null;
  return {
    kind: client.maxAgentMode === null ? 'agent-without-mode' : 'agent-type',
    problems: rules.flatMap((rule) => rule(client) ?? []),
  };
}
