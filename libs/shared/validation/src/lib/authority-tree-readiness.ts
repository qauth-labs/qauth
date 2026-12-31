import {
  AGENT_TYPE_GRANT_TYPES,
  isAgentType,
  isAgentTypeGrant,
} from './agent-type';

/**
 * What the Authority Tree asks of a stored client (ADR-014, issues #1660 and
 * #1673).
 *
 * `AUTHORITY_TREE_ENABLED` asks more of an agent client than QAuth does
 * without it. The rules are here, in one pure function of a client's
 * settings, and everything that applies them calls it, so none of them can
 * disagree with another: the operator's report before the switch is on
 * (`qauth realm check-authority-tree`), the auth server's boot warnings, and
 * the check of a client that is written (the admin API, a realm-file import
 * and the seed command).
 *
 * The settings carry the names the admin API and the database rows give them.
 */

/** The settings of a client the rules read. A rule that reads another adds it. */
export interface AuthorityTreeClient {
  /** Whether the client is an agent. Self-asserted. */
  readonly isAgent: boolean;
  /** The highest agent mode an operator allowed the client, or null. */
  readonly maxAgentMode: string | null;
  /** How the client authenticates (RFC 7591 §2 `token_endpoint_auth_method`). */
  readonly tokenEndpointAuthMethod: string;
  /** The client's own key set, or null. Only whether there is one is read. */
  readonly jwks: unknown;
  /** Where the client's key set is fetched from, or null. */
  readonly jwksUri: string | null;
  readonly grantTypes: readonly string[];
}

/** One reason the Authority Tree would stop a client. */
export interface AuthorityTreeProblem {
  /** A stable kebab-case name. */
  readonly name: string;
  /** The setting to change, which a refused write names. */
  readonly field: keyof AuthorityTreeClient;
  /** What is wrong and how the operator mends it, in one line. */
  readonly message: string;
}

/** A rule: the problem of a client that breaks it, or null. */
export type AuthorityTreeRule = (
  client: AuthorityTreeClient
) => AuthorityTreeProblem | null;

/** ADR-014 §4(e), ADR-015 Decision 4: an agent type proves itself with an assertion and nothing else. */
const authenticatesByAssertion: AuthorityTreeRule = (client) =>
  isAgentType(client) && client.tokenEndpointAuthMethod !== 'private_key_jwt'
    ? {
        name: 'agent-type-auth-method',
        field: 'tokenEndpointAuthMethod',
        message: `an agent type authenticates with private_key_jwt alone, never with a secret or as a public client, and this one is registered for ${client.tokenEndpointAuthMethod}: change its authentication method`,
      }
    : null;

/** An assertion is checked against the client's registered keys: without any, none is accepted. */
const hasKeySet: AuthorityTreeRule = (client) =>
  isAgentType(client) &&
  (client.jwks ?? null) === null &&
  (client.jwksUri ?? null) === null
    ? {
        name: 'agent-type-key-set',
        field: 'jwks',
        message:
          'an agent type needs the public keys its assertions are signed with: give it a key set, or the URL of one',
      }
    : null;

/** ADR-014 §1: an agent type holds only the grants a tree uses, so its key alone mints no token. */
const holdsTreeGrants: AuthorityTreeRule = (client) => {
  if (!isAgentType(client)) return null;
  const others = client.grantTypes.filter((grant) => !isAgentTypeGrant(grant));
  if (others.length === 0) return null;
  return {
    name: 'agent-type-grants',
    field: 'grantTypes',
    message: `an agent type holds only the grants a tree uses (${AGENT_TYPE_GRANT_TYPES.join(', ')}): remove ${others.join(', ')}`,
  };
};

/**
 * Every rule of the Authority Tree, for an agent client. Each part of the
 * tree that would stop a client adds its rule here (#1691, #753; #1709 adds
 * the backchannel grant to {@link AGENT_TYPE_GRANT_TYPES}).
 */
export const AUTHORITY_TREE_RULES: readonly AuthorityTreeRule[] = Object.freeze(
  [authenticatesByAssertion, hasKeySet, holdsTreeGrants]
);

/**
 * The settings the rules read: a change that names none of them cannot make a
 * client break one.
 */
export const AUTHORITY_TREE_SETTINGS: readonly (keyof AuthorityTreeClient)[] =
  Object.freeze([
    'isAgent',
    'maxAgentMode',
    'tokenEndpointAuthMethod',
    'jwks',
    'jwksUri',
    'grantTypes',
  ]);

/**
 * What an agent client is to the tree. An agent type is an agent client whose
 * `max_agent_mode` an operator set (ADR-014 §1, `isAgentType`). An agent
 * client without one is no agent type, and keeps the grants it has.
 */
export type AuthorityTreeClientKind = 'agent-type' | 'agent-without-mode';

/** What the Authority Tree means for one agent client. */
export interface AuthorityTreeReadiness {
  readonly kind: AuthorityTreeClientKind;
  /** What would stop the client; empty for one that is ready. */
  readonly problems: readonly AuthorityTreeProblem[];
}

/**
 * What the Authority Tree means for `client`, or null for a client that is no
 * agent, for which it changes nothing. Being listed is not a problem: only a
 * broken rule is.
 */
export function authorityTreeReadiness(
  client: AuthorityTreeClient,
  rules: readonly AuthorityTreeRule[] = AUTHORITY_TREE_RULES
): AuthorityTreeReadiness | null {
  if (client.isAgent !== true) return null;
  return {
    kind: isAgentType(client) ? 'agent-type' : 'agent-without-mode',
    problems: rules.flatMap((rule) => rule(client) ?? []),
  };
}
