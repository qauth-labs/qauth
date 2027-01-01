import {
  AGENT_TYPE_GRANT_TYPES,
  isAgentType,
  isAgentTypeGrant,
} from './agent-type';

/**
 * What the Authority Tree asks of a stored client (ADR-014, issues #1660,
 * #1673 and #1691).
 *
 * `AUTHORITY_TREE_ENABLED` asks more of an agent client than QAuth does
 * without it. The rules are here, in one pure function of a client's
 * settings, and everything that applies them calls it, so none of them can
 * disagree with another: the operator's report before the switch is on
 * (`qauth realm check-authority-tree`), the auth server's boot warnings, and
 * the check of a client that is written (the admin API, the developer API, a
 * realm-file import and the seed command).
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
  /** The grant types the client is registered for. */
  readonly grantTypes: readonly string[];
  /** The scopes the client is registered for. */
  readonly scopes: readonly string[];
  /** Whether the client always sends a DPoP proof (RFC 9449 §5.2 `dpop_bound_access_tokens`). */
  readonly dpopBoundAccessTokens: boolean;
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
 * ADR-014 §3: the tokens of an agent type are bound to a DPoP key. The token
 * endpoint asks it for a proof whatever its row says, so a row that says
 * otherwise tells of a client that may not send one yet.
 */
const bindsTokens: AuthorityTreeRule = (client) =>
  isAgentType(client) && client.dpopBoundAccessTokens !== true
    ? {
        name: 'agent-type-dpop',
        field: 'dpopBoundAccessTokens',
        message:
          'the tokens of an agent type are always bound to a DPoP key, so each of its token requests needs a DPoP proof, and this one is registered as a client that may send none: have its program send one, then turn DPoP-bound access tokens on for it',
      }
    : null;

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
        field: 'scopes',
        message:
          'it may exchange tokens and is registered for no scope, so an exchange of a token with scopes would be refused: if you know the client, add the scopes it delegates to its scopes, unless registered resources define all of them',
      }
    : null;

/**
 * The rules for an agent type (#1673, #1691). While the tree is on, the server always
 * refuses what breaks one of them: so it stores no such client then, and each
 * boot names those stored before. #1709 adds the backchannel grant to
 * {@link AGENT_TYPE_GRANT_TYPES}.
 */
export const AGENT_TYPE_RULES: readonly AuthorityTreeRule[] = Object.freeze([
  authenticatesByAssertion,
  hasKeySet,
  holdsTreeGrants,
  bindsTokens,
]);

/**
 * The settings {@link AGENT_TYPE_RULES} read: a change that names none of them
 * cannot make a client break one.
 */
export const AGENT_TYPE_RULE_SETTINGS: readonly (keyof AuthorityTreeClient)[] =
  Object.freeze([
    'isAgent',
    'maxAgentMode',
    'tokenEndpointAuthMethod',
    'jwks',
    'jwksUri',
    'grantTypes',
    'dpopBoundAccessTokens',
  ]);

/**
 * Every rule of the Authority Tree, for an agent client: what the operator's
 * report names and the boot counts before the switch is on. Each part of the
 * tree that would stop a client adds its rule here.
 *
 * `exchangeWithoutScopes` is not among {@link AGENT_TYPE_RULES}. A client that
 * breaks it may be as its operator means it, when registered resources define
 * the scopes it delegates, so no write is refused for it. It concerns an agent
 * without a mode too, which anyone may register, so no boot names one for it.
 */
export const AUTHORITY_TREE_RULES: readonly AuthorityTreeRule[] = Object.freeze(
  [...AGENT_TYPE_RULES, exchangeWithoutScopes]
);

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

/**
 * What the Authority Tree, while it is on, refuses of the agent type `client`
 * ({@link AGENT_TYPE_RULES}), for the check of a client that is written. Empty
 * for every other client.
 */
export function agentTypeProblems(
  client: AuthorityTreeClient
): readonly AuthorityTreeProblem[] {
  return authorityTreeReadiness(client, AGENT_TYPE_RULES)?.problems ?? [];
}
