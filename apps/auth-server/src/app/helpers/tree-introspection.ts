import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import type { FastifyInstance } from 'fastify';

import type { IntrospectResponse } from '../schemas/oauth';
import type { NodeToken } from './node-authentication';

/**
 * Why the ledger has a token of an Authority Tree inactive (ADR-014 §2, §6):
 * its row is revoked, or there is none, and ending the tree would not reach it.
 */
export type TreeTokenRefusal =
  | 'authority_tree_token_revoked'
  | 'authority_tree_token_unknown';

type Delegation = NonNullable<IntrospectResponse['qauth_delegation']>;

/** What the ledger says of a token of a tree: why it is inactive, or where it stands. */
export type TreeTokenStanding =
  | { readonly refusal: TreeTokenRefusal }
  | { readonly delegation: Delegation };

/**
 * What the ledger says of the token `jti` of the tree `treeId`, for the
 * introspection endpoint (#1690). The ledger decides, whatever the Redis denylist
 * says: a revocation is written there after it is in the ledger, and may fail.
 *
 * `node` is the live node that asks, when one does. One of the same tree also sees
 * the key and the scope of each token above (ADR-014 §2, #1724). Nobody else does,
 * a node of another tree included.
 *
 * Ask it last, for a caller that may introspect the token. Any other caller
 * must learn neither that the token is in a tree nor how long the read took.
 */
export async function treeTokenStanding(
  fastify: FastifyInstance,
  realmId: string,
  { jti, treeId }: Pick<JWTPayload, 'jti' | 'treeId'>,
  node?: NodeToken
): Promise<TreeTokenStanding> {
  const path =
    jti === undefined
      ? undefined
      : await fastify.repositories.agentTokenLedger.findPath(realmId, jti);
  if (path === undefined) return { refusal: 'authority_tree_token_unknown' };
  if (path.revokedAt !== null)
    return { refusal: 'authority_tree_token_revoked' };
  // The ledger outlives the agents it names. An agent goes only with its owner's
  // account, and then no token of the account is active any more.
  const agent =
    path.agentId === null
      ? undefined
      : await fastify.repositories.agents.findById(realmId, path.agentId);
  const isOfTree = node !== undefined && node.treeId === treeId;
  return {
    delegation: {
      node_id: path.nodeId,
      ...(path.parentJti === null ? {} : { parent_jti: path.parentJti }),
      depth: path.depth,
      revoked: false,
      ...(agent === undefined
        ? {}
        : { agent: { id: agent.id, handle: agent.handle } }),
      chain: path.ancestors.map((above) => ({
        jti: above.jti,
        client_id: above.clientId,
        // Whole seconds: the ledger holds the token's `iat`, in ms.
        issued_at: above.issuedAt / 1000,
        ...(isOfTree ? keyAndScopeOf(above) : {}),
      })),
    },
  };
}

/** What only a node of the tree is told of a token above: each where the token has one. */
function keyAndScopeOf({
  instanceJkt,
  scope,
}: Pick<NodeToken, 'instanceJkt' | 'scope'>): Pick<
  Delegation['chain'][number],
  'jkt' | 'scope'
> {
  return {
    ...(instanceJkt === null ? {} : { jkt: instanceJkt }),
    ...(scope.length === 0 ? {} : { scope: scope.join(' ') }),
  };
}
