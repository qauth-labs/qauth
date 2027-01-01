import { randomUUID } from 'node:crypto';

import type { ConsentBasis } from './consent';

/**
 * The Authority Tree a token of the token endpoint belongs to (ADR-014 §1,
 * #1679): the grant a person gave an agent, named by the `tree_id` of every
 * access token that comes from it. `routes/oauth/token.ts` calls these only
 * while `AUTHORITY_TREE_ENABLED` is on.
 */

/**
 * The `tree_id` of a token about to be signed: `current`, the tree its grant
 * goes on with, or a new one. Every path that puts a token in a tree takes its
 * id from here.
 *
 * A UUID, as `jti` is: the ledger's column and the token inspector expect one.
 * It is public and grants nothing.
 */
export function treeIdFor(current?: string): string {
  return current ?? randomUUID();
}

/**
 * Whether redeeming `code` starts a tree: its approval was the person's own,
 * given to an agent. What the client says it is now counts for nothing. A
 * metadata document can drop `is_agent` for the redemption alone, and the grant
 * would be one that ending its tree does not reach; and a client that says it
 * is an agent only since the approval was never shown to the person as one.
 */
export function codeStartsTree(code: {
  readonly agentClient: boolean;
  readonly consentBasis: ConsentBasis;
}): boolean {
  return code.agentClient && code.consentBasis === 'user';
}
