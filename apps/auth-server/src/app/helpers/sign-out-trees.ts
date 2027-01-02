import type { TreeRule } from '@qauth-labs/fastify-plugin-db';
import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';

import { env } from '../../config/env';

/**
 * A PERSON WHO SIGNS OUT KEEPS THEIR AGENTS (ADR-014 decision 1, #1726).
 *
 * An agent goes on working when its owner closes the browser, so the person's own
 * sign-out leaves their Authority Trees alone. Whatever else ends the same sessions
 * answers a danger and ends them: an admin's sign-out, a realm-wide one and "this
 * wasn't me" pass `end` themselves.
 *
 * - With `AUTHORITY_TREE_ENABLED` off nothing is spared: a family of a tree would end
 *   at its next refresh anyway.
 * - A call with an act chain is not the person's own. Who makes one is an admin that
 *   acts for the person: an agent's token of a tree never gets to the account API.
 */
export function treesAtOwnSignOut(
  caller: { readonly act?: ActClaim } = {}
): TreeRule {
  return {
    trees:
      env.AUTHORITY_TREE_ENABLED && caller.act === undefined ? 'spare' : 'end',
  };
}
