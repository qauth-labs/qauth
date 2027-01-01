import {
  type AgentTypeSettings,
  isAgentType,
} from '@qauth-labs/shared-validation';

import { env } from '../../config/env';

/**
 * Whether the rules of the Authority Tree hold `client`: `AUTHORITY_TREE_ENABLED`
 * is on and the client is an agent type, an agent client whose
 * `max_agent_mode` an operator set (ADR-014 §1, ADR-015 Decision 4, #1673).
 *
 * Such a client authenticates by a strict client assertion and nothing else,
 * and uses only the grants of a tree, whatever its row says. With the switch
 * off, and for every other client, nothing changes.
 */
export function isTreeAgentType(
  client: AgentTypeSettings | null | undefined
): boolean {
  return env.AUTHORITY_TREE_ENABLED && isAgentType(client);
}
