import type { FastifyInstance } from 'fastify';

import type { AgentRecord } from './account-agents';
import { declaredText } from './client-display';

/**
 * THE AGENT A TREE ROOTS IN, AS THE CONSENT STEP SHOWS IT (ADR-014 §11, #1696):
 * the `principal` of its tree, as the step grammar has it. Only its owner allows
 * the tree (`root-agent.ts`), so the step says "owned by you" and names nobody.
 */
export interface ShownRootAgent {
  readonly id: string;
  readonly handle: string;
  readonly name: string;
  readonly avatar?: {
    readonly url: string;
    readonly width: number;
    readonly height: number;
  };
}

/** The media type of every stored agent avatar. */
export const AGENT_AVATAR_MEDIA_TYPE = 'image/png';

/** The longest name of an agent, which the consent step shows whole. */
const AGENT_NAME_MAX_LENGTH = 100;

/**
 * The path of an agent's avatar on its realm's origin, which
 * `routes/interaction-agent-avatar.ts` serves: the agent by its id and the image
 * by its SHA-256, as a client's logo has it (`client-logo-path.ts`). Neither can
 * be guessed, so a private agent's is known to who was shown it alone.
 */
export function agentAvatarPath(agentId: string, digest: string): string {
  return `/interaction/v1-rc.0/agent/${agentId}/avatar/${digest}`;
}

/** What the consent step shows of `agent`: its owner's words as plain text, and its picture. */
export async function shownRootAgent(
  fastify: FastifyInstance,
  { id, realmId, handle, displayName }: AgentRecord
): Promise<ShownRootAgent> {
  const avatar = await fastify.repositories.agentAvatars.find(realmId, id);
  return {
    id,
    handle,
    name: declaredText(displayName, AGENT_NAME_MAX_LENGTH) ?? handle,
    ...(avatar === undefined
      ? {}
      : {
          avatar: {
            url: agentAvatarPath(id, avatar.sha256),
            width: avatar.width,
            height: avatar.height,
          },
        }),
  };
}
