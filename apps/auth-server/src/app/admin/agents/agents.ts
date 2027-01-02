import { agentRootCeilingSchema } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import type { Page } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import type { AgentRecord } from '../../helpers/account-agents';
import { liveSessionsOf } from '../../helpers/agent-live-sessions';
import {
  type DataServer,
  type DataTransaction,
  requireAccount,
} from '../users/account-data';

/**
 * WHAT THE ADMIN API SHOWS OF THE AGENTS A USER OWNS, and of the end of one's
 * sessions (ADR-014 §13, ADR-015 question 10, #1704). An admin sees what the owner does,
 * whether or not the agent's profile is public. Of its sessions they see how many are
 * live and no more: the admin role reads nothing of the agent token ledger.
 */

const timestamp = z.iso.datetime();

/** One agent of a user. */
export const adminUserAgentSchema = z
  .object({
    id: z.uuid().meta({ description: 'What agents.revoke names.' }),
    handle: z.string().meta({ description: "The agent's name in the realm." }),
    displayName: z
      .string()
      .meta({ description: 'The name its owner gave it, as display text.' }),
    description: z.string().nullable().meta({
      description:
        'What its owner says it does, as display text; null for none.',
    }),
    profileVisibility: z.enum(['public', 'private']).meta({
      description:
        'Who may see its profile. An admin sees the agent either way.',
    }),
    active: z.boolean().meta({
      description: 'Whether a new Authority Tree may root in it.',
    }),
    rootCeiling: agentRootCeilingSchema,
    liveSessions: z.int().nonnegative().meta({
      description: 'How many live Authority Trees root in it.',
    }),
    createdAt: timestamp,
    updatedAt: timestamp,
  })
  .meta({ id: 'AdminUserAgent' });

export type AdminUserAgent = z.infer<typeof adminUserAgentSchema>;

/** What `agents.revoke` ended. */
export const adminAgentRevocationSchema = z
  .object({
    endedSessions: z.int().nonnegative().meta({
      description:
        'How many Authority Trees ended: every one that rooted in the agent and was live, and one whose refresh token had only just expired or was past the longest lifetime the realm gives a sign-in, which liveSessions does not count.',
    }),
    endedNodes: z.int().nonnegative().meta({
      description:
        'How many nodes they had that had not ended, also where the last token of one had expired.',
    }),
    lastTokenExpiresAt: timestamp.nullable().meta({
      description:
        'Until when a resource server that checks a token by its signature alone may take one that ended; null when none of them was still valid.',
    }),
  })
  .meta({ id: 'AdminAgentRevocation' });

/**
 * One page of the agents the account owns, newest first, each with the number of its
 * live sessions.
 *
 * @throws NotFoundError when the realm holds no such account
 */
export async function pageAgentsForAdmin(
  server: DataServer,
  realm: Parameters<typeof liveSessionsOf>[1],
  userId: string,
  page: { readonly limit: number; readonly cursor: string | undefined },
  tx: DataTransaction
): Promise<Page<AdminUserAgent>> {
  await requireAccount(server, realm.id, userId, tx);
  const { items, nextCursor } = await readPage<AgentRecord, AgentRecord>(
    {
      ...page,
      list: `admin.users.${userId}.agents`,
      position: (agent) => ({ at: agent.createdAt, id: agent.id }),
      item: (agent) => agent,
    },
    (keyset) =>
      server.repositories.agents.pageByOwner(realm.id, userId, keyset, tx)
  );
  const live = await liveSessionsOf(server, realm, items, tx);
  return {
    items: items.map((agent) => ({
      id: agent.id,
      handle: agent.handle,
      displayName: agent.displayName,
      description: agent.description,
      profileVisibility: agent.profileVisibility,
      active: agent.active,
      rootCeiling: agent.rootCeiling,
      liveSessions: live.get(agent.id) ?? 0,
      createdAt: rfc3339(agent.createdAt),
      updatedAt: rfc3339(agent.updatedAt),
    })),
    nextCursor,
  };
}
