import { NotFoundError } from '@qauth-labs/shared-errors';
import { agentRootCeilingSchema } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import type { Page } from '../../api-conventions/paging';
import { rfc3339, rfc3339OrNull } from '../../api-conventions/time';
import type { AgentRecord } from '../../helpers/account-agents';
import {
  liveSessionsOf,
  liveTotalsOf,
} from '../../helpers/agent-live-sessions';
import { treeFamilyEnd } from '../../helpers/refresh-family';
import { AGENT_AVATAR_MEDIA_TYPE } from '../../helpers/root-agent-display';
import {
  adminUserClientSchema,
  type DataServer,
  type DataTransaction,
  displayedClient,
  requireAccount,
} from '../users/account-data';

/**
 * WHAT THE ADMIN API SHOWS OF THE AGENTS A USER OWNS, and of the end of one's
 * sessions (ADR-014 §13, ADR-015 question 10, #1704, #1730). An admin sees what the owner
 * does of the agent, whether or not its profile is public.
 *
 * Of its live sessions they see which agent type runs each, since when and until when,
 * and how many nodes it has. They never see the key, the scopes or the purpose of a
 * node, or the id an agent gave its own session: those are the owner's alone (ADR-014
 * §2). The admin role reads nothing of the agent token ledger but through functions of
 * the database that answer none of them (migrations 0162 and 0163).
 */

const timestamp = z.iso.datetime();

/** What an agent's stored picture is, without its bytes. */
const agentAvatarSchema = z
  .object({
    width: z.int().min(1).meta({ description: 'Its width, in pixels.' }),
    height: z.int().min(1).meta({ description: 'Its height, in pixels.' }),
    sha256: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .meta({
        description: 'The lower-case hex SHA-256 of the stored image.',
      }),
  })
  .meta({ id: 'AdminAgentAvatar' });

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
    avatar: agentAvatarSchema.nullable().meta({
      description:
        'Its picture, which agents.avatar.get answers; null for none.',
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

/** One agent, as `agents.get` answers it. */
export const adminAgentSchema = adminUserAgentSchema
  .extend({
    ownerUserId: z.uuid().meta({ description: 'The account that owns it.' }),
    platformNames: z
      .array(
        z.object({
          platform: z.string().meta({
            description: "The name of the platform's credential adapter.",
          }),
          name: z.string().meta({
            description:
              'What the platform publicly calls the identity the agent acts as there, as display text.',
          }),
        })
      )
      .meta({
        description:
          'Its public name on each platform that gave it one, by platform.',
      }),
    liveNodes: z.int().nonnegative().meta({
      description:
        'How many nodes of its live Authority Trees hold a token that works.',
    }),
    caller: z
      .object({
        mayRevoke: z.boolean().meta({
          description:
            "Whether the caller's role on the realm and their token let them run agents.revoke, which still needs its approval.",
        }),
      })
      .meta({ description: 'What the caller may do to the agent.' }),
  })
  .meta({ id: 'AdminAgent' });

export type AdminAgent = z.infer<typeof adminAgentSchema>;

/** One live session of an agent, as `agents.sessions.list` pages it. */
export const adminAgentSessionSchema = z
  .object({
    treeId: z.uuid().meta({
      description: 'The tree_id of the Authority Tree the session is.',
    }),
    agentType: adminUserClientSchema
      .extend({
        id: z.uuid().nullable().meta({
          description:
            'The client, as clients.get names it; null once it is deleted.',
        }),
      })
      .meta({
        id: 'AdminAgentType',
        description:
          'The agent type that started the session: a client, named by the client display rules.',
      }),
    startedAt: timestamp,
    liveNodes: z.int().nonnegative().meta({
      description:
        'How many of its nodes hold a token that works. An ID-JAG is no node that works, and is not counted.',
    }),
    refreshFamily: z
      .object({
        endsAt: timestamp.nullable().meta({
          description:
            'When it gets no new token any more, whatever it does; null when nothing sets such an end.',
        }),
      })
      .nullable()
      .meta({
        description:
          'The refresh token that keeps it going; null when it has none that works, so it ends with its last token.',
      }),
  })
  .meta({
    id: 'AdminAgentSession',
    description:
      'A live session of an agent. It says nothing of what a node of it holds: not its key, its scopes or its purpose, nor the id the agent gave its own session. Those are for the person it acts for alone.',
  });

export type AdminAgentSession = z.infer<typeof adminAgentSessionSchema>;

/** An agent's picture with its bytes, as `agents.avatar.get` answers it. */
export const adminAgentAvatarImageSchema = agentAvatarSchema
  .extend({
    mediaType: z.literal(AGENT_AVATAR_MEDIA_TYPE),
    image: z.base64().meta({ description: 'The stored PNG, as base64.' }),
  })
  .meta({ id: 'AdminAgentAvatarImage' });

export type AdminAgentAvatarImage = z.infer<typeof adminAgentAvatarImageSchema>;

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

type Realm = Parameters<typeof liveSessionsOf>[1];
type Repositories = FastifyInstance['repositories'];
type Avatar = NonNullable<
  Awaited<ReturnType<Repositories['agentAvatars']['find']>>
>;

/** An agent in the representation its list and its own read share. */
const userAgentOf = (
  agent: AgentRecord,
  avatar: Avatar | undefined,
  liveSessions: number
): AdminUserAgent => ({
  id: agent.id,
  handle: agent.handle,
  displayName: agent.displayName,
  description: agent.description,
  avatar:
    avatar === undefined
      ? null
      : {
          width: avatar.width,
          height: avatar.height,
          sha256: avatar.sha256,
        },
  profileVisibility: agent.profileVisibility,
  active: agent.active,
  rootCeiling: agent.rootCeiling,
  liveSessions,
  createdAt: rfc3339(agent.createdAt),
  updatedAt: rfc3339(agent.updatedAt),
});

/**
 * The agent of the realm.
 *
 * @throws NotFoundError when the realm has none by that id, another realm's included
 */
async function requireAgent(
  { repositories }: DataServer,
  realmId: string,
  agentId: string,
  tx: DataTransaction
): Promise<AgentRecord> {
  const agent = await repositories.agents.findById(realmId, agentId, tx);
  if (agent === undefined) throw new NotFoundError('Agent', agentId);
  return agent;
}

/**
 * One page of the agents the account owns, newest first, each with the number of its
 * live sessions.
 *
 * @throws NotFoundError when the realm holds no such account
 */
export async function pageAgentsForAdmin(
  server: DataServer,
  realm: Realm,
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
  const avatars = await server.repositories.agentAvatars.findForAgents(
    realm.id,
    items.map(({ id }) => id),
    tx
  );
  return {
    items: items.map((agent) =>
      userAgentOf(agent, avatars.get(agent.id), live.get(agent.id) ?? 0)
    ),
    nextCursor,
  };
}

/**
 * One agent of the realm of `caller`, with its owner and its public names.
 *
 * @throws NotFoundError when the realm has no such agent
 */
export async function readAgentForAdmin(
  server: DataServer,
  {
    targetRealm: realm,
    permissions,
  }: {
    readonly targetRealm: Realm;
    readonly permissions: ReadonlySet<string>;
  },
  agentId: string,
  tx: DataTransaction
): Promise<AdminAgent> {
  const agent = await requireAgent(server, realm.id, agentId, tx);
  const avatar = await server.repositories.agentAvatars.find(
    realm.id,
    agent.id,
    tx
  );
  const live = await liveTotalsOf(server, realm, agent.id, tx);
  return {
    ...userAgentOf(agent, avatar, live.trees),
    ownerUserId: agent.ownerUserId,
    platformNames: await server.repositories.agentBindings.listPublicNames(
      realm.id,
      agent.id,
      tx
    ),
    liveNodes: live.nodes,
    // The approval of an end shows the agent, which takes `agents.read`: the caller
    // has it, since this is read with it.
    caller: { mayRevoke: permissions.has('agents.security') },
  };
}

/**
 * One page of the live sessions of an agent, newest first.
 *
 * @throws NotFoundError when the realm has no such agent
 */
export async function pageAgentSessionsForAdmin(
  server: DataServer,
  realm: Realm,
  agentId: string,
  page: { readonly limit: number; readonly cursor: string | undefined },
  tx: DataTransaction
): Promise<Page<AdminAgentSession>> {
  const agent = await requireAgent(server, realm.id, agentId, tx);
  type Tree = Awaited<
    ReturnType<Repositories['agentTokenLedger']['pageLiveTreesOfAgent']>
  >[number];
  const of = {
    realmId: realm.id,
    agentId: agent.id,
    now: Date.now(),
    ssoMaxLifespan: realm.ssoMaxLifespan,
  };
  const { items, nextCursor } = await readPage<Tree, Tree>(
    {
      ...page,
      list: `admin.agents.${agent.id}.sessions`,
      position: (tree) => ({ at: tree.startedAt, id: tree.treeId }),
      item: (tree) => tree,
    },
    (keyset) =>
      server.repositories.agentTokenLedger.pageLiveTreesOfAgent(of, keyset, tx)
  );
  // One read per agent type, not per session: a page's sessions share a few.
  const clients = new Map<
    string,
    Awaited<ReturnType<Repositories['oauthClients']['findByClientId']>>
  >();
  for (const { clientId } of items)
    if (!clients.has(clientId))
      clients.set(
        clientId,
        await server.repositories.oauthClients.findByClientId(
          realm.id,
          clientId,
          tx
        )
      );
  return {
    items: items.map((tree) => {
      const client = clients.get(tree.clientId);
      return {
        treeId: tree.treeId,
        agentType: {
          id: client?.id ?? null,
          ...displayedClient(
            client === undefined
              ? // Deleted since: nothing of it is left but the id its tokens name.
                {
                  clientId: tree.clientId,
                  name: '',
                  metadata: null,
                  dynamicRegisteredAt: null,
                  createdAt: null,
                }
              : {
                  clientId: client.clientId,
                  name: client.name,
                  metadata: client.metadata as Record<string, unknown> | null,
                  dynamicRegisteredAt: client.dynamicRegisteredAt,
                  createdAt: client.createdAt,
                  provisionedByOperator: client.provisionedByOperator,
                  verifiedDomain: client.verifiedDomain,
                }
          ),
        },
        startedAt: rfc3339(tree.startedAt),
        liveNodes: tree.liveNodes,
        refreshFamily: tree.refreshFamily && {
          endsAt: rfc3339OrNull(
            treeFamilyEnd(tree.refreshFamily, realm.ssoMaxLifespan, client)
          ),
        },
      };
    }),
    nextCursor,
  };
}

/**
 * The picture of an agent of the realm, a private one's too.
 *
 * @throws NotFoundError when the realm has no such agent, or the agent no picture
 */
export async function readAgentAvatarForAdmin(
  server: DataServer,
  realmId: string,
  agentId: string,
  tx: DataTransaction
): Promise<AdminAgentAvatarImage> {
  const avatar = await server.repositories.agentAvatars.find(
    realmId,
    agentId,
    tx
  );
  const stored = await server.repositories.agentAvatars.findImage(
    realmId,
    agentId,
    tx
  );
  // Replaced between the two reads: as one stored after this read.
  if (avatar === undefined || stored?.sha256 !== avatar.sha256)
    throw new NotFoundError('Agent avatar', agentId);
  return {
    mediaType: AGENT_AVATAR_MEDIA_TYPE,
    width: avatar.width,
    height: avatar.height,
    sha256: avatar.sha256,
    image: stored.image.toString('base64'),
  };
}
