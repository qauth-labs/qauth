import { NotFoundError } from '@qauth-labs/shared-errors';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import {
  decodeCursor,
  encodeCursor,
  readPage,
} from '../../api-conventions/cursor';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  PAGE_LIMIT_MAX,
  type PageQuery,
  pageQueryOf,
  pageQuerySchema,
  pageSchema,
} from '../../api-conventions/paging';
import { rfc3339, rfc3339OrNull } from '../../api-conventions/time';
import {
  type AgentSession,
  type AgentSessionNode,
  endEveryOwnSession,
  endNodeOfOwnToken,
  endOwnSession,
  NEWEST_TOKENS,
  ownTree,
  pageOwnSessions,
  readOwnSession,
} from '../../helpers/account-agent-sessions';
import type { AgentOwner } from '../../helpers/account-agents';
import {
  accountOperation,
  type AccountOperationOptions,
  type AccountOperationRules,
} from '../../helpers/account-operation-guard';
import {
  ACCOUNT_ROUTE_CONFIG,
  EMERGENCY_ROUTE_CONFIG,
} from '../../helpers/account-request-counts';
import type { EndedAgents, EndedNodes } from '../../helpers/agent-tree-end';
import { listedClient } from '../../helpers/family-consents';
import {
  isBrowserBasedClient,
  refreshFamilyEnd,
} from '../../helpers/refresh-family';
import { requestRealm } from '../../helpers/request-realm';
import { sharedRuns } from '../../helpers/shared-runs';
import { consentClientSchema } from '../../schemas/family-consents';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's agent sessions (#1713; ADR-014 §2 and §6, ADR-015 Decisions 3
 * and 6): the Authority Trees that act for the token's person, and their end
 * (`helpers/account-agent-sessions.ts`).
 *
 *   GET  /agent-sessions                                   — list, the live ones first
 *   GET  /agent-sessions/{treeId}                          — one, with its nodes
 *   GET  /agent-sessions/{treeId}/nodes/{nodeId}/tokens    — every token of a node
 *   POST /agent-sessions/{treeId}/revoke                   — end it
 *   POST /agent-sessions/revoke-all                        — end every one (#1727)
 *   POST /agent-tokens/{jti}/revoke                        — end the node of a token
 *
 * Registered only while `AUTHORITY_TREE_ENABLED` is on, so each operation is
 * `experimental`, and with the switch off each path answers as one that does not
 * exist. Each refuses an act-chain token, an admin's among them, and a token of a
 * tree never gets here (`requireFamilyToken`): an agent neither reads nor undoes its
 * person's control of it. None asks for a fresh sign-in: an end only takes access
 * away, and must not wait. They count with the other calls of the sign-in
 * (`account-request-counts.ts`), but for the end of every session, which no limit
 * counts or refuses.
 *
 * To a read, the session of another person is 404, as one that does not exist. The
 * two that end what they name answer the same for a foreign, an unknown and an ended id.
 */

type NodeToken = AgentSessionNode['tokens'][number];

/**
 * Marks a member that only the person whose session it is reads, and that is written
 * to no log: what the nodes of a tree hold (ADR-014 §2, ADR-015 Decision 3).
 */
const NOT_FOR_LOGS = { 'x-qauth-not-for-logs': true } as const;

const stateSchema = z.enum(['live', 'expired', 'ended']);

/** An agent type, as the contract's `AgentType` states it. */
const agentTypeSchema = z.object({
  client_id: z.string(),
  client: consentClientSchema.optional().meta({
    description:
      'Who the client is, by the display rules of a connected app. Absent once the client is deleted.',
  }),
});

type AgentType = z.infer<typeof agentTypeSchema>;

type Client = NonNullable<
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['oauthClients']['findByClientId']
    >
  >
>;

/** A session, as the contract's `AgentSession` states it. */
const sessionSchema = z.object({
  treeId: z.uuid(),
  agentType: agentTypeSchema,
  agent: z
    .object({ id: z.uuid(), handle: z.string(), displayName: z.string() })
    .nullable()
    .meta({
      description:
        "The person's agent the session is rooted in; `null` when its approval named none.",
    }),
  sessionRef: z.string().nullable().meta({
    description:
      'The id the agent gave its own session. The agent wrote it, and no rule reads it.',
  }),
  state: stateSchema.meta({
    description:
      '`live` while a token of it works or its refresh token gets a new one, `ended` once the whole session was ended, and `expired` when it ran out.',
  }),
  liveNodes: z.int().nonnegative().meta({
    description:
      'How many of its nodes hold a token that works. An ID-JAG is no node that works, and is not counted.',
  }),
  startedAt: z.iso.datetime(),
  endedAt: z.iso.datetime().nullable().meta({
    description:
      'When it was ended, or when the last of its tokens expired; `null` while it is live.',
  }),
  refreshFamily: z
    .object({
      endsAt: z.iso.datetime().nullable().meta({
        description:
          'When it gets no new token any more, whatever it does; `null` when nothing sets such an end.',
      }),
    })
    .nullable()
    .meta({
      description:
        'The refresh token that keeps it going; `null` when it has none that works, so it ends with its last token.',
    }),
});

/** A token of a node, as the contract's `AgentToken` states it. */
const tokenSchema = z.object({
  jti: z.uuid(),
  kind: z.enum(['root', 'refresh', 'spawn', 'narrow', 'id-jag', 'elevation']),
  audience: z.array(z.string()),
  issuedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
});

/** What an agent may do, as its token has it in `authorization_details`. */
const taskSchema = z.object({
  type: z.literal(AGENT_TASK_TYPE),
  purpose: z.string().optional(),
  task: z.string().optional(),
  caused_by: z.uuid().optional(),
  locations: z.array(z.string()).optional(),
  actions: z.array(z.string()).optional(),
});

/** Whose hand ended a node, as the contract's `AgentNode` states it. */
const endedBySchema = z.object({
  type: z.enum(['user', 'client', 'node', 'admin', 'system']),
  client_id: z.string().optional(),
  nodeId: z.uuid().optional(),
});

type EndedBy = z.infer<typeof endedBySchema>;

/** A node, as the contract's `AgentNode` states it. */
const nodeSchema = z.object({
  nodeId: z.uuid(),
  parentNodeId: z.uuid().nullable().meta({
    description:
      'The node that started it; `null` for the root. It may be one that is not listed any more.',
  }),
  agentType: agentTypeSchema,
  keyThumbprint: z
    .string()
    .nullable()
    .meta({
      description:
        'The RFC 7638 thumbprint of the DPoP key that holds its tokens; `null` when none does.',
      ...NOT_FOR_LOGS,
    }),
  depth: z.int().nonnegative(),
  state: stateSchema.meta({
    description:
      '`live` while a token of it works, `ended` once it was ended, by itself or with the node above, and `expired` when the last of its tokens expired.',
  }),
  scopes: z.array(z.string()).meta({
    description:
      'What the newest token it was started, renewed or refreshed with holds.',
    ...NOT_FOR_LOGS,
  }),
  authorizationDetails: z.array(taskSchema).meta({
    description:
      'What that token may do and where (RFC 9396); empty when it names nothing.',
    ...NOT_FOR_LOGS,
  }),
  startedAt: z.iso.datetime(),
  endedAt: z.iso.datetime().nullable().meta({
    description:
      'When it was ended, or when the last of its tokens expired; `null` while it is live.',
  }),
  endedBy: endedBySchema.nullable().meta({
    description: 'Who or what ended it; `null` when nothing but time did.',
  }),
  endReason: z
    .string()
    .nullable()
    .meta({ description: 'Why; `null` when nothing but time ended it.' }),
  tokens: z.array(tokenSchema).meta({
    description: `Its ${NEWEST_TOKENS} newest tokens, newest first.`,
  }),
  tokenCount: z.int().nonnegative().meta({
    description: 'How many tokens it has in all.',
  }),
});

/** One session with a page of its nodes, as the contract's `AgentSessionDetail` states it. */
const sessionDetailSchema = z.object({
  session: sessionSchema,
  nodes: z.array(nodeSchema).meta({
    description: "This page's nodes, by depth and then by start.",
  }),
  nodeCount: z.int().nonnegative().meta({
    description: 'How many nodes the session has in all.',
  }),
  nextCursor: z.string().nullable(),
});

/** What an end ended, as the contract's `AgentSessionEnd` states it. */
const endSchema = z.object({
  endedNodes: z.int().nonnegative().meta({
    description:
      'How many nodes ended: every one that had not been ended, also where its last token had expired.',
  }),
  lastTokenExpiresAt: z.iso.datetime().nullable().meta({
    description:
      'Until when a resource server that checks a token by its signature alone may take one that ended; `null` when none of them was still valid.',
  }),
});

/** What the end of everything ended, as the contract's `AgentSessionsEnd` states it. */
const endOfAllSchema = z.object({
  endedSessions: z.int().nonnegative().meta({
    description: 'How many sessions ended: every one that was live.',
  }),
  ...endSchema.shape,
});

const treeParamsSchema = z.object({ treeId: z.uuid().toLowerCase() });
const nodeParamsSchema = treeParamsSchema.extend({
  nodeId: z.uuid().toLowerCase(),
});
const tokenParamsSchema = z.object({ jti: z.uuid().toLowerCase() });

type TreeParams = z.infer<typeof treeParamsSchema>;
type NodeParams = z.infer<typeof nodeParamsSchema>;
type TokenParams = z.infer<typeof tokenParamsSchema>;

/** The person the token names, and the client it came through. */
function ownerOf(request: FastifyRequest): AgentOwner {
  return {
    realmId: requestRealm(request).id,
    userId: tokenUserIdOf(request),
    clientId: request.jwtPayload?.clientId ?? null,
  };
}

/** The clients of `clientIds` that the realm still has, by `client_id`. */
async function clientsOf(
  { repositories }: FastifyInstance,
  realmId: string,
  clientIds: readonly string[]
): Promise<ReadonlyMap<string, Client>> {
  const clients = new Map<string, Client>();
  for (const clientId of new Set(clientIds)) {
    const client = await repositories.oauthClients.findByClientId(
      realmId,
      clientId
    );
    if (client !== undefined) clients.set(clientId, client);
  }
  return clients;
}

/** A client as an agent type. One since deleted keeps its `client_id` alone. */
const toAgentType = (
  clientId: string,
  client: Client | undefined
): AgentType => ({
  client_id: clientId,
  ...(client === undefined ? {} : { client: listedClient(client) }),
});

/**
 * When the refresh family of a session ends, as `/oauth/token` reckons it, or `null`
 * when nothing sets an end. A browser-based client never gets a refresh token that
 * outlives the one it replaces, so what its token has left is all the family has
 * (RFC 10017 §6.3.2.3, `rotatedRefreshTokenExpiresAt`).
 */
function familyEndOf(
  {
    createdAt,
    sessionExpiresAt,
    tokenExpiresAt,
  }: NonNullable<AgentSession['refreshFamily']>,
  ssoMaxLifespan: number | null,
  client: Client | undefined
): number | null {
  const end = refreshFamilyEnd(createdAt, ssoMaxLifespan, sessionExpiresAt);
  return client !== undefined && isBrowserBasedClient(client)
    ? Math.min(tokenExpiresAt, end ?? tokenExpiresAt)
    : end;
}

const toToken = (token: NodeToken): z.infer<typeof tokenSchema> => ({
  jti: token.jti,
  kind: token.kind,
  audience: token.aud,
  issuedAt: rfc3339(token.issuedAt),
  expiresAt: rfc3339(token.expiresAt),
});

/** `client:<client_id>`, `node:<node id>` and so on, taken apart. Which admin it was is not for the person. */
function toEndedBy(endedBy: NonNullable<AgentSessionNode['endedBy']>): EndedBy {
  const colon = endedBy.indexOf(':');
  const id = endedBy.slice(colon + 1);
  const type = (
    colon === -1 ? endedBy : endedBy.slice(0, colon)
  ) as EndedBy['type'];
  return {
    type,
    ...(type === 'client' ? { client_id: id } : {}),
    ...(type === 'node' ? { nodeId: id } : {}),
  };
}

const toEnd = ({
  nodes,
  lastExpiresAt,
}: EndedNodes): z.infer<typeof endSchema> => ({
  endedNodes: nodes,
  lastTokenExpiresAt:
    lastExpiresAt !== null && lastExpiresAt > Date.now()
      ? rfc3339(lastExpiresAt)
      : null,
});

export function registerAccountAgentSessionRoutes(
  fastify: FastifyInstance
): void {
  const operation = (
    operationId: string,
    operationClass: AccountOperationRules['operationClass'],
    options?: AccountOperationOptions
  ) =>
    accountOperation(
      {
        operationId,
        operationClass,
        permission: `agentSessions.${operationClass}`,
        freshAuthentication: 'none',
        actChain: 'refused',
      },
      options
    );
  const list = operation('account.agentSessions.list', 'read');
  const read = operation('account.agentSessions.get', 'read');
  const listTokens = operation('account.agentSessions.nodeTokens.list', 'read');
  const end = operation('account.agentSessions.revoke', 'write');
  const endAll = operation('account.agentSessions.revokeAll', 'write', {
    retryUnchecked: true,
  });
  // No limit counts the calls, and each waits for the person's row on a connection.
  const endAllOnce = sharedRuns<EndedAgents>();
  const endNode = operation('account.agentTokens.revoke', 'write');
  const common = {
    tags: ['Account API'],
    security: familyTokenSecurity(),
    'x-qauth-stability': 'experimental',
  } as const;

  /** A session in the API's representation. */
  function toSession(
    request: FastifyRequest,
    tree: AgentSession,
    client: Client | undefined
  ): z.infer<typeof sessionSchema> {
    return {
      treeId: tree.treeId,
      agentType: toAgentType(tree.clientId, client),
      agent: tree.agent,
      sessionRef: tree.sessionRef,
      state: tree.state,
      liveNodes: tree.liveNodes,
      startedAt: rfc3339(tree.startedAt),
      endedAt: rfc3339OrNull(tree.endedAt),
      refreshFamily: tree.refreshFamily && {
        endsAt: rfc3339OrNull(
          familyEndOf(
            tree.refreshFamily,
            requestRealm(request).ssoMaxLifespan,
            client
          )
        ),
      },
    };
  }

  fastify.get<{ Querystring: PageQuery }>('/agent-sessions', {
    preValidation: list.guard,
    schema: {
      description:
        "List the agent sessions that act for the token's user, or did: the live ones first, then the newest first. A session is an Authority Tree, which starts when the user approves an agent. An act-chain token is refused.",
      ...common,
      ...list.schema,
      'x-qauth-errors': [400, 401, 403],
      querystring: pageQuerySchema,
      response: { 200: pageSchema(sessionSchema) },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) => {
      const owner = ownerOf(request);
      const { items, nextCursor } = await readPage<AgentSession, AgentSession>(
        {
          list: 'account.agentSessions',
          limit: request.query.limit,
          cursor: request.query.cursor,
          position: (tree) => ({
            rank: tree.state === 'live' ? 1 : 0,
            at: tree.startedAt,
            id: tree.treeId,
          }),
          item: (tree) => tree,
        },
        ({ limit, after }) =>
          pageOwnSessions(request, owner, {
            limit,
            ...(after === undefined
              ? {}
              : {
                  after: {
                    live: after.rank === 1,
                    startedAt: after.at,
                    treeId: after.id,
                  },
                }),
          })
      );
      const clients = await clientsOf(
        fastify,
        owner.realmId,
        items.map((tree) => tree.clientId)
      );
      return {
        items: items.map((tree) =>
          toSession(request, tree, clients.get(tree.clientId))
        ),
        nextCursor,
      };
    },
  });

  fastify.get<{ Params: TreeParams; Querystring: PageQuery }>(
    '/agent-sessions/:treeId',
    {
      preValidation: read.guard,
      schema: {
        description: `Read one agent session of the token's user with its nodes, by depth and then by start, ${PAGE_LIMIT_MAX} a page unless \`limit\` says less. A node is an agent, or a part of one, that holds its tokens under a key of its own. Each has its ${NEWEST_TOKENS} newest tokens and how many there are. An act-chain token is refused. A session of another user is 404, as one that does not exist.`,
        ...common,
        ...read.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: treeParamsSchema,
        querystring: pageQueryOf(PAGE_LIMIT_MAX),
        response: { 200: sessionDetailSchema },
      },
      config: ACCOUNT_ROUTE_CONFIG,
      handler: async (request) => {
        const owner = ownerOf(request);
        const { treeId } = request.params;
        const { limit, cursor } = request.query;
        const nodeList = `account.agentSessions.${treeId}`;
        const after =
          cursor === undefined ? undefined : decodeCursor(nodeList, cursor);
        const { session, nodes, total } = await readOwnSession(
          request,
          owner,
          treeId,
          {
            limit: limit + 1,
            ...(after === undefined
              ? {}
              : {
                  after: {
                    depth: after.rank ?? 0,
                    startedAt: after.at,
                    nodeId: after.id,
                  },
                }),
          }
        );
        const page = nodes.slice(0, limit);
        const last = page.at(-1);
        const clients = await clientsOf(fastify, owner.realmId, [
          session.clientId,
          ...page.map((node) => node.clientId),
        ]);
        return {
          session: toSession(request, session, clients.get(session.clientId)),
          nodes: page.map((node) => ({
            nodeId: node.nodeId,
            parentNodeId: node.parentNodeId,
            agentType: toAgentType(node.clientId, clients.get(node.clientId)),
            keyThumbprint: node.instanceJkt,
            depth: node.depth,
            state: node.state,
            scopes: node.scope,
            authorizationDetails: [...(node.authorizationDetails ?? [])],
            startedAt: rfc3339(node.startedAt),
            endedAt: rfc3339OrNull(node.endedAt),
            endedBy: node.endedBy && toEndedBy(node.endedBy),
            endReason: node.endReason,
            tokens: node.tokens.map(toToken),
            tokenCount: node.tokenCount,
          })),
          nodeCount: total,
          nextCursor:
            nodes.length > limit && last !== undefined
              ? encodeCursor(nodeList, {
                  rank: last.depth,
                  at: last.startedAt,
                  id: last.nodeId,
                })
              : null,
        };
      },
    }
  );

  fastify.get<{ Params: NodeParams; Querystring: PageQuery }>(
    '/agent-sessions/:treeId/nodes/:nodeId/tokens',
    {
      preValidation: listTokens.guard,
      schema: {
        description: `List every token of one node of the token's user's agent session, newest first, ${NEWEST_TOKENS} a page unless \`limit\` says otherwise. An act-chain token is refused. A session of another user, and a node the session does not have, is 404.`,
        ...common,
        ...listTokens.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: nodeParamsSchema,
        querystring: pageQueryOf(NEWEST_TOKENS),
        response: { 200: pageSchema(tokenSchema) },
      },
      config: ACCOUNT_ROUTE_CONFIG,
      handler: async (request) => {
        const owner = ownerOf(request);
        const { treeId, nodeId } = request.params;
        if ((await ownTree(fastify, owner, treeId)) === undefined)
          throw new NotFoundError('Agent session', treeId);
        const page = await readPage<NodeToken, z.infer<typeof tokenSchema>>(
          {
            list: `account.agentSessions.${treeId}.${nodeId}`,
            limit: request.query.limit,
            cursor: request.query.cursor,
            position: (token) => ({ at: token.issuedAt, id: token.jti }),
            item: toToken,
          },
          ({ limit, after }) =>
            fastify.repositories.agentTokenLedger.pageNodeTokens(
              owner.realmId,
              { treeId, nodeId },
              {
                limit,
                ...(after === undefined
                  ? {}
                  : { after: { issuedAt: after.at, jti: after.id } }),
              }
            )
        );
        // A node is its tokens, so one without any is none, or is gone since the page before.
        if (page.items.length === 0)
          throw new NotFoundError('Agent session node', nodeId);
        return page;
      },
    }
  );

  fastify.post<{ Params: TreeParams }>('/agent-sessions/:treeId/revoke', {
    preValidation: end.guard,
    schema: {
      description:
        "End an agent session of the token's user: every node of it and its refresh token. Introspection has each of its tokens inactive from then on, and no new one is issued. Answers how many nodes ended and when the last of their tokens expires. A session of another user, one that does not exist and one that has ended are answered alike, with a count of 0. Needs no fresh sign-in; an act-chain token is refused. While the denylist cannot be written the answer is 503: the session has ended all the same, and the same call sent again answers a count of 0.",
      ...common,
      ...end.schema,
      'x-qauth-errors': [400, 401, 403, 503],
      params: treeParamsSchema,
      response: { 200: endSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) =>
      toEnd(
        await endOwnSession(request, ownerOf(request), request.params.treeId)
      ),
  });

  fastify.post('/agent-sessions/revoke-all', {
    preValidation: endAll.guard,
    schema: {
      description:
        "End every agent session of the token's user at once: every node of each and its refresh token, and every refresh token of an agent that is in no session. Introspection has each token of a session inactive from then on. An agent's authorization code or device code from before is refused at the token endpoint with `invalid_grant`, and the exchange of a token from before that is in no session with `invalid_request`. The user approves an agent anew. Answers how many sessions and nodes ended and when the last of their tokens expires. An access token of an agent in no session is not ended: it works until it expires, and is not counted. Needs no fresh sign-in, and no rate limit counts or refuses a user's call; one without a token this takes counts. An act-chain token is refused. 503 with `Retry-After` while the denylist cannot be read or written: send the same call again until it answers 200, with counts of 0 when all had ended and only the denylist could not be written. Calls of one user that come together share one end and its answer.",
      ...common,
      ...endAll.schema,
      'x-qauth-errors': [401, 403, 503],
      response: { 200: endOfAllSchema },
    },
    config: EMERGENCY_ROUTE_CONFIG,
    handler: async (request) => {
      const owner = ownerOf(request);
      const ended = await endAllOnce(`${owner.realmId}:${owner.userId}`, () =>
        endEveryOwnSession(request, owner)
      );
      return { endedSessions: ended.trees, ...toEnd(ended) };
    },
  });

  fastify.post<{ Params: TokenParams }>('/agent-tokens/:jti/revoke', {
    preValidation: endNode.guard,
    schema: {
      description:
        "End the node that holds a token of one of the token's user's agent sessions, with every node below it; the token of the root's node ends the whole session. The rest of the session goes on. Answers as the end of a session does, a count of 0 for a token of another user, one that does not exist and one of a node that has ended included. Needs no fresh sign-in; an act-chain token is refused. 503 as there.",
      ...common,
      ...endNode.schema,
      'x-qauth-errors': [400, 401, 403, 503],
      params: tokenParamsSchema,
      response: { 200: endSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) =>
      toEnd(
        await endNodeOfOwnToken(request, ownerOf(request), request.params.jti)
      ),
  });
}
