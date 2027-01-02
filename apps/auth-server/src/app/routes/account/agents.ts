import { NotFoundError } from '@qauth-labs/shared-errors';
import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';
import {
  AGENT_HANDLE_PATTERN,
  AGENT_HANDLE_UUID_PATTERN,
  AGENT_ROOT_CEILING_LIMITS,
  agentRootCeilingSchema,
  boundedRecord,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';

import {
  entityTagOf,
  entityTagValue,
  ifMatchAllows,
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireIfMatch,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import {
  type PageQuery,
  pageQuerySchema,
  pageSchema,
} from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import {
  AGENT_ROUTE_CONFIG,
  type AgentOperationId,
  createAgentPersonLimit,
} from '../../helpers/account-agent-limits';
import {
  type AgentOwner,
  type AgentRecord,
  changeOwnAgent,
  createOwnAgent,
  MAX_AGENTS_PER_PERSON,
  setOwnAgentActive,
} from '../../helpers/account-agents';
import {
  accountOperation,
  type AccountOperationRules,
} from '../../helpers/account-operation-guard';
import { requestRealm } from '../../helpers/request-realm';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's agents (#1664; ADR-014 §13, ADR-015 Decisions 3, 6 and 8):
 * the agents the token's person owns (`helpers/account-agents.ts`).
 *
 *   GET   /agents                       — list, newest first, a page at a time
 *   POST  /agents                       — create one
 *   GET   /agents/{agentId}             — read one, with its ETag
 *   PATCH /agents/{agentId}             — change one (JSON Merge Patch, If-Match)
 *   POST  /agents/{agentId}/deactivate  — it roots no new tree
 *   POST  /agents/{agentId}/reactivate  — it may again
 *
 * Registered only while `AUTHORITY_TREE_ENABLED` is on, so each operation is
 * `experimental`, and with the switch off each path answers as one that does
 * not exist. Every one refuses an act-chain token, the reads included: what an
 * agent's person set for it is not the agent's to read through the person's own
 * API. A token of a tree never gets here (`requireFamilyToken`).
 *
 * An agent of another person is 404, as one that does not exist.
 */

/** The contract's display text, compiled once. */
const DISPLAY_TEXT = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

const DISPLAY_NAME_MAX_LENGTH = 100;
const DESCRIPTION_MAX_LENGTH = 500;

const handleSchema = z
  .string()
  .regex(AGENT_HANDLE_PATTERN)
  .refine((handle) => !AGENT_HANDLE_UUID_PATTERN.test(handle), {
    message: 'reads as a UUID',
  })
  .meta({
    description:
      "The agent's name in the realm: 2 to 63 lower-case letters, digits and `-`, not starting with `-`, and nothing that reads as a UUID.",
  });
const displayNameSchema = z
  .string()
  .min(1)
  .max(DISPLAY_NAME_MAX_LENGTH)
  .regex(DISPLAY_TEXT)
  .meta({ description: 'The name people read, as display text.' });
const descriptionSchema = z
  .string()
  .min(1)
  .max(DESCRIPTION_MAX_LENGTH)
  .regex(DISPLAY_TEXT)
  .nullable()
  .meta({
    description: 'What the agent does, as display text; `null` for none.',
  });
const profileVisibilitySchema = z.enum(['public', 'private']).meta({
  description:
    "Who may see the agent's profile: everybody, or, when `private`, nobody but its owner.",
});

/** An agent, as the contract's `Agent` states it. */
const agentSchema = z.object({
  id: z.uuid(),
  handle: z.string(),
  handleFixed: z.boolean().meta({
    description:
      'Whether the handle can change no more: the agent is bound to a platform, or was.',
  }),
  displayName: z.string(),
  description: z.string().nullable(),
  profileVisibility: profileVisibilitySchema,
  active: z.boolean().meta({
    description: 'Whether a new Authority Tree may root in it.',
  }),
  rootCeiling: agentRootCeilingSchema,
  createdAt: z.iso.datetime(),
  updatedAt: z.iso.datetime(),
});

type AgentRepresentation = z.infer<typeof agentSchema>;

/** A new agent, as the contract's `AgentCreateRequest` states it. */
const agentCreationSchema = z.strictObject({
  handle: handleSchema,
  displayName: displayNameSchema,
  description: descriptionSchema.optional(),
  profileVisibility: profileVisibilitySchema.optional(),
  rootCeiling: agentRootCeilingSchema.optional().meta({
    description: `The most a tree rooted in the agent may ask for, at most ${AGENT_ROOT_CEILING_LIMITS.bytes} bytes as JSON. Left out, no tree can root in it.`,
  }),
});

type AgentCreationBody = z.infer<typeof agentCreationSchema>;

const { scopes: ceilingScopes, rights: ceilingRights } =
  agentRootCeilingSchema.shape;

/** A change, as the contract's `AgentPatch` states it: a JSON Merge Patch (RFC 7396). */
const agentPatchSchema = z.strictObject({
  handle: handleSchema.optional(),
  displayName: displayNameSchema.optional(),
  description: descriptionSchema.optional(),
  profileVisibility: profileVisibilitySchema.optional(),
  rootCeiling: z
    .strictObject({
      scopes: ceilingScopes.optional(),
      rights: boundedRecord(
        z.record(
          ceilingRights.keyType,
          ceilingRights.valueType.partial().nullable()
        ),
        AGENT_ROOT_CEILING_LIMITS.adapters
      ).optional(),
    })
    .optional()
    .meta({
      description:
        'A lower ceiling. A list replaces the stored one, `null` takes an adapter away, and what is left out stays.',
    }),
});

type AgentPatchBody = z.infer<typeof agentPatchSchema>;

/** The path parameters of one agent. */
export const agentParamsSchema = z.object({ agentId: z.uuid() });

export type AgentParams = z.infer<typeof agentParamsSchema>;

/** One agent in the API's representation. Its members have a fixed order: the `ETag` is their JSON's. */
function toRepresentation(agent: AgentRecord): AgentRepresentation {
  return {
    id: agent.id,
    handle: agent.handle,
    handleFixed: agent.handleFixed,
    displayName: agent.displayName,
    description: agent.description,
    profileVisibility: agent.profileVisibility,
    active: agent.active,
    rootCeiling: agent.rootCeiling,
    createdAt: rfc3339(agent.createdAt),
    updatedAt: rfc3339(agent.updatedAt),
  };
}

/**
 * An agent's `ETag`: the strong tag of its representation. The version is in
 * it, since two changes within a second may leave the same members behind.
 */
export function agentEntityTag(agent: AgentRecord): string {
  return entityTagOf([agent.version, toRepresentation(agent)]);
}

/** The person the token names, and the client it came through. */
export function ownerOf(request: FastifyRequest): AgentOwner {
  return {
    realmId: requestRealm(request).id,
    userId: tokenUserIdOf(request),
    clientId: request.jwtPayload?.clientId ?? null,
  };
}

export function registerAccountAgentRoutes(fastify: FastifyInstance): void {
  /** The guard of one operation, which counts the person's calls of it. */
  const operation = (
    operationId: AgentOperationId,
    rules: Pick<AccountOperationRules, 'operationClass' | 'freshAuthentication'>
  ) =>
    accountOperation(
      {
        operationId,
        permission: `agents.${rules.operationClass}`,
        actChain: 'refused',
        ...rules,
      },
      { onAccepted: createAgentPersonLimit(fastify, operationId) }
    );
  const list = operation('account.agents.list', {
    operationClass: 'read',
    freshAuthentication: 'none',
  });
  const create = operation('account.agents.create', {
    operationClass: 'write',
    freshAuthentication: 'strongest-factor',
  });
  const read = operation('account.agents.get', {
    operationClass: 'read',
    freshAuthentication: 'none',
  });
  const update = operation('account.agents.update', {
    operationClass: 'write',
    freshAuthentication: 'none',
  });
  const common = {
    tags: ['Account API'],
    security: familyTokenSecurity(),
    'x-qauth-stability': 'experimental',
  } as const;

  fastify.get<{ Querystring: PageQuery }>('/agents', {
    preValidation: list.guard,
    schema: {
      description:
        "List the agents the token's user owns, active or not, newest first. An act-chain token is refused.",
      ...common,
      ...list.schema,
      'x-qauth-errors': [400, 401, 403],
      querystring: pageQuerySchema,
      response: { 200: pageSchema(agentSchema) },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request) => {
      const { realmId, userId } = ownerOf(request);
      return readPage<AgentRecord, AgentRepresentation>(
        {
          list: 'account.agents',
          limit: request.query.limit,
          cursor: request.query.cursor,
          position: (agent) => ({ at: agent.createdAt, id: agent.id }),
          item: toRepresentation,
        },
        (page) => fastify.repositories.agents.pageByOwner(realmId, userId, page)
      );
    },
  });

  fastify.post<{ Body: AgentCreationBody }>('/agents', {
    preValidation: create.guard,
    schema: {
      description: `Create an agent the token's user owns. It starts active. Only a verified account owns one: an account whose primary identity is not proved is 403, whatever \`REQUIRE_VERIFIED_ACCOUNT\` says. A user owns at most ${MAX_AGENTS_PER_PERSON} agents, the deactivated ones included; one more is 403. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token. The handle of another agent of the realm, also of one that is gone, is 409.`,
      ...common,
      ...create.schema,
      'x-qauth-errors': [400, 401, 403, 409, 503],
      body: agentCreationSchema,
      response: { 201: agentSchema },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const agent = await createOwnAgent(
        request,
        ownerOf(request),
        request.body
      );
      return reply
        .code(201)
        .header('ETag', agentEntityTag(agent))
        .send(toRepresentation(agent));
    },
  });

  fastify.get<{ Params: AgentParams }>('/agents/:agentId', {
    preValidation: read.guard,
    schema: {
      description:
        "Read one of the token's user's agents, with the `ETag` a change names. An act-chain token is refused. An agent of another user is 404, as one that does not exist.",
      ...common,
      ...read.schema,
      'x-qauth-errors': [400, 401, 403, 404],
      params: agentParamsSchema,
      response: { 200: agentSchema },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const { agentId } = request.params;
      const { realmId, userId } = ownerOf(request);
      const agent = await fastify.repositories.agents.findOwned(
        realmId,
        userId,
        agentId
      );
      if (agent === undefined) throw new NotFoundError('Agent', agentId);
      return reply
        .header('ETag', agentEntityTag(agent))
        .send(toRepresentation(agent));
    },
  });

  fastify.patch<{ Params: AgentParams; Body: AgentPatchBody }>(
    '/agents/:agentId',
    {
      // The token first, then the media type and `If-Match`, all before the
      // body is validated: 401, then 415, then 428, then 400.
      preValidation: [update.guard, requireMergePatch, requireIfMatch],
      schema: {
        description:
          "Change one of the token's user's agents with a JSON Merge Patch (RFC 7396). `If-Match` must name the agent's current `ETag`: 428 without it, 412 when the agent changed since. The handle changes until the agent is bound to a platform for the first time, and is 409 after that, as is the handle of another agent of the realm, also of one that is gone. A changed handle is free for others at once. The root ceiling only shrinks: one that adds a scope, an adapter, a location or an action is 422, and nothing of the patch is stored. An act-chain token is refused. An agent of another user is 404.",
        ...common,
        ...update.schema,
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: agentParamsSchema,
        headers: ifMatchHeadersSchema,
        body: agentPatchSchema,
        response: { 200: agentSchema },
      },
      config: AGENT_ROUTE_CONFIG,
      handler: async (request, reply) => {
        const agent = await changeOwnAgent(
          request,
          ownerOf(request),
          request.params.agentId,
          request.body,
          (held) =>
            ifMatchAllows(
              request.headers['if-match'],
              entityTagValue(agentEntityTag(held))
            )
        );
        return reply
          .header('ETag', agentEntityTag(agent))
          .send(toRepresentation(agent));
      },
    }
  );

  /** What the two routes that switch an agent share, but for their guard and text. */
  const switched = {
    params: agentParamsSchema,
    response: { 200: agentSchema },
    'x-qauth-errors': [400, 401, 403, 404],
  } as const;
  const deactivate = operation('account.agents.deactivate', {
    operationClass: 'write',
    freshAuthentication: 'none',
  });
  const reactivate = operation('account.agents.reactivate', {
    operationClass: 'write',
    freshAuthentication: 'none',
  });
  const answerSwitched = async (
    request: FastifyRequest<{ Params: AgentParams }>,
    reply: FastifyReply,
    active: boolean
  ) => {
    const agent = await setOwnAgentActive(
      request,
      ownerOf(request),
      request.params.agentId,
      active
    );
    return reply
      .header('ETag', agentEntityTag(agent))
      .send(toRepresentation(agent));
  };

  fastify.post<{ Params: AgentParams }>('/agents/:agentId/deactivate', {
    preValidation: deactivate.guard,
    schema: {
      description:
        "Deactivate one of the token's user's agents: no new Authority Tree roots in it. Its handle stays taken, and it can be active again. An agent that is inactive already stays as it is. An act-chain token is refused. An agent of another user is 404.",
      ...common,
      ...deactivate.schema,
      ...switched,
    },
    config: AGENT_ROUTE_CONFIG,
    handler: (request, reply) => answerSwitched(request, reply, false),
  });

  fastify.post<{ Params: AgentParams }>('/agents/:agentId/reactivate', {
    preValidation: reactivate.guard,
    schema: {
      description:
        "Make one of the token's user's agents active again: a new Authority Tree may root in it. An agent that is active already stays as it is. An act-chain token is refused. An agent of another user is 404.",
      ...common,
      ...reactivate.schema,
      ...switched,
    },
    config: AGENT_ROUTE_CONFIG,
    handler: (request, reply) => answerSwitched(request, reply, true),
  });
}
