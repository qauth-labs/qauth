import { AGENT_AVATAR_MAX_DIMENSION } from '@qauth-labs/fastify-plugin-db';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { rfc3339 } from '../../api-conventions/time';
import {
  AGENT_AVATAR_MAX_UPLOAD_BYTES,
  type AgentAvatarRecord,
  putOwnAgentAvatar,
  removeOwnAgentAvatar,
} from '../../helpers/account-agent-avatars';
import {
  AGENT_ROUTE_CONFIG,
  type AgentOperationId,
  createAgentPersonLimit,
} from '../../helpers/account-agent-limits';
import { accountOperation } from '../../helpers/account-operation-guard';
import { type AgentParams, agentParamsSchema, ownerOf } from './agents';

/**
 * The picture of an agent the token's person owns (#1675; ADR-014 §13, ADR-015
 * Decisions 3 and 6), beside the agents themselves (`./agents.ts`) and under the
 * same switch, guard and answers:
 *
 *   POST   /agents/{agentId}/avatar — give it one, in the place of the one it has
 *   DELETE /agents/{agentId}/avatar — remove it
 *
 * The picture comes as base64 in JSON, and is checked and written again on the
 * picture thread (`helpers/account-agent-avatars.ts`). This API answers what is
 * stored, and never the picture itself.
 */

/** The base64 of the largest upload: four characters for every three bytes, padded. */
const MAX_UPLOAD_BASE64_LENGTH =
  Math.ceil(AGENT_AVATAR_MAX_UPLOAD_BYTES / 3) * 4;

/**
 * The body limit of an upload: the base64 of the largest picture, and 1 KiB for
 * the JSON around it. A larger body is refused unparsed, with 413.
 */
export const AGENT_AVATAR_UPLOAD_BODY_LIMIT = MAX_UPLOAD_BASE64_LENGTH + 1024;

/** An upload, as the contract's `AgentAvatarUpload` states it. */
const avatarUploadSchema = z.strictObject({
  image: z
    .base64()
    .min(4)
    .meta({
      description: `The picture, as base64: a PNG of at most ${AGENT_AVATAR_MAX_UPLOAD_BYTES} bytes, each side 1 to ${AGENT_AVATAR_MAX_DIMENSION} pixels.`,
    }),
});

type AvatarUploadBody = z.infer<typeof avatarUploadSchema>;

/** A stored picture, as the contract's `AgentAvatar` states it. */
const avatarSchema = z.object({
  width: z.int().meta({ description: 'Its width, in pixels.' }),
  height: z.int().meta({ description: 'Its height, in pixels.' }),
  size: z
    .int()
    .meta({ description: 'The length of the stored PNG, in bytes.' }),
  sha256: z
    .string()
    .meta({ description: 'The SHA-256 of the stored PNG, in lower-case hex.' }),
  updatedAt: z.iso.datetime().meta({ description: 'When it was stored.' }),
});

const toRepresentation = (
  avatar: AgentAvatarRecord
): z.infer<typeof avatarSchema> => ({
  width: avatar.width,
  height: avatar.height,
  size: avatar.size,
  sha256: avatar.sha256,
  updatedAt: rfc3339(avatar.updatedAt),
});

export function registerAccountAgentAvatarRoutes(
  fastify: FastifyInstance
): void {
  /** The guard of one operation, which counts the person's calls of it. */
  const operation = (operationId: AgentOperationId) =>
    accountOperation(
      {
        operationId,
        operationClass: 'write',
        permission: 'agents.write',
        freshAuthentication: 'none',
        actChain: 'refused',
      },
      { onAccepted: createAgentPersonLimit(fastify, operationId) }
    );
  const upload = operation('account.agents.avatar.upload');
  const remove = operation('account.agents.avatar.delete');
  const common = {
    tags: ['Account API'],
    security: familyTokenSecurity(),
    'x-qauth-stability': 'experimental',
    params: agentParamsSchema,
  } as const;

  fastify.post<{ Params: AgentParams; Body: AvatarUploadBody }>(
    '/agents/:agentId/avatar',
    {
      bodyLimit: AGENT_AVATAR_UPLOAD_BODY_LIMIT,
      // Before the body is read, as it may be large: a caller without a fitting
      // token, or past the limit, sends it for nothing. In `preParsing`, not
      // `onRequest`: the count by address is an `onRequest` hook that runs after
      // a route's own. What the token is once the body is in, the write checks.
      preParsing: upload.guard,
      schema: {
        description: `Give one of the token's user's agents a picture, in the place of the one it has, if any. It is a PNG of at most ${AGENT_AVATAR_MAX_UPLOAD_BYTES} bytes, as base64 in a JSON body: a larger body or picture is 413. The server stores a PNG it writes itself from the pixels alone, with no other chunk of the file, and answers the size and the SHA-256 of that one. What is no PNG, or a broken one, is 422, and so is one with a side over ${AGENT_AVATAR_MAX_DIMENSION} pixels or one that is over 512 KiB once it is written again; \`errors\` names \`/image\`. 503 with \`Retry-After\` while too many pictures wait. An act-chain token is refused. An agent of another user is 404.`,
        ...common,
        ...upload.schema,
        'x-qauth-errors': [400, 401, 403, 404, 413, 415, 422, 503],
        body: avatarUploadSchema,
        response: { 200: avatarSchema },
      },
      config: AGENT_ROUTE_CONFIG,
      handler: async (request) =>
        toRepresentation(
          await putOwnAgentAvatar(
            request,
            ownerOf(request),
            request.params.agentId,
            request.body.image
          )
        ),
    }
  );

  fastify.delete<{ Params: AgentParams }>('/agents/:agentId/avatar', {
    preValidation: remove.guard,
    schema: {
      description:
        "Remove the picture of one of the token's user's agents. An agent without one is 404, and so is an agent of another user. An act-chain token is refused.",
      ...common,
      ...remove.schema,
      'x-qauth-errors': [400, 401, 403, 404],
      response: {
        204: z
          .null()
          .meta({ description: 'The agent has no picture any more.' }),
      },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      await removeOwnAgentAvatar(
        request,
        ownerOf(request),
        request.params.agentId
      );
      return reply.code(204).send(null);
    },
  });
}
