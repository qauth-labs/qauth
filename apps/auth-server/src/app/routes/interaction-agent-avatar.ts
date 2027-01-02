import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import { AGENT_AVATAR_MEDIA_TYPE } from '../helpers/root-agent-display';
import { ASSET_RATE_LIMIT } from './assets/ui';

/**
 * THE PICTURE OF THE AGENT A TREE ROOTS IN (ADR-014 §11, #1696):
 * `GET /interaction/v1-rc.0/agent/<id>/avatar/<sha256>`, the path the consent step
 * names it by (`agentAvatarPath`).
 *
 * The agent's public profile is `404` for a private agent, and its owner still
 * sees the picture on the consent screen. So the step names this path for every
 * agent. It is unauthenticated, as an `<img>` of the page is, and holds two values
 * that nobody guesses, the agent's id and the SHA-256 of its picture: whoever asks
 * with another of either learns nothing, not even that there is such an agent.
 *
 * Served as the logo of a client is (`./interaction-client-logo.ts`): a PNG the
 * server encoded itself, sent as that one type and with a policy that lets it run
 * nothing. No shared cache keeps it, since the agent may be private. Registered
 * only while `AUTHORITY_TREE_ENABLED` is on.
 */

/** The answer never changes, and is the person's alone: their browser may keep it for a day. */
const AVATAR_CACHE_CONTROL = 'private, max-age=86400, immutable';

/** The answer is an image alone: opened as a page, it loads and runs nothing. */
const AVATAR_CONTENT_SECURITY_POLICY =
  "default-src 'none'; frame-ancestors 'none'; sandbox";

export default async function (fastify: FastifyInstance) {
  if (!env.AUTHORITY_TREE_ENABLED) return;
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/interaction/v1-rc.0/agent/:agentId/avatar/:digest',
    {
      schema: {
        description:
          'The picture of the agent a grant is rooted in (#1696), a PNG, at the path the consent step names. `agentId` is the agent’s id and `digest` the SHA-256 of the image in hex; one the agent does not have is 404, and so is an agent the realm does not have. Unauthenticated. Registered only while `AUTHORITY_TREE_ENABLED` is on (off by default).',
        tags: ['Interaction'],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 404],
        params: z.object({
          agentId: z.uuid(),
          digest: z.string().regex(/^[0-9a-f]{64}$/),
        }),
        response: {
          200: {
            description: 'The image.',
            content: {
              [AGENT_AVATAR_MEDIA_TYPE]: {
                schema: z.any().meta({ description: 'The bytes of the PNG.' }),
              },
            },
          },
        },
      },
      config: {
        // On the sign-in pages' host alone, and in the role that serves them.
        surface: 'browser',
        // As for the pages' stylesheet and fonts: apart from the bucket a
        // sign-in spends.
        rateLimit: {
          max: ASSET_RATE_LIMIT.max,
          timeWindow: ASSET_RATE_LIMIT.timeWindowMs,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const { agentId, digest } = request.params;
      const avatar = await fastify.repositories.agentAvatars.findImage(
        requestRealm(request).id,
        agentId
      );
      if (avatar?.sha256 !== digest)
        throw new NotFoundError('Agent avatar', digest);
      return reply
        .header('Cache-Control', AVATAR_CACHE_CONTROL)
        .header('Content-Security-Policy', AVATAR_CONTENT_SECURITY_POLICY)
        .header('X-Content-Type-Options', 'nosniff')
        .type(AGENT_AVATAR_MEDIA_TYPE)
        .send(avatar.image);
    }
  );
}
