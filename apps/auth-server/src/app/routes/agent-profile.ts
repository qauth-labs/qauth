import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyPluginAsync, FastifyReply } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import {
  agentAvatarPath,
  agentProfileOf,
  agentProfileSchema,
  findPublicAgent,
} from '../helpers/agent-profile';
import {
  agentProfilePage,
  sendNoAgentPage,
} from '../helpers/agent-profile-page';
import { PUBLIC_DOCUMENT_RATE_LIMIT } from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';

/**
 * THE PUBLIC PROFILE OF AN AGENT (ADR-014 §13, ADR-016 §5, #1666):
 *
 * - `GET /agents/{handle}`: a page, or the same as JSON for a caller that asks
 *   for `application/json`;
 * - `GET /agents/{handle}/avatar.png`: the agent's picture.
 *
 * Unauthenticated, and registered only while `AUTHORITY_TREE_ENABLED` is on. The
 * paths carry no version, since people and platforms link to them: the JSON says
 * its version in `format`.
 *
 * An agent whose owner keeps its profile private, or whose owner's account is
 * disabled, is answered as a handle that no agent has. Whether anybody may see it is
 * asked first, in one read that finds no row for either (`findPublicAgent`).
 *
 * Meta routes, like the discovery documents, and with a count of their own like
 * those: they read no cookie, and the `api` role alone may read the platform
 * identities. The paths are written out so the docs site's endpoint-coverage
 * guard sees them.
 */

/**
 * A minute, and no stale answer after it: a profile that its owner makes private
 * is gone from every cache within that.
 */
const PROFILE_CACHE_CONTROL = 'public, max-age=60, must-revalidate';

/** The answer is an image alone: opened as a page, it loads and runs nothing. */
const AVATAR_CONTENT_SECURITY_POLICY =
  "default-src 'none'; frame-ancestors 'none'; sandbox";

const AVATAR_MEDIA_TYPE = 'image/png';

/** What both routes have in common. */
const CONFIG = {
  surface: 'meta',
  rateLimit: PUBLIC_DOCUMENT_RATE_LIMIT,
} as const;
const SCHEMA = {
  tags: ['Agent'],
  'x-qauth-stability': 'experimental',
  'x-qauth-errors': [404],
  params: z.object({
    handle: z
      .string()
      .meta({ description: "The agent's handle in the realm of the host." }),
  }),
} as const;

/** How much an `Accept` header wants `type`, when it names it: 0 to 1. */
function qualityOf(accept: string, type: string): number {
  for (const range of accept.toLowerCase().split(',')) {
    const [name, ...parameters] = range.split(';').map((part) => part.trim());
    if (name !== type) continue;
    const quality = parameters.find((part) => part.startsWith('q='));
    return quality === undefined ? 1 : Number(quality.slice(2)) || 0;
  }
  return 0;
}

/** Whether the caller asks for JSON by name, and not for a page as much. */
const wantsJson = (accept = ''): boolean =>
  qualityOf(accept, 'application/json') > qualityOf(accept, 'text/html');

/** Say that the answer depends on `Accept`, beside what the CORS plugin said of it. */
function varyByAccept(reply: FastifyReply): void {
  const before = reply.getHeader('Vary');
  reply.header('Vary', before ? `${String(before)}, Accept` : 'Accept');
}

const agentProfileRoutes: FastifyPluginAsync = async (fastify) => {
  // Off, the paths answer as ones that do not exist.
  if (!env.AUTHORITY_TREE_ENABLED) return;
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/agents/:handle',
    {
      config: CONFIG,
      schema: {
        ...SCHEMA,
        description:
          "The public profile of an agent: its names, its description and picture, whether it is active, the name of its owner and its identities on other platforms, with a fixed statement of what that attests. A page, or JSON for a request whose `Accept` names `application/json` and not `text/html` as much. It says nothing of the agent's sessions, tokens or rights. An agent whose profile is private, or whose owner's account is disabled, is 404, as a handle no agent has: a page, or a problem document where JSON was asked for. Unauthenticated, and cached for a minute at most.",
        response: {
          200: {
            description: 'The profile.',
            content: {
              'application/json': { schema: agentProfileSchema },
              'text/html': {
                schema: z.string().meta({ description: 'The page.' }),
              },
            },
          },
        },
      },
    },
    async (request, reply) => {
      const { handle } = request.params;
      const realm = requestRealm(request);
      const json = wantsJson(request.headers.accept);
      varyByAccept(reply);

      const agent = await findPublicAgent(fastify, realm, handle);
      const profile = agent && (await agentProfileOf(fastify, realm, agent));
      if (profile === undefined) {
        if (json) throw new NotFoundError('Agent', handle);
        return sendNoAgentPage(reply);
      }
      reply.header('Cache-Control', PROFILE_CACHE_CONTROL);
      return json
        ? reply.type('application/json; charset=utf-8').send(profile)
        : reply
            .type('text/html; charset=utf-8')
            .send(agentProfilePage(profile, agentAvatarPath(handle)));
    }
  );

  app.get(
    '/agents/:handle/avatar.png',
    {
      config: CONFIG,
      schema: {
        ...SCHEMA,
        description:
          "An agent's picture, a PNG that QAuth encoded itself. 404 for an agent that has none, one without a public profile and a handle no agent has. Unauthenticated, and cached for a minute at most.",
        response: {
          200: {
            description: 'The image.',
            content: {
              [AVATAR_MEDIA_TYPE]: {
                schema: z.any().meta({ description: 'The bytes of the PNG.' }),
              },
            },
          },
        },
      },
    },
    async (request, reply) => {
      const { handle } = request.params;
      const realm = requestRealm(request);
      const agent = await findPublicAgent(fastify, realm, handle);
      const avatar =
        agent &&
        (await fastify.repositories.agentAvatars.findImage(realm.id, agent.id));
      if (avatar === undefined) throw new NotFoundError('Agent avatar', handle);
      return reply
        .header('Cache-Control', PROFILE_CACHE_CONTROL)
        .header('Content-Security-Policy', AVATAR_CONTENT_SECURITY_POLICY)
        .header('X-Content-Type-Options', 'nosniff')
        .type(AVATAR_MEDIA_TYPE)
        .send(avatar.image);
    }
  );
};
export default agentProfileRoutes;
