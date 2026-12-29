import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { CLIENT_LOGO_MEDIA_TYPE } from '../helpers/client-logo-path';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import { ASSET_RATE_LIMIT } from './assets/ui';

/**
 * THE LOGO OF A CLIENT (#1511; ADR-019 Decision 6, ADR-020 Appendix
 * "Clients"): `GET /interaction/v1-rc.0/client/<id>/logo/<sha256>`, the path
 * the admin API names a client's logo by (`clientLogoPath`).
 *
 * Only what an admin uploaded, from the realm's own origin: a logo a client
 * names itself (`logo_uri`) is never loaded or served. No sign-in or consent
 * step names it today (`helpers/client-display.ts`).
 *
 * Served as the icon of a provider is (`./interaction-upstream-icon.ts`):
 * unauthenticated, under the Interaction API's prefix, a PNG the server
 * encoded itself (`admin/images/png-upload.ts`), sent as that one type and with
 * a policy that lets it run nothing. The path holds the image's SHA-256, so an
 * answer never changes and is cached for good, and a digest an upload replaced
 * is 404. The path is written out so the docs site's endpoint-coverage guard
 * sees it.
 */

/** A year, the longest an HTTP cache is asked to keep an answer that never changes. */
const LOGO_CACHE_CONTROL = 'public, max-age=31536000, immutable';

/** The answer is an image alone: opened as a page, it loads and runs nothing. */
const LOGO_CONTENT_SECURITY_POLICY =
  "default-src 'none'; frame-ancestors 'none'; sandbox";

export default async function (fastify: FastifyInstance) {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/interaction/v1-rc.0/client/:clientId/logo/:digest',
    {
      schema: {
        description:
          'The logo an admin uploaded for the client `clientId` of the realm (#1511), a PNG, at the path the admin API names. `clientId` is the client’s id in the admin API and `digest` the SHA-256 of the image in hex, so the answer never changes and is cached for good; one the client no longer has is 404. Unauthenticated.',
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 404],
        params: z.object({
          clientId: z.uuid(),
          digest: z.string().regex(/^[0-9a-f]{64}$/),
        }),
        response: {
          200: {
            description: 'The image.',
            content: {
              [CLIENT_LOGO_MEDIA_TYPE]: {
                schema: z.any().meta({ description: 'The bytes of the PNG.' }),
              },
            },
          },
        },
      },
      config: {
        // As the icon of a provider: on the sign-in pages' host alone, and in
        // the role that serves them, which alone may read the logos.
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
      const { clientId, digest } = request.params;
      const image = await fastify.repositories.oauthClientLogos.findImage(
        requestRealm(request).id,
        clientId,
        digest
      );
      if (image === undefined) throw new NotFoundError('Client logo', digest);
      return reply
        .header('Cache-Control', LOGO_CACHE_CONTROL)
        .header('Content-Security-Policy', LOGO_CONTENT_SECURITY_POLICY)
        .header('X-Content-Type-Options', 'nosniff')
        .type(CLIENT_LOGO_MEDIA_TYPE)
        .send(image);
    }
  );
}
