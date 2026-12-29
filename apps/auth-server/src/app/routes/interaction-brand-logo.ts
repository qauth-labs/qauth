import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { BRAND_LOGO_MEDIA_TYPE } from '../helpers/realm-brand';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import { ASSET_RATE_LIMIT } from './assets/ui';

/**
 * A LOGO OF THE REALM'S BRAND (#1599; ADR-019 Decision 5, ADR-020 fork C):
 * `GET /interaction/v1-rc.0/brand/logo/<sha256>`, the path a step read's
 * `brand.logo` names (`brandLogoPath`). The realm is the request's own, so
 * one realm's logo is on no other realm's origin.
 *
 * Served as the logo of a client is (`./interaction-client-logo.ts`):
 * unauthenticated, under the Interaction API's prefix, a PNG the server
 * encoded itself (`admin/images/png-upload.ts`), sent as that one type and with
 * a policy that lets it run nothing. The path holds the image's SHA-256, so an
 * answer never changes and is cached for good; a changed logo has a new path,
 * which the next step read names, and the replaced one is 404. The path is
 * written out so the docs site's endpoint-coverage guard sees it.
 */

/** A year, the longest an HTTP cache is asked to keep an answer that never changes. */
const LOGO_CACHE_CONTROL = 'public, max-age=31536000, immutable';

/** The answer is an image alone: opened as a page, it loads and runs nothing. */
const LOGO_CONTENT_SECURITY_POLICY =
  "default-src 'none'; frame-ancestors 'none'; sandbox";

export default async function (fastify: FastifyInstance) {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/interaction/v1-rc.0/brand/logo/:digest',
    {
      schema: {
        description:
          'A logo of the realm’s brand (#1599), light or dark, a PNG an admin uploaded, at the path a step read’s `brand.logo` names. `digest` is the SHA-256 of the image in hex, so the answer never changes and is cached for good; one the realm does not have, or no longer has, is 404. Unauthenticated.',
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 404],
        params: z.object({ digest: z.string().regex(/^[0-9a-f]{64}$/) }),
        response: {
          200: {
            description: 'The image.',
            content: {
              [BRAND_LOGO_MEDIA_TYPE]: {
                schema: z.any().meta({ description: 'The bytes of the PNG.' }),
              },
            },
          },
        },
      },
      config: {
        // As the logo of a client: on the sign-in pages' host alone, and in
        // the role that serves them.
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
      const { digest } = request.params;
      const image = await fastify.repositories.realmBrandLogos.findImage(
        requestRealm(request).id,
        digest
      );
      if (image === undefined) throw new NotFoundError('Brand logo', digest);
      return reply
        .header('Cache-Control', LOGO_CACHE_CONTROL)
        .header('Content-Security-Policy', LOGO_CONTENT_SECURITY_POLICY)
        .header('X-Content-Type-Options', 'nosniff')
        .type(BRAND_LOGO_MEDIA_TYPE)
        .send(image);
    }
  );
}
