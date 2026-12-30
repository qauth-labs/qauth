import type { UpstreamIconProvider } from '@qauth-labs/fastify-plugin-db';
import { UPSTREAM_OIDC_TYPE_PATTERN } from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import type { AuthMethodPluginRuntime } from '../helpers/auth-method-plugins';
import { realmRateLimitKey } from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import {
  builtInUpstreamProviderIcon,
  UPSTREAM_PROVIDER_ICON_MEDIA_TYPE,
} from '../helpers/upstream-provider-icons';
import { ASSET_RATE_LIMIT } from './assets/ui';

/**
 * THE ICON OF AN UPSTREAM IDENTITY PROVIDER (#714; ADR-020 §3):
 * `GET /interaction/v1-rc.0/upstream/<type>/icon/<sha256>`, the URL the
 * `upstream` step names for a provider's button (`upstreamProviderIconPath`).
 *
 * Unauthenticated, as the sign-in page that shows it is. The path holds the
 * image's SHA-256, so an answer never changes and is cached for good, and a
 * digest an upload replaced is 404. The bytes are a PNG the server encoded
 * itself, a built-in one or an admin's upload re-encoded
 * (`admin/images/png-upload.ts`), and never what an admin sent. They are sent as
 * that one type, never sniffed, and with a policy that lets them run nothing.
 *
 * Under the Interaction API's prefix, as the start of a provider is
 * (`interaction-upstream.ts`), so a proxy that serves the sign-in serves it.
 * The path is written out so the docs site's endpoint-coverage guard sees it.
 */

/** A year, the longest an HTTP cache is asked to keep an answer that never changes. */
const ICON_CACHE_CONTROL = 'public, max-age=31536000, immutable';

/** The answer is an image alone: opened as a page, it loads and runs nothing. */
const ICON_CONTENT_SECURITY_POLICY =
  "default-src 'none'; frame-ancestors 'none'; sandbox";

export default async function (fastify: FastifyInstance) {
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  /** The provider of `type` as its icon is stored with it. */
  const providerOf = (type: string): UpstreamIconProvider | undefined => {
    if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) return { providerType: type };
    const plugin = (
      fastify.authMethodPlugins as AuthMethodPluginRuntime | undefined
    )?.ofType(type);
    return plugin === undefined ? undefined : { pluginId: plugin.id };
  };

  app.get(
    '/interaction/v1-rc.0/upstream/:type/icon/:digest',
    {
      schema: {
        description:
          'The icon of the upstream identity provider `type` (#714), a PNG, as the `upstream` step names it for the provider’s button. `digest` is the SHA-256 of the image in hex, so the answer never changes and is cached for good; one the provider no longer has is 404. Unauthenticated.',
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 404],
        params: z.object({
          type: z.string().max(64),
          digest: z.string().regex(/^[0-9a-f]{64}$/),
        }),
        response: {
          200: {
            description: 'The image.',
            content: {
              [UPSTREAM_PROVIDER_ICON_MEDIA_TYPE]: {
                schema: z.any().meta({ description: 'The bytes of the PNG.' }),
              },
            },
          },
        },
      },
      config: {
        // Reads no cookie, but only the sign-in page shows it: on that page's
        // host alone, and in the role that serves the sign-in.
        surface: 'browser',
        // As for the pages' stylesheet and fonts: a cold sign-in page fetches
        // one icon per provider, apart from the bucket the sign-in spends.
        rateLimit: {
          max: ASSET_RATE_LIMIT.max,
          timeWindow: ASSET_RATE_LIMIT.timeWindowMs,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const { type, digest } = request.params;
      const provider = providerOf(type);
      const image =
        provider === undefined
          ? undefined
          : // A built-in one needs no database; any other is the one the
            // provider holds now.
            (builtInUpstreamProviderIcon(digest) ??
            (await fastify.repositories.upstreamProviderIcons.findImage(
              requestRealm(request).id,
              provider,
              digest
            )));
      if (image === undefined)
        throw new NotFoundError('Upstream provider icon', digest);
      return reply
        .header('Cache-Control', ICON_CACHE_CONTROL)
        .header('Content-Security-Policy', ICON_CONTENT_SECURITY_POLICY)
        .header('X-Content-Type-Options', 'nosniff')
        .type(UPSTREAM_PROVIDER_ICON_MEDIA_TYPE)
        .send(image);
    }
  );
}
