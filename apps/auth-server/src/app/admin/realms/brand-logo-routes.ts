import {
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { ContentTooLargeError } from '../../helpers/interaction-errors';
import { requestClassification } from '../../plugins/admin-operations';
import { PngImageError, type ReencodedPng } from '../images/png-upload';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import {
  BRAND_LOGO_MAX_DIMENSION,
  BRAND_LOGO_MAX_UPLOAD_BYTES,
  decodeLogoUpload,
  reencodeLogoAside,
} from './brand-logo-image';
import {
  BRAND_LOGO_OPERATION_IDS,
  NO_BRAND_LOGO_VERSION,
} from './brand-logo-operations';

/**
 * THE BRAND LOGO ROUTES OF THE ADMIN API (#695), under
 * `/admin/v1-rc.0/realms/{realmId}/brand/logos`:
 *
 *   GET    …/brand/logos           — realms.brand.logos.list, `{ light, dark }`
 *   GET    …/brand/logos/{scheme}  — realms.brand.logos.get, with the PNG as base64
 *   PUT    …/brand/logos/{scheme}  — realms.brand.logos.put, `{ image }`, If-Match required
 *   DELETE …/brand/logos/{scheme}  — realms.brand.logos.delete, 204
 *
 * `scheme` is `light` or `dark`, as the Interaction API's `Brand.logo` names
 * them. An upload is checked and re-encoded (`./brand-logo-image.ts`) in a
 * preHandler, after the pipeline authorized the caller and before the
 * handler's transaction opens, so the decoding holds no connection; the
 * handler stores only the re-encoded PNG. The refusals:
 *
 * - a body over the route's limit (the base64 of 256 KiB and a little JSON
 *   around it), or a decoded image over 256 KiB: 413 `content_too_large`;
 * - a body that is not JSON: 415 `unsupported_media_type`; an `image` that is
 *   not base64, or another member: 400 `validation_error`;
 * - an image that is not a PNG, a PNG that does not parse, whose CRCs or
 *   image data are wrong, whose width or height is outside 1 to 2048, or
 *   that re-encodes to more than 1 MiB: 422 `unprocessable_content`, whose
 *   `errors` name `/image`.
 *
 * An upload names the logo it replaces in `If-Match`: the stored logo's
 * `ETag`, its SHA-256 quoted, `"none"` when the scheme has none, or `*` for
 * whatever is stored. Without it the call is 428 `precondition_required`;
 * naming another logo, or one stored after the pipeline read it, 412
 * `precondition_failed`. The single read and the upload answer the logo's
 * `ETag`.
 *
 * The audit row of an upload or a delete holds the logo's scheme, media
 * type, width, height, size and SHA-256 before and after: never its bytes,
 * nor the base64 the request carried.
 */

const LOGOS_PATH = '/admin/v1-rc.0/realms/:realmId/brand/logos';

/** The base64 of the largest upload: four characters for every three bytes, padded. */
const MAX_UPLOAD_BASE64_LENGTH = Math.ceil(BRAND_LOGO_MAX_UPLOAD_BYTES / 3) * 4;

/**
 * The body limit of an upload: the base64 of the largest image, and 1 KiB
 * for the JSON around it. A larger body is refused unparsed, with 413.
 */
export const BRAND_LOGO_UPLOAD_BODY_LIMIT = MAX_UPLOAD_BASE64_LENGTH + 1024;

const realmParams = z.object({ realmId: pathIdSchema });

const schemeSchema = z.enum(['light', 'dark']).meta({
  description:
    'The colour scheme the logo is for, as the Interaction API’s Brand.logo names it.',
});

const logoParams = realmParams.extend({ scheme: schemeSchema });

/** What the API shows of a stored logo, without its bytes. */
export const brandLogoSchema = z
  .object({
    scheme: schemeSchema,
    mediaType: z.literal('image/png').meta({
      description:
        'The media type of the stored image: always image/png, as the server re-encodes it.',
    }),
    width: z
      .int()
      .min(1)
      .max(BRAND_LOGO_MAX_DIMENSION)
      .meta({ description: 'Its width, in pixels.' }),
    height: z
      .int()
      .min(1)
      .max(BRAND_LOGO_MAX_DIMENSION)
      .meta({ description: 'Its height, in pixels.' }),
    size: z
      .int()
      .min(1)
      .meta({ description: 'The stored image’s length, in bytes.' }),
    sha256: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .meta({ description: 'The lower-case hex SHA-256 of the stored image.' }),
    updatedAt: z.iso.datetime().meta({ description: 'When it was stored.' }),
  })
  .meta({ id: 'AdminBrandLogo' });

/** The realm's logos, by scheme. */
const brandLogosSchema = z
  .object({
    light: brandLogoSchema
      .nullable()
      .meta({ description: 'The logo for light mode, or null.' }),
    dark: brandLogoSchema
      .nullable()
      .meta({ description: 'The logo for dark mode, or null.' }),
  })
  .meta({ id: 'AdminBrandLogos' });

/** A logo with its bytes. */
const brandLogoWithImageSchema = brandLogoSchema
  .extend({
    image: z.base64().meta({ description: 'The stored PNG, as base64.' }),
  })
  .meta({ id: 'AdminBrandLogoImage' });

/** The body of an upload. */
const uploadBodySchema = z
  .strictObject({
    image: z.base64().meta({
      description: `The logo, a PNG of at most ${BRAND_LOGO_MAX_UPLOAD_BYTES} bytes and ${BRAND_LOGO_MAX_DIMENSION} by ${BRAND_LOGO_MAX_DIMENSION} pixels, as base64. The server re-encodes it and stores only the re-encoded image.`,
    }),
  })
  .meta({ id: 'AdminBrandLogoUpload' });

/** `If-Match` on an upload: the logo it replaces. */
const logoIfMatchHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The ETag of the logo the upload replaces (its SHA-256, quoted), "none" when the scheme has no logo, or * for whatever is stored.',
  }),
});

/** A logo's `ETag`: its SHA-256, quoted. */
const etagOf = (sha256: string) => `"${sha256}"`;

const emptyBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminBrandLogoDeleteRequest',
  description: 'No body, or an empty object.',
});

/** The columns of a stored logo the API shows. */
interface StoredLogo {
  readonly scheme: 'light' | 'dark';
  readonly mediaType: 'image/png';
  readonly width: number;
  readonly height: number;
  readonly size: number;
  readonly sha256: string;
  readonly updatedAt: number;
}

/** A stored logo as the API shows it. */
function representation(logo: StoredLogo): z.infer<typeof brandLogoSchema> {
  return {
    scheme: logo.scheme,
    mediaType: logo.mediaType,
    width: logo.width,
    height: logo.height,
    size: logo.size,
    sha256: logo.sha256,
    updatedAt: rfc3339(logo.updatedAt),
  };
}

/** A logo as its audit row records it: never its bytes. */
export function auditedLogo(logo: StoredLogo): Record<string, unknown> {
  return {
    scheme: logo.scheme,
    mediaType: logo.mediaType,
    width: logo.width,
    height: logo.height,
    size: logo.size,
    sha256: logo.sha256,
  };
}

/** A refusal of the image check as the admin API answers it. */
export function logoRefusal(error: unknown): unknown {
  if (!(error instanceof PngImageError)) return error;
  if (error.reason === 'too_large')
    return new ContentTooLargeError(error.message);
  return new UnprocessableContentError(
    [{ pointer: '/image', message: error.message }],
    'The logo cannot be stored.'
  );
}

/** The re-encoded upload of each request, which its preHandler made. */
const reencoded = new WeakMap<FastifyRequest, ReencodedPng>();

/**
 * The preHandler of an upload: check and re-encode the image, after the
 * pipeline authorized the caller and before the handler's transaction opens.
 *
 * @throws ContentTooLargeError or UnprocessableContentError
 */
async function reencodeUpload(request: FastifyRequest): Promise<void> {
  const { image } = request.body as z.infer<typeof uploadBodySchema>;
  try {
    const { id } = requestAdminCaller(request).targetRealm;
    reencoded.set(
      request,
      await reencodeLogoAside(id, decodeLogoUpload(image))
    );
  } catch (error) {
    throw logoRefusal(error);
  }
}

/** The brand logo operations, by their key in {@link BRAND_LOGO_OPERATION_IDS}. */
type BrandLogoOperations = Record<
  keyof typeof BRAND_LOGO_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function brandLogoOperations(
  fastify: FastifyInstance
): BrandLogoOperations | undefined {
  const entries = Object.entries(BRAND_LOGO_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some brand logo operations; it lacks ${missing
        .map(
          ([key]) =>
            BRAND_LOGO_OPERATION_IDS[
              key as keyof typeof BRAND_LOGO_OPERATION_IDS
            ]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as BrandLogoOperations;
}

/** Register the brand logo routes behind the admin pipeline. */
export async function brandLogoRoutes(fastify: FastifyInstance): Promise<void> {
  const operations = brandLogoOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    LOGOS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List a realm's brand logos",
        description:
          'The realm’s logo for each colour scheme, or null where none is stored: its media type, width, height, size, SHA-256 and when it was stored, never its bytes.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        response: { 200: brandLogosSchema },
      },
    },
    async (request) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const logos =
        await request.server.repositories.realmBrandLogos.listByRealm(
          realmId,
          adminTransaction(request)
        );
      const of = (scheme: 'light' | 'dark') => {
        const logo = logos.find((entry) => entry.scheme === scheme);
        return logo === undefined ? null : representation(logo);
      };
      return { light: of('light'), dark: of('dark') };
    }
  );

  typed.get(
    `${LOGOS_PATH}/:scheme`,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: "Read a realm's brand logo",
        description:
          'The realm’s logo for the colour scheme: its metadata and the stored PNG, as base64. 404 when none is stored.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: logoParams,
        response: { 200: brandLogoWithImageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { scheme } = request.params;
      const logo = await request.server.repositories.realmBrandLogos.find(
        realmId,
        scheme,
        adminTransaction(request)
      );
      if (logo === undefined) throw new NotFoundError('Brand logo', scheme);
      reply.header('etag', etagOf(logo.sha256));
      return { ...representation(logo), image: logo.image.toString('base64') };
    }
  );

  typed.put(
    `${LOGOS_PATH}/:scheme`,
    {
      config: { operation: operations.put.id },
      bodyLimit: BRAND_LOGO_UPLOAD_BODY_LIMIT,
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: reencodeUpload,
      schema: {
        ...operationSchemaExtensions(operations.put),
        ...common,
        summary: "Upload a realm's brand logo",
        description: `Stores the realm’s logo for the colour scheme, replacing the one If-Match names: its ETag (the SHA-256, quoted), "none" when the scheme has none, or * for whatever is stored (428 without it, 412 when another is stored). The image is a PNG of at most ${BRAND_LOGO_MAX_UPLOAD_BYTES} bytes, sent as base64 in a JSON body; the server checks its structure and CRCs, refuses a width or height outside 1 to ${BRAND_LOGO_MAX_DIMENSION} before decoding it, and stores a PNG it re-encodes itself, 8-bit RGBA with no ancillary chunk, so text, EXIF, ICC and anything after its end are dropped. A body over the limit, or an image over ${BRAND_LOGO_MAX_UPLOAD_BYTES} bytes, is 413; an image that is not a PNG, is malformed, is too large in pixels or re-encodes to more than 1 MiB is 422, naming /image. A write with realms.policies.write: the brand is no security setting. The audit log records the logo's dimensions, size and SHA-256, never its bytes.`,
        'x-qauth-errors': [400, 401, 403, 404, 412, 413, 415, 422, 428, 503],
        params: logoParams,
        headers: logoIfMatchHeaders,
        body: uploadBodySchema,
        response: { 200: brandLogoSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { scheme } = request.params;
      const logo = reencoded.get(request);
      if (logo === undefined) {
        throw new Error(
          'An upload is stored only once its preHandler re-encoded it'
        );
      }
      reencoded.delete(request);
      const tx = adminTransaction(request);
      const repository = request.server.repositories.realmBrandLogos;
      // The version the pipeline read and If-Match allowed: the write is
      // conditional on it, so a logo stored in between is 412. `*` asks for
      // no particular logo: the upload replaces whatever is stored then.
      const { stateVersion } = requestClassification(request);
      if (stateVersion === null)
        throw new Error('An upload is classified against its logo');
      const anyLogo = request.headers['if-match']?.trim() === '*';
      const expectedSha256 =
        stateVersion === NO_BRAND_LOGO_VERSION ? null : stateVersion;
      const before = (await repository.listByRealm(realmId, tx)).find(
        (entry) => entry.scheme === scheme
      );
      if (!anyLogo && (before?.sha256 ?? null) !== expectedSha256) {
        throw new PreconditionFailedError({
          operation: BRAND_LOGO_OPERATION_IDS.put,
        });
      }
      const stored = await repository.put(
        {
          realmId,
          scheme,
          mediaType: logo.mediaType,
          width: logo.width,
          height: logo.height,
          image: logo.image,
          sha256: logo.sha256,
        },
        anyLogo ? {} : { expectedSha256 },
        tx
      );
      if (stored === undefined) {
        throw new PreconditionFailedError({
          operation: BRAND_LOGO_OPERATION_IDS.put,
        });
      }
      recordAdminChange(request, realmId, {
        change: {
          before: before === undefined ? null : { logo: auditedLogo(before) },
          after: { logo: auditedLogo(stored) },
        },
        annotations: {},
      } as AdminChange);
      reply.header('etag', etagOf(stored.sha256));
      return representation(stored);
    }
  );

  typed.delete(
    `${LOGOS_PATH}/:scheme`,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: "Delete a realm's brand logo",
        description:
          'Deletes the realm’s logo for the colour scheme. 404 when none is stored. A write with realms.policies.write. It takes no body, or an empty object.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: logoParams,
        body: emptyBody,
        response: {
          204: z.null().meta({ description: 'The logo is deleted.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { scheme } = request.params;
      const deleted = await request.server.repositories.realmBrandLogos.delete(
        realmId,
        scheme,
        adminTransaction(request)
      );
      if (deleted === undefined) throw new NotFoundError('Brand logo', scheme);
      recordAdminChange(request, realmId, {
        change: { before: { logo: auditedLogo(deleted) }, after: null },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );
}
