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
import {
  CLIENT_LOGO_MEDIA_TYPE,
  clientLogoPath,
} from '../../helpers/client-logo-path';
import { requestClassification } from '../../plugins/admin-operations';
import type { ReencodedPng } from '../images/png-upload';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { logoRefusal } from '../realms/brand-logo-routes';
import {
  CLIENT_LOGO_MAX_DIMENSION,
  CLIENT_LOGO_MAX_UPLOAD_BYTES,
  reencodedClientLogoAside,
} from './logo-image';
import {
  CLIENT_LOGO_OPERATION_IDS,
  NO_CLIENT_LOGO_VERSION,
} from './logo-operations';
import { readClientState, refuseDocumentClient } from './operations';

/**
 * THE CLIENT LOGO ROUTES OF THE ADMIN API (#1511), at
 * `/admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo`:
 *
 *   GET    — clients.logo.get, with the PNG as base64
 *   PUT    — clients.logo.put, `{ image }`, If-Match required
 *   DELETE — clients.logo.delete, 204
 *
 * The brand logo's rules (`../realms/brand-logo-routes.ts`), with the bounds of
 * `./logo-image.ts`. An upload is checked and re-encoded in a preHandler,
 * after the pipeline authorized the caller and before the handler's
 * transaction opens, and the handler stores only the re-encoded PNG. A body or
 * an image over the size limit is 413 `content_too_large`; an `image` that is
 * not base64 400 `validation_error`; one that is no PNG, does not parse, is
 * over 1024 pixels a side or re-encodes to more than 512 KiB 422
 * `unprocessable_content`, whose `errors` name `/image`.
 *
 * The audit row of an upload or a delete holds the logo's media type, width,
 * height, size and SHA-256 before and after: never its bytes, nor the base64
 * the request carried.
 */

const LOGO_PATH = '/admin/v1-rc.0/realms/:realmId/clients/:clientId/logo';

/** The base64 of the largest upload: four characters for every three bytes, padded. */
const MAX_UPLOAD_BASE64_LENGTH =
  Math.ceil(CLIENT_LOGO_MAX_UPLOAD_BYTES / 3) * 4;

/**
 * The body limit of an upload: the base64 of the largest image, and 1 KiB
 * for the JSON around it. A larger body is refused unparsed, with 413.
 */
export const CLIENT_LOGO_UPLOAD_BODY_LIMIT = MAX_UPLOAD_BASE64_LENGTH + 1024;

/** The entity a missing logo is named as. */
const LOGO_ENTITY = 'Client logo';

const clientParams = z.object({
  realmId: pathIdSchema,
  clientId: pathIdSchema,
});

/** What the API shows of a stored logo, without its bytes. */
export const clientLogoSchema = z
  .object({
    mediaType: z.literal(CLIENT_LOGO_MEDIA_TYPE).meta({
      description:
        'The media type of the stored image: always image/png, as the server re-encodes it.',
    }),
    width: z
      .int()
      .min(1)
      .max(CLIENT_LOGO_MAX_DIMENSION)
      .meta({ description: 'Its width, in pixels.' }),
    height: z
      .int()
      .min(1)
      .max(CLIENT_LOGO_MAX_DIMENSION)
      .meta({ description: 'Its height, in pixels.' }),
    size: z
      .int()
      .min(1)
      .meta({ description: 'The stored image’s length, in bytes.' }),
    sha256: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .meta({ description: 'The lower-case hex SHA-256 of the stored image.' }),
    path: z.string().meta({
      description:
        'The path the realm’s origin serves the image at, unauthenticated: it holds the SHA-256, so another logo has another path.',
    }),
    updatedAt: z.iso.datetime().meta({ description: 'When it was stored.' }),
  })
  .meta({ id: 'AdminClientLogo' });

/** A logo with its bytes. */
const clientLogoWithImageSchema = clientLogoSchema
  .extend({
    image: z.base64().meta({ description: 'The stored PNG, as base64.' }),
  })
  .meta({ id: 'AdminClientLogoImage' });

/** The body of an upload. */
const uploadBodySchema = z
  .strictObject({
    image: z.base64().meta({
      description: `The logo, a PNG of at most ${CLIENT_LOGO_MAX_UPLOAD_BYTES} bytes and ${CLIENT_LOGO_MAX_DIMENSION} by ${CLIENT_LOGO_MAX_DIMENSION} pixels, as base64. The server re-encodes it and stores only the re-encoded image.`,
    }),
  })
  .meta({ id: 'AdminClientLogoUpload' });

/** `If-Match` on an upload: the logo it replaces. */
const logoIfMatchHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The ETag of the logo the upload replaces (its SHA-256, quoted), "none" when the client has no logo, or * for whatever is stored.',
  }),
});

/** A logo's `ETag`: its SHA-256, quoted. */
const etagOf = (sha256: string) => `"${sha256}"`;

const emptyBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminClientLogoDeleteRequest',
  description: 'No body, or an empty object.',
});

/** What the repository answers of a stored logo. */
type StoredLogo = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['oauthClientLogos']['find']>
  >
>;

/** A stored logo as the API shows it. */
function representation(
  clientId: string,
  logo: StoredLogo
): z.infer<typeof clientLogoSchema> {
  return {
    mediaType: CLIENT_LOGO_MEDIA_TYPE,
    width: logo.width,
    height: logo.height,
    size: logo.size,
    sha256: logo.sha256,
    path: clientLogoPath(clientId, logo.sha256),
    updatedAt: rfc3339(logo.updatedAt),
  };
}

/** A logo as its audit row records it, with its client: never its bytes. */
export function auditedClientLogo(
  client: { readonly id: string; readonly client_id: string },
  logo: StoredLogo
): Record<string, unknown> {
  return {
    client: { id: client.id, client_id: client.client_id },
    logo: {
      mediaType: CLIENT_LOGO_MEDIA_TYPE,
      width: logo.width,
      height: logo.height,
      size: logo.size,
      sha256: logo.sha256,
    },
  };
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
    reencoded.set(request, await reencodedClientLogoAside(id, image));
  } catch (error) {
    throw logoRefusal(error);
  }
}

/** The client logo operations, by their key in {@link CLIENT_LOGO_OPERATION_IDS}. */
type ClientLogoOperations = Record<
  keyof typeof CLIENT_LOGO_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function clientLogoOperations(
  fastify: FastifyInstance
): ClientLogoOperations | undefined {
  const entries = Object.entries(CLIENT_LOGO_OPERATION_IDS).map(
    ([key, id]) => [key, id, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, , operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some client logo operations; it lacks ${missing
        .map(([, id]) => id)
        .join(', ')}`
    );
  }
  return Object.fromEntries(
    entries.map(([key, , operation]) => [key, operation])
  ) as ClientLogoOperations;
}

/** Register the client logo routes behind the admin pipeline. */
export async function clientLogoRoutes(
  fastify: FastifyInstance
): Promise<void> {
  const operations = clientLogoOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    LOGO_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: "Read a client's logo",
        description:
          'The client’s logo: its metadata, the path the realm’s origin serves it at and the stored PNG, as base64. 404 when none is stored, and for a client of another realm.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParams,
        response: { 200: clientLogoWithImageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { clientId } = request.params;
      const repository = request.server.repositories.oauthClientLogos;
      const logo = await repository.find(realmId, clientId, tx);
      const image =
        logo === undefined
          ? undefined
          : await repository.findImage(realmId, clientId, logo.sha256, tx);
      // Replaced between the two reads: as one stored after this read.
      if (logo === undefined || image === undefined) {
        throw new NotFoundError(LOGO_ENTITY, clientId);
      }
      reply
        .header('etag', etagOf(logo.sha256))
        .header('cache-control', 'no-store');
      return {
        ...representation(clientId, logo),
        image: image.toString('base64'),
      };
    }
  );

  typed.put(
    LOGO_PATH,
    {
      config: { operation: operations.put.id },
      bodyLimit: CLIENT_LOGO_UPLOAD_BODY_LIMIT,
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: reencodeUpload,
      schema: {
        ...operationSchemaExtensions(operations.put),
        ...common,
        summary: "Upload a client's logo",
        description: `Stores the client’s logo, replacing the one If-Match names: its ETag (the SHA-256, quoted), "none" when the client has none, or * for whatever is stored (428 without it, 412 when another is stored). The image is a PNG of at most ${CLIENT_LOGO_MAX_UPLOAD_BYTES} bytes, sent as base64 in a JSON body; the server checks its structure and CRCs, refuses a width or height outside 1 to ${CLIENT_LOGO_MAX_DIMENSION} before decoding it, and stores a PNG it re-encodes itself, 8-bit RGBA with no ancillary chunk. A body over the limit, or an image over ${CLIENT_LOGO_MAX_UPLOAD_BYTES} bytes, is 413; an image that is not a PNG, is malformed, is too large in pixels or re-encodes to more than 512 KiB is 422, naming /image. A write with clients.write: the logo shows on the client’s page in the admin console, and on no sign-in or consent screen. A CIMD client is 409, naming its document. The audit log records the logo's dimensions, size and SHA-256, never its bytes.`,
        'x-qauth-errors': [
          400, 401, 403, 404, 409, 412, 413, 415, 422, 428, 503,
        ],
        params: clientParams,
        headers: logoIfMatchHeaders,
        body: uploadBodySchema,
        response: { 200: clientLogoSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { clientId } = request.params;
      const logo = reencoded.get(request);
      if (logo === undefined) {
        throw new Error(
          'An upload is stored only once its preHandler re-encoded it'
        );
      }
      reencoded.delete(request);
      const tx = adminTransaction(request);
      const client = await readClientState(
        request.server,
        realmId,
        clientId,
        tx
      );
      refuseDocumentClient(client);
      const repository = request.server.repositories.oauthClientLogos;
      // The version the pipeline read and If-Match allowed: the write is
      // conditional on it, so a logo stored in between is 412. `*` asks for
      // no particular logo: the upload replaces whatever is stored then.
      const { stateVersion } = requestClassification(request);
      if (stateVersion === null)
        throw new Error('An upload is classified against its logo');
      const anyLogo = request.headers['if-match']?.trim() === '*';
      const expectedSha256 =
        stateVersion === NO_CLIENT_LOGO_VERSION ? null : stateVersion;
      const before = await repository.find(realmId, client.id, tx);
      if (!anyLogo && (before?.sha256 ?? null) !== expectedSha256) {
        throw new PreconditionFailedError({
          operation: CLIENT_LOGO_OPERATION_IDS.put,
        });
      }
      const stored = await repository.put(
        realmId,
        client.id,
        {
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
          operation: CLIENT_LOGO_OPERATION_IDS.put,
        });
      }
      recordAdminChange(request, client.client_id, {
        change: {
          before:
            before === undefined ? null : auditedClientLogo(client, before),
          after: auditedClientLogo(client, stored),
        },
        annotations: {},
      } as AdminChange);
      reply.header('etag', etagOf(stored.sha256));
      return representation(client.id, stored);
    }
  );

  typed.delete(
    LOGO_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: "Delete a client's logo",
        description:
          'Deletes the client’s logo: its path on the realm’s origin is 404 from then on. 404 when none is stored. A write with clients.write. It takes no body, or an empty object.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParams,
        body: emptyBody,
        response: {
          204: z.null().meta({ description: 'The logo is deleted.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { clientId } = request.params;
      const tx = adminTransaction(request);
      const client = await readClientState(
        request.server,
        realmId,
        clientId,
        tx
      );
      const deleted = await request.server.repositories.oauthClientLogos.delete(
        realmId,
        client.id,
        tx
      );
      if (deleted === undefined) throw new NotFoundError(LOGO_ENTITY, clientId);
      recordAdminChange(request, client.client_id, {
        change: { before: auditedClientLogo(client, deleted), after: null },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );
}
