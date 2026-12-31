import type { UpstreamProviderMapperRecord } from '@qauth-labs/fastify-plugin-db';
import {
  ATTRIBUTE_NAME_PATTERN,
  CLAIM_TRANSFORMS,
  DEFAULT_UPSTREAM_CLAIM_MAPPERS,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
} from '@qauth-labs/shared-claim-mappers';
import { boundedArray } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import { mapperNameSchema } from '../mappers/representation';

/**
 * THE REPRESENTATION OF AN IDENTITY-PROVIDER MAPPER (ADR-020 §2 E, issue
 * #713): a mapper of the realm's `upstream_provider_mappers` as an admin
 * reads it, and the state its operations render and bind an approval to.
 *
 * A mapper belongs to one upstream provider of the realm, named by its type:
 * `oidc_` and an alias for a generic OpenID Connect provider, the type of its
 * AuthMethod for a plugin. The type is also the `source` its values are
 * stored under. Its `definition` is the mapper in the language of
 * `@qauth-labs/shared-claim-mappers`, in its canonical form.
 *
 * Kept apart from the definitions (`./operations.ts`), which the operation
 * registry imports, and from the routes: it imports no environment.
 */

const isoTime = z.iso.datetime();

/** The type of an upstream provider, as a path names it. */
export const upstreamProviderTypeSchema = z
  .string()
  .regex(/^[a-z][a-z0-9_]{0,62}$/)
  .meta({
    description:
      'The type of an upstream provider of the realm: oidc_ and its alias for a generic OpenID Connect provider (oidc_google), or the type of the AuthMethod of an installed plugin the realm has a state of. On or off, hidden or listed.',
  });

/** The name of a mapper, unique among the mappers of its provider. */
export const upstreamMapperNameSchema = mapperNameSchema.meta({
  description:
    'What an admin calls the mapper: 1 to 100 characters of one line, with no white space around it, unique among the mappers of its provider.',
});

/** The attributes the default mappers write, as the document names them. */
const DEFAULT_ATTRIBUTES = DEFAULT_UPSTREAM_CLAIM_MAPPERS.map(
  ({ attribute }) => attribute
).join(', ');

/**
 * A mapper's document. The schema holds its shape; the mapper language's own
 * check (`checkUpstreamClaimMapper`) holds the rest, the attributes no mapper
 * writes among it, where the routes parse a body. One instance, so the
 * document holds it once.
 */
export const upstreamMapperDefinitionSchema = z
  .strictObject({
    claim: boundedArray(
      z.array(z.string().min(1).max(MAX_CLAIM_NAME_LENGTH)).min(1),
      MAX_CLAIM_PATH_DEPTH
    ).meta({
      description: `Where the value is in the claims the provider sends: a list of 1 to ${MAX_CLAIM_PATH_DEPTH} member names, each 1 to ${MAX_CLAIM_NAME_LENGTH} printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["department"] reads the claim department; ["org", "unit"] the member unit of the claim org.`,
    }),
    attribute: z
      .string()
      .min(1)
      .max(64)
      .meta({
        description: `The attribute the value is written to: a field of the realm's user profile schema, in lower camelCase (${ATTRIBUTE_NAME_PATTERN.source}). Never an identifier such as sub or email, a role, a group or a verified flag, in any case or spelling of _ and -.`,
      }),
    transform: z.enum(CLAIM_TRANSFORMS).optional().meta({
      description:
        'How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is.',
    }),
  })
  .meta({
    id: 'AdminUpstreamProviderMapperDefinition',
    description: `The mapper, a document of the mapper language, never code: a claim of the provider copied into an attribute of the account at each sign-in through it. A provider's mapper of one of ${DEFAULT_ATTRIBUTES} takes the place of the default one.`,
  });

/** A mapper's document, as the schema reads it. */
export type AdminUpstreamMapperDefinition = z.infer<
  typeof upstreamMapperDefinitionSchema
>;

/** The identity-provider mapper representation. */
export const adminUpstreamMapperSchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The id the admin API names the mapper by.' }),
    provider: z.string().meta({
      description:
        'The type of the provider the mapper belongs to, which is also the source its values are stored under. Never changes.',
    }),
    name: z.string().meta({
      description:
        'What an admin calls the mapper, unique among the mappers of its provider.',
    }),
    definition: upstreamMapperDefinitionSchema,
    version: z.int().min(1).meta({
      description: 'Raised by one with every change: the mapper’s ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminUpstreamProviderMapper' });

/** An identity-provider mapper, as the admin API shows it. */
export type AdminUpstreamMapper = z.infer<typeof adminUpstreamMapperSchema>;

/**
 * The representation of a stored mapper of the provider of type `provider`:
 * plain copies, never the row's own objects.
 */
export function adminUpstreamMapperOf(
  row: UpstreamProviderMapperRecord,
  provider: string
): AdminUpstreamMapper {
  return {
    id: row.id,
    provider,
    name: row.name,
    definition: structuredClone(
      row.definition
    ) as AdminUpstreamMapperDefinition,
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/**
 * The version of a mapper: its row version, raised by one with every write,
 * as the opaque value of its `ETag`. An approval approves a request against
 * that version only.
 */
export function adminUpstreamMapperVersion(
  mapper: Pick<AdminUpstreamMapper, 'version'>
): string {
  return String(mapper.version);
}
