import {
  ATTRIBUTE_NAME_PATTERN,
  CLAIM_TRANSFORMS,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  MAX_IDENTIFIER_LENGTH,
  TOKEN_TARGETS,
} from '@qauth-labs/shared-claim-mappers';
import { boundedArray } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';

/**
 * THE TOKEN MAPPER REPRESENTATION OF THE ADMIN API (ADR-020 §2 E, issue
 * #704): a mapper of the realm's `token_mappers` (#703) as an admin reads it,
 * and the state its operations render and bind an approval to.
 *
 * A mapper is attached to one client of the realm, named by its `client_id`,
 * or to one scope of its catalog, named by its value: the natural keys the
 * realm file names them by too, so an approver reads what a change is
 * attached to without a lookup. Its `definition` is the mapper in the
 * language of `@qauth-labs/shared-claim-mappers`, in its canonical form.
 *
 * Kept apart from the definitions (`./operations.ts`), which the operation
 * registry imports, and from the routes: it imports no environment.
 */

const isoTime = z.iso.datetime();

/** The longest name of a mapper, as `token_mappers.name` holds it. */
export const MAPPER_NAME_MAX_LENGTH = 100;

/** The longest `client_id` a mapper is attached to, as `oauth_clients.client_id` holds it. */
const CLIENT_ID_MAX_LENGTH = 255;

/** The longest scope value a mapper is attached to, as the catalog holds it. */
const SCOPE_MAX_LENGTH = 255;

/** A code point that is no part of one line of text: a control, or a line or paragraph separator. */
const isLineBreaking = (character: string): boolean => {
  const code = character.codePointAt(0) ?? 0;
  return (
    code < 0x20 ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0x2028 ||
    code === 0x2029
  );
};

/**
 * A mapper's name: what an admin calls it, unique among the mappers of its
 * client or its scope. One line, with no white space around it, as the
 * repository stores it.
 */
export const mapperNameSchema = z
  .string()
  .min(1)
  .max(MAPPER_NAME_MAX_LENGTH)
  .refine(
    (name) => name.trim() === name && !Array.from(name).some(isLineBreaking),
    {
      message: 'is one line of text, with no white space around it',
    }
  )
  .meta({
    description: `What an admin calls the mapper: 1 to ${MAPPER_NAME_MAX_LENGTH} characters of one line, with no white space around it, unique among the mappers of its client or its scope. Never in a token.`,
  });

/** The `client_id` a mapper is attached to. */
export const mapperClientIdSchema = z.string().min(1).max(CLIENT_ID_MAX_LENGTH);

/** The catalog scope a mapper is attached to. */
export const mapperScopeSchema = z.string().min(1).max(SCOPE_MAX_LENGTH);

const claimSchema = boundedArray(
  z.array(z.string().min(1).max(MAX_CLAIM_NAME_LENGTH)).min(1),
  MAX_CLAIM_PATH_DEPTH
).meta({
  description: `Where the value goes: a list of 1 to ${MAX_CLAIM_PATH_DEPTH} member names, each 1 to ${MAX_CLAIM_NAME_LENGTH} printable ASCII characters with no space, quote, angle bracket, backslash or backquote. ["roles"] writes the claim roles; ["resource_access", "orders-app", "roles"] the member roles of the member orders-app of the claim resource_access. Its first name is never a claim the server sets itself (the reserved claims of the token mappers reference page), compared without case, _ or -.`,
});

const tokensSchema = boundedArray(
  z.array(z.enum(TOKEN_TARGETS)).min(1),
  TOKEN_TARGETS.length
).meta({
  description:
    'The tokens the mapper writes to, each once: access_token, id_token, userinfo (the userinfo response).',
});

const attributeMapperSchema = z
  .strictObject({
    type: z.literal('attribute'),
    claim: claimSchema,
    tokens: tokensSchema,
    attribute: z
      .string()
      .min(1)
      .max(64)
      .meta({
        description: `A field of the realm's user profile schema, in lower camelCase (${ATTRIBUTE_NAME_PATTERN.source}): its value, as the field's editor set it, is the claim. Never email.`,
      }),
    transform: z.enum(CLAIM_TRANSFORMS).optional().meta({
      description:
        'How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is.',
    }),
  })
  .meta({
    id: 'AdminTokenMapperAttribute',
    description:
      "The value of the account's attribute, a field of the realm's user profile schema, as the claim.",
  });

const roleMapperSchema = z
  .strictObject({
    type: z.literal('role'),
    claim: claimSchema,
    tokens: tokensSchema,
    client: z.string().min(1).max(MAX_IDENTIFIER_LENGTH).optional().meta({
      description:
        'The client_id whose client roles are written. Left out: the realm roles.',
    }),
  })
  .meta({
    id: 'AdminTokenMapperRole',
    description:
      "The names of the account's realm roles, or of its roles of one client, held directly or through a group, as a list in name order.",
  });

const groupMapperSchema = z
  .strictObject({
    type: z.literal('group'),
    claim: claimSchema,
    tokens: tokensSchema,
  })
  .meta({
    id: 'AdminTokenMapperGroup',
    description: "The names of the account's groups, as a list in name order.",
  });

const constantMapperSchema = z
  .strictObject({
    type: z.literal('constant'),
    claim: claimSchema,
    tokens: tokensSchema,
    value: z.unknown().meta({
      description:
        'One JSON value, the same in every token: a string, a number, a boolean, a list or an object, at most 1024 characters as JSON and nesting at most 4 lists or objects. null is not a value.',
    }),
  })
  .meta({
    id: 'AdminTokenMapperConstant',
    description: 'One JSON value, the same in every token.',
  });

const audienceMapperSchema = z
  .strictObject({
    type: z.literal('audience'),
    resource: z.string().min(1).max(MAX_IDENTIFIER_LENGTH).meta({
      description:
        "The resource indicator (RFC 8707) of a resource the realm registered and approved: it is added to the access token's aud. Never a QAuth API's audience.",
    }),
  })
  .meta({
    id: 'AdminTokenMapperAudience',
    description:
      "A resource the realm registered and approved, added to the access token's aud.",
  });

/**
 * A mapper's document: one of the five types of the mapper language, told
 * apart by `type`. The schema holds its shape; the mapper language's own
 * check (`checkTokenMapper`) holds the rest, the reserved claims among it,
 * where the routes parse a body. One instance, so the document holds it once;
 * a union (`anyOf`), which the admin SDK's generator types.
 */
export const tokenMapperDefinitionSchema = z
  .union([
    attributeMapperSchema,
    roleMapperSchema,
    groupMapperSchema,
    constantMapperSchema,
    audienceMapperSchema,
  ])
  .meta({
    id: 'AdminTokenMapperDefinition',
    description:
      'The mapper, a document of the mapper language, never code: attribute, role, group, constant or audience (the token mappers reference page).',
  });

/** A mapper's document, as the schema reads it. */
export type AdminTokenMapperDefinition = z.infer<
  typeof tokenMapperDefinitionSchema
>;

/** The token mapper representation. */
export const adminTokenMapperSchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The id the admin API names the mapper by.' }),
    client_id: z.string().nullable().meta({
      description:
        "The client_id of the client the mapper is attached to: it applies to every token of the client that names an account. null for a scope's mapper.",
    }),
    scope: z.string().nullable().meta({
      description:
        "The scope of the realm's catalog the mapper is attached to: it applies only to a token that scope was granted to, of any client. null for a client's mapper.",
    }),
    name: z.string().meta({
      description:
        'What an admin calls the mapper, unique among the mappers of its client or its scope.',
    }),
    definition: tokenMapperDefinitionSchema,
    version: z.int().min(1).meta({
      description: 'Raised by one with every change: the mapper’s ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminTokenMapper' });

/** A token mapper, as the admin API shows it. */
export type AdminTokenMapper = z.infer<typeof adminTokenMapperSchema>;

/** One `token_mappers` row, as the repository returns it. */
export type TokenMapperRecord = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['tokenMappers']['findById']>
  >
>;

/** What a mapper is attached to, by its natural key: a client's `client_id`, or a scope's value. */
export type MapperAttachment =
  | { readonly client_id: string; readonly scope: null }
  | { readonly client_id: null; readonly scope: string };

/**
 * The representation of a stored mapper attached to `attachment`: plain
 * copies, never the row's own objects.
 */
export function adminTokenMapperOf(
  row: TokenMapperRecord,
  attachment: MapperAttachment
): AdminTokenMapper {
  return {
    id: row.id,
    client_id: attachment.client_id,
    scope: attachment.scope,
    name: row.name,
    definition: structuredClone(row.definition) as AdminTokenMapperDefinition,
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
export function adminTokenMapperVersion(
  mapper: Pick<AdminTokenMapper, 'version'>
): string {
  return String(mapper.version);
}

const claimsSchema = (description: string) =>
  z.record(z.string(), z.unknown()).meta({ description });

/**
 * What a dry run answers (#704): the claims one mapper gives one account of
 * the realm, by the token they are written to, and the resource it adds to
 * an access token's `aud`. Claims only: never a token, and nothing signed.
 */
export const mapperDryRunSchema = z
  .object({
    accessToken: claimsSchema(
      "The claims the mapper adds to the account's access tokens: empty when it writes none there, or the account has no value for it."
    ),
    idToken: claimsSchema(
      "The claims the mapper adds to the account's ID tokens."
    ),
    userinfo: claimsSchema(
      'The claims the mapper adds to the userinfo response.'
    ),
    audiences: z.array(z.string()).meta({
      description:
        'The resource an audience mapper names, when the realm registered and approved it. Empty for any other mapper. An access token gets it in its aud only when its request named no resource, the resource is open to the client, signs with the realm’s algorithm and defines none of the token’s scopes: the dry run names no client, so it does not apply that fit.',
    }),
  })
  .meta({ id: 'AdminTokenMapperDryRun' });

/** A dry run's answer. */
export type MapperDryRun = z.infer<typeof mapperDryRunSchema>;
