import {
  ANY_CLIENT,
  PROTECTED_RESOURCE_ACCESS_TOKEN_ALGS,
  PROTECTED_RESOURCE_STATUSES,
  protectedResourceAccessTokenAlgSchema,
  protectedResourceStatusSchema,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';

/**
 * THE RESOURCE SERVER REPRESENTATION OF THE ADMIN API (ADR-019 Decision 7,
 * issue #1087): a protected resource a realm registers (`protected_resources`)
 * as an admin reads it, and the state its operations render and bind an
 * approval to.
 *
 * It shows the resource indicator (RFC 8707), each scope the resource
 * defines with its consent text by locale and whether the realm flags it as
 * sensitive, who may ask for the scopes (`any_client` or the listed
 * `client_id`s), the algorithm its access tokens are signed with when it is
 * not the realm's own (#1177), and the row's version, which is its `ETag`.
 * Since #605 it shows the name the resource server goes by, the account of
 * the developer who registered it through the developer API (`owner`,
 * `null` for one an operator registered), and where its registration stands
 * (`status`): only an approved resource server is in force.
 *
 * Kept apart from the definitions (`./operations.ts`), which the operation
 * registry imports, and from the routes: it imports no environment.
 */

const isoTime = z.iso.datetime();

/** One scope of a resource server, as the representation shows it. */
export const adminResourceServerScopeSchema = z
  .object({
    scope: z
      .string()
      .meta({ description: 'The scope value a client asks for.' }),
    text: z.record(z.string(), z.string()).meta({
      description:
        'The consent text the consent step shows for the scope, by BCP 47 locale; en is always among them, and shown when no other locale matches.',
    }),
    sensitive: z.boolean().meta({
      description:
        'Whether the realm flags the scope as sensitive: the consent step marks it.',
    }),
  })
  .meta({ id: 'AdminResourceServerScope' });

/** The resource server representation. */
export const adminResourceServerSchema = z
  .object({
    id: z.uuid().meta({
      description: 'The id the admin API names the resource server by.',
    }),
    resource: z.string().meta({
      description:
        'The resource indicator (RFC 8707): an absolute URI, matched exactly against the resource of an authorization request. It never changes: a new indicator is a new resource server.',
    }),
    scopes: z.array(adminResourceServerScopeSchema).meta({
      description:
        'The scopes the resource defines. Each is granted only when the authorization request names this resource, to a client the resource is open to, and with the user’s consent.',
    }),
    clients: z.union([z.literal(ANY_CLIENT), z.array(z.string())]).meta({
      description:
        'Who may ask for the scopes: any_client, every client of the realm (CIMD and dynamically registered ones included), or the client_ids listed.',
    }),
    accessTokenSigningAlg: protectedResourceAccessTokenAlgSchema
      .nullable()
      .meta({
        description:
          'The algorithm the resource’s access tokens are signed with in place of the realm’s own: RS256, with the realm’s active RS256 token_signing key, for a resource server that verifies RSA signatures only; or ML-DSA-44, ML-DSA-65 or ML-DSA-87, a plain ML-DSA JWS (RFC 9964) with no classical signature, with the realm’s active ml_dsa_token_signing key of the set, for a resource server that verifies ML-DSA. null: the realm’s own algorithm, that of its classical key (EdDSA, or ES384 on a realm whose key is P-384). A token request that names this resource beside an audience of another algorithm is refused (invalid_target), and one for it while the realm holds no active key of the algorithm fails (server_error): no token of another algorithm is issued in its place.',
      }),
    name: z.string().nullable().meta({
      description:
        'The name the developer portal and the admin console show for the resource server; null when none was given.',
    }),
    owner: z.uuid().nullable().meta({
      description:
        'The id of the account of the developer who registered the resource server through the developer API, which may read, change and delete it there; null for one an operator registered, or once that account is deleted.',
    }),
    status: protectedResourceStatusSchema.meta({
      description:
        'Where the registration stands: pending, waiting for an admin (a developer registered it while the realm asks for approval), approved, rejected or disabled. Only an approved resource server is in force: any other binds no scope, and a request that names it is refused (invalid_target). An admin approves, rejects or disables one with resourceServers.update; the developer is told by mail when it is approved or rejected.',
    }),
    version: z.int().min(1).meta({
      description:
        'Raised by one with every change: the resource server’s ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminResourceServer' });

/** A resource server, as the admin API shows it. */
export type AdminResourceServer = z.infer<typeof adminResourceServerSchema>;

/** One scope of a resource server, as the admin API shows it. */
export type AdminResourceServerScope = z.infer<
  typeof adminResourceServerScopeSchema
>;

/** One `protected_resources` row, as the repository returns it. */
export type ProtectedResourceRecord = NonNullable<
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['protectedResources']['findById']
    >
  >
>;

/** The representation of a stored protected resource: plain copies, never the row's own objects. */
export function adminResourceServerOf(
  row: ProtectedResourceRecord
): AdminResourceServer {
  return {
    id: row.id,
    resource: row.resource,
    scopes: row.scopes.map((entry) => ({
      scope: entry.scope,
      text: { ...entry.text },
      sensitive: entry.sensitive === true,
    })),
    clients: row.anyClient ? ANY_CLIENT : [...row.clientIds],
    accessTokenSigningAlg: signingAlgOfRow(row.accessTokenSigningAlg),
    name: row.name,
    owner: row.ownerUserId,
    status: statusOfRow(row.status),
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/**
 * The version of a resource server: its row version, raised by one with every
 * write, as the opaque value of its `ETag`. An approval approves a request
 * against that version only.
 */
export function adminResourceServerVersion(
  server: Pick<AdminResourceServer, 'version'>
): string {
  return String(server.version);
}

/** A stored algorithm (#1177, #1241): anything but a value the column takes is the realm's own. */
function signingAlgOfRow(
  value: unknown
): AdminResourceServer['accessTokenSigningAlg'] {
  return (
    PROTECTED_RESOURCE_ACCESS_TOKEN_ALGS.find(
      (algorithm) => algorithm === value
    ) ?? null
  );
}

/**
 * A stored status (#605): one the column takes, and `disabled` for anything
 * else, so a value no release writes is never read as in force.
 */
function statusOfRow(value: unknown): AdminResourceServer['status'] {
  return (
    PROTECTED_RESOURCE_STATUSES.find((status) => status === value) ?? 'disabled'
  );
}
