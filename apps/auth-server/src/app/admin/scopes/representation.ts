import { ANY_CLIENT } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';

/**
 * THE SCOPE REPRESENTATION OF THE ADMIN API (ADR-020 §3, issue #702): a scope
 * of a realm's catalog (`realm_scopes`) as an admin reads it, and the state
 * its operations render and bind an approval to.
 *
 * It shows the scope value, its consent text by BCP 47 locale, whether the
 * realm flags it as sensitive, the clients it is open to (`any_client` or the
 * listed `client_id`s), whether it is a system scope, and the row's version,
 * which is its `ETag`.
 *
 * Kept apart from the definitions (`./operations.ts`), which the operation
 * registry imports, and from the routes: it imports no environment.
 */

const isoTime = z.iso.datetime();

/** The scope representation. */
export const adminScopeSchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The id the admin API names the scope by.' }),
    scope: z.string().meta({
      description:
        'The scope value a client asks for, matched exactly: there are no parameterized scopes. It never changes: another value is another scope.',
    }),
    text: z.record(z.string(), z.string()).meta({
      description:
        'The consent text the consent step shows for the scope, by BCP 47 locale; en is always among them, and shown when no other locale matches.',
    }),
    sensitive: z.boolean().meta({
      description:
        'Whether the realm flags the scope as sensitive: the consent step marks it. A system scope never is.',
    }),
    clients: z.union([z.literal(ANY_CLIENT), z.array(z.string())]).meta({
      description:
        'The clients the scope is open to: any_client, every client of the realm, or the client_ids listed. A client gets the scope only when its own scopes list holds it too: the catalog narrows a client’s list, never widens it. A system scope is open to any_client.',
    }),
    system: z.boolean().meta({
      description:
        'Whether it is one of QAuth’s own scopes (openid, profile, email, offline_access, agent:readonly, agent:admin, agent:exec): every catalog holds them, none can be deleted, and only their consent text changes.',
    }),
    version: z.int().min(1).meta({
      description: 'Raised by one with every change: the scope’s ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminScope' });

/** A scope of the catalog, as the admin API shows it. */
export type AdminScope = z.infer<typeof adminScopeSchema>;

/** One `realm_scopes` row, as the repository returns it. */
export type RealmScopeRecord = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['realmScopes']['findById']>
  >
>;

/** The representation of a stored scope: plain copies, never the row's own objects. */
export function adminScopeOf(row: RealmScopeRecord): AdminScope {
  return {
    id: row.id,
    scope: row.scope,
    text: { ...row.text },
    sensitive: row.sensitive === true,
    clients: row.anyClient ? ANY_CLIENT : [...row.clientIds],
    system: row.system === true,
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/**
 * The version of a scope: its row version, raised by one with every write, as
 * the opaque value of its `ETag`. An approval approves a request against that
 * version only.
 */
export function adminScopeVersion(scope: Pick<AdminScope, 'version'>): string {
  return String(scope.version);
}
