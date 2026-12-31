import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
} from '../../helpers/admin-operations';
import { readClientState, refuseDocumentClient } from './operations';

/**
 * THE CLIENT LOGO OPERATIONS OF THE ADMIN API (ADR-020 Appendix "Clients",
 * issue #1511): read, upload and delete the logo of a client, at most one. The
 * routes are in `./logo-routes.ts`, the check and re-encoding of an upload in
 * `./logo-image.ts`.
 *
 * Uploading and deleting one are writes with `clients.write`, as a client's
 * name is: a logo decides nothing about who signs in or what a token holds.
 * It shows on the client's page in the admin console and nowhere else today;
 * a screen that puts it before a person who signs in decides that for itself
 * (ADR-019 Decision 6). Reading one needs `clients.read`.
 *
 * A CIMD client is refused, as every change of one is: its metadata document
 * describes it.
 *
 * As the brand logo's (`../realms/brand-logo-operations.ts`), an upload names
 * the logo it replaces in `If-Match`: its `ETag`, `"none"` when the client has
 * none, or `*` for whatever is stored.
 */

/** The ids of the client logo operations. */
export const CLIENT_LOGO_OPERATION_IDS = Object.freeze({
  get: 'clients.logo.get',
  put: 'clients.logo.put',
  delete: 'clients.logo.delete',
} as const);

/** The version of a client without a logo, as `If-Match` names it. */
export const NO_CLIENT_LOGO_VERSION = 'none';

/** What an upload replaces: the version of the client's logo as it stands. */
export interface ClientLogoState {
  /** The stored logo's SHA-256, or {@link NO_CLIENT_LOGO_VERSION}. */
  readonly version: string;
}

/**
 * `clients.logo.put`'s `loadState`: the version of the logo the client holds.
 * Inside an admin handler it reads in the handler's transaction.
 *
 * @throws NotFoundError when the realm has no such client
 * @throws ClientManagedByDocumentError for a CIMD client
 */
async function loadLogoState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<ClientLogoState> {
  // The realm the authority stage resolved; read off the pipeline's state,
  // not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${CLIENT_LOGO_OPERATION_IDS.put} reads its client only behind the admin pipeline`
    );
  }
  const { clientId } = input.params as { clientId?: unknown };
  const realmId = caller.targetRealm.id;
  const tx = request.adminPipeline?.transaction;
  const client = await readClientState(
    request.server,
    realmId,
    String(clientId),
    tx
  );
  refuseDocumentClient(client);
  const logo = await request.server.repositories.oauthClientLogos.find(
    realmId,
    client.id,
    tx
  );
  return { version: logo?.sha256 ?? NO_CLIENT_LOGO_VERSION };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const CLIENT_LOGO_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: CLIENT_LOGO_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['clients.read'],
      description:
        "Read a client's logo: its metadata, the path the realm's origin serves it at and the stored PNG, as base64.",
    },
    {
      id: CLIENT_LOGO_OPERATION_IDS.put,
      class: 'write',
      changes: 'client',
      effects: [],
      permissions: ['clients.write'],
      description:
        "Upload a client's logo, replacing the one If-Match names: a PNG of at most 256 KiB and 1024 by 1024 pixels, which the server checks and re-encodes, storing only the re-encoded image; the audit log records its dimensions, size and SHA-256, never its bytes.",
      loadState: loadLogoState,
      stateVersion: (state: unknown) => (state as ClientLogoState).version,
    } as AdminOperationDefinition,
    {
      id: CLIENT_LOGO_OPERATION_IDS.delete,
      class: 'write',
      changes: 'client',
      effects: [],
      permissions: ['clients.write'],
      description: "Delete a client's logo.",
    },
  ]);
