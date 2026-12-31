import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
} from '../../helpers/admin-operations';

/**
 * THE BRAND LOGO OPERATIONS OF THE ADMIN API (#695, the theme tier of
 * ADR-019 Decision 5): list, read, upload and delete a realm's logo, one per
 * colour scheme (`light`, `dark`), as the Interaction API's `Brand.logo`
 * names them. The routes are in `./brand-logo-routes.ts`, the check and
 * re-encoding of an upload in `./brand-logo-image.ts`.
 *
 * A logo is part of the brand, whose strings, colours and links
 * `realms.policies.write` changes as a write: ADR-019 Decision 7 counts no
 * brand setting as a security operation. Uploading and deleting a logo are
 * writes with that permission, and need no approval; reading one needs
 * `realms.read`, as reading the rest of the brand does.
 *
 * An upload is an update, so it names the logo it replaces in `If-Match`
 * (the API conventions): the stored logo's SHA-256, its `ETag`, or
 * `"none"` when the scheme has none yet, or `*` for whatever is stored. Its
 * `loadState` reads that version, the pipeline answers 428 without
 * `If-Match` and 412 when it names another, and the handler's write is
 * conditional on the version read.
 */

/** The ids of the brand logo operations. */
export const BRAND_LOGO_OPERATION_IDS = Object.freeze({
  list: 'realms.brand.logos.list',
  get: 'realms.brand.logos.get',
  put: 'realms.brand.logos.put',
  delete: 'realms.brand.logos.delete',
} as const);

/** The version of a colour scheme without a logo, as `If-Match` names it. */
export const NO_BRAND_LOGO_VERSION = 'none';

/** What an upload replaces: the version of the scheme's logo as it stands. */
export interface BrandLogoState {
  /** The stored logo's SHA-256, or {@link NO_BRAND_LOGO_VERSION}. */
  readonly version: string;
}

/**
 * `realms.brand.logos.put`'s `loadState`: the version of the logo the path's
 * scheme holds. Inside an admin handler it reads in the handler's
 * transaction.
 */
async function loadLogoState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<BrandLogoState> {
  // The realm the authority stage resolved; read off the pipeline's state,
  // not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'realms.brand.logos.put reads its realm only behind the admin pipeline'
    );
  }
  const { scheme } = input.params as { scheme?: unknown };
  const logos = await request.server.repositories.realmBrandLogos.listByRealm(
    caller.targetRealm.id,
    request.adminPipeline?.transaction
  );
  const stored = logos.find((logo) => logo.scheme === scheme);
  return { version: stored?.sha256 ?? NO_BRAND_LOGO_VERSION };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const BRAND_LOGO_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: BRAND_LOGO_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description:
        "List a realm's brand logos, one per colour scheme at most: each one's media type, width, height, size, SHA-256 and when it was stored, never its bytes.",
    },
    {
      id: BRAND_LOGO_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description:
        "Read a realm's brand logo of one colour scheme: its metadata and the stored PNG, as base64.",
    },
    {
      id: BRAND_LOGO_OPERATION_IDS.put,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.policies.write'],
      description:
        "Upload a realm's brand logo of one colour scheme, replacing the one If-Match names: a PNG of at most 256 KiB and 2048 by 2048 pixels, which the server checks and re-encodes, storing only the re-encoded image; the audit log records its dimensions, size and SHA-256, never its bytes.",
      loadState: loadLogoState,
      stateVersion: (state: unknown) => (state as BrandLogoState).version,
    } as AdminOperationDefinition,
    {
      id: BRAND_LOGO_OPERATION_IDS.delete,
      class: 'write',
      changes: 'realm',
      effects: [],
      permissions: ['realms.policies.write'],
      description: "Delete a realm's brand logo of one colour scheme.",
    },
  ]);
