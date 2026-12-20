/**
 * The path and the limit of the token mapper preview (#704): what both the server and the
 * console's pages need, with nothing of the server's.
 */

/**
 * The mapper preview's action: JSON `{ csrf, realmId, q }` finds accounts of the realm to preview
 * for, and `{ csrf, realmId, userId, definition }` dry-runs a mapper's document for one of them.
 */
export const MAPPER_PREVIEW_ACTION_PATH = '/actions/mapper-preview';

/**
 * The largest body the mapper preview reads: a mapper's document, whose longest member is a
 * constant of 1,024 characters as JSON, and the JSON around it.
 */
export const MAX_MAPPER_PREVIEW_BODY_BYTES = 8 * 1024;
