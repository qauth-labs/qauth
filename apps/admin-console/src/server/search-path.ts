/**
 * The paths and limits of the search box and the token inspector (#607): what both the server and
 * the console's pages need, with nothing of the server's.
 */

/** The palette's search action: JSON `{ csrf, realmId, q }`. */
export const SEARCH_ACTION_PATH = '/actions/search';

/** The token inspector's action: JSON `{ csrf, realmId, token }`. */
export const INSPECT_TOKEN_ACTION_PATH = '/actions/inspect-token';

/** The largest body the search action reads: a query of 256 characters and the JSON around it. */
export const MAX_SEARCH_BODY_BYTES = 4 * 1024;

/** The largest body the inspection action reads: a token of 16 KiB, as the admin API takes. */
export const MAX_INSPECT_TOKEN_BODY_BYTES = 20 * 1024;

/**
 * Whether `query` reads as a JWT or the start of one: a JOSE header (base64url JSON, so `eyJ`),
 * then a dot. The admin API refuses such a query, and the console never sends one.
 */
export function looksLikeTokenQuery(query: string): boolean {
  return /^\s*eyJ[A-Za-z0-9_-]*\./.test(query);
}
