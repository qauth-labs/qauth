/**
 * Where an account's export is (#699): `/users/<id>/export`, the download the
 * account's page links to, which the request handler answers
 * (`user-export.ts`). Plain names, which the page's code takes too.
 */

/** An account's export path: `/users/<uuid>/export`. */
const EXPORT_PATH =
  /^\/users\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/export$/i;

/** The account id an export path names, lowercased, or `undefined` for any other path. */
export function exportedUserOf(pathname: string): string | undefined {
  return EXPORT_PATH.exec(pathname)?.[1]?.toLowerCase();
}

/** The path of an account's export, under the account's page. */
export function userExportPath(userId: string): string {
  return `/users/${encodeURIComponent(userId)}/export`;
}

/** The file name the download suggests. */
export function exportFileName(userId: string): string {
  return `qauth-user-${userId}.json`;
}
