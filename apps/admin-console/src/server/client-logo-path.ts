/**
 * Where a client's logo routes are (#1511): the console's own address of its
 * stored picture, which the client's page loads from the console's origin
 * (its policy allows `img-src 'self'` alone), and the route its upload and
 * removal post to. The request handler answers both (`client-logo.ts`). Plain
 * names, which the page's code takes too.
 */

/** The route the page posts an upload or a removal to: JSON, from the console's own pages. */
export const CLIENT_LOGO_ACTION_PATH = '/actions/client-logo';

/** A client's logo's picture, under the client's page: `/clients/<uuid>/logo`. */
const IMAGE_PATH =
  /^\/clients\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/logo$/i;

/** The client id a logo picture's path names, lowercased, or `undefined` for any other path. */
export function clientOfLogoPath(pathname: string): string | undefined {
  return IMAGE_PATH.exec(pathname)?.[1]?.toLowerCase();
}

/**
 * The address of a client's logo's picture: the client, the SHA-256 of the stored PNG, so a new
 * upload is a new address the browser loads at once, and the realm when it is not the console's
 * own.
 */
export function clientLogoImageHref(
  clientId: string,
  sha256: string,
  realmId?: string
): string {
  const query = new URLSearchParams({
    v: sha256,
    ...(realmId === undefined ? {} : { realm: realmId }),
  });
  return `/clients/${encodeURIComponent(clientId)}/logo?${query.toString()}`;
}
