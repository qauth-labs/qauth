/**
 * Where the brand logo's routes are (#695): the console's own address of a
 * stored logo's picture, which the brand page's `<img>` loads from the
 * console's origin (its policy allows `img-src 'self'` alone), and the route
 * its upload and removal post to. The request handler answers both
 * (`brand-logo.ts`). Plain names, which the page's code takes too.
 */

/** A colour scheme a logo is stored for, as the admin API names it. */
export type BrandLogoScheme = 'light' | 'dark';

/** The colour schemes, in the order the page shows them. */
export const BRAND_LOGO_SCHEMES: readonly BrandLogoScheme[] = ['light', 'dark'];

/** The route the page posts an upload or a removal to: JSON, from the console's own pages. */
export const BRAND_LOGO_ACTION_PATH = '/actions/brand-logo';

/** A logo's picture: `/settings/brand/logo/<scheme>`. */
const IMAGE_PATH = /^\/settings\/brand\/logo\/(light|dark)$/;

/** The scheme a logo picture's path names, or `undefined` for any other path. */
export function brandLogoSchemeOf(
  pathname: string
): BrandLogoScheme | undefined {
  return IMAGE_PATH.exec(pathname)?.[1] as BrandLogoScheme | undefined;
}

/**
 * The address of a logo's picture: its scheme, the SHA-256 of the stored PNG, so a new upload is
 * a new address the browser loads at once, and the realm when it is not the console's own.
 */
export function brandLogoImageHref(
  scheme: BrandLogoScheme,
  sha256: string,
  realmId?: string
): string {
  const query = new URLSearchParams({
    v: sha256,
    ...(realmId === undefined ? {} : { realm: realmId }),
  });
  return `/settings/brand/logo/${scheme}?${query.toString()}`;
}
