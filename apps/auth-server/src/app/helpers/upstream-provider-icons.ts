import { createHash } from 'node:crypto';

import {
  BUILT_IN_UPSTREAM_PROVIDER_ICONS,
  type BuiltInUpstreamProviderIcon,
} from './upstream-provider-icon-set';

/**
 * WHERE THE ICON OF AN UPSTREAM IDENTITY PROVIDER IS SERVED (#714; ADR-020
 * §3, whose sign-in page shows it on the provider's button).
 *
 * A provider's icon is a built-in one, by name, or an uploaded PNG the admin
 * API re-encoded. Both are served from the realm's own origin, so the
 * ceremony page loads no image of another host, at a URL that holds the
 * image's SHA-256: a changed icon has another URL, and one is cached for
 * good. The URL is on the page of everyone who signs in, so it names nothing
 * the `upstream` step does not.
 */

/** The names of the built-in icons, in order. */
export const BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES = Object.freeze(
  Object.keys(BUILT_IN_UPSTREAM_PROVIDER_ICONS) as [
    BuiltInUpstreamProviderIcon,
    ...BuiltInUpstreamProviderIcon[],
  ]
);

/** The media type of every provider icon. */
export const UPSTREAM_PROVIDER_ICON_MEDIA_TYPE = 'image/png';

/** The columns of a provider's row that name its icon. */
export interface UpstreamProviderIconColumns {
  readonly iconName: string | null;
  readonly iconSha256: string | null;
}

interface BuiltInImage {
  readonly image: Buffer;
  readonly sha256: string;
}

const BUILT_IN: ReadonlyMap<string, BuiltInImage> = new Map(
  Object.entries(BUILT_IN_UPSTREAM_PROVIDER_ICONS).map(([name, base64]) => {
    const image = Buffer.from(base64, 'base64');
    return [
      name,
      { image, sha256: createHash('sha256').update(image).digest('hex') },
    ];
  })
);

const BUILT_IN_BY_DIGEST: ReadonlyMap<string, Buffer> = new Map(
  [...BUILT_IN.values()].map(({ image, sha256 }) => [sha256, image])
);

/**
 * The SHA-256 of the icon a provider's row names, or `undefined` when it has
 * none. A name this server does not know (a row a newer server wrote) is no
 * icon, never a broken one.
 */
export function upstreamProviderIconDigest(
  row: UpstreamProviderIconColumns
): string | undefined {
  // Loose: a row read from before migration 0124 has neither column.
  if (row.iconSha256 != null) return row.iconSha256;
  return row.iconName == null ? undefined : BUILT_IN.get(row.iconName)?.sha256;
}

/** The path of the icon of a provider of `type`, on the realm's origin. */
export function upstreamProviderIconPath(type: string, digest: string): string {
  return `/interaction/v1-rc.0/upstream/${type}/icon/${digest}`;
}

/**
 * The icon URL of a provider of `type` on the realm whose issuer is `issuer`,
 * or `undefined` when it has none. The route answers at the root of the
 * realm's host, as the providers' callbacks do.
 */
export function upstreamProviderIconUrl(
  issuer: string,
  type: string,
  row: UpstreamProviderIconColumns
): string | undefined {
  const digest = upstreamProviderIconDigest(row);
  return digest === undefined
    ? undefined
    : `${new URL(issuer).origin}${upstreamProviderIconPath(type, digest)}`;
}

/** The PNG of the built-in icon with the digest `sha256`, or `undefined` when none has it. */
export function builtInUpstreamProviderIcon(
  sha256: string
): Buffer | undefined {
  return BUILT_IN_BY_DIGEST.get(sha256);
}
