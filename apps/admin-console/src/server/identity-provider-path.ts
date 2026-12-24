/**
 * What both the server and the console's pages need of the identity provider screens (#714), with
 * nothing of the server's: the path and the limit of the provider test, how a provider is named,
 * and the bounds of its icon, as the admin API holds them.
 */

/**
 * The provider test's action: JSON `{ csrf, realmId, provider }` runs `upstreamProviders.test`,
 * which signs nobody in, sends no client secret and changes nothing.
 */
export const PROVIDER_TEST_ACTION_PATH = '/actions/provider-test';

/** The largest body the provider test reads: two ids and the check value. */
export const MAX_PROVIDER_TEST_BODY_BYTES = 4 * 1024;

/** The type of a provider, as the admin API names one: `oidc_` and an alias, or a plugin's type. */
export const PROVIDER_TYPE_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;

/** The largest icon the admin API takes: 64 KiB of PNG, before it re-encodes it. */
export const PROVIDER_ICON_MAX_BYTES = 64 * 1024;

/** The largest width and height of an icon, in pixels. */
export const PROVIDER_ICON_MAX_DIMENSION = 512;

/** The most generic OpenID Connect providers one realm holds. */
export const MAX_GENERIC_PROVIDERS = 32;
