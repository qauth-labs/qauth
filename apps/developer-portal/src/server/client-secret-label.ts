/**
 * The auth server's rules for a client secret's label (#606), which the
 * portal checks before it calls it: 1 to 64 characters once trimmed.
 */
export const CLIENT_SECRET_LABEL_MAX = 64;

/**
 * Control and invisible formatting characters (Unicode Cc and Cf, such as a
 * bidirectional override), which a label may not hold: one would make the
 * label read otherwise than it is stored.
 */
export const CLIENT_SECRET_LABEL_REFUSED = /[\p{Cc}\p{Cf}]/u;
