/**
 * The public keys an admin gives a new service account (#679), checked in the
 * browser as the admin API checks them (`serviceAccounts.create` refuses a
 * key with a private member, 400), so a private key pasted or uploaded by
 * mistake never leaves the browser.
 */

/** The JWK members only a private or a symmetric key has (RFC 7517, RFC 7518 §6, RFC 8037). */
export const PRIVATE_MEMBERS: readonly string[] = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'oth',
  'k',
  'priv',
];

/**
 * A key set as pasted or uploaded, checked as the admin API checks it, so a
 * private key never leaves the browser: a JSON object whose `keys` hold at
 * least one key, none with a private member. Answers the keys, or the
 * problem's message key.
 */
export function publicKeysOf(
  text: string
):
  | { readonly keys: readonly Record<string, unknown>[] }
  | { readonly problem: 'json' | 'empty' | 'private' } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { problem: 'json' };
  }
  const keys = (parsed as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(keys) || keys.length === 0) return { problem: 'empty' };
  if (
    keys.some(
      (key) => typeof key !== 'object' || key === null || Array.isArray(key)
    )
  ) {
    return { problem: 'json' };
  }
  if (
    keys.some((key) =>
      PRIVATE_MEMBERS.some((member) => Object.hasOwn(key as object, member))
    )
  ) {
    return { problem: 'private' };
  }
  return { keys: keys as Record<string, unknown>[] };
}
