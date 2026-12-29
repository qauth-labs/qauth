/**
 * The id an imported account may keep from its source (ADR-017 F1d, #1341): it
 * becomes `users.id`, and so the `sub` in every token.
 *
 * - A UUID of RFC 9562, of any version: the APIs that name an account take no
 *   other id.
 * - In lower case, the form PostgreSQL gives back. An app compares a `sub`
 *   character by character, so an id in another case would not be kept.
 * - Neither the nil nor the max UUID, which name nobody.
 */
const KEPT_ACCOUNT_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Whether an imported account can keep `id` as its own. */
export const isKeptAccountId = (id: string): boolean =>
  KEPT_ACCOUNT_ID.test(id);
