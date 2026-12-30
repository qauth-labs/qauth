import { looksLikeToken } from '@qauth-labs/ui/interactive';

/** The longest query the developer API's search takes (#607), in characters. */
export const SEARCH_QUERY_MAX_LENGTH = 256;

/** The most results of each group the search page asks for; the palette takes the API's default. */
export const SEARCH_PAGE_LIMIT = 20;

/**
 * The longest token the portal sends to the token inspector (#607): the
 * developer API's own limit, so a token it would refuse is refused here
 * without a call.
 */
export const INSPECTED_TOKEN_MAX_LENGTH = 16_384;

/**
 * The query to search for, trimmed, or `undefined` when `value` is none the
 * portal sends: not a string, empty, too long, or a token. A token is never a
 * query: the token inspector reads it, in a request body.
 */
export function searchQueryOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const query = value.trim();
  if (query.length === 0 || query.length > SEARCH_QUERY_MAX_LENGTH)
    return undefined;
  return looksLikeToken(query) ? undefined : query;
}

/** The token to inspect, trimmed, or `undefined` when `value` is none the portal sends. */
export function tokenOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const token = value.trim();
  return token.length > 0 && token.length <= INSPECTED_TOKEN_MAX_LENGTH
    ? token
    : undefined;
}
