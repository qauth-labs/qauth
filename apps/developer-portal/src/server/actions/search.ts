import { createServerFn } from '@tanstack/react-start';

import {
  SEARCH_PAGE_LIMIT,
  searchQueryOf,
} from '../../components/search-query';
import type { Result, SearchResults } from '../auth-server-client';
import { type SearchAnswer, searchHandler } from './search.server';

/**
 * Search the developer's own clients, sessions and revoked tokens for a query
 * (#607), through the developer API: the developer's access token stays on
 * the server, as for every other portal feature. A query that reads as a token
 * is refused here, so none ever reaches the API or a URL.
 */
export const searchFn = createServerFn({ method: 'POST' })
  .validator((data: unknown): { q: string; limit?: number } => {
    const input =
      typeof data === 'object' && data !== null
        ? (data as Record<string, unknown>)
        : {};
    const q = searchQueryOf(input['q']);
    const limit = input['limit'];
    if (
      q === undefined ||
      (limit !== undefined &&
        (typeof limit !== 'number' ||
          !Number.isInteger(limit) ||
          limit < 1 ||
          limit > SEARCH_PAGE_LIMIT))
    ) {
      throw new Error('Invalid input: expected { q: string, limit?: number }');
    }
    return limit === undefined ? { q } : { q, limit };
  })
  .handler(searchHandler);

export type { Result, SearchAnswer, SearchResults };
