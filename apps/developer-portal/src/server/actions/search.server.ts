import { setResponseHeader } from '@tanstack/react-start/server';

import {
  authServerClient,
  type Result,
  type SearchResults,
} from '../auth-server-client';
import { UNAUTHENTICATED } from './clients';
import { readAccessToken } from './session.server';

/**
 * What the search shows: the developer API's groups, and for each `client_id`
 * a session or a token names, the record id of that client, which its page's
 * address holds. A `client_id` the developer's client list does not give has
 * no entry, and its row has no link.
 */
export interface SearchAnswer extends SearchResults {
  clientPages: Record<string, string>;
}

/**
 * Server-only half of the search (#607): the developer's access token is read
 * from the portal's server-side session here and never reaches the browser.
 * The answer is the developer's own, so no cache keeps it.
 *
 * A session and a token name their client by `client_id`, but a client's page
 * is at its record id, so when either is found the client list is read once to
 * link it. That read failing only leaves the rows without a link.
 */
export async function searchHandler({
  data,
}: {
  data: { q: string; limit?: number };
}): Promise<Result<SearchAnswer>> {
  const token = await readAccessToken();
  if (!token) return UNAUTHENTICATED;
  setResponseHeader('Cache-Control', 'no-store');
  const found = await authServerClient.searchRealm(token, data.q, data.limit);
  if (!found.ok) return found;

  const clientPages: Record<string, string> = {};
  if (found.data.sessions.length > 0 || found.data.tokens.length > 0) {
    const named = new Set([
      ...found.data.sessions.flatMap((session) => session.clientIds),
      ...found.data.tokens.map((revoked) => revoked.client_id),
    ]);
    const clients = await authServerClient.listClients(token);
    if (clients.ok) {
      for (const client of clients.data.clients) {
        if (named.has(client.clientId))
          clientPages[client.clientId] = client.id;
      }
    }
  }
  return { ok: true, data: { ...found.data, clientPages } };
}
