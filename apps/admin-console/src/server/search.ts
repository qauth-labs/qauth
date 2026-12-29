import { AdminApiError, type AdminSchemas } from '@qauth-labs/admin';

import { failureOf, type ListFailure } from './administration';
import {
  isRealmRefused,
  isSignedOut,
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import { currentRequest } from './request-context';
import { looksLikeTokenQuery } from './search-path';

/**
 * THE SEARCH BOX AND THE TOKEN INSPECTOR (#607, ADR-020 §5 criterion 3), on the server only: the
 * search page's load (`search.run` with the query of `?q`), and the two JSON actions the command
 * palette and the token inspector post, from the console's own pages with the session's check
 * value (`handler.ts`).
 *
 * A token is never put in a URL, a log line or an answer: the inspector posts it in a JSON body,
 * the action hands it to the admin API, and the answer says what the realm says of it. A query
 * that reads as a token is never searched.
 */

/** The longest query the admin API searches. */
const QUERY_MAX_LENGTH = 256;

/** The longest token the admin API inspects. */
const TOKEN_MAX_LENGTH = 16_384;

/** How many of each kind the palette shows; the search page shows the admin API's most. */
const PALETTE_LIMIT = 5;
const PAGE_LIMIT = 20;

/** A UUID, as the admin API names a realm. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The results of a search, as the admin API groups them. */
export type SearchResult = AdminSchemas.AdminSearchResult;

/** The search page's view (`/search?q=`). */
export type SearchView =
  /** No query yet. */
  | { readonly kind: 'empty'; readonly realm: RealmSummary }
  /** The query reads as a token: it is not searched, and the page points to the token inspector. */
  | { readonly kind: 'token'; readonly realm: RealmSummary }
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly query: string;
      readonly result: SearchResult;
    }
  | ListFailure;

/** The search page's load: the realm the pages act on, searched for `?q`. */
export async function loadSearch(): Promise<SearchView> {
  const view = await loadConsoleView();
  const { url } = currentRequest();
  const query = (url?.searchParams.get('q') ?? '')
    .trim()
    .slice(0, QUERY_MAX_LENGTH);
  if (query === '') return { kind: 'empty', realm: view.selected };
  if (looksLikeTokenQuery(query))
    return { kind: 'token', realm: view.selected };
  const { admin } = await requireSignedIn();
  try {
    const answer = await admin.search.run({
      path: { realmId: view.selected.id },
      query: { q: query, limit: PAGE_LIMIT },
    });
    return { kind: 'shown', realm: view.selected, query, result: answer.data };
  } catch (error) {
    return failureOf(error, 'the console could not search the realm');
  }
}

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];

/** What a JSON action answers when the admin API refused or failed it. */
export type ActionRefusal =
  /** The admin's session ended: sign in again. */
  | { readonly kind: 'signedOut' }
  /** The admin API refused the call to this admin (403), or the realm is not theirs (404). */
  | { readonly kind: 'refused'; readonly status: number }
  /** The admin API failed. */
  | { readonly kind: 'failed' };

/** The search action's input. */
export interface SearchInput {
  readonly realmId: string;
  readonly q: string;
}

/** The search action's input from its JSON body, or `undefined` when it is not one. */
export function searchInputOf(body: object): SearchInput | undefined {
  const { realmId, q } = body as Record<string, unknown>;
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId))
    return undefined;
  if (typeof q !== 'string') return undefined;
  const query = q.trim();
  if (
    query === '' ||
    query.length > QUERY_MAX_LENGTH ||
    looksLikeTokenQuery(query)
  ) {
    return undefined;
  }
  return { realmId: realmId.toLowerCase(), q: query };
}

/** The search action's answer. */
export type SearchAnswer =
  | { readonly kind: 'shown'; readonly result: SearchResult }
  | ActionRefusal;

/** The admin API's answer to a refused or failed call, as an action answers it. */
function refusalOf(error: unknown): ActionRefusal {
  if (isSignedOut(error)) return { kind: 'signedOut' };
  if (isRealmRefused(error) && error instanceof AdminApiError) {
    return { kind: 'refused', status: error.status };
  }
  throw error;
}

/** `search.run` for the palette: a few of each kind. */
export async function runSearch(
  admin: Admin,
  input: SearchInput
): Promise<SearchAnswer> {
  try {
    const answer = await admin.search.run({
      path: { realmId: input.realmId },
      query: { q: input.q, limit: PALETTE_LIMIT },
    });
    return { kind: 'shown', result: answer.data };
  } catch (error) {
    return refusalOf(error);
  }
}

/** The inspection action's input. */
export interface InspectInput {
  readonly realmId: string;
  readonly token: string;
}

/** The inspection action's input from its JSON body, or `undefined` when it is not one. */
export function inspectInputOf(body: object): InspectInput | undefined {
  const { realmId, token } = body as Record<string, unknown>;
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId))
    return undefined;
  if (typeof token !== 'string') return undefined;
  const trimmed = token.trim();
  if (trimmed === '' || trimmed.length > TOKEN_MAX_LENGTH) return undefined;
  return { realmId: realmId.toLowerCase(), token: trimmed };
}

/** The inspection action's answer: the token inspector's answers, and the refusals. */
export type InspectAnswer =
  | {
      readonly kind: 'inspected';
      readonly inspection: AdminSchemas.TokenInspection;
    }
  /** The realm did not issue it: nothing of what it claims is answered. */
  | { readonly kind: 'not-issued' }
  /** The admin inspected too many tokens in the window. */
  | { readonly kind: 'limited' }
  | ActionRefusal;

/**
 * `tokens.inspect`: what the realm says of the token. The token goes to the admin API in the
 * call's body and nowhere else; a failure is thrown for the handler to log by its name.
 */
export async function runTokenInspection(
  admin: Admin,
  input: InspectInput
): Promise<InspectAnswer> {
  try {
    const answer = await admin.tokens.inspect({
      path: { realmId: input.realmId },
      body: { token: input.token },
    });
    const inspection = answer.data;
    return inspection.issuedByRealm
      ? { kind: 'inspected', inspection }
      : { kind: 'not-issued' };
  } catch (error) {
    if (error instanceof AdminApiError && error.status === 429)
      return { kind: 'limited' };
    return refusalOf(error);
  }
}
