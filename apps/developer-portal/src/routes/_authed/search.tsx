import { Alert, Button, FormField, Input } from '@qauth-labs/ui';
import { looksLikeToken } from '@qauth-labs/ui/interactive';
import {
  createFileRoute,
  Link,
  redirect,
  useRouter,
} from '@tanstack/react-router';
import type { FormEvent } from 'react';

import { clientErrorMessage } from '../../components/client-error';
import { searchGroupsOf } from '../../components/search-groups';
import {
  SEARCH_PAGE_LIMIT,
  SEARCH_QUERY_MAX_LENGTH,
  searchQueryOf,
} from '../../components/search-query';
import { type SearchAnswer, searchFn } from '../../server/actions/search';
import type { Result } from '../../server/auth-server-client';

/**
 * `/search`'s query: the text to search for, when there is one. `token` says
 * the query was a token, which is never kept, searched or put in the field.
 */
export interface SearchPageSearch {
  q?: string | undefined;
  token?: true | undefined;
}

/**
 * Reads `/search`'s query: `?q=` searches for that text. A token is dropped
 * (the page points to the token inspector), and so is an empty or a too long
 * query: the page then opens with its form.
 *
 * The router keeps a key of the address that this does not return, so a
 * dropped `q` is returned as `undefined`: it must not reach the loader, and
 * the router then rewrites the address without it, so a token pasted into the
 * address does not stay in it.
 */
function searchPageSearch(raw: Record<string, unknown>): SearchPageSearch {
  const value = raw['q'];
  if (typeof value === 'string' && looksLikeToken(value))
    return { q: undefined, token: true };
  return { q: searchQueryOf(value) };
}

export const Route = createFileRoute('/_authed/search')({
  validateSearch: searchPageSearch,
  loaderDeps: ({ search }) => ({ q: search.q }),
  // Searched on the server as the page loads, so a query in the address (a
  // shared link, the form sent without JavaScript) opens with its results.
  loader: async ({ deps }): Promise<Result<SearchAnswer> | null> => {
    if (deps.q === undefined) return null;
    const result = await searchFn({
      data: { q: deps.q, limit: SEARCH_PAGE_LIMIT },
    });
    if (!result.ok && result.error.code === 'UNAUTHENTICATED')
      throw redirect({ to: '/login' });
    return result;
  },
  component: SearchPage,
});

/**
 * The search page (#607, ADR-020 §5 criterion 3): the page behind the header's
 * search box, for a query in the address. It lists the developer's own clients
 * whose name or `client_id` holds the query, the live session whose sid it is
 * and the revoked token whose jti it is, each leading to its client's page.
 * A token is never searched: the token inspector reads it.
 */
function SearchPage() {
  const search = Route.useSearch();
  const result = Route.useLoaderData();
  const router = useRouter();

  function submit(event: FormEvent<HTMLFormElement>) {
    // Without JavaScript the form's GET does the same: `/search?q=…`.
    event.preventDefault();
    const raw = new FormData(event.currentTarget).get('q');
    if (typeof raw === 'string' && looksLikeToken(raw)) {
      void router.navigate({ to: '/search', search: { token: true } });
      return;
    }
    const q = searchQueryOf(raw);
    void router.navigate({
      to: '/search',
      search: q === undefined ? {} : { q },
    });
  }

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <div className="mb-8">
        <h1 className="text-foreground text-3xl leading-tight">Search</h1>
        <p className="text-body mt-2 text-sm">
          Find one of your clients by part of its name or <code>client_id</code>
          , a live session by its <code>sid</code>, or a revoked access token by
          its <code>jti</code>. Only your own clients, and what belongs to them,
          are found.
        </p>
      </div>

      <form
        method="get"
        action="/search"
        onSubmit={submit}
        className="mb-8 flex flex-col gap-4"
        aria-label="Search"
      >
        <FormField label="Search for" htmlFor="search-q">
          <Input
            // A new query in the address fills the field anew.
            key={search.q ?? ''}
            id="search-q"
            name="q"
            type="search"
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={SEARCH_QUERY_MAX_LENGTH}
            defaultValue={search.q ?? ''}
          />
        </FormField>
        <div>
          <Button type="submit">Search</Button>
        </div>
      </form>

      {search.token === true ? (
        <Alert variant="info" title="That looks like a token.">
          <p>
            A token is never searched for. Paste it into the{' '}
            <Link to="/token-inspector" className="underline">
              token inspector
            </Link>{' '}
            to read what it says.
          </p>
        </Alert>
      ) : result === null || result === undefined ? null : result.ok ? (
        <SearchResultGroups answer={result.data} query={search.q ?? ''} />
      ) : (
        <Alert variant="error" title="The search could not be made.">
          <p>{searchErrorMessage(result.error)}</p>
        </Alert>
      )}
    </main>
  );
}

/** The message of a failed search. */
function searchErrorMessage(
  error: Parameters<typeof clientErrorMessage>[0]
): string {
  // `clientErrorMessage`'s 403 is the static-API-key gate's; here it is a
  // sign-in without the developer API's read scope.
  if (error.code === 'FORBIDDEN') {
    return 'Your sign-in does not allow searching. Log out and log in again.';
  }
  return clientErrorMessage(error);
}

function SearchResultGroups({
  answer,
  query,
}: {
  answer: SearchAnswer;
  query: string;
}) {
  const groups = searchGroupsOf(answer);
  if (groups.length === 0) {
    return (
      <p role="status" className="text-body text-sm">
        {`Nothing of yours matches “${query}”.`}
      </p>
    );
  }
  return (
    <section aria-labelledby="search-result" className="flex flex-col gap-6">
      <h2 id="search-result" className="sr-only">
        Results
      </h2>
      {groups.map((group) => {
        const id = `search-${group.id}`;
        return (
          <section key={group.id} aria-labelledby={id}>
            <h3 id={id} className="text-foreground mb-3 text-lg">
              {`${group.label} (${group.rows.length})`}
            </h3>
            <ul className="flex flex-col gap-3">
              {group.rows.map((row) => (
                <li key={row.id}>
                  <a
                    href={row.href}
                    className="border-border bg-card rounded-control hover:border-ring block border p-4 transition-colors"
                  >
                    <span className="text-foreground block text-sm wrap-anywhere">
                      {row.label}
                    </span>
                    <span className="text-muted-foreground mt-1 block font-mono text-xs wrap-anywhere">
                      {row.description}
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </section>
  );
}
