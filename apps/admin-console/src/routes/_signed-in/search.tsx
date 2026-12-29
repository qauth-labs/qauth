import { Alert, Button, Heading, Input, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useId } from 'react';

import { ListFailureNotice } from '../../components/administration';
import {
  searchGroups,
  tokenInspectorHref,
} from '../../components/console-search';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import type { ConsoleView } from '../../server/console-data';
import { loadSearch, type SearchView } from '../../server/search';
import { useConsoleView } from '../_signed-in';

const search = createServerOnlyFn(loadSearch);

/**
 * The search page, `/search?q=` (#607): the realm the pages act on, searched on the server for
 * accounts, clients, a session by its `sid` and a revoked token by its `jti` (`search.run`), its
 * results in groups, each a link to its page. It works without JavaScript: the command palette's
 * trigger leads here, and its "All results" row too. A query that reads as a token is not
 * searched: the page points to the token inspector, where a token is pasted, never put in a URL.
 */
export const Route = createFileRoute('/_signed-in/search')({
  loader: () => search(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.search.title')) },
      ],
    };
  },
  component: SearchPage,
});

function SearchPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view}>
      <section aria-labelledby="search-heading" className="flex flex-col gap-6">
        <Heading level={1} id="search-heading">
          {t('admin.search.heading')}
        </Heading>
        <SearchForm
          view={view}
          query={data.kind === 'shown' ? data.query : ''}
        />
        <SearchBody view={view} data={data} />
      </section>
    </ConsoleShell>
  );
}

/** The query's form: a `GET` of this page, so the search works without JavaScript. */
function SearchForm({
  view,
  query,
}: {
  readonly view: ConsoleView;
  readonly query: string;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <form
      method="get"
      action="/search"
      role="search"
      className="flex flex-wrap items-end gap-2"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="flex min-w-64 flex-1 flex-col gap-1.5">
        <label htmlFor={id} className="text-foreground text-sm font-medium">
          {t('admin.search.field')}
        </label>
        <Input
          id={id}
          type="search"
          name="q"
          defaultValue={query}
          maxLength={256}
          autoComplete="off"
          spellCheck={false}
        />
      </div>
      <Button type="submit">{t('admin.search.submit')}</Button>
    </form>
  );
}

function SearchBody({
  view,
  data,
}: {
  readonly view: ConsoleView;
  readonly data: SearchView;
}) {
  const { t } = useTranslator();
  switch (data.kind) {
    case 'empty':
      return <Text tone="muted">{t('admin.search.empty')}</Text>;
    case 'token':
      return (
        <Alert variant="info">
          <p>{t('admin.search.token')}</p>
          <p>
            <Link href={tokenInspectorHref(view)}>
              {t('admin.search.open-inspector')}
            </Link>
          </p>
        </Alert>
      );
    case 'refused':
    case 'failed':
      return (
        <ListFailureNotice failure={data} refused={t('admin.search.refused')} />
      );
    case 'shown': {
      const groups = searchGroups(t, data.result, view).filter(
        (group) => group.results.length
      );
      if (groups.length === 0) {
        return (
          <Text tone="muted">
            {t('admin.search.none', { query: data.query })}
          </Text>
        );
      }
      return (
        <div className="flex flex-col gap-6">
          {groups.map((group) => (
            <section
              key={group.id}
              aria-labelledby={`search-${group.id}`}
              className="flex flex-col gap-2"
            >
              <Heading level={2} id={`search-${group.id}`}>
                {group.label}
              </Heading>
              <ul className="divide-border border-border divide-y border-y">
                {group.results.map((result) => (
                  <li key={result.id} className="flex flex-col gap-0.5 py-2">
                    <Link href={result.href}>{result.label}</Link>
                    {result.description ? (
                      <Text size="sm" tone="muted" className="font-mono">
                        {result.description}
                      </Text>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      );
    }
  }
}
