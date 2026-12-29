import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import {
  CommandPalette,
  type CommandPaletteGroup,
  type TokenInspectorAnswer,
} from '@qauth-labs/ui/interactive';
import { useCallback } from 'react';

import type { ConsoleView } from '../server/console-data';
import type {
  InspectAnswer,
  SearchAnswer,
  SearchResult,
} from '../server/search';
import {
  INSPECT_TOKEN_ACTION_PATH,
  SEARCH_ACTION_PATH,
} from '../server/search-path';

/** Where a session ended takes the admin: the signed-out page (`console-auth.ts`). */
const SIGNED_OUT_PATH = '/signed-out';

/** `path` with `params`, for the realm the pages act on: the realm stays picked across pages. */
export function realmHref(
  view: ConsoleView,
  path: string,
  params: Readonly<Record<string, string>> = {}
): string {
  const query = new URLSearchParams(params);
  if (view.selected.id !== view.realm.id) query.set('realm', view.selected.id);
  const search = query.toString();
  return search === '' ? path : `${path}?${search}`;
}

/** The search page of `query`. */
export const searchPageHref = (view: ConsoleView, query?: string) =>
  realmHref(view, '/search', query === undefined ? {} : { q: query });

/** The token inspector's page. */
export const tokenInspectorHref = (view: ConsoleView) =>
  realmHref(view, '/token-inspector');

/**
 * The results of a search in the palette's groups, in the admin API's order, each row a page of
 * the console: an account's page, a client's user events, a session's account on its Sessions tab,
 * and a revoked token's search page.
 */
export function searchGroups(
  t: Translator['t'],
  result: SearchResult,
  view: ConsoleView
): CommandPaletteGroup[] {
  return [
    {
      id: 'users',
      label: t('admin.search.group.users'),
      results: result.users.map((user) => ({
        id: user.id,
        label: user.name ?? user.identifier ?? user.id,
        description: [
          user.name === null ? null : user.identifier,
          user.enabled ? null : t('admin.search.disabled'),
        ]
          .filter((part) => part !== null)
          .join(' · '),
        href: realmHref(view, `/users/${user.id}`),
      })),
    },
    {
      id: 'clients',
      label: t('admin.search.group.clients'),
      results: (result.clients ?? []).map((client) => ({
        id: client.id,
        label: client.name,
        description: client.enabled
          ? client.client_id
          : `${client.client_id} · ${t('admin.search.disabled')}`,
        href: realmHref(view, '/user-events', { client: client.client_id }),
      })),
    },
    {
      id: 'sessions',
      label: t('admin.search.group.sessions'),
      results: result.sessions.map((session) => ({
        id: session.sid,
        label: session.sid,
        description: sessionState(t, session.state),
        href: realmHref(view, `/users/${session.userId}`, { tab: 'sessions' }),
      })),
    },
    {
      id: 'tokens',
      label: t('admin.search.group.tokens'),
      results: (result.tokens ?? []).map((token) => ({
        id: token.jti,
        label: token.jti,
        description: t('admin.search.token-revoked', {
          client: token.client_id,
        }),
        href: searchPageHref(view, token.jti),
      })),
    },
  ];
}

/** A session's state as the results say it; a state this console does not know, as named. */
function sessionState(t: Translator['t'], state: string): string {
  switch (state) {
    case 'live':
      return t('admin.search.session.live');
    case 'revoked':
      return t('admin.search.session.revoked');
    case 'expired':
      return t('admin.search.session.expired');
    default:
      return state;
  }
}

/** Post `body` with the session's check value to one of the console's JSON actions. */
export async function postAction<T>(
  path: string,
  body: Record<string, unknown>,
  signal?: AbortSignal
): Promise<T | { readonly kind: 'signedOut' }> {
  const response = await fetch(path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
    ...(signal === undefined ? {} : { signal }),
  });
  if (response.status === 401) return { kind: 'signedOut' };
  if (!response.ok)
    throw new Error(`the action answered ${String(response.status)}`);
  return (await response.json()) as T;
}

/**
 * The console's search box in its header (#607): the command palette, which searches the realm
 * the pages act on through `POST /actions/search`. Without JavaScript it is a link to the search
 * page.
 */
export function ConsolePalette({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  const search = useCallback(
    async (q: string, signal: AbortSignal) => {
      const answer = await postAction<SearchAnswer>(
        SEARCH_ACTION_PATH,
        { csrf: view.csrf, realmId: view.selected.id, q },
        signal
      );
      if (answer.kind === 'signedOut') {
        window.location.assign(SIGNED_OUT_PATH);
        return [];
      }
      if (answer.kind !== 'shown') throw new Error('the search was refused');
      return searchGroups(t, answer.result, view);
    },
    [t, view]
  );
  return (
    <CommandPalette
      search={search}
      onNavigate={(href) => window.location.assign(href)}
      searchPageHref={searchPageHref(view)}
      tokenInspectorHref={tokenInspectorHref(view)}
    />
  );
}

/** The token inspector's inspection, through `POST /actions/inspect-token`. */
export async function inspectToken(
  view: ConsoleView,
  token: string
): Promise<TokenInspectorAnswer> {
  const answer = await postAction<InspectAnswer>(INSPECT_TOKEN_ACTION_PATH, {
    csrf: view.csrf,
    realmId: view.selected.id,
    token,
  });
  switch (answer.kind) {
    case 'inspected':
      return { kind: 'inspected', inspection: answer.inspection };
    case 'not-issued':
    case 'limited':
      return { kind: answer.kind };
    case 'signedOut':
      window.location.assign(SIGNED_OUT_PATH);
      return { kind: 'failed' };
    default:
      return { kind: 'failed' };
  }
}
