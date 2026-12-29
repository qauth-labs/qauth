import {
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  Autocomplete,
  Collection,
  Dialog as AriaDialog,
  Header,
  Input,
  ListBox,
  ListBoxItem,
  ListBoxSection,
  Modal,
  ModalOverlay,
  SearchField,
} from 'react-aria-components';

import { useTranslator } from '../i18n/context';
import { cn } from '../lib/utils';

/** One result of the palette: a row that opens a page. */
export interface CommandPaletteResult {
  /** Unique in its group. */
  readonly id: string;
  /** What the row says: a name, an address, a client_id. */
  readonly label: string;
  /** A second line, such as an identifier or a state. */
  readonly description?: string;
  /** The page choosing it opens. */
  readonly href: string;
}

/**
 * A group of results under a heading, such as the accounts or the clients. The palette shows the
 * groups in the order the search gives them, and leaves out an empty one: a group the Authority
 * Tree adds (its agents, its trees) is one more group, with no change here.
 */
export interface CommandPaletteGroup {
  /** Unique in the palette. */
  readonly id: string;
  /** The heading. */
  readonly label: string;
  readonly results: readonly CommandPaletteResult[];
}

export interface CommandPaletteProps {
  /**
   * Searches for `query`, already trimmed and never a token. The palette waits until the typing
   * pauses, and aborts `signal` when a newer query starts or the palette closes. A rejection is
   * announced as a failed search.
   */
  search: (
    query: string,
    signal: AbortSignal
  ) => Promise<readonly CommandPaletteGroup[]>;
  /** Opens a result's page. */
  onNavigate: (href: string) => void;
  /**
   * The search page: where the trigger leads without JavaScript, and where the palette's "All
   * results" row goes, with the query as `q`.
   */
  searchPageHref: string;
  /**
   * The token inspector's page. A query that is a token is never searched, so it never reaches a
   * URL or a log: the palette offers this page instead, where the token is pasted.
   */
  tokenInspectorHref?: string;
  /** The trigger's text; "Search" by default. */
  label?: string;
  /**
   * Whether the palette is open, for a parent that controls it; with `onOpenChange`. Left out, the
   * palette keeps its own state.
   */
  isOpen?: boolean;
  /** Called when the palette opens or closes. */
  onOpenChange?: (isOpen: boolean) => void;
  /** The query the palette opens with, searched at once; empty by default. */
  defaultQuery?: string;
  /**
   * Whether Ctrl+K and ⌘K open it. Default true; a page with more than one palette gives the
   * shortcut to one.
   */
  shortcut?: boolean;
  /** The longest query the field takes: the search operations' own limit, 256 by default. */
  maxQueryLength?: number;
}

/** How long the typing must pause before the palette searches, in ms. */
const DEBOUNCE_MS = 200;

/**
 * Whether `query` reads as a JWT, or the start of one: a JOSE header, which is base64url JSON and
 * so begins `eyJ`, then a dot. The search operations refuse such a query; the palette never sends
 * one.
 */
export function looksLikeToken(query: string): boolean {
  return /^\s*eyJ[A-Za-z0-9_-]*\./.test(query);
}

/** The palette's state of one query. */
type SearchState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'searching' }
  | { readonly kind: 'done'; readonly groups: readonly CommandPaletteGroup[] }
  | { readonly kind: 'failed' }
  | { readonly kind: 'token' };

/** The key of a row: its group and its id, unique in the list. */
const rowKey = (groupId: string, resultId: string) =>
  `${groupId}\u0000${resultId}`;

/** The ids of the palette's own rows, apart from any group's. */
const OWN_GROUP = '\u0000palette';
const ALL_RESULTS = rowKey(OWN_GROUP, 'all-results');
const INSPECT_TOKEN = rowKey(OWN_GROUP, 'inspect-token');

/** `href` with `q` set to `query`. */
function withQuery(href: string, query: string): string {
  const separator = href.includes('?') ? '&' : '?';
  return `${href}${separator}q=${encodeURIComponent(query)}`;
}

/**
 * The search box of a console (ADR-020 §5 criterion 3): one query, typed results in groups, opened
 * with Ctrl+K or ⌘K, or from its trigger, and used with the keyboard alone. Built on React Aria
 * Components' `Autocomplete` (ADR-020 §6): the focus stays in the search field while the arrow
 * keys move through the results.
 *
 * Without JavaScript the trigger is a link to the search page. A query that is a token is never
 * searched: the palette offers the token inspector instead, so a token never reaches a URL.
 *
 * **Role:** the trigger is a link with `aria-keyshortcuts`; the palette is a modal `dialog` holding
 * a `searchbox` and a `listbox` of grouped options; a polite `status` announces the searching, the
 * number of results, none, or a failure.
 *
 * **Keyboard:** Ctrl+K or ⌘K opens it anywhere on the page; typing searches; Down and Up move
 * through the results; Enter opens one; Escape clears the query, then closes the palette and
 * returns focus to where it was.
 *
 * **States:** closed; open and empty; searching; results; no results; failed; a token pasted.
 */
export function CommandPalette({
  search,
  onNavigate,
  searchPageHref,
  tokenInspectorHref,
  label,
  isOpen,
  onOpenChange,
  defaultQuery = '',
  shortcut = true,
  maxQueryLength = 256,
}: CommandPaletteProps) {
  const { t } = useTranslator();
  const [ownOpen, setOwnOpen] = useState(false);
  const open = isOpen ?? ownOpen;
  const [query, setQuery] = useState(defaultQuery);
  // The query it opened with is searched at once; what is typed after waits for a pause.
  const openedWith = useRef<string | undefined>(
    defaultQuery.trim() || undefined
  );
  const onOpenChangeRef = useRef(onOpenChange);
  onOpenChangeRef.current = onOpenChange;
  const setOpen = useCallback((next: boolean) => {
    setOwnOpen(next);
    onOpenChangeRef.current?.(next);
  }, []);
  const [state, setState] = useState<SearchState>({ kind: 'idle' });
  const searchRef = useRef(search);
  searchRef.current = search;

  // Ctrl+K or ⌘K opens the palette from anywhere on the page.
  useEffect(() => {
    if (!shortcut) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key.toLowerCase() !== 'k' || !(event.ctrlKey || event.metaKey))
        return;
      if (event.altKey || event.shiftKey) return;
      event.preventDefault();
      setOpen(true);
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [shortcut, setOpen]);

  // Search once the typing pauses; a newer query or a close aborts the one in flight.
  useEffect(() => {
    const trimmed = query.trim();
    if (!open || trimmed.length === 0) {
      setState({ kind: 'idle' });
      return;
    }
    if (looksLikeToken(trimmed)) {
      setState({ kind: 'token' });
      return;
    }
    const controller = new AbortController();
    const delay = openedWith.current === trimmed ? 0 : DEBOUNCE_MS;
    openedWith.current = undefined;
    setState({ kind: 'searching' });
    const timer = setTimeout(() => {
      searchRef.current(trimmed, controller.signal).then(
        (groups) => {
          if (!controller.signal.aborted) setState({ kind: 'done', groups });
        },
        () => {
          if (!controller.signal.aborted) setState({ kind: 'failed' });
        }
      );
    }, delay);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [open, query]);

  const close = useCallback(() => {
    setOpen(false);
    setQuery('');
  }, [setOpen]);

  const groups =
    state.kind === 'done'
      ? state.groups.filter((group) => group.results.length > 0)
      : [];
  const count = groups.reduce(
    (total, group) => total + group.results.length,
    0
  );
  const hrefs = new Map<string, string>();
  for (const group of groups) {
    for (const result of group.results)
      hrefs.set(rowKey(group.id, result.id), result.href);
  }
  const trimmed = query.trim();
  if (state.kind === 'done' && count > 0)
    hrefs.set(ALL_RESULTS, withQuery(searchPageHref, trimmed));
  if (state.kind === 'token' && tokenInspectorHref !== undefined) {
    hrefs.set(INSPECT_TOKEN, tokenInspectorHref);
  }

  const announcement =
    state.kind === 'searching'
      ? t('ui.command-palette.searching')
      : state.kind === 'failed'
        ? t('ui.command-palette.failed')
        : state.kind === 'token'
          ? t('ui.command-palette.token')
          : state.kind === 'done'
            ? count === 0
              ? t('ui.command-palette.none')
              : t('ui.command-palette.count', { count })
            : '';

  const ownRows: ReactNode[] = [];
  if (hrefs.has(ALL_RESULTS)) {
    ownRows.push(
      <ListBoxItem
        key={ALL_RESULTS}
        id={ALL_RESULTS}
        textValue={t('ui.command-palette.all')}
      >
        {t('ui.command-palette.all')}
      </ListBoxItem>
    );
  }
  if (hrefs.has(INSPECT_TOKEN)) {
    ownRows.push(
      <ListBoxItem
        key={INSPECT_TOKEN}
        id={INSPECT_TOKEN}
        textValue={t('ui.command-palette.inspect-token')}
      >
        {t('ui.command-palette.inspect-token')}
      </ListBoxItem>
    );
  }

  function openFromTrigger(event: MouseEvent<HTMLAnchorElement>) {
    // A plain click opens the palette; a modified one opens the search page as a link does.
    if (
      event.button !== 0 ||
      event.ctrlKey ||
      event.metaKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    setOpen(true);
  }

  return (
    <>
      <a
        href={searchPageHref}
        onClick={openFromTrigger}
        aria-keyshortcuts="Control+K Meta+K"
        className={cn(
          'rounded-control border-input text-muted-foreground inline-flex h-9 items-center gap-3 border px-3 text-sm',
          'hover:text-foreground transition-colors duration-(--duration-fast)'
        )}
      >
        <span>{label ?? t('ui.command-palette.trigger')}</span>
        <kbd className="border-border rounded-control border px-1.5 font-mono text-xs">
          {t('ui.command-palette.shortcut')}
        </kbd>
      </a>
      {open ? (
        <ModalOverlay
          isOpen
          isDismissable
          onOpenChange={(isOpen) => {
            if (!isOpen) close();
          }}
          className="bg-scrim fixed inset-0 z-50 flex items-start justify-center p-4 pt-[12vh]"
        >
          <Modal className="flex max-h-full w-full max-w-xl">
            <AriaDialog
              aria-label={t('ui.command-palette.title')}
              className="rounded-surface border-border bg-card text-card-foreground flex max-h-[70vh] w-full flex-col overflow-hidden border outline-none"
            >
              <Autocomplete inputValue={query} onInputChange={setQuery}>
                <SearchField
                  aria-label={t('ui.command-palette.field')}
                  // oxlint-disable-next-line jsx-a11y/no-autofocus -- a palette opens into its field
                  autoFocus
                  className="border-border border-b p-3"
                  onSubmit={(value) => {
                    const submitted = value.trim();
                    if (submitted.length === 0 || looksLikeToken(submitted))
                      return;
                    if (state.kind === 'done' && count > 0) return;
                    close();
                    onNavigate(withQuery(searchPageHref, submitted));
                  }}
                >
                  <Input
                    placeholder={t('ui.command-palette.placeholder')}
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={maxQueryLength}
                    className="text-foreground placeholder:text-muted-foreground w-full bg-transparent text-base outline-none md:text-sm"
                  />
                </SearchField>
                <ListBox
                  aria-label={t('ui.command-palette.results')}
                  className="flex flex-col overflow-y-auto p-2 outline-none"
                  onAction={(key) => {
                    const href = hrefs.get(String(key));
                    if (href === undefined) return;
                    close();
                    onNavigate(href);
                  }}
                  renderEmptyState={() => (
                    <p className="text-muted-foreground px-2 py-3 text-sm">
                      {announcement === ''
                        ? t('ui.command-palette.hint')
                        : announcement}
                    </p>
                  )}
                >
                  {groups.map((group) => (
                    <ListBoxSection
                      key={group.id}
                      id={group.id}
                      className="flex flex-col"
                    >
                      <Header className="text-muted-foreground px-2 pt-2 pb-1 text-xs font-medium tracking-wide uppercase">
                        {group.label}
                      </Header>
                      <Collection
                        items={group.results.map((result) => ({
                          ...result,
                          key: rowKey(group.id, result.id),
                        }))}
                      >
                        {(result) => (
                          <ListBoxItem
                            id={result.key}
                            textValue={result.label}
                            className={({ isFocused }) =>
                              cn(
                                'rounded-control flex cursor-default flex-col px-2 py-1.5 text-sm outline-none',
                                isFocused && 'bg-muted'
                              )
                            }
                          >
                            <span className="text-foreground">
                              {result.label}
                            </span>
                            {result.description ? (
                              <span className="text-muted-foreground font-mono text-xs">
                                {result.description}
                              </span>
                            ) : null}
                          </ListBoxItem>
                        )}
                      </Collection>
                    </ListBoxSection>
                  ))}
                  {ownRows.length > 0 ? (
                    <ListBoxSection
                      id={OWN_GROUP}
                      className="border-border mt-1 border-t pt-1"
                    >
                      {ownRows}
                    </ListBoxSection>
                  ) : null}
                </ListBox>
              </Autocomplete>
              <div role="status" aria-live="polite" className="sr-only">
                {announcement}
              </div>
            </AriaDialog>
          </Modal>
        </ModalOverlay>
      ) : null}
    </>
  );
}
