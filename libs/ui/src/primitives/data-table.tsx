import { type ReactNode, useId } from 'react';

import { useTranslator } from '../i18n/context';
import { safeHref } from '../lib/href';
import { cn } from '../lib/utils';
import { Alert } from './alert';
import { Button } from './button';
import { Input } from './input';
import { Label } from './label';
import { Link } from './link';
import { SecretValue } from './secret-value';
import { formatSettingValue } from './setting-value';

/** One column of a data table. */
export interface DataTableColumn<Row> {
  /** A stable key, unique among the columns; the row's member shown when `cell` is not given. */
  readonly key: string;
  /** The column's heading. */
  readonly header: string;
  /** The cell of a row. Without it, the row's member `key`, as text. */
  readonly cell?: (row: Row) => ReactNode;
  /** The list can be sorted by this column (`sortHref`). */
  readonly sortable?: boolean;
  /**
   * The column holds a secret: each cell shows "Set" or "Not set" from the row's member `key`, and
   * `cell` is never called, so the value cannot reach the page.
   */
  readonly secret?: boolean;
  /** The column names its row: its cells are row headers. */
  readonly rowHeader?: boolean;
}

/** The order of a list. */
export interface DataTableSort {
  readonly column: string;
  readonly direction: 'ascending' | 'descending';
}

/** The search field above a list: a `GET` form, so it works without JavaScript. */
export interface DataTableFilter {
  /** The field's label, such as "Filter by name". */
  readonly label: string;
  /** The query parameter it sends. */
  readonly name: string;
  /** The filter in force. */
  readonly value: string;
  /** Where the form goes; the page itself by default. */
  readonly action?: string;
  /** Other query parameters to keep, such as the sort. A filter starts again at the first page. */
  readonly keep?: Readonly<Record<string, string>>;
}

export interface DataTableProps<Row> {
  /** The table's name, shown above it. */
  caption: string;
  columns: readonly DataTableColumn<Row>[];
  rows: readonly Row[];
  /** A stable key for each row. */
  rowKey: (row: Row) => string;
  /** The order the rows are in, which the server applied. */
  sort?: DataTableSort;
  /** The address of the list in another order. Without it, no column offers to sort. */
  sortHref?: (sort: DataTableSort) => string;
  filter?: DataTableFilter;
  /**
   * Cursor paging: the addresses of the page before and after this one, each with the cursor the
   * admin API answered; `null` or absent where there is none.
   */
  pages?: { readonly previous?: string | null; readonly next?: string | null };
  /** `ready` (default), `loading` while the rows load, `failed` when they could not be. */
  state?: 'ready' | 'loading' | 'failed';
  /** Why the rows could not be loaded, and where to try again. */
  error?: {
    readonly message: string;
    readonly traceId?: string;
    readonly retryHref?: string;
  };
  /** What an empty list says; "Nothing to show." by default. */
  emptyText?: string;
  className?: string;
}

function SortIcon({
  direction,
}: {
  direction: DataTableSort['direction'] | undefined;
}) {
  return (
    <svg
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      className="size-3.5 shrink-0"
    >
      {direction === 'descending' ? null : (
        <path d="M4 7l4-4 4 4" stroke="currentColor" strokeWidth="1.5" />
      )}
      {direction === 'ascending' ? null : (
        <path d="M4 9l4 4 4-4" stroke="currentColor" strokeWidth="1.5" />
      )}
    </svg>
  );
}

/**
 * A list of things on an admin screen: users, clients, sessions, events (#678). Plain data in,
 * nothing fetched: the server sorts, filters and pages, and the table links to the list in another
 * order (`sortHref`), sends its filter as a `GET` form, and links to the pages before and after by
 * their cursors (`pages`). Every control is a link or a form, so it works without JavaScript and a
 * page's address always says what it shows. A column marked `secret` shows only whether each value
 * is set.
 *
 * **Role:** a `table` named by its caption, with column headers (`aria-sort` on the sorted one)
 * and row headers where a column names its row; the filter is a `search` form; the paging links
 * are a `navigation` named "Pages". While loading, the table is `aria-busy` and says so in a
 * `status`; a failure is an `alert`.
 *
 * **Keyboard:** Tab reaches the filter, each sortable heading's link, the links in the cells and
 * the paging links.
 *
 * **States:** default; sorted; filtered; empty; loading; failed; with a secret column. It has no
 * disabled or invalid state.
 */
export function DataTable<Row>({
  caption,
  columns,
  rows,
  rowKey,
  sort,
  sortHref,
  filter,
  pages,
  state = 'ready',
  error,
  emptyText,
  className,
}: DataTableProps<Row>) {
  const { t } = useTranslator();
  const id = useId();
  const captionId = `${id}-caption`;
  const filterId = `${id}-filter`;
  const loading = state === 'loading';
  const previous = pages?.previous ? safeHref(pages.previous) : undefined;
  const next = pages?.next ? safeHref(pages.next) : undefined;
  const retry = error?.retryHref ? safeHref(error.retryHref) : undefined;

  const cellOf = (column: DataTableColumn<Row>, row: Row): ReactNode => {
    const member = (row as Record<string, unknown>)[column.key];
    if (column.secret) return <SecretValue value={member} />;
    return column.cell ? column.cell(row) : formatSettingValue(t, member);
  };

  return (
    <div className={cn('flex flex-col gap-3', className)}>
      {filter ? (
        <form
          role="search"
          method="get"
          action={
            filter.action === undefined ? undefined : safeHref(filter.action)
          }
          className="flex flex-wrap items-end gap-2"
        >
          <div className="flex min-w-0 flex-1 flex-col gap-1.5">
            <Label htmlFor={filterId}>{filter.label}</Label>
            <Input
              id={filterId}
              type="search"
              name={filter.name}
              defaultValue={filter.value}
            />
          </div>
          {Object.entries(filter.keep ?? {}).map(([name, value]) => (
            <input key={name} type="hidden" name={name} value={value} />
          ))}
          <Button type="submit" variant="outline">
            {t('ui.data-table.filter')}
          </Button>
        </form>
      ) : null}

      {state === 'failed' ? (
        <Alert variant="error" title={t('ui.data-table.failed')}>
          {error ? <p>{error.message}</p> : null}
          {error?.traceId ? (
            <p className="font-mono text-xs">
              {t('ui.failure.trace-id', { traceId: error.traceId })}
            </p>
          ) : null}
          {retry ? (
            <Link href={retry} className="self-start">
              {t('ui.data-table.retry')}
            </Link>
          ) : null}
        </Alert>
      ) : (
        <table
          aria-labelledby={captionId}
          aria-busy={loading || undefined}
          className="w-full table-fixed border-collapse text-start text-sm"
        >
          <caption
            id={captionId}
            className="text-foreground pb-2 text-start font-semibold"
          >
            {caption}
          </caption>
          <thead>
            <tr className="border-border border-b">
              {columns.map((column) => {
                const sorted =
                  sort?.column === column.key ? sort.direction : undefined;
                const then: DataTableSort['direction'] =
                  sorted === 'ascending' ? 'descending' : 'ascending';
                const href =
                  column.sortable && sortHref
                    ? safeHref(
                        sortHref({ column: column.key, direction: then })
                      )
                    : undefined;
                return (
                  <th
                    key={column.key}
                    scope="col"
                    aria-sort={href ? (sorted ?? 'none') : undefined}
                    className="text-muted-foreground py-2 pe-3 align-bottom font-medium"
                  >
                    {href ? (
                      <a
                        href={href}
                        aria-label={
                          then === 'ascending'
                            ? t('ui.data-table.sort-ascending', {
                                column: column.header,
                              })
                            : t('ui.data-table.sort-descending', {
                                column: column.header,
                              })
                        }
                        className="text-foreground inline-flex min-h-6 items-center gap-1 underline-offset-4 hover:underline"
                      >
                        {column.header}
                        <SortIcon direction={sorted} />
                      </a>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="text-muted-foreground py-3"
                >
                  <span role="status">{t('ui.data-table.loading')}</span>
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="text-muted-foreground py-3"
                >
                  {emptyText ?? t('ui.data-table.empty')}
                </td>
              </tr>
            ) : (
              rows.map((row) => (
                <tr key={rowKey(row)} className="border-border border-b">
                  {columns.map((column) =>
                    column.rowHeader ? (
                      <th
                        key={column.key}
                        scope="row"
                        className="text-foreground py-2 pe-3 align-top font-medium wrap-anywhere"
                      >
                        {cellOf(column, row)}
                      </th>
                    ) : (
                      <td
                        key={column.key}
                        className="text-body py-2 pe-3 align-top wrap-anywhere"
                      >
                        {cellOf(column, row)}
                      </td>
                    )
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      )}

      {previous || next ? (
        <nav
          aria-label={t('ui.data-table.pages')}
          className="flex flex-wrap gap-4 text-sm"
        >
          {previous ? (
            <Link href={previous}>{t('ui.data-table.previous')}</Link>
          ) : null}
          {next ? <Link href={next}>{t('ui.data-table.next')}</Link> : null}
        </nav>
      ) : null}
    </div>
  );
}
