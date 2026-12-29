import type { AdminSchemas } from '@qauth-labs/admin';
import { buttonVariants, Input, Label, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useId } from 'react';

import {
  ChangeOutcome,
  ListFailureNotice,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  clientPath,
  useClientKindName,
  useClientStatusName,
  useEnvironmentName,
} from '../../components/clients';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { FIELD_CLASS } from '../../components/realm-policy';
import { SdkEmptyState } from '../../components/sdk-empty-state';
import { usersHref } from '../../components/users';
import {
  CLIENT_KINDS,
  CLIENT_STATUSES,
  type ClientEnvironment,
  clientKindOf,
  clientStatusOf,
  type ClientsView,
  loadClients,
  stricterEnvironment,
} from '../../server/clients';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const clients = createServerOnlyFn(loadClients);

/** The empty realm's screen: the next step and the SDK code to copy (ADM-16). */
const EMPTY_STATE = 'ADM-16';

/**
 * The client list, `/clients` (#701, ADR-020 §3): every client of the realm,
 * whoever owns it, newest first, a page at a time, each with its kind, its
 * status and its environment, linking to its page. The search box and the
 * filters are a `GET` form, so they work without JavaScript and a filtered
 * list has an address. An empty realm shows the next step and the SDK code
 * to copy (ADM-16, ADR-020 §5 criterion 4). A new client is made with the
 * type-first wizard the developer portal shows too (DEV-01).
 */
export const Route = createFileRoute('/_signed-in/clients')({
  loader: () => clients(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.clients.title')) },
      ],
    };
  },
  component: ClientsPage,
});

function ClientsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="clients">
      <section
        aria-labelledby="clients-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="clients-heading"
          heading={t('admin.clients.heading')}
          body={t('admin.clients.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <ClientsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.clients.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownClients = Extract<ClientsView, { readonly kind: 'shown' }>;

function ClientsScreen({
  data,
  view,
}: {
  readonly data: ShownClients;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const searched = Object.keys(data.filters).length > 0;
  const empty = data.read === 0 && !searched && data.firstPage;
  const query: Record<string, string> = Object.fromEntries(
    Object.entries(data.filters).filter(
      (entry): entry is [string, string] => entry[1] !== undefined
    )
  );
  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.clients.done.deleted')}</ChangeOutcome>
      ) : null}
      <div>
        <a
          href={usersHref(view, '/clients/new')}
          className={buttonVariants({ variant: 'default' })}
        >
          {t('admin.clients.add')}
        </a>
      </div>
      {empty ? (
        <SdkEmptyState
          screen={EMPTY_STATE}
          values={{
            ...(data.realm.issuer === null
              ? {}
              : { issuer: data.realm.issuer }),
            realmId: data.realm.id,
          }}
        />
      ) : (
        <>
          <ClientSearch data={data} view={view} />
          {data.clients.length === 0 ? (
            <Text>
              {searched
                ? t('admin.clients.none-match')
                : t('admin.clients.none-on-page')}
            </Text>
          ) : (
            <ClientList
              clients={data.clients}
              ceiling={data.ceiling}
              view={view}
            />
          )}
          {data.read > data.clients.length ? (
            <Text className="text-muted-foreground text-sm">
              {t('admin.clients.filtered-page', {
                count: data.read - data.clients.length,
              })}
            </Text>
          ) : null}
          <nav
            aria-label={t('admin.clients.pages')}
            className="flex flex-wrap gap-4"
          >
            {data.firstPage ? null : (
              <Link href={usersHref(view, '/clients', query)}>
                {t('admin.clients.first-page')}
              </Link>
            )}
            {data.nextCursor === null ? null : (
              <Link
                href={usersHref(view, '/clients', {
                  ...query,
                  cursor: data.nextCursor,
                })}
              >
                {t('admin.clients.next-page')}
              </Link>
            )}
          </nav>
        </>
      )}
    </>
  );
}

/** The search box and the filters: a `GET` form to this page. */
function ClientSearch({
  data,
  view,
}: {
  readonly data: ShownClients;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const kindName = useClientKindName();
  const statusName = useClientStatusName();
  const id = useId();
  const { filters } = data;
  return (
    <form
      method="get"
      action="/clients"
      role="search"
      aria-label={t('admin.clients.search.label')}
      className="flex flex-col gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="grid gap-4 sm:grid-cols-3">
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-q`}>{t('admin.clients.search')}</Label>
          <Input
            id={`${id}-q`}
            name="q"
            type="search"
            defaultValue={filters.q ?? ''}
            aria-describedby={`${id}-q-help`}
          />
          <p id={`${id}-q-help`} className="text-muted-foreground text-sm">
            {t('admin.clients.search-help')}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-kind`}>{t('admin.clients.filter.kind')}</Label>
          <select
            id={`${id}-kind`}
            name="kind"
            defaultValue={filters.kind ?? ''}
            className={FIELD_CLASS}
          >
            <option value="">{t('admin.clients.filter.any')}</option>
            {CLIENT_KINDS.map((kind) => (
              <option key={kind} value={kind}>
                {kindName(kind)}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-status`}>
            {t('admin.clients.filter.status')}
          </Label>
          <select
            id={`${id}-status`}
            name="status"
            defaultValue={filters.status ?? ''}
            className={FIELD_CLASS}
          >
            <option value="">{t('admin.clients.filter.any')}</option>
            {CLIENT_STATUSES.map((status) => (
              <option key={status} value={status}>
                {statusName(status)}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="flex flex-wrap gap-4">
        <button
          type="submit"
          className={buttonVariants({ variant: 'outline' })}
        >
          {t('admin.clients.search.submit')}
        </button>
        {Object.keys(filters).length === 0 ? null : (
          <Link href={usersHref(view, '/clients')}>
            {t('admin.clients.search.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** The clients, one a row: a list that reads on a phone as on a wide screen. */
function ClientList({
  clients,
  ceiling,
  view,
}: {
  readonly clients: readonly AdminSchemas.AdminClient[];
  readonly ceiling: ClientEnvironment | null;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const kindName = useClientKindName();
  const statusName = useClientStatusName();
  const environmentName = useEnvironmentName();
  const time = useUtcTime();
  return (
    <ul aria-label={t('admin.clients.list')} className="divide-border divide-y">
      {clients.map((client) => {
        const status = clientStatusOf(client);
        const environment =
          ceiling === null
            ? client.environment
            : stricterEnvironment(client.environment, ceiling);
        return (
          <li
            key={client.id}
            data-client={client.client_id}
            data-effective-environment={environment}
            className="flex flex-col gap-1 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
          >
            <div className="flex min-w-0 flex-col gap-0.5">
              <Link
                href={usersHref(view, clientPath(client.id))}
                className="font-medium"
              >
                {client.name}
              </Link>
              <code className="text-muted-foreground font-mono text-xs wrap-anywhere">
                {client.client_id}
              </code>
            </div>
            <p className="text-muted-foreground text-sm sm:text-end">
              {t('admin.clients.row', {
                kind: kindName(clientKindOf(client)),
                status: statusName(status),
                environment: environmentName(environment),
              })}
              <br />
              {client.lastUsedAt === null
                ? t('admin.clients.never-used')
                : t('admin.clients.last-used', {
                    time: time(client.lastUsedAt),
                  })}
            </p>
          </li>
        );
      })}
    </ul>
  );
}
