import type { AdminSchemas } from '@qauth-labs/admin';
import { buttonVariants, Heading, Label, Link, Text } from '@qauth-labs/ui';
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
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { FIELD_CLASS } from '../../components/realm-policy';
import {
  ResourceServerOwner,
  resourceServerPath,
  resourceServerTitle,
  useResourceServerStatusName,
} from '../../components/resource-servers';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadResourceServers,
  RESOURCE_SERVER_STATUSES,
  type ResourceServerOwners,
  type ResourceServersView,
} from '../../server/resource-servers';
import { useConsoleView } from '../_signed-in';

const resourceServers = createServerOnlyFn(loadResourceServers);

/**
 * The resource server list, `/resource-servers` (#705, ADR-020 §3): first
 * the queue of the ones a developer registered that wait for an admin, then
 * every resource server of the realm, newest first, a page at a time, with
 * a filter by status. Each row names the resource server, its indicator, its
 * state, the developer who registered it and when, and links to its page,
 * where an admin approves, rejects, disables, changes or deletes it. The
 * page says whether the realm asks an admin to approve a new one, and links
 * to the setting.
 */
export const Route = createFileRoute('/_signed-in/resource-servers')({
  loader: () => resourceServers(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.resource-servers.title')
          ),
        },
      ],
    };
  },
  component: ResourceServersPage,
});

function ResourceServersPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="resource-servers">
      <section
        aria-labelledby="resource-servers-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="resource-servers-heading"
          heading={t('admin.resource-servers.heading')}
          body={t('admin.resource-servers.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <ResourceServersScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.resource-servers.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownResourceServers = Extract<
  ResourceServersView,
  { readonly kind: 'shown' }
>;

function ResourceServersScreen({
  data,
  view,
}: {
  readonly data: ShownResourceServers;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const query: Record<string, string> =
    data.status === null ? {} : { status: data.status };
  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>
          {t('admin.resource-servers.done.deleted')}
        </ChangeOutcome>
      ) : null}
      <p
        className="text-sm"
        data-approval-required={String(data.approvalRequired)}
      >
        {data.approvalRequired === null
          ? t('admin.resource-servers.approval.unknown')
          : data.approvalRequired
            ? t('admin.resource-servers.approval.on')
            : t('admin.resource-servers.approval.off')}{' '}
        <Link href={usersHref(view, '/settings/resource-servers')}>
          {t('admin.resource-servers.approval.change')}
        </Link>
      </p>
      <section
        aria-labelledby="resource-servers-queue-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="resource-servers-queue-heading">
          {t('admin.resource-servers.queue.heading')}
        </Heading>
        {data.queue.length === 0 ? (
          <Text data-queue-empty>
            {t('admin.resource-servers.queue.empty')}
          </Text>
        ) : (
          <>
            <Text>
              {t('admin.resource-servers.queue.body', {
                count: data.queue.length,
              })}
            </Text>
            <ResourceServerList
              label={t('admin.resource-servers.queue.list')}
              servers={data.queue}
              owners={data.owners}
              view={view}
            />
            {data.queueMore ? (
              <Link
                href={usersHref(view, '/resource-servers', {
                  status: 'pending',
                })}
              >
                {t('admin.resource-servers.queue.more')}
              </Link>
            ) : null}
          </>
        )}
      </section>
      <section
        aria-labelledby="resource-servers-all-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="resource-servers-all-heading">
          {t('admin.resource-servers.all.heading')}
        </Heading>
        <StatusFilter data={data} view={view} />
        {data.servers.length === 0 ? (
          <Text>
            {data.status === null && data.firstPage
              ? t('admin.resource-servers.all.empty')
              : t('admin.resource-servers.all.none-match')}
          </Text>
        ) : (
          <ResourceServerList
            label={t('admin.resource-servers.all.list')}
            servers={data.servers}
            owners={data.owners}
            view={view}
          />
        )}
        <nav
          aria-label={t('admin.resource-servers.pages')}
          className="flex flex-wrap gap-4"
        >
          {data.firstPage ? null : (
            <Link href={usersHref(view, '/resource-servers', query)}>
              {t('admin.resource-servers.first-page')}
            </Link>
          )}
          {data.nextCursor === null ? null : (
            <Link
              href={usersHref(view, '/resource-servers', {
                ...query,
                cursor: data.nextCursor,
              })}
            >
              {t('admin.resource-servers.next-page')}
            </Link>
          )}
        </nav>
      </section>
    </>
  );
}

/** The filter by status: a `GET` form to this page, so it works without JavaScript. */
function StatusFilter({
  data,
  view,
}: {
  readonly data: ShownResourceServers;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const statusName = useResourceServerStatusName();
  const id = useId();
  return (
    <form
      method="get"
      action="/resource-servers"
      role="search"
      aria-label={t('admin.resource-servers.filter.label')}
      className="flex flex-wrap items-end gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="flex flex-col gap-1">
        <Label htmlFor={`${id}-status`}>
          {t('admin.resource-servers.filter.status')}
        </Label>
        <select
          id={`${id}-status`}
          name="status"
          defaultValue={data.status ?? ''}
          className={FIELD_CLASS}
        >
          <option value="">{t('admin.resource-servers.filter.any')}</option>
          {RESOURCE_SERVER_STATUSES.map((status) => (
            <option key={status} value={status}>
              {statusName(status)}
            </option>
          ))}
        </select>
      </div>
      <button type="submit" className={buttonVariants({ variant: 'outline' })}>
        {t('admin.resource-servers.filter.submit')}
      </button>
      {data.status === null ? null : (
        <Link href={usersHref(view, '/resource-servers')}>
          {t('admin.resource-servers.filter.clear')}
        </Link>
      )}
    </form>
  );
}

/** Resource servers, one a row: a list that reads on a phone as on a wide screen. */
function ResourceServerList({
  label,
  servers,
  owners,
  view,
}: {
  readonly label: string;
  readonly servers: readonly AdminSchemas.AdminResourceServer[];
  readonly owners: ResourceServerOwners;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const statusName = useResourceServerStatusName();
  const time = useUtcTime();
  return (
    <ul aria-label={label} className="divide-border divide-y">
      {servers.map((server) => (
        <li
          key={server.id}
          data-resource-server={server.resource}
          data-status={server.status}
          className="flex flex-col gap-1 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
        >
          <div className="flex min-w-0 flex-col gap-0.5">
            <Link
              href={usersHref(view, resourceServerPath(server.id))}
              className="font-medium wrap-anywhere"
            >
              {resourceServerTitle(server)}
            </Link>
            {server.name === null ? null : (
              <code className="text-muted-foreground font-mono text-xs wrap-anywhere">
                {server.resource}
              </code>
            )}
          </div>
          <p className="text-muted-foreground text-sm sm:text-end">
            {statusName(server.status)}
            <br />
            <ResourceServerOwner
              owner={server.owner}
              account={server.owner === null ? undefined : owners[server.owner]}
              view={view}
            />
            <br />
            {t('admin.resource-servers.registered', {
              time: time(server.createdAt),
            })}
          </p>
        </li>
      ))}
    </ul>
  );
}
