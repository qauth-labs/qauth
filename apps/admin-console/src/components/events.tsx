import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Card,
  DataTable,
  type DataTableColumn,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { type ReactNode, useEffect, useId, useRef } from 'react';

import type { ConsoleView } from '../server/console-data';
import type {
  EventCategory,
  EventFilterName,
  EventParty,
  EventsView,
  ShownChange,
  ShownEvent,
  ShownValue,
} from '../server/events';
import { ListFailureNotice, ScreenHeading, useUtcTime } from './administration';
import { ConsoleShell } from './console-shell';
import { usersHref } from './users';

/**
 * THE EVENT VIEWERS (#706, ADR-020 §3, ADR-019 Decision 7): the realm's user
 * events at `/user-events` and its admin events at `/admin-events`, each a
 * table of the events, oldest first, a page at a time, with its filters.
 *
 * - The filters are a `GET` form to the page, so they work without
 *   JavaScript and a filtered list has an address of its own: user events by
 *   user, client, IP address, type and days; admin events by the admin who
 *   acted, the target, the type and the days.
 * - Each event shows the readable title its type has in the registry, and
 *   the raw type under it.
 * - An event opens in the detail drawer, a link to the same page with
 *   `?event=<id>`: the server renders it, so it works without JavaScript too,
 *   and it takes the focus when it opens. An admin event shows its diff
 *   always, every secret masked as the admin API answers it, and the
 *   approvals it ran on: who requested the change, who approved it, and the
 *   passkey credential of each.
 * - The page says how long the realm keeps the events, and the oldest it
 *   holds. A realm with no event yet says what QAuth records.
 * - Nothing on the page changes or deletes an event: the admin events are
 *   the realm's append-only log, and only the retention deletes the oldest.
 */

/** The page of each viewer. */
export const EVENTS_PATHS: Readonly<Record<EventCategory, string>> = {
  user: '/user-events',
  admin: '/admin-events',
};

/** The documentation's list of every event type QAuth records. */
const EVENTS_REFERENCE = 'https://docs.qauth.dev/reference/events/';

type ShownEvents = Extract<EventsView, { readonly kind: 'shown' }>;

/** The query of the page the viewer shows now: its filters and its cursor, without an open event. */
function pageQuery(data: ShownEvents): Record<string, string> {
  return {
    ...Object.fromEntries(
      Object.entries(data.filters).filter(
        (entry): entry is [string, string] => typeof entry[1] === 'string'
      )
    ),
    ...(data.cursor === null ? {} : { cursor: data.cursor }),
  };
}

/** The viewer's page of the realm's events of `category`, in the console's shell. */
export function EventsPage({
  category,
  data,
  view,
}: {
  readonly category: EventCategory;
  readonly data: EventsView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const headingId = `${category}-events-heading`;
  return (
    <ConsoleShell
      view={view}
      current={category === 'user' ? 'user-events' : 'admin-events'}
    >
      <section aria-labelledby={headingId} className="flex flex-col gap-6">
        <ScreenHeading
          id={headingId}
          heading={
            category === 'user'
              ? t('admin.events.user.heading')
              : t('admin.events.admin.heading')
          }
          body={
            category === 'user'
              ? t('admin.events.user.body', { realm: view.selected.name })
              : t('admin.events.admin.body', { realm: view.selected.name })
          }
        />
        {data.kind === 'shown' ? (
          <EventsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.events.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

function EventsScreen({
  data,
  view,
}: {
  readonly data: ShownEvents;
  readonly view: ConsoleView;
}) {
  const titles = new Map((data.types ?? []).map((type) => [type.type, type]));
  // The realm holds no event of the category: its retention names no oldest one.
  const nothingYet =
    data.retention?.oldestEventTime === null &&
    Object.keys(data.filters).length === 0 &&
    data.cursor === null &&
    data.selected === null &&
    !data.selectedMissing;
  return (
    <>
      <RetentionNote data={data} />
      {data.selected === null && !data.selectedMissing ? null : (
        <EventDrawer data={data} view={view} titles={titles} />
      )}
      {nothingYet ? (
        <NothingRecorded category={data.category} />
      ) : (
        <>
          <EventFilterForm data={data} view={view} />
          <EventTable data={data} view={view} titles={titles} />
        </>
      )}
    </>
  );
}

/** How long the realm keeps the viewer's events, and the oldest it holds. */
function RetentionNote({ data }: { readonly data: ShownEvents }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  if (data.retention === null) return null;
  const { retentionDays, oldestEventTime } = data.retention;
  return (
    <Text data-retention>
      {data.category === 'user'
        ? t('admin.events.retention.user', { days: retentionDays })
        : t('admin.events.retention.admin', { days: retentionDays })}{' '}
      {oldestEventTime === null
        ? t('admin.events.retention.none')
        : t('admin.events.retention.oldest', { time: time(oldestEventTime) })}
    </Text>
  );
}

/** What a realm with no event yet says: what QAuth records, and where every type is listed. */
function NothingRecorded({ category }: { readonly category: EventCategory }) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-empty
    >
      <Heading level={2} id={headingId}>
        {category === 'user'
          ? t('admin.events.empty.user.heading')
          : t('admin.events.empty.admin.heading')}
      </Heading>
      <Text>
        {category === 'user'
          ? t('admin.events.empty.user.body')
          : t('admin.events.empty.admin.body')}
      </Text>
      <Link href={EVENTS_REFERENCE}>{t('admin.events.empty.guide')}</Link>
    </section>
  );
}

/** Why a filter's value is not one the admin API takes. */
function invalidText(t: Translator['t'], name: EventFilterName): string {
  switch (name) {
    case 'ip':
      return t('admin.events.invalid.ip');
    case 'type':
      return t('admin.events.invalid.type');
    case 'from':
      return t('admin.events.invalid.day');
    case 'to':
      return t('admin.events.invalid.to');
    default:
      return t('admin.events.invalid.text');
  }
}

/** A field of the filter form, sent as `name`. A day is a text field, as the users page's. */
function FilterField({
  name,
  label,
  data,
  help,
  day = false,
}: {
  readonly name: EventFilterName;
  readonly label: string;
  readonly data: ShownEvents;
  /** The id of help the field shares with others, such as the days' format. */
  readonly help?: string;
  readonly day?: boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const invalid = data.invalid.includes(name);
  const describedBy = [help, invalid ? `${id}-error` : undefined]
    .filter(Boolean)
    .join(' ');
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        name={name}
        type="text"
        defaultValue={data.filters[name] ?? ''}
        autoComplete="off"
        spellCheck={false}
        inputMode={day ? 'numeric' : undefined}
        pattern={day ? '[0-9]{4}-[0-9]{2}-[0-9]{2}' : undefined}
        maxLength={day ? 10 : 255}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy === '' ? undefined : describedBy}
        className="sm:max-w-96"
      />
      {invalid ? (
        <p id={`${id}-error`} className="text-destructive text-sm">
          {invalidText(t, name)}
        </p>
      ) : null}
    </div>
  );
}

/** The type filter: a native select of the category's types, each by its title. */
function TypeFilter({ data }: { readonly data: ShownEvents }) {
  const { t } = useTranslator();
  const id = useId();
  const chosen = data.filters.type;
  const types = data.types ?? [];
  const invalid = data.invalid.includes('type');
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{t('admin.events.filter.type')}</Label>
      <select
        id={id}
        name="type"
        defaultValue={chosen ?? ''}
        aria-invalid={invalid || undefined}
        aria-describedby={invalid ? `${id}-error` : undefined}
        className="rounded-control border-input bg-background text-foreground min-h-10 max-w-full border px-2 text-sm sm:max-w-96"
      >
        <option value="">{t('admin.events.filter.any-type')}</option>
        {types.map((type) => (
          <option key={type.type} value={type.type}>
            {type.title}
          </option>
        ))}
        {/* A type the list does not hold stays chosen by itself, so searching again keeps it. */}
        {chosen !== undefined && !types.some((type) => type.type === chosen) ? (
          <option value={chosen}>{chosen}</option>
        ) : null}
      </select>
      {invalid ? (
        <p id={`${id}-error`} className="text-destructive text-sm">
          {invalidText(t, 'type')}
        </p>
      ) : null}
    </div>
  );
}

/** The filters: a `GET` form to the page, so it works without JavaScript and starts at the oldest. */
function EventFilterForm({
  data,
  view,
}: {
  readonly data: ShownEvents;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const daysHelp = useId();
  const path = EVENTS_PATHS[data.category];
  return (
    <form
      method="get"
      action={path}
      role="search"
      aria-label={t('admin.events.filters')}
      className="flex flex-col gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      {data.invalid.length === 0 ? null : (
        <Alert variant="error">{t('admin.events.invalid.notice')}</Alert>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        {data.category === 'user' ? (
          <>
            <FilterField
              name="user"
              label={t('admin.events.filter.user')}
              data={data}
            />
            <FilterField
              name="client"
              label={t('admin.events.filter.client')}
              data={data}
            />
            <FilterField
              name="ip"
              label={t('admin.events.filter.ip')}
              data={data}
            />
          </>
        ) : (
          <>
            <FilterField
              name="actor"
              label={t('admin.events.filter.actor')}
              data={data}
            />
            <FilterField
              name="target"
              label={t('admin.events.filter.target')}
              data={data}
            />
          </>
        )}
        <TypeFilter data={data} />
        <FilterField
          name="from"
          label={t('admin.events.filter.from')}
          data={data}
          help={daysHelp}
          day
        />
        <FilterField
          name="to"
          label={t('admin.events.filter.to')}
          data={data}
          help={daysHelp}
          day
        />
        <p id={daysHelp} className="text-muted-foreground text-sm">
          {t('admin.events.filter.days-help')}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Button type="submit">{t('admin.events.filter.submit')}</Button>
        {Object.keys(data.filters).length === 0 ? null : (
          <Link href={usersHref(view, path)}>
            {t('admin.events.filter.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** An event's readable title and its raw type under it. */
function EventName({
  event,
  titles,
  href,
}: {
  readonly event: ShownEvent;
  readonly titles: ReadonlyMap<string, AdminSchemas.AdminEventType>;
  readonly href: string;
}) {
  const title = titles.get(event.type)?.title;
  return (
    <span className="flex flex-col gap-0.5">
      <a href={href} className="text-primary-text underline underline-offset-4">
        {title ?? event.type}
      </a>
      {title === undefined ? null : (
        <span className="text-muted-foreground font-mono text-xs font-normal break-all">
          {event.type}
        </span>
      )}
    </span>
  );
}

/** Who acted: the kind of actor in words, and its identifier. */
function PartyCell({ party }: { readonly party: EventParty | null }) {
  const { t } = useTranslator();
  if (party === null) return <>{t('admin.events.not-recorded')}</>;
  return (
    <span className="flex flex-col gap-0.5">
      <span>{actorKind(t, party.type)}</span>
      {party.id === null ? null : (
        <span className="font-mono text-xs break-all">{party.id}</span>
      )}
    </span>
  );
}

/** The kind of an actor or a target in words; a kind the console does not know, as its code. */
function actorKind(t: Translator['t'], type: string): string {
  switch (type) {
    case 'user':
      return t('admin.events.party.user');
    case 'client':
      return t('admin.events.party.client');
    case 'operator_cli':
      return t('admin.events.party.operator');
    case 'system':
      return t('admin.events.party.system');
    case 'realm':
      return t('admin.events.party.realm');
    default:
      return type;
  }
}

/** A cell that shows a value, or that the event recorded none. */
function Recorded({
  value,
  mono = false,
}: {
  readonly value: string | null;
  readonly mono?: boolean;
}) {
  const { t } = useTranslator();
  if (value === null) return <>{t('admin.events.not-recorded')}</>;
  return (
    <span className={mono ? 'font-mono break-all' : undefined}>{value}</span>
  );
}

/** The table of the page's events, oldest first, and the link to the next page. */
function EventTable({
  data,
  view,
  titles,
}: {
  readonly data: ShownEvents;
  readonly view: ConsoleView;
  readonly titles: ReadonlyMap<string, AdminSchemas.AdminEventType>;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const path = EVENTS_PATHS[data.category];
  const query = pageQuery(data);
  const filters = Object.fromEntries(
    Object.entries(query).filter(([name]) => name !== 'cursor')
  ) as Record<string, string>;
  const open = (event: ShownEvent) =>
    usersHref(view, path, { ...query, event: event.id });
  const timeColumn: DataTableColumn<ShownEvent> = {
    key: 'time',
    header: t('admin.events.column.time'),
    cell: (event) => time(event.time),
  };
  const nameColumn: DataTableColumn<ShownEvent> = {
    key: 'type',
    header: t('admin.events.column.event'),
    rowHeader: true,
    cell: (event) => (
      <EventName event={event} titles={titles} href={open(event)} />
    ),
  };
  const columns: readonly DataTableColumn<ShownEvent>[] =
    data.category === 'user'
      ? [
          timeColumn,
          nameColumn,
          {
            key: 'subject',
            header: t('admin.events.column.user'),
            cell: (event) => (
              <Recorded value={event.subject?.id ?? null} mono />
            ),
          },
          {
            key: 'client',
            header: t('admin.events.column.client'),
            cell: (event) => <Recorded value={event.clientId} mono />,
          },
          {
            key: 'ip',
            header: t('admin.events.column.ip'),
            cell: (event) => <Recorded value={event.ip} mono />,
          },
        ]
      : [
          timeColumn,
          nameColumn,
          {
            key: 'actor',
            header: t('admin.events.column.admin'),
            cell: (event) => <PartyCell party={event.actor} />,
          },
          {
            key: 'target',
            header: t('admin.events.column.target'),
            cell: (event) => <PartyCell party={event.target} />,
          },
          {
            key: 'operation',
            header: t('admin.events.column.operation'),
            cell: (event) => <Recorded value={event.operation} mono />,
          },
        ];
  return (
    <div className="flex flex-col gap-3">
      <DataTable
        caption={
          data.category === 'user'
            ? t('admin.events.table.user')
            : t('admin.events.table.admin')
        }
        columns={columns}
        rows={data.events}
        rowKey={(event) => event.id}
        emptyText={
          data.invalid.length > 0
            ? t('admin.events.empty.invalid')
            : data.cursorLost === 'expired'
              ? t('admin.events.empty.cursor-expired')
              : data.cursorLost === 'invalid'
                ? t('admin.events.empty.cursor-invalid')
                : data.nextCursor === null
                  ? t('admin.events.empty.later')
                  : t('admin.events.empty.read-on')
        }
        pages={{
          next:
            data.nextCursor === null
              ? null
              : usersHref(view, path, { ...filters, cursor: data.nextCursor }),
        }}
      />
      {data.cursor === null ? null : (
        <Link href={usersHref(view, path, filters)} className="self-start">
          {t('admin.events.first-page')}
        </Link>
      )}
    </div>
  );
}

/** A value of a diff: the JSON, or that the field was absent, or that a secret was masked. */
function DiffValue({ value }: { readonly value: ShownValue | null }) {
  const { t } = useTranslator();
  if (value === null)
    return (
      <span className="text-muted-foreground">
        {t('admin.events.diff.absent')}
      </span>
    );
  if (value.masked) {
    return (
      <span data-masked>
        <span className="font-mono">{value.text}</span>{' '}
        <span className="text-muted-foreground">
          {t('admin.events.diff.masked')}
        </span>
      </span>
    );
  }
  return <span className="font-mono break-all">{value.text}</span>;
}

/** An admin change's diff, field by field: always shown, every secret masked. */
function DiffTable({ diff }: { readonly diff: readonly ShownChange[] }) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-2">
      <DataTable
        caption={t('admin.events.diff.heading')}
        columns={[
          {
            key: 'path',
            header: t('admin.events.diff.field'),
            rowHeader: true,
            cell: (change: ShownChange) => (
              <span className="font-mono break-all">{change.path}</span>
            ),
          },
          {
            key: 'before',
            header: t('admin.events.diff.before'),
            cell: (change: ShownChange) => <DiffValue value={change.before} />,
          },
          {
            key: 'after',
            header: t('admin.events.diff.after'),
            cell: (change: ShownChange) => <DiffValue value={change.after} />,
          },
        ]}
        rows={diff}
        rowKey={(change) => change.path}
        emptyText={t('admin.events.diff.empty')}
      />
      <Text className="text-muted-foreground text-sm">
        {t('admin.events.diff.note')}
      </Text>
    </div>
  );
}

/** The approvals an admin change ran on: who requested it, who approved it, and with which credential. */
function Approvals({ event }: { readonly event: ShownEvent }) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const headingId = useId();
  const approvals = event.approvals ?? [];
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-approvals
    >
      <Heading level={3} id={headingId}>
        {t('admin.events.approvals.heading')}
      </Heading>
      <KeyValueList
        aria-labelledby={headingId}
        items={[
          {
            key: 'requester',
            label: t('admin.events.approvals.requester'),
            value: <PartyCell party={event.actor} />,
          },
        ]}
      />
      {approvals.length === 0 ? (
        <Text>{t('admin.events.approvals.none')}</Text>
      ) : (
        <ol className="flex flex-col gap-3">
          {approvals.map((approval, index) => {
            const itemId = `${headingId}-${index}`;
            return (
              <li key={`${approval.approverId}-${approval.credentialId}`}>
                <Card className="flex flex-col gap-2 p-3">
                  <Text id={itemId} className="text-foreground font-medium">
                    {approval.requester
                      ? t('admin.events.approvals.own', { number: index + 1 })
                      : t('admin.events.approvals.approval', {
                          number: index + 1,
                        })}
                  </Text>
                  <KeyValueList
                    aria-labelledby={itemId}
                    items={[
                      {
                        key: 'approver',
                        label: t('admin.events.approvals.approver'),
                        value: approval.approverId,
                        mono: true,
                      },
                      {
                        key: 'credential',
                        label: t('admin.events.approvals.credential'),
                        value: approval.credentialId,
                        mono: true,
                      },
                      {
                        key: 'created-by',
                        label: t('admin.events.approvals.created-by'),
                        value: <PartyCell party={approval.approverCreatedBy} />,
                      },
                      {
                        key: 'approved-at',
                        label: t('admin.events.approvals.approved-at'),
                        value:
                          approval.approvedAt === null
                            ? t('admin.events.not-recorded')
                            : time(approval.approvedAt),
                      },
                    ]}
                  />
                </Card>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
}

/** The severity of a type in words; one the console does not know, as its code. */
function severityName(t: Translator['t'], severity: string): string {
  switch (severity) {
    case 'info':
      return t('admin.events.severity.info');
    case 'warning':
      return t('admin.events.severity.warning');
    case 'critical':
      return t('admin.events.severity.critical');
    default:
      return severity;
  }
}

/**
 * The detail drawer: the event `?event=` names, opened above the table and
 * rendered by the server, so it works without JavaScript. It takes the focus
 * when it opens, and its close link goes back to the page without it.
 */
function EventDrawer({
  data,
  view,
  titles,
}: {
  readonly data: ShownEvents;
  readonly view: ConsoleView;
  readonly titles: ReadonlyMap<string, AdminSchemas.AdminEventType>;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const headingId = useId();
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    ref.current?.focus();
  }, [data.selected?.id]);
  const event = data.selected;
  const close = usersHref(view, EVENTS_PATHS[data.category], pageQuery(data));
  const type = event === null ? undefined : titles.get(event.type);
  const items: {
    key: string;
    label: string;
    value: ReactNode;
    mono?: boolean;
  }[] =
    event === null
      ? []
      : [
          {
            key: 'type',
            label: t('admin.events.field.type'),
            value: event.type,
            mono: true,
          },
          ...(type === undefined
            ? []
            : [
                {
                  key: 'about',
                  label: t('admin.events.field.about'),
                  value: type.description,
                },
                {
                  key: 'severity',
                  label: t('admin.events.field.severity'),
                  value: severityName(t, type.severity),
                },
              ]),
          {
            key: 'time',
            label: t('admin.events.field.time'),
            value: time(event.time),
          },
          {
            key: 'id',
            label: t('admin.events.field.id'),
            value: event.id,
            mono: true,
          },
          {
            key: 'actor',
            label: t('admin.events.field.actor'),
            value: <PartyCell party={event.actor} />,
          },
          ...(event.category === 'admin'
            ? [
                {
                  key: 'operation',
                  label: t('admin.events.field.operation'),
                  value: <Recorded value={event.operation} mono />,
                },
                {
                  key: 'target',
                  label: t('admin.events.field.target'),
                  value: <PartyCell party={event.target} />,
                },
              ]
            : [
                {
                  key: 'subject',
                  label: t('admin.events.field.user'),
                  value: <Recorded value={event.subject?.id ?? null} mono />,
                },
              ]),
          {
            key: 'client',
            label: t('admin.events.field.client'),
            value: <Recorded value={event.clientId} mono />,
          },
          {
            key: 'ip',
            label: t('admin.events.field.ip'),
            value: <Recorded value={event.ip} mono />,
          },
          {
            key: 'user-agent',
            label: t('admin.events.field.user-agent'),
            value: <Recorded value={event.userAgent} />,
          },
          {
            key: 'trace',
            label: t('admin.events.field.trace'),
            value: <Recorded value={event.traceId} mono />,
          },
        ];
  return (
    <aside
      ref={ref}
      tabIndex={-1}
      aria-labelledby={headingId}
      data-event-drawer={event?.id ?? ''}
      className="rounded-surface border-border bg-card text-card-foreground flex flex-col gap-4 border p-4 outline-none sm:p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <Heading level={2} id={headingId}>
          {event === null
            ? t('admin.events.detail.heading')
            : (type?.title ?? event.type)}
        </Heading>
        <Link href={close}>{t('admin.events.detail.close')}</Link>
      </div>
      {event === null ? (
        <Text>{t('admin.events.detail.missing')}</Text>
      ) : (
        <>
          <KeyValueList aria-labelledby={headingId} items={items} />
          {event.category === 'admin' && event.diff !== null ? (
            <DiffTable diff={event.diff} />
          ) : null}
          {event.category === 'admin' && event.approvals !== null ? (
            <Approvals event={event} />
          ) : null}
          <details className="rounded-surface border-border border p-3">
            <summary className="text-foreground cursor-pointer font-medium">
              {t('admin.events.detail.data')}
            </summary>
            <pre className="mt-3 overflow-x-auto font-mono text-xs break-all whitespace-pre-wrap">
              {event.recorded}
            </pre>
          </details>
        </>
      )}
    </aside>
  );
}
