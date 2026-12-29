import {
  buttonVariants,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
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
  realmPath,
  RealmsOperatorOnly,
  SplitFirst,
  useRealmStateName,
} from '../../components/realms';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadRealms,
  REALM_STATES,
  type RealmRow,
  type RealmsView,
} from '../../server/realms';
import { useConsoleView } from '../_signed-in';

const realms = createServerOnlyFn(loadRealms);

/**
 * The realms page, `/realms` (#1505, ADR-020 §3): the deployment's realms,
 * newest first, a page at a time, searched by name, id, issuer or host
 * (`?q=`) and narrowed by state (`?state=`), each linking to its page. While
 * the operator realm is the only one listed, it names the next step: the
 * operator-realm split, with its command (ADR-019 Decision 1). A realm-local
 * admin sees that the realms are the operator realm's to manage.
 */
export const Route = createFileRoute('/_signed-in/realms')({
  loader: () => realms(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.realms.title')) },
      ],
    };
  },
  component: RealmsPage,
});

function RealmsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="realms">
      <section aria-labelledby="realms-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="realms-heading"
          heading={t('admin.realms.heading')}
          body={t('admin.realms.body')}
        />
        {data.kind === 'shown' ? (
          <RealmsScreen data={data} view={view} />
        ) : data.kind === 'operator-only' ? (
          <RealmsOperatorOnly />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realms.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownRealms = Extract<RealmsView, { readonly kind: 'shown' }>;

function RealmsScreen({
  data,
  view,
}: {
  readonly data: ShownRealms;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.realms.done.deleted')}</ChangeOutcome>
      ) : null}
      <div>
        <a
          href={usersHref(view, '/realms/new')}
          className={buttonVariants({
            variant: data.operatorAlone ? 'outline' : 'default',
          })}
        >
          {t('admin.realms.create.open')}
        </a>
      </div>
      {data.operatorAlone ? <SplitFirst view={view} /> : null}
      <RealmSearch data={data} view={view} />
      <RealmList data={data} view={view} />
    </>
  );
}

/** The search box and the state filter: a `GET` form to this page, so it works without JavaScript. */
function RealmSearch({
  data,
  view,
}: {
  readonly data: ShownRealms;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const stateName = useRealmStateName();
  const id = useId();
  const { filters } = data;
  return (
    <form
      method="get"
      action="/realms"
      role="search"
      aria-label={t('admin.realms.search.label')}
      className="flex flex-col gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-q`}>{t('admin.realms.search')}</Label>
          <Input
            id={`${id}-q`}
            name="q"
            type="search"
            defaultValue={filters.q ?? ''}
            aria-describedby={`${id}-q-help`}
          />
          <p id={`${id}-q-help`} className="text-muted-foreground text-sm">
            {t('admin.realms.search-help')}
          </p>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor={`${id}-state`}>{t('admin.realms.field.state')}</Label>
          <select
            id={`${id}-state`}
            name="state"
            defaultValue={filters.state ?? ''}
            className={FIELD_CLASS}
          >
            <option value="">{t('admin.realms.filter.any')}</option>
            {REALM_STATES.map((state) => (
              <option key={state} value={state}>
                {stateName(state === 'enabled')}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-4">
        <button
          type="submit"
          className={buttonVariants({ variant: 'outline' })}
        >
          {t('admin.realms.search.submit')}
        </button>
        {Object.keys(filters).length === 0 ? null : (
          <Link href={usersHref(view, '/realms')}>
            {t('admin.realms.filter.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** The realms of the page, each a card that links to the realm's page. */
function RealmList({
  data,
  view,
}: {
  readonly data: ShownRealms;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const listId = useId();
  const searched = Object.keys(data.filters).length > 0;
  const query: Record<string, string> = {
    ...(data.filters.q === undefined ? {} : { q: data.filters.q }),
    ...(data.filters.state === undefined ? {} : { state: data.filters.state }),
  };
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.realms.list')}
      </Heading>
      {data.realms.length === 0 ? (
        <Text data-empty>
          {searched
            ? t('admin.realms.empty.filtered')
            : t('admin.realms.empty.page')}
        </Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {data.realms.map((realm) => (
            <li key={realm.id}>
              <RealmCard realm={realm} view={view} />
            </li>
          ))}
        </ul>
      )}
      {searched && data.nextCursor !== null ? (
        <Text className="text-muted-foreground text-sm">
          {t('admin.realms.search.more')}
        </Text>
      ) : null}
      {data.firstPage && data.nextCursor === null ? null : (
        <nav
          aria-label={t('admin.realms.pages')}
          className="flex flex-wrap gap-4"
        >
          {data.firstPage ? null : (
            <Link href={usersHref(view, '/realms', query)}>
              {t('admin.realms.first-page')}
            </Link>
          )}
          {data.nextCursor === null ? null : (
            <Link
              href={usersHref(view, '/realms', {
                ...query,
                cursor: data.nextCursor,
              })}
            >
              {searched
                ? t('admin.realms.search.go-on')
                : t('admin.administration.next-page')}
            </Link>
          )}
        </nav>
      )}
    </section>
  );
}

function RealmCard({
  realm,
  view,
}: {
  readonly realm: RealmRow;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const stateName = useRealmStateName();
  const headingId = useId();
  return (
    <Card
      className="flex flex-col gap-3 p-4"
      data-realm={realm.id}
      data-enabled={realm.enabled ? 'true' : 'false'}
    >
      <Heading level={3} id={headingId} className="text-base wrap-anywhere">
        <a
          href={usersHref(view, realmPath(realm.id))}
          className="text-primary-text underline underline-offset-4"
        >
          {realm.name}
        </a>
      </Heading>
      <KeyValueList
        aria-labelledby={headingId}
        items={[
          {
            key: 'kind',
            label: t('admin.realms.field.kind'),
            value: realm.operator ? (
              t('admin.realms.kind.operator')
            ) : realm.sandboxOf === null ? (
              t('admin.realms.kind.live')
            ) : (
              <Link href={usersHref(view, realmPath(realm.sandboxOf.id))}>
                {t('admin.realms.kind.sandbox-of', {
                  realm: realm.sandboxOf.name ?? realm.sandboxOf.id,
                })}
              </Link>
            ),
          },
          {
            key: 'state',
            label: t('admin.realms.field.state'),
            value: stateName(realm.enabled),
          },
          {
            key: 'issuer',
            label: t('admin.realms.field.issuer'),
            value: realm.issuer ?? t('admin.realms.issuer.none'),
            mono: realm.issuer !== null,
          },
          {
            key: 'hosts',
            label: t('admin.realms.field.endpoint-hosts'),
            value:
              realm.endpointHosts.length === 0
                ? t('admin.realms.host.none')
                : realm.endpointHosts.join(', '),
          },
          {
            key: 'created',
            label: t('admin.realms.field.created'),
            value: time(realm.createdAt),
          },
        ]}
      />
    </Card>
  );
}
