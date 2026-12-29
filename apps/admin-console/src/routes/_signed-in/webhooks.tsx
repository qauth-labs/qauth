import type { AdminSchemas } from '@qauth-labs/admin';
import {
  buttonVariants,
  DataTable,
  type DataTableColumn,
  Heading,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ChangeOutcome,
  ListFailureNotice,
  ScreenHeading,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { usersHref } from '../../components/users';
import {
  eventsSummary,
  useLastResult,
  WEBHOOKS_DOCS,
  webhookState,
} from '../../components/webhooks';
import type { ConsoleView } from '../../server/console-data';
import {
  NEW_WEBHOOK_PATH,
  webhookPath,
  WEBHOOKS_PATH,
} from '../../server/webhook-path';
import { loadWebhooks, type WebhooksView } from '../../server/webhooks';
import { useConsoleView } from '../_signed-in';

const webhooks = createServerOnlyFn(loadWebhooks);

/**
 * The webhooks of the realm, `/webhooks` (#1509, ADR-020 §4): each with its destination, the events
 * it gets, its state and how its newest delivery ended. A realm with none says what a webhook is
 * for.
 */
export const Route = createFileRoute('/_signed-in/webhooks')({
  loader: () => webhooks(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.webhooks.title')) },
      ],
    };
  },
  component: WebhooksPage,
});

function WebhooksPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="webhooks">
      <section
        aria-labelledby="webhooks-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="webhooks-heading"
          heading={t('admin.webhooks.heading')}
          body={t('admin.webhooks.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <WebhooksScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.webhooks.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type Webhook = AdminSchemas.AdminWebhookSubscriptionRead;
type ShownWebhooks = Extract<WebhooksView, { readonly kind: 'shown' }>;

function WebhooksScreen({
  data,
  view,
}: {
  readonly data: ShownWebhooks;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const lastResult = useLastResult();
  const columns: readonly DataTableColumn<Webhook>[] = [
    {
      key: 'url',
      header: t('admin.webhooks.field.url'),
      rowHeader: true,
      cell: (webhook) => (
        <span className="flex flex-col gap-0.5">
          <a
            href={usersHref(view, webhookPath(webhook.id))}
            className="text-primary-text underline underline-offset-4"
          >
            {webhook.url}
          </a>
          {webhook.description === null ? null : (
            <span className="text-muted-foreground text-xs font-normal">
              {webhook.description}
            </span>
          )}
        </span>
      ),
    },
    {
      key: 'events',
      header: t('admin.webhooks.field.events'),
      cell: (webhook) => eventsSummary(t, webhook),
    },
    {
      key: 'state',
      header: t('admin.webhooks.field.state'),
      cell: (webhook) => webhookState(t, webhook),
    },
    {
      key: 'last',
      header: t('admin.webhooks.field.last'),
      cell: (webhook) => lastResult(webhook.lastDelivery),
    },
  ];
  return (
    <>
      {data.deleted ? (
        <ChangeOutcome>{t('admin.webhooks.done.deleted')}</ChangeOutcome>
      ) : null}
      <p className="flex flex-wrap items-center gap-4">
        <a
          href={usersHref(view, NEW_WEBHOOK_PATH)}
          className={buttonVariants({ variant: 'default' })}
        >
          {t('admin.webhooks.add')}
        </a>
        <Link href={WEBHOOKS_DOCS}>{t('admin.webhooks.docs')}</Link>
      </p>
      {data.webhooks.length === 0 && !data.later ? (
        <section
          aria-labelledby="webhooks-empty-heading"
          className="flex flex-col gap-3"
          data-empty
        >
          <Heading level={2} id="webhooks-empty-heading">
            {t('admin.webhooks.empty.heading')}
          </Heading>
          <Text>{t('admin.webhooks.empty.body')}</Text>
          <Text>{t('admin.webhooks.empty.next')}</Text>
        </section>
      ) : (
        <DataTable
          caption={t('admin.webhooks.table')}
          columns={columns}
          rows={data.webhooks}
          rowKey={(webhook) => webhook.id}
          pages={{
            next:
              data.nextCursor === null
                ? null
                : usersHref(view, WEBHOOKS_PATH, { cursor: data.nextCursor }),
          }}
        />
      )}
    </>
  );
}
