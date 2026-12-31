import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useId } from 'react';

import type { SecurityMap } from '../server/administration';
import type { ConsoleView } from '../server/console-data';
import {
  DELIVERY_RESULTS,
  isTestEventType,
  webhookPath,
} from '../server/webhook-path';
import type { DeliveriesPanel, TestDelivery } from '../server/webhooks';
import {
  ChangeOutcome,
  describedChange,
  ListFailureNotice,
} from './administration';
import { useAskedReview } from './client-review';
import { FIELD_CLASS } from './realm-policy';
import { usersHref } from './users';
import { failureText, resultName, titleOf, WEBHOOKS_DOCS } from './webhooks';

/**
 * THE DELIVERY HISTORY OF A WEBHOOK (#1509, ADR-020 §4), its deliveries tab:
 * each delivery, newest first, with its event, its result, its attempts and
 * when the next one is due, and "Send again" for a finished one.
 *
 * - The filters by result and by event type are a `GET` form to the page and
 *   the attempts a native `<details>`, so all of it but "Send again" works
 *   without JavaScript, and a narrowed history has an address of its own.
 * - "Send again" (`webhooks.deliveries.redeliver`) sends the same event under
 *   the same id. It is a security operation, reviewed and approved as any
 *   change.
 * - After a test event the page opens with the destination's answer to it.
 */

type Delivery = AdminSchemas.AdminWebhookDelivery;
type Attempt = AdminSchemas.AdminWebhookDeliveryAttempt;
type EventType = AdminSchemas.AdminEventType;
type ShownDeliveries = Extract<DeliveriesPanel, { readonly kind: 'shown' }>;

/** A time in UTC to the second: retries start 30 seconds apart. */
function useUtcSecond(): (value: string) => string {
  const { formatDate } = useTranslator();
  return (value) =>
    formatDate(new Date(value), {
      dateStyle: 'medium',
      timeStyle: 'medium',
      timeZone: 'UTC',
    });
}

/** The query of the tab as it is narrowed now, without a page's cursor. */
function filterQuery(panel: ShownDeliveries): Record<string, string> {
  return {
    tab: 'deliveries',
    ...(panel.filters.result === null ? {} : { result: panel.filters.result }),
    ...(panel.filters.type === null ? {} : { type: panel.filters.type }),
  };
}

/** What a webhook's deliveries tab shows. */
export function WebhookDeliveries({
  panel,
  test,
  redelivered,
  webhook,
  catalog,
  view,
  realmId,
  security,
}: {
  readonly panel: DeliveriesPanel;
  readonly test: TestDelivery | null;
  /** Whether the page loaded after a delivery was sent again. */
  readonly redelivered: boolean;
  readonly webhook: AdminSchemas.AdminWebhookSubscription;
  readonly catalog: readonly EventType[] | null;
  readonly view: ConsoleView;
  readonly realmId: string;
  readonly security: SecurityMap;
}) {
  const { t } = useTranslator();
  return (
    <>
      {redelivered ? (
        <SentAgain panel={panel} webhook={webhook} view={view} />
      ) : null}
      {test === null ? null : (
        <TestAnswer test={test} webhook={webhook} view={view} />
      )}
      {panel.kind === 'shown' ? (
        <History
          panel={panel}
          webhook={webhook}
          catalog={catalog}
          view={view}
          realmId={realmId}
          security={security}
        />
      ) : (
        <ListFailureNotice
          failure={panel}
          refused={t('admin.webhooks.refused')}
        />
      )}
    </>
  );
}

/**
 * After a delivery was sent again. It waits now, so a history of one result no longer holds it: the
 * page then says where it is, and links to every result.
 */
function SentAgain({
  panel,
  webhook,
  view,
}: {
  readonly panel: DeliveriesPanel;
  readonly webhook: AdminSchemas.AdminWebhookSubscription;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  if (panel.kind !== 'shown' || panel.filters.result === null) {
    return (
      <ChangeOutcome>{t('admin.webhooks.done.redelivered')}</ChangeOutcome>
    );
  }
  const { type } = panel.filters;
  const query = { tab: 'deliveries', ...(type === null ? {} : { type }) };
  return (
    <ChangeOutcome>
      {t('admin.webhooks.done.redelivered-moved')}{' '}
      <a href={usersHref(view, webhookPath(webhook.id), query)}>
        {t('admin.webhooks.done.redelivered-every')}
      </a>
    </ChangeOutcome>
  );
}

/** What the destination answered to the test event the admin sent. */
export function TestAnswer({
  test,
  webhook,
  view,
}: {
  readonly test: TestDelivery;
  readonly webhook: AdminSchemas.AdminWebhookSubscription;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const id = useId();
  const { delivery } = test;
  const latest = delivery?.attempts.at(-1);
  // The attempt's own result: a delivered event that is sent again waits, and did arrive.
  const delivered = latest?.result === 'delivered';
  return (
    <section
      aria-labelledby={`${id}-heading`}
      className="flex flex-col gap-3"
      data-test-answer={delivery === null ? 'missing' : delivery.status}
    >
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.webhooks.test.answer')}
      </Heading>
      {delivery === null ? (
        <Alert variant="warning">{t('admin.webhooks.test.missing')}</Alert>
      ) : latest === undefined ? (
        <Alert variant="info">
          {t('admin.webhooks.test.waiting')}{' '}
          <a
            href={usersHref(view, webhookPath(webhook.id), {
              tab: 'deliveries',
              test: test.eventId,
            })}
          >
            {t('admin.webhooks.test.again')}
          </a>
        </Alert>
      ) : (
        <>
          <Alert variant={delivered ? 'success' : 'error'}>
            {delivered
              ? t('admin.webhooks.test.delivered')
              : failureText(t, latest.errorClass, latest.statusCode)}
          </Alert>
          <AttemptFacts attempt={latest} labelledBy={`${id}-heading`} />
        </>
      )}
    </section>
  );
}

/** An attempt's facts: when it ran, how long it took, the status and the start of the answer. */
function AttemptFacts({
  attempt,
  labelledBy,
}: {
  readonly attempt: Attempt;
  readonly labelledBy: string;
}) {
  const { t } = useTranslator();
  const time = useUtcSecond();
  return (
    <KeyValueList
      aria-labelledby={labelledBy}
      items={[
        {
          key: 'time',
          label: t('admin.webhooks.attempt.time'),
          value: time(attempt.startedAt),
        },
        {
          key: 'took',
          label: t('admin.webhooks.attempt.took'),
          value: t('admin.webhooks.attempt.milliseconds', {
            count: Math.max(
              0,
              Date.parse(attempt.finishedAt) - Date.parse(attempt.startedAt)
            ),
          }),
        },
        {
          key: 'result',
          label: t('admin.webhooks.attempt.result'),
          value: attemptText(t, attempt),
        },
        {
          key: 'status',
          label: t('admin.webhooks.attempt.status'),
          value: attempt.statusCode ?? t('admin.webhooks.attempt.no-status'),
        },
        ...(attempt.responseExcerpt === null
          ? []
          : [
              {
                key: 'excerpt',
                label: t('admin.webhooks.attempt.excerpt'),
                value: attempt.responseExcerpt,
                mono: true,
              },
            ]),
      ]}
    />
  );
}

/** How an attempt ended, in words. */
function attemptText(t: Translator['t'], attempt: Attempt): string {
  if (attempt.result === 'delivered')
    return t('admin.webhooks.result.delivered');
  const why = failureText(t, attempt.errorClass, attempt.statusCode);
  return attempt.result === 'retry'
    ? t('admin.webhooks.attempt.retry', { reason: why })
    : why;
}

/** The filters, the deliveries of the page and the links to the next. */
function History({
  panel,
  webhook,
  catalog,
  view,
  realmId,
  security,
}: {
  readonly panel: ShownDeliveries;
  readonly webhook: AdminSchemas.AdminWebhookSubscription;
  readonly catalog: readonly EventType[] | null;
  readonly view: ConsoleView;
  readonly realmId: string;
  readonly security: SecurityMap;
}) {
  const { t } = useTranslator();
  const time = useUtcSecond();
  const review = useAskedReview(view.csrf);
  const { deliveries, filters, cursor, nextCursor } = panel;
  const query = filterQuery(panel);
  const narrowed = filters.result !== null || filters.type !== null;
  const path = webhookPath(webhook.id);

  const sendAgain = (delivery: Delivery) => {
    void review
      .ask({
        heading: t('admin.webhooks.redeliver.review'),
        note: t('admin.webhooks.redeliver.effect'),
        change: describedChange(
          'webhooks.deliveries.redeliver',
          {
            path: {
              realmId,
              subscriptionId: webhook.id,
              deliveryId: delivery.id,
            },
          },
          security,
          [
            {
              path: 'delivery',
              label: t('admin.webhooks.field.delivery', {
                event: titleOf(catalog, delivery.eventType),
                time: time(delivery.createdAt),
              }),
              before: resultName(t, delivery.status),
              after: t('admin.webhooks.redeliver.after'),
              direction: 'neutral',
            },
            // The address the webhook has now, which may not be the one the event first went to.
            {
              path: 'url',
              label: t('admin.webhooks.redeliver.field'),
              before: null,
              after: webhook.url,
              direction: 'neutral',
            },
          ]
        ),
      })
      .then((result) => {
        if (result.kind === 'done') {
          // The page as it is: the delivery keeps its place in the history.
          const place = cursor === null ? query : { ...query, cursor };
          window.location.assign(
            usersHref(view, path, { ...place, done: 'redelivered' })
          );
        }
      });
  };

  return (
    <section
      aria-labelledby="deliveries-heading"
      className="flex flex-col gap-4"
    >
      <Heading level={2} id="deliveries-heading">
        {t('admin.webhooks.deliveries.heading')}
      </Heading>
      <Text>
        {t('admin.webhooks.deliveries.body')}{' '}
        <Link href={`${WEBHOOKS_DOCS}#retries`}>
          {t('admin.webhooks.deliveries.docs')}
        </Link>
      </Text>
      <FilterForm
        panel={panel}
        webhook={webhook}
        catalog={catalog}
        view={view}
      />
      {review.element}
      {deliveries.length === 0 ? (
        <Text data-deliveries-empty>
          {panel.cursorLost
            ? t('admin.webhooks.deliveries.cursor-lost')
            : nextCursor !== null
              ? t('admin.webhooks.deliveries.read-on')
              : narrowed || cursor !== null
                ? t('admin.webhooks.deliveries.no-match')
                : t('admin.webhooks.deliveries.none')}
        </Text>
      ) : (
        <ul
          aria-labelledby="deliveries-heading"
          className="divide-border border-border divide-y border-y"
        >
          {deliveries.map((delivery) => (
            <DeliveryRow
              key={delivery.id}
              delivery={delivery}
              title={titleOf(catalog, delivery.eventType)}
              enabled={webhook.enabled}
              locked={review.open}
              onSendAgain={() => sendAgain(delivery)}
            />
          ))}
        </ul>
      )}
      {cursor === null && nextCursor === null ? null : (
        <nav
          aria-label={t('admin.webhooks.deliveries.pages')}
          className="flex flex-wrap gap-4"
        >
          {cursor === null ? null : (
            <Link href={usersHref(view, path, query)}>
              {t('admin.webhooks.deliveries.newest')}
            </Link>
          )}
          {nextCursor === null ? null : (
            <Link
              href={usersHref(view, path, { ...query, cursor: nextCursor })}
            >
              {t('admin.webhooks.deliveries.older')}
            </Link>
          )}
        </nav>
      )}
    </section>
  );
}

/** The filters: a `GET` form to the tab, which starts again at the newest deliveries. */
function FilterForm({
  panel,
  webhook,
  catalog,
  view,
}: {
  readonly panel: ShownDeliveries;
  readonly webhook: AdminSchemas.AdminWebhookSubscription;
  readonly catalog: readonly EventType[] | null;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const id = useId();
  const { filters } = panel;
  const path = webhookPath(webhook.id);
  // The types this webhook may have got: its own, all of its categories, and the test's.
  const picked = webhook.eventTypes;
  const types = (catalog ?? []).filter(
    (entry) =>
      isTestEventType(entry.type) ||
      (picked === 'all'
        ? webhook.categories.includes(entry.category)
        : picked.includes(entry.type))
  );
  const offered = [
    ...types.map((entry) => ({ type: entry.type, title: entry.title })),
    // One the list lacks stays chosen, such as a type the webhook no longer gets.
    ...(filters.type === null ||
    types.some((entry) => entry.type === filters.type)
      ? []
      : [{ type: filters.type, title: titleOf(catalog, filters.type) }]),
  ];
  return (
    <form
      method="get"
      action={path}
      role="search"
      aria-label={t('admin.webhooks.filter.label')}
      className="flex flex-col gap-4"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <input type="hidden" name="tab" value="deliveries" />
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-1.5">
          <Label htmlFor={`${id}-result`}>
            {t('admin.webhooks.filter.result')}
          </Label>
          <select
            id={`${id}-result`}
            name="result"
            defaultValue={filters.result ?? ''}
            className={FIELD_CLASS}
          >
            <option value="">{t('admin.webhooks.filter.any-result')}</option>
            {DELIVERY_RESULTS.map((result) => (
              <option key={result} value={result}>
                {resultName(t, result)}
              </option>
            ))}
          </select>
        </div>
        <div className="flex min-w-0 flex-col gap-1.5">
          <Label htmlFor={`${id}-type`}>
            {t('admin.webhooks.filter.type')}
          </Label>
          <select
            id={`${id}-type`}
            name="type"
            defaultValue={filters.type ?? ''}
            className={FIELD_CLASS}
          >
            <option value="">{t('admin.webhooks.filter.any-type')}</option>
            {offered.map((entry) => (
              <option key={entry.type} value={entry.type}>
                {entry.title}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Button type="submit" variant="outline">
          {t('admin.webhooks.filter.submit')}
        </Button>
        {filters.result === null && filters.type === null ? null : (
          <Link href={usersHref(view, path, { tab: 'deliveries' })}>
            {t('admin.webhooks.filter.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** One delivery: its event, where it stands, its attempts, and "Send again" once it is finished. */
function DeliveryRow({
  delivery,
  title,
  enabled,
  locked,
  onSendAgain,
}: {
  readonly delivery: Delivery;
  readonly title: string;
  /** Whether the webhook is on: a webhook that is off is sent nothing, this neither. */
  readonly enabled: boolean;
  readonly locked: boolean;
  readonly onSendAgain: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const time = useUtcSecond();
  const { attempts } = delivery;
  return (
    <li
      data-delivery={delivery.id}
      data-event={delivery.eventId}
      data-status={delivery.status}
      className="flex flex-col gap-2 py-4"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
        <div className="flex min-w-0 flex-col gap-0.5">
          <Heading level={3} id={`${id}-heading`} className="text-base">
            {title}
          </Heading>
          <span className="text-sm font-medium">
            {resultName(t, delivery.status)}
          </span>
          <span className="text-muted-foreground text-sm">
            {t('admin.webhooks.deliveries.queued', {
              time: time(delivery.createdAt),
            })}
          </span>
          {delivery.nextAttemptAt === null ? null : (
            <span className="text-sm" data-next-attempt>
              {attempts.length === 0
                ? t('admin.webhooks.deliveries.first', {
                    time: time(delivery.nextAttemptAt),
                  })
                : t('admin.webhooks.deliveries.next', {
                    time: time(delivery.nextAttemptAt),
                  })}
            </span>
          )}
          <code className="text-muted-foreground font-mono text-xs break-all">
            {delivery.eventId}
          </code>
        </div>
        {delivery.status !== 'pending' && enabled ? (
          <Button
            type="button"
            variant="outline"
            disabled={locked}
            onClick={onSendAgain}
            aria-label={t('admin.webhooks.redeliver.label', {
              event: title,
              time: time(delivery.createdAt),
            })}
          >
            {t('admin.webhooks.redeliver.open')}
          </Button>
        ) : null}
      </div>
      {attempts.length === 0 ? null : (
        <details>
          <summary className="text-primary-text cursor-pointer text-sm underline-offset-4 hover:underline">
            {t('admin.webhooks.deliveries.attempts', {
              count: attempts.length,
            })}
          </summary>
          <ol
            className="flex flex-col gap-4 pt-3"
            aria-labelledby={`${id}-heading`}
          >
            {attempts.map((attempt, index) => (
              <li
                key={`${attempt.startedAt}-${String(index)}`}
                data-attempt={attempt.result}
              >
                <p
                  id={`${id}-attempt-${String(index)}`}
                  className="pb-1 text-sm font-semibold"
                >
                  {t('admin.webhooks.attempt.number', {
                    number: attempt.attempt,
                  })}
                </p>
                <AttemptFacts
                  attempt={attempt}
                  labelledBy={`${id}-attempt-${String(index)}`}
                />
              </li>
            ))}
          </ol>
        </details>
      )}
    </li>
  );
}
