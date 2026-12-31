import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useState } from 'react';

import {
  ChangeOutcome,
  describedChange,
  ListFailureNotice,
  NativeSelect,
  OutOfDateNotice,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  type AskedReview,
  useAskedReview,
} from '../../components/client-review';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { usersHref } from '../../components/users';
import { WebhookDeliveries } from '../../components/webhook-deliveries';
import {
  type WebhookDraft,
  webhookDraftOf,
  webhookPatchOf,
} from '../../components/webhook-draft';
import {
  eventsSummary,
  SecretNotice,
  titleOf,
  useAnsweredSecret,
  useLastResult,
  useWebhookFields,
  useWebhookRefusals,
  WebhookForm,
  WebhookSecretDialog,
  WebhooksNavigation,
  webhookState,
} from '../../components/webhooks';
import type { ConsoleView } from '../../server/console-data';
import {
  WEBHOOK_TABS,
  webhookPath,
  WEBHOOKS_PATH,
  type WebhookTab,
} from '../../server/webhook-path';
import {
  loadWebhook,
  type WebhookDone,
  type WebhookView,
} from '../../server/webhooks';
import { useConsoleView } from '../_signed-in';

const webhook = createServerOnlyFn(loadWebhook);

/**
 * A webhook, `/webhooks/<id>` (#1509, ADR-020 §4), in two tabs. Settings: its destination, events
 * and state, a test event, its signing secret's rotation and its deletion. Deliveries
 * (`?tab=deliveries`): the delivery history, with "Send again", and after a test event the
 * destination's answer to it (`?test=<event id>`).
 *
 * Every change is a security operation, shown as a diff first and run with the admin's passkey. An
 * edit and a deletion name the version the page read (`If-Match`), so a change made since is
 * refused, never overwritten. The signing secret is shown once, when it is made.
 */
export const Route = createFileRoute('/_signed-in/webhooks_/$subscriptionId')({
  loader: ({ params }) => webhook(params.subscriptionId),
  shouldReload: false,
  head: ({ matches, loaderData }) => {
    const translator = headTranslator(matches);
    const tab =
      loaderData?.kind === 'shown'
        ? tabName(translator.t, loaderData.tab)
        : undefined;
    const title = pageTitle(
      translator,
      translator.t('admin.webhooks.webhook.title'),
      tab
    );
    return { meta: [{ title }] };
  },
  component: WebhookPage,
});

function WebhookPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="webhooks">
      <div className="flex flex-col gap-6">
        <WebhooksNavigation view={view} />
        {data.kind === 'shown' ? (
          <WebhookScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="webhook-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="webhook-heading"
              heading={t('admin.webhooks.not-found.heading')}
              body={t('admin.webhooks.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="webhook-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="webhook-heading">
              {t('admin.webhooks.webhook.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.webhooks.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownWebhook = Extract<WebhookView, { readonly kind: 'shown' }>;

/** A tab's name. Each key is written out, so the catalog check reads it. */
function tabName(t: Translator['t'], tab: WebhookTab): string {
  return tab === 'settings'
    ? t('admin.webhooks.tab.settings')
    : t('admin.webhooks.tab.deliveries');
}

function WebhookScreen({
  data,
  view,
}: {
  readonly data: ShownWebhook;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { webhook: held, realm } = data;
  const path = webhookPath(held.id);
  return (
    <section aria-labelledby="webhook-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="webhook-heading"
        heading={held.url}
        className="wrap-anywhere"
        body={
          held.description ??
          t('admin.webhooks.webhook.body', { realm: realm.name })
        }
      />
      {data.done === null ? null : <DoneNotice done={data.done} />}
      {held.disabledReason === 'consecutive_failures' ? (
        <Alert variant="warning">
          {t('admin.webhooks.failing', { count: held.failures.consecutive })}
        </Alert>
      ) : null}
      <nav
        aria-label={t('admin.webhooks.tabs')}
        className="border-border flex flex-wrap gap-x-4 gap-y-2 border-b pb-2"
      >
        {WEBHOOK_TABS.map((tab) => (
          <a
            key={tab}
            href={usersHref(view, path, tab === 'settings' ? {} : { tab })}
            aria-current={tab === data.tab ? 'page' : undefined}
            className={
              tab === data.tab
                ? 'text-foreground font-semibold underline underline-offset-4'
                : 'text-primary-text underline-offset-4 hover:underline'
            }
          >
            {tabName(t, tab)}
          </a>
        ))}
      </nav>
      <section
        aria-label={tabName(t, data.tab)}
        data-tab={data.tab}
        className="flex flex-col gap-6"
      >
        {data.tab === 'settings' ? (
          <WebhookSettings data={data} view={view} />
        ) : null}
        {data.tab === 'deliveries' && data.deliveries !== null ? (
          <WebhookDeliveries
            panel={data.deliveries}
            test={data.test}
            redelivered={data.done === 'redelivered'}
            webhook={held}
            catalog={data.types}
            view={view}
            realmId={realm.id}
            security={data.security}
          />
        ) : null}
      </section>
    </section>
  );
}

/** The webhook's facts: its events, its state, how its deliveries go, and its secrets' standing. */
function WebhookDetails({
  held,
  catalog,
}: {
  readonly held: AdminSchemas.AdminWebhookSubscriptionRead;
  readonly catalog: ShownWebhook['types'];
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const lastResult = useLastResult();
  return (
    <section
      aria-labelledby="webhook-details-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="webhook-details-heading">
        {t('admin.webhooks.details')}
      </Heading>
      <KeyValueList
        aria-labelledby="webhook-details-heading"
        items={[
          {
            key: 'state',
            label: t('admin.webhooks.field.state'),
            value: webhookState(t, held),
          },
          {
            key: 'events',
            label: t('admin.webhooks.field.events'),
            value:
              held.eventTypes === 'all' ? (
                eventsSummary(t, held)
              ) : (
                <ul className="flex flex-col gap-1">
                  {held.eventTypes.map((type) => (
                    <li key={type}>{titleOf(catalog, type)}</li>
                  ))}
                </ul>
              ),
          },
          {
            key: 'last',
            label: t('admin.webhooks.field.last'),
            value: lastResult(held.lastDelivery),
          },
          {
            key: 'failures',
            label: t('admin.webhooks.field.failures'),
            value: t('admin.webhooks.failures', {
              count: held.failures.total,
              consecutive: held.failures.consecutive,
            }),
          },
          ...(held.previousSecretExpiresAt === null
            ? []
            : [
                {
                  key: 'old-secret',
                  label: t('admin.webhooks.field.old-secret'),
                  value: t('admin.webhooks.old-secret', {
                    time: time(held.previousSecretExpiresAt),
                  }),
                },
              ]),
          {
            key: 'created',
            label: t('admin.webhooks.field.created'),
            value: time(held.createdAt),
          },
          {
            key: 'updated',
            label: t('admin.webhooks.field.updated'),
            value: time(held.updatedAt),
          },
          {
            key: 'id',
            label: t('admin.webhooks.field.id'),
            value: held.id,
            mono: true,
          },
        ]}
      />
    </section>
  );
}

/** How long a rotation may keep the old secret valid, in seconds: the admin API takes 0 to 7 days. */
const OVERLAPS = ['86400', '3600', '259200', '604800', '0'] as const;

type Overlap = (typeof OVERLAPS)[number];

/** An overlap in words. Each key is written out, so the catalog check reads it. */
function overlapName(t: Translator['t'], overlap: Overlap): string {
  switch (overlap) {
    case '0':
      return t('admin.webhooks.overlap.none');
    case '3600':
      return t('admin.webhooks.overlap.hour');
    case '86400':
      return t('admin.webhooks.overlap.day');
    case '259200':
      return t('admin.webhooks.overlap.three-days');
    case '604800':
      return t('admin.webhooks.overlap.week');
  }
}

/** The settings tab: the facts, the form, the test, the rotation and the deletion, one at a time. */
function WebhookSettings({
  data,
  view,
}: {
  readonly data: ShownWebhook;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const { webhook: held, etag, realm, security, types } = data;
  const fieldsOf = useWebhookFields();
  const { refused, take, edited, clear } = useWebhookRefusals();
  const [gone, setGone] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [overlap, setOverlap] = useState<Overlap>('86400');
  const [secret, takeSecret] = useAnsweredSecret();
  const review = useAskedReview(
    view.csrf,
    useCallback(
      (result: RefusedResult) => {
        // Another admin, or QAuth after failures, changed the webhook since the page read it.
        if (result.status === 412 || result.status === 404) setGone(true);
        take(result);
      },
      [take]
    )
  );
  const locked = review.open || gone || secret !== null;
  const path = { realmId: realm.id, subscriptionId: held.id };
  const headers = { 'if-match': etag ?? '' };
  const page = (query: Readonly<Record<string, string>> = {}) =>
    usersHref(view, webhookPath(held.id), query);

  /** Review `asked`, then load the page `href` names. */
  const reviewThen = (asked: AskedReview, href: string) => {
    clear();
    void review.ask(asked).then((result) => {
      if (result.kind === 'done') window.location.assign(href);
    });
  };

  const reviewUpdate = (draft: WebhookDraft): boolean => {
    const patch = webhookPatchOf(held, draft, types);
    if (Object.keys(patch).length === 0) return false;
    reviewThen(
      {
        heading: t('admin.webhooks.update.review'),
        // The sender reads the webhook at each attempt, so what waits follows the change too.
        note:
          patch['url'] === undefined
            ? t('admin.webhooks.update.effect')
            : t('admin.webhooks.update.effect-url'),
        change: describedChange(
          'webhooks.update',
          { path, headers, body: patch },
          security,
          fieldsOf(held, patch, types)
        ),
      },
      page({ done: 'updated' })
    );
    return true;
  };

  const reviewTest = () => {
    clear();
    void review
      .ask({
        heading: t('admin.webhooks.test.review'),
        note: t('admin.webhooks.test.effect'),
        change: describedChange('webhooks.test', { path }, security, [
          {
            path: 'test',
            label: t('admin.webhooks.test.field'),
            before: null,
            after: held.url,
            direction: 'neutral',
          },
        ]),
      })
      .then((result) => {
        if (result.kind === 'left') return;
        const { eventId } = (result.data ?? {}) as {
          readonly eventId?: unknown;
        };
        window.location.assign(
          page({
            tab: 'deliveries',
            ...(typeof eventId === 'string' ? { test: eventId } : {}),
          })
        );
      });
  };

  const reviewRotation = () => {
    clear();
    void review
      .ask({
        heading: t('admin.webhooks.rotate.review'),
        note:
          overlap === '0'
            ? t('admin.webhooks.rotate.effect-now')
            : t('admin.webhooks.rotate.effect', {
                duration: overlapName(t, overlap),
              }),
        change: describedChange(
          'webhooks.rotateSecret',
          { path, body: { overlapSeconds: Number(overlap) } },
          security,
          [
            {
              path: 'secret',
              label: t('admin.webhooks.field.secret'),
              before: t('admin.webhooks.rotate.before'),
              after: t('admin.webhooks.rotate.after'),
              direction: 'neutral',
            },
            {
              path: 'overlapSeconds',
              label: t('admin.webhooks.field.old-secret'),
              before: null,
              after: overlapName(t, overlap),
              direction: overlap === '0' ? 'tightening' : 'neutral',
            },
          ]
        ),
      })
      .then((result) => {
        if (result.kind === 'done') takeSecret(result.data);
      });
  };

  const reviewDelete = () => {
    setConfirming(false);
    reviewThen(
      {
        heading: t('admin.webhooks.delete.review'),
        note: t('admin.webhooks.delete.effect'),
        change: describedChange(
          'webhooks.delete',
          { path, headers },
          security,
          [
            {
              path: 'url',
              label: t('admin.webhooks.field.url'),
              before: held.url,
              after: null,
              direction: 'tightening',
            },
          ]
        ),
      },
      usersHref(view, WEBHOOKS_PATH, { done: 'deleted' })
    );
  };

  return (
    <>
      <WebhookDetails held={held} catalog={types} />
      {gone ? (
        <OutOfDateNotice>
          {t('admin.webhooks.moved')}{' '}
          <a href={page()}>{t('admin.users.moved-action')}</a>
        </OutOfDateNotice>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.webhooks.stale')}</Alert>
      ) : null}
      <SecretNotice
        held={secret}
        href={page()}
        link={t('admin.users.moved-action')}
      />
      {review.element}
      <WebhookForm
        isNew={false}
        initial={webhookDraftOf(held)}
        catalog={types}
        locked={locked || etag === null}
        refused={refused}
        onEdit={edited}
        onReview={reviewUpdate}
      />
      <section
        aria-labelledby="webhook-test-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="webhook-test-heading">
          {t('admin.webhooks.test.heading')}
        </Heading>
        <Text>
          {held.enabled
            ? t('admin.webhooks.test.body')
            : t('admin.webhooks.test.off')}
        </Text>
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={locked || !held.enabled}
            onClick={reviewTest}
          >
            {t('admin.webhooks.test.open')}
          </Button>
        </div>
      </section>
      <section
        aria-labelledby="webhook-rotate-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="webhook-rotate-heading">
          {t('admin.webhooks.rotate.heading')}
        </Heading>
        <Text>{t('admin.webhooks.rotate.body')}</Text>
        {held.previousSecretExpiresAt === null ? null : (
          <Alert variant="warning">
            {t('admin.webhooks.rotate.running', {
              time: time(held.previousSecretExpiresAt),
            })}
          </Alert>
        )}
        <NativeSelect
          label={t('admin.webhooks.rotate.overlap')}
          value={overlap}
          onChange={(value) => setOverlap(value as Overlap)}
          options={OVERLAPS.map((value) => ({
            value,
            label: overlapName(t, value),
          }))}
          description={t('admin.webhooks.rotate.overlap-help')}
        />
        <div>
          <Button
            type="button"
            variant="outline"
            disabled={locked}
            onClick={reviewRotation}
          >
            {t('admin.webhooks.rotate.open')}
          </Button>
        </div>
      </section>
      <section
        aria-labelledby="webhook-delete-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="webhook-delete-heading">
          {t('admin.webhooks.delete.heading')}
        </Heading>
        <Text>{t('admin.webhooks.delete.effect')}</Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={locked || etag === null}
            onClick={() => setConfirming(true)}
          >
            {t('admin.webhooks.delete.open')}
          </Button>
        </div>
      </section>
      <p>
        <Link href={page({ tab: 'deliveries' })}>
          {t('admin.webhooks.deliveries.open')}
        </Link>
      </p>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.webhooks.delete.confirm-title')}
          phrase={new URL(held.url).host}
          confirmLabel={t('admin.webhooks.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p className="wrap-anywhere">{held.url}</p>
          <p>{t('admin.webhooks.delete.effect')}</p>
        </ConfirmDialog>
      ) : null}
      {secret?.kind === 'shown' ? (
        <WebhookSecretDialog
          answered={secret.answered}
          rotated
          onDone={() => window.location.assign(page({ done: 'rotated' }))}
        />
      ) : null}
    </>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function DoneNotice({ done }: { readonly done: WebhookDone }) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.webhooks.done.created')}</ChangeOutcome>;
    case 'updated':
      return <ChangeOutcome>{t('admin.webhooks.done.updated')}</ChangeOutcome>;
    case 'rotated':
      return <ChangeOutcome>{t('admin.webhooks.done.rotated')}</ChangeOutcome>;
    // The deliveries tab says it, above the history.
    case 'redelivered':
      return null;
  }
}
