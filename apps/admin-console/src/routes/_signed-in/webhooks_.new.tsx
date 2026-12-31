import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  describedChange,
  ListFailureNotice,
  ScreenHeading,
} from '../../components/administration';
import { useAskedReview } from '../../components/client-review';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { usersHref } from '../../components/users';
import {
  NEW_WEBHOOK,
  webhookCreateBodyOf,
  type WebhookDraft,
} from '../../components/webhook-draft';
import {
  SecretNotice,
  useAnsweredSecret,
  useWebhookFields,
  useWebhookRefusals,
  WebhookForm,
  WebhookSecretDialog,
  WebhooksNavigation,
} from '../../components/webhooks';
import type { ConsoleView } from '../../server/console-data';
import { webhookPath, WEBHOOKS_PATH } from '../../server/webhook-path';
import { loadNewWebhook, type NewWebhookView } from '../../server/webhooks';
import { useConsoleView } from '../_signed-in';

const newWebhook = createServerOnlyFn(loadNewWebhook);

/**
 * A new webhook, `/webhooks/new` (#1509, ADR-020 §4): where the events go, which ones, and whether
 * it is on. Adding one is a security operation: the review shows every setting, then the change
 * runs with the admin's passkey. The signing secret in its answer is shown once, before the page
 * goes on to the webhook.
 */
export const Route = createFileRoute('/_signed-in/webhooks_/new')({
  loader: () => newWebhook(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.webhooks.create.title')
          ),
        },
      ],
    };
  },
  component: NewWebhookPage,
});

function NewWebhookPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="webhooks">
      <div className="flex flex-col gap-6">
        <WebhooksNavigation view={view} />
        <section
          aria-labelledby="new-webhook-heading"
          className="flex flex-col gap-6"
        >
          <ScreenHeading
            id="new-webhook-heading"
            heading={t('admin.webhooks.create.title')}
            body={t('admin.webhooks.create.body', {
              realm: view.selected.name,
            })}
          />
          {data.kind === 'shown' ? (
            <NewWebhook data={data} view={view} />
          ) : (
            <ListFailureNotice
              failure={data}
              refused={t('admin.webhooks.refused')}
            />
          )}
        </section>
      </div>
    </ConsoleShell>
  );
}

type ShownNewWebhook = Extract<NewWebhookView, { readonly kind: 'shown' }>;

function NewWebhook({
  data,
  view,
}: {
  readonly data: ShownNewWebhook;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const fieldsOf = useWebhookFields();
  const refusals = useWebhookRefusals();
  const review = useAskedReview(view.csrf, refusals.take);
  const [secret, takeSecret] = useAnsweredSecret();

  const reviewCreate = async (draft: WebhookDraft) => {
    refusals.clear();
    const body = webhookCreateBodyOf(draft, data.types);
    const result = await review.ask({
      heading: t('admin.webhooks.create.review'),
      note: t('admin.webhooks.create.effect'),
      change: describedChange(
        'webhooks.create',
        { path: { realmId: data.realm.id }, body },
        data.security,
        fieldsOf(null, body, data.types)
      ),
    });
    if (result.kind === 'done') takeSecret(result.data);
  };

  return (
    <>
      <SecretNotice
        held={secret}
        href={usersHref(view, WEBHOOKS_PATH)}
        link={t('admin.webhooks.back')}
      />
      {review.element}
      <WebhookForm
        isNew
        initial={NEW_WEBHOOK}
        catalog={data.types}
        // Once it is created, a second Review would add another webhook.
        locked={review.open || secret !== null}
        refused={refusals.refused}
        onEdit={refusals.edited}
        onReview={(draft) => {
          void reviewCreate(draft);
          return true;
        }}
      />
      {secret?.kind === 'shown' ? (
        <WebhookSecretDialog
          answered={secret.answered}
          rotated={false}
          onDone={() =>
            window.location.assign(
              usersHref(view, webhookPath(secret.answered.id), {
                done: 'created',
              })
            )
          }
        />
      ) : null}
    </>
  );
}
