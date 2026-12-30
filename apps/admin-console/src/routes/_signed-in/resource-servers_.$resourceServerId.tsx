import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useEffect, useRef, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  ListFailureNotice,
  type ProposedChange,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  ResourceServerClients,
  type ResourceServerDraft,
  resourceServerDraftOf,
  ResourceServerForm,
  ResourceServerOwner,
  resourceServerPatchOf,
  resourceServerPath,
  resourceServerTitle,
  useResourceServerLabel,
  useResourceServerPreview,
  useResourceServerStatusName,
  useScopeEntryText,
} from '../../components/resource-servers';
import { previewOperation } from '../../components/step-up';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadResourceServer,
  type ResourceServersDone,
  type ResourceServerStatus,
  type ResourceServerView,
} from '../../server/resource-servers';
import { useConsoleView } from '../_signed-in';

const resourceServer = createServerOnlyFn(loadResourceServer);

/**
 * A resource server's page, `/resource-servers/<id>` (#705, ADR-020 §3): its
 * facts (its indicator, its state, the developer who registered it, its
 * scopes and who may ask for them), the decision on it (approve or reject
 * one that waits, disable one in force, approve again one rejected or
 * disabled), the form of its name, scopes and clients, and its deletion
 * behind a typed confirmation of its indicator.
 *
 * Every change is a security operation. A decision and a change ask the
 * admin API for their preview (`resourceServers.preview`), whose diff the
 * review shows, and Save runs them through the step-up: the admin's passkey,
 * and a second admin's where the realm's two-admin rule names the operation.
 * The admin API tells the developer by mail when theirs is approved or
 * rejected. A change and a deletion name the version the page read
 * (`If-Match`), so a change made since is refused, never overwritten.
 */
export const Route = createFileRoute(
  '/_signed-in/resource-servers_/$resourceServerId'
)({
  loader: ({ params }) => resourceServer(params.resourceServerId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.resource-servers.server.title')
          ),
        },
      ],
    };
  },
  component: ResourceServerPage,
});

function ResourceServerPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="resource-servers">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/resource-servers')}>
            {t('admin.resource-servers.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <ResourceServerScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="resource-server-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="resource-server-heading"
              heading={t('admin.resource-servers.not-found.heading')}
              body={t('admin.resource-servers.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="resource-server-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="resource-server-heading">
              {t('admin.resource-servers.server.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.resource-servers.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownResourceServer = Extract<
  ResourceServerView,
  { readonly kind: 'shown' }
>;

interface ResourceServerReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: ResourceServersDone;
  readonly note: string;
}

/** The decisions an admin may take on a resource server in each state, in the order offered. */
const DECISIONS: Readonly<
  Record<ResourceServerStatus, readonly ResourceServerStatus[]>
> = {
  pending: ['approved', 'rejected'],
  approved: ['disabled'],
  rejected: ['approved'],
  disabled: ['approved'],
};

function ResourceServerScreen({
  data,
  view,
}: {
  readonly data: ShownResourceServer;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const statusName = useResourceServerStatusName();
  const label = useResourceServerLabel();
  const preview = useResourceServerPreview(
    data.kind === 'shown' ? data.clients : null
  );
  const scopeText = useScopeEntryText();
  const { server: held, etag } = data;
  const [review, setReview] = useState<ResourceServerReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [moved, setMoved] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review !== null) reviewRef.current?.focus();
  }, [review]);
  const versioned = etag !== null && !moved;
  const busy = review !== null || previewing;
  const path = { realmId: data.realm.id, resourceServerId: held.id };

  const done = useCallback(() => {
    if (review === null) return;
    window.location.assign(
      review.done === 'deleted'
        ? usersHref(view, '/resource-servers', { done: 'deleted' })
        : usersHref(view, resourceServerPath(held.id), { done: review.done })
    );
  }, [review, view, held.id]);

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  /** Ask the admin API what the patch changes and needs, then open its review. */
  const previewUpdate = async (
    body: Record<string, unknown>,
    shown: Omit<ResourceServerReview, 'change'>
  ) => {
    setPreviewError(null);
    setPreviewing(true);
    const answer = await previewOperation(
      { operation: 'resourceServers.update', request: { path, body } },
      {
        csrf: view.csrf,
        returnTo: `${window.location.pathname}${window.location.search}`,
      }
    ).finally(() => setPreviewing(false));
    if (answer === undefined) {
      setPreviewError(t('admin.step-up.lost'));
      return;
    }
    if (answer.kind === 'signedOut') {
      setPreviewError(t('admin.step-up.signed-out'));
      return;
    }
    if (answer.kind === 'signInAgain') {
      window.location.assign(answer.url);
      return;
    }
    if (answer.kind === 'refused') {
      setPreviewError(t('admin.step-up.refused', { errorCode: answer.code }));
      return;
    }
    // The preview read the resource server as it is stored now. One another admin changed since
    // this page loaded would take a patch made from the old one: the page says so, and reviews
    // nothing.
    if (answer.preview.etag !== etag) {
      setMoved(true);
      return;
    }
    const shownPreview = preview(answer.preview);
    setReview({
      ...shown,
      change: {
        operation: 'resourceServers.update',
        // The save names the version the page read, which the preview read too.
        request: { path, headers: { 'if-match': answer.preview.etag }, body },
        preview: shownPreview,
        labels: Object.fromEntries(
          shownPreview.changes.map((change) => [
            change.path,
            label(change.path) ?? change.path,
          ])
        ),
      },
    });
  };

  const decide = (status: ResourceServerStatus) => {
    switch (status) {
      case 'approved':
        void previewUpdate(
          { status },
          {
            heading: t('admin.resource-servers.approve.review'),
            done: 'approved',
            note:
              held.owner === null
                ? t('admin.resource-servers.approve.effect')
                : t('admin.resource-servers.approve.effect-owner'),
          }
        );
        return;
      case 'rejected':
        void previewUpdate(
          { status },
          {
            heading: t('admin.resource-servers.reject.review'),
            done: 'rejected',
            note:
              held.owner === null
                ? t('admin.resource-servers.reject.effect')
                : t('admin.resource-servers.reject.effect-owner'),
          }
        );
        return;
      case 'disabled':
        void previewUpdate(
          { status },
          {
            heading: t('admin.resource-servers.disable.review'),
            done: 'disabled',
            note: t('admin.resource-servers.disable.effect'),
          }
        );
        return;
      case 'pending':
        return;
    }
  };

  const reviewUpdate = (draft: ResourceServerDraft): boolean => {
    const body = resourceServerPatchOf(held, draft);
    if (Object.keys(body).length === 0) return false;
    void previewUpdate(body, {
      heading: t('admin.resource-servers.update.review'),
      done: 'updated',
      note: t('admin.resource-servers.update.effect'),
    });
    return true;
  };

  const reviewDelete = () => {
    setConfirming(false);
    setReview({
      heading: t('admin.resource-servers.delete.review'),
      done: 'deleted',
      note: t('admin.resource-servers.delete.body'),
      change: describedChange(
        'resourceServers.delete',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'resource',
            label: label('resource') ?? 'resource',
            before: held.resource,
            after: null,
            // Its indicator is then one no one registered, which a request may name again (a
            // pending, rejected or disabled one is refused until then), and its scopes no longer
            // keep to the clients it was open to: whatever its status, a deletion loosens.
            direction: 'loosening',
          },
        ]
      ),
    });
  };

  return (
    <section
      aria-labelledby="resource-server-heading"
      className="flex flex-col gap-6"
    >
      <ScreenHeading
        id="resource-server-heading"
        heading={resourceServerTitle(held)}
        body={t('admin.resource-servers.server.body', {
          realm: data.realm.name,
        })}
        // With no name, the heading is the resource indicator: a URL that breaks anywhere.
        className="wrap-anywhere"
      />
      {data.done === null ? null : <DoneNotice done={data.done} />}
      {moved ? (
        <Alert variant="warning">
          {t('admin.resource-servers.moved')}{' '}
          <a href={usersHref(view, resourceServerPath(held.id))}>
            {t('admin.users.moved-action')}
          </a>
        </Alert>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.resource-servers.stale')}</Alert>
      ) : null}
      {previewError === null ? null : (
        <Alert variant="error">{previewError}</Alert>
      )}
      {review === null ? null : (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={review.heading}
            change={review.change}
            csrf={view.csrf}
            onCancel={() => setReview(null)}
            onDone={done}
            onRefused={refused}
          >
            <Text>{review.note}</Text>
          </ChangeReview>
        </div>
      )}
      <section
        aria-labelledby="resource-server-details-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="resource-server-details-heading">
          {t('admin.resource-servers.details')}
        </Heading>
        <KeyValueList
          aria-labelledby="resource-server-details-heading"
          items={[
            {
              key: 'resource',
              label: t('admin.resource-servers.field.resource'),
              value: held.resource,
              mono: true,
            },
            {
              key: 'status',
              label: t('admin.resource-servers.field.status'),
              value: statusName(held.status),
            },
            {
              key: 'owner',
              label: t('admin.resource-servers.field.owner'),
              value: (
                <ResourceServerOwner
                  owner={held.owner}
                  account={data.owner}
                  view={view}
                  labelled={false}
                />
              ),
            },
            {
              key: 'scopes',
              label: t('admin.resource-servers.field.scopes'),
              value: (
                <ul className="flex flex-col gap-1">
                  {held.scopes.map((entry) => (
                    <li
                      key={entry.scope}
                      data-scope={entry.scope}
                      className="wrap-anywhere"
                    >
                      {scopeText(entry)}
                    </li>
                  ))}
                </ul>
              ),
            },
            {
              key: 'clients',
              label: t('admin.resource-servers.field.clients'),
              value: <ResourceServerClients clients={held.clients} />,
            },
            {
              key: 'algorithm',
              label: t('admin.resource-servers.field.algorithm'),
              value:
                held.accessTokenSigningAlg ??
                t('admin.resource-servers.algorithm.realm'),
            },
            {
              key: 'id',
              label: t('admin.resource-servers.field.id'),
              value: held.id,
              mono: true,
            },
            {
              key: 'created',
              label: t('admin.resource-servers.field.created'),
              value: time(held.createdAt),
            },
            {
              key: 'updated',
              label: t('admin.resource-servers.field.updated'),
              value: time(held.updatedAt),
            },
          ]}
        />
      </section>
      <section
        aria-labelledby="resource-server-decision-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="resource-server-decision-heading">
          {t('admin.resource-servers.decision.heading')}
        </Heading>
        <Text>
          <DecisionBody status={held.status} />
        </Text>
        <div className="flex flex-wrap gap-2">
          {DECISIONS[held.status].map((status) => (
            <Button
              key={status}
              type="button"
              variant={status === 'approved' ? 'default' : 'outline'}
              disabled={busy || !versioned}
              onClick={() => decide(status)}
            >
              <DecisionLabel status={status} />
            </Button>
          ))}
        </div>
      </section>
      <ResourceServerForm
        heading={t('admin.resource-servers.update.heading')}
        initial={resourceServerDraftOf(held)}
        choices={data.clients}
        locked={busy || !versioned}
        onReview={reviewUpdate}
      />
      <section
        aria-labelledby="resource-server-delete-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="resource-server-delete-heading">
          {t('admin.resource-servers.delete.heading')}
        </Heading>
        <Text>{t('admin.resource-servers.delete.body')}</Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={busy || !versioned}
            onClick={() => setConfirming(true)}
          >
            {t('admin.resource-servers.delete.open')}
          </Button>
        </div>
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.resource-servers.delete.confirm-title', {
            uri: held.resource,
          })}
          phrase={held.resource}
          confirmLabel={t('admin.resource-servers.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.resource-servers.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the decision section says of a resource server in its state. Each key is written out. */
function DecisionBody({ status }: { readonly status: ResourceServerStatus }) {
  const { t } = useTranslator();
  switch (status) {
    case 'pending':
      return <>{t('admin.resource-servers.decision.pending')}</>;
    case 'approved':
      return <>{t('admin.resource-servers.decision.approved')}</>;
    case 'rejected':
      return <>{t('admin.resource-servers.decision.rejected')}</>;
    case 'disabled':
      return <>{t('admin.resource-servers.decision.disabled')}</>;
  }
}

/** A decision's button. Each key is written out, so the catalog check reads it. */
function DecisionLabel({ status }: { readonly status: ResourceServerStatus }) {
  const { t } = useTranslator();
  switch (status) {
    case 'approved':
      return <>{t('admin.resource-servers.approve.open')}</>;
    case 'rejected':
      return <>{t('admin.resource-servers.reject.open')}</>;
    case 'disabled':
      return <>{t('admin.resource-servers.disable.open')}</>;
    case 'pending':
      return null;
  }
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function DoneNotice({
  done,
}: {
  readonly done: Exclude<ResourceServersDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'approved':
      return (
        <ChangeOutcome>
          {t('admin.resource-servers.done.approved')}
        </ChangeOutcome>
      );
    case 'rejected':
      return (
        <ChangeOutcome>
          {t('admin.resource-servers.done.rejected')}
        </ChangeOutcome>
      );
    case 'disabled':
      return (
        <ChangeOutcome>
          {t('admin.resource-servers.done.disabled')}
        </ChangeOutcome>
      );
    case 'updated':
      return (
        <ChangeOutcome>
          {t('admin.resource-servers.done.updated')}
        </ChangeOutcome>
      );
  }
}
