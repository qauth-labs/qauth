import {
  Alert,
  Button,
  buttonVariants,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useEffect, useRef, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DoneResult,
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
  HostForm,
  NO_REALM,
  realmConsoleHref,
  type RealmDraft,
  RealmForm,
  realmPath,
  type RealmRefusal,
  RealmsOperatorOnly,
  useHostRefusal,
  useNewRealmFields,
  useRealmRefusal,
  useRealmStateName,
} from '../../components/realms';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadRealm,
  type RealmsDone,
  type RealmView,
} from '../../server/realms';
import { useConsoleView } from '../_signed-in';

const realm = createServerOnlyFn(loadRealm);

/**
 * A realm's page, `/realms/<id>` (#1505, ADR-019 Decisions 1 and 11, ADR-020
 * §3): its facts, its issuer host, which is permanent, its endpoint hosts,
 * the pair it belongs to (a live realm and its sandbox, each linking to the
 * other), its state and its deletion.
 *
 * Adding or removing an endpoint host, and disabling or enabling the realm,
 * are writes the admin API runs once the review saves them. Creating the
 * sandbox and deleting the realm are security operations: the review, then
 * the step-up. The deletion asks for the realm's name first and names the
 * version the page read (`If-Match`), so a realm changed since is not
 * deleted. The operator realm is never disabled or deleted and has no
 * sandbox: its page says so and offers none of the three.
 *
 * The page acts on the realm its address names, whatever realm the shell's
 * selector has picked for the other sections.
 */
export const Route = createFileRoute('/_signed-in/realms_/$realmId')({
  loader: ({ params }) => realm(params.realmId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.realms.realm.title')
          ),
        },
      ],
    };
  },
  component: RealmPage,
});

function RealmPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="realms" ownRealm>
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/realms')}>
            {t('admin.realms.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <RealmScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="realm-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="realm-heading"
              heading={t('admin.realms.not-found.heading')}
              body={t('admin.realms.not-found.body')}
            />
          </section>
        ) : (
          <section
            aria-labelledby="realm-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="realm-heading">
              {t('admin.realms.realm.title')}
            </Heading>
            {data.kind === 'operator-only' ? (
              <RealmsOperatorOnly />
            ) : (
              <ListFailureNotice
                failure={data}
                refused={t('admin.realms.realm.refused')}
              />
            )}
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownRealm = Extract<RealmView, { readonly kind: 'shown' }>;

/** A change under review: what it is, and where the page goes once it ran. */
interface RealmReview {
  readonly heading: string;
  readonly note: string;
  readonly change: ProposedChange;
  /** Where the page goes once the change ran. */
  readonly next: (result: DoneResult) => string;
  /** The host the form added, which a refusal brings back to it. */
  readonly host?: string;
  /** The sandbox the form described, which a refusal brings back to it. */
  readonly sandbox?: RealmDraft;
}

function RealmScreen({
  data,
  view,
}: {
  readonly data: ShownRealm;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const stateName = useRealmStateName();
  const newRealmFields = useNewRealmFields();
  const sandboxRefusal = useRealmRefusal(
    view,
    t('admin.realms.sandbox.conflict')
  );
  const hostRefusal = useHostRefusal();
  const { realm: held, etag, live, sandbox } = data;
  const [review, setReview] = useState<RealmReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [moved, setMoved] = useState(false);
  const [notDeleted, setNotDeleted] = useState(false);
  // What a refusal said of a form's fields; each new one builds the form again with it.
  const [hostForm, setHostForm] = useState<{
    readonly key: number;
    readonly host: string;
    readonly problem?: string;
  }>({ key: 0, host: '' });
  const [sandboxForm, setSandboxForm] = useState<{
    readonly key: number;
    readonly draft: RealmDraft;
    readonly refusal: RealmRefusal;
  }>({ key: 0, draft: NO_REALM, refusal: { problems: {} } });
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review !== null) reviewRef.current?.focus();
  }, [review]);
  const busy = review !== null;
  const path = { realmId: held.id };
  const primary =
    held.hosts.find((entry) => entry.kind === 'primary')?.host ?? null;
  const endpoints = held.hosts.filter((entry) => entry.kind === 'endpoint');
  const after = (done: RealmsDone) => () =>
    usersHref(view, realmPath(held.id), { done });

  const open = (next: RealmReview) => {
    setNotDeleted(false);
    setReview(next);
  };

  const refused = (result: RefusedResult) => {
    if (review === null) return;
    if (review.host !== undefined) {
      const { host } = review;
      const problem = hostRefusal(result);
      if (problem === undefined) return;
      setHostForm(({ key }) => ({ key: key + 1, host, problem }));
      setReview(null);
      return;
    }
    if (review.sandbox !== undefined) {
      const draft = review.sandbox;
      const refusal = sandboxRefusal(result, draft);
      if (refusal === undefined) return;
      setSandboxForm(({ key }) => ({ key: key + 1, draft, refusal }));
      setReview(null);
      return;
    }
    if (review.change.operation !== 'realms.delete') return;
    if (result.status === 412) {
      setMoved(true);
      setReview(null);
    } else if (result.status === 409) {
      setNotDeleted(true);
      setReview(null);
    }
  };

  const reviewAddHost = (host: string) =>
    open({
      heading: t('admin.realms.host.add-review', { realm: held.name }),
      note: t('admin.realms.host.add-effect'),
      next: after('host-added'),
      host,
      change: describedChange(
        'realms.hosts.add',
        { path, body: { host } },
        data.security,
        [
          {
            path: 'host',
            label: t('admin.realms.field.endpoint-host'),
            before: null,
            after: host,
            direction: 'loosening',
          },
        ]
      ),
    });

  const reviewRemoveHost = (host: string) =>
    open({
      heading: t('admin.realms.host.remove-review', { realm: held.name }),
      note: t('admin.realms.host.remove-effect'),
      next: after('host-removed'),
      change: describedChange(
        'realms.hosts.remove',
        { path: { ...path, host } },
        data.security,
        [
          {
            path: 'host',
            label: t('admin.realms.field.endpoint-host'),
            before: host,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
    });

  const reviewSandbox = (draft: RealmDraft) =>
    open({
      heading: t('admin.realms.sandbox.review'),
      note: t('admin.realms.sandbox.effect', { realm: held.name }),
      sandbox: draft,
      next: (result) => {
        const created = result.data as { readonly id?: unknown } | null;
        return typeof created?.id === 'string'
          ? usersHref(view, realmPath(created.id), { done: 'sandbox-created' })
          : usersHref(view, realmPath(held.id));
      },
      change: describedChange(
        'realms.sandbox.create',
        { path, body: { name: draft.name, issuer: draft.issuer } },
        data.security,
        [
          ...newRealmFields(draft),
          {
            path: 'sandboxOf',
            label: t('admin.realms.field.sandbox-of'),
            before: null,
            after: held.name,
            direction: 'neutral',
          },
        ]
      ),
    });

  const reviewSwitch = () =>
    open({
      heading: held.enabled
        ? t('admin.realms.disable.review', { realm: held.name })
        : t('admin.realms.enable.review', { realm: held.name }),
      note: held.enabled
        ? t('admin.realms.disable.effect')
        : t('admin.realms.enable.effect'),
      next: after(held.enabled ? 'disabled' : 'enabled'),
      change: describedChange(
        held.enabled ? 'realms.disable' : 'realms.enable',
        { path },
        data.security,
        [
          {
            path: 'enabled',
            label: t('admin.realms.field.state'),
            before: stateName(held.enabled),
            after: stateName(!held.enabled),
            direction: held.enabled ? 'tightening' : 'loosening',
          },
        ]
      ),
    });

  const reviewDelete = () => {
    setConfirming(false);
    open({
      heading: t('admin.realms.delete.review'),
      note: t('admin.realms.delete.body'),
      // The realm the other sections had picked may be the one deleted: the list drops it.
      next: () =>
        view.selected.id === held.id
          ? '/realms?done=deleted'
          : usersHref(view, '/realms', { done: 'deleted' }),
      change: describedChange(
        'realms.delete',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'realm',
            label: t('admin.realms.realm.title'),
            before: held.name,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
    });
  };

  return (
    <section
      aria-labelledby="realm-heading"
      data-realm={held.id}
      data-enabled={held.enabled ? 'true' : 'false'}
      className="flex flex-col gap-8"
    >
      <div className="flex flex-col gap-4">
        <ScreenHeading
          id="realm-heading"
          heading={held.name}
          className="wrap-anywhere"
          body={
            held.operator
              ? t('admin.realms.realm.operator-body')
              : live !== null
                ? t('admin.realms.realm.sandbox-body', { realm: live.name })
                : t('admin.realms.realm.body')
          }
        />
        {data.done === null ? null : <RealmDoneNotice done={data.done} />}
        {held.enabled ? null : (
          <Alert variant="warning">{t('admin.realms.realm.disabled')}</Alert>
        )}
        {moved ? (
          <Alert variant="warning">
            {t('admin.realms.moved')}{' '}
            <a href={usersHref(view, realmPath(held.id))}>
              {t('admin.users.moved-action')}
            </a>
          </Alert>
        ) : null}
        {notDeleted ? (
          <Alert variant="error">{t('admin.realms.delete.conflict')}</Alert>
        ) : null}
        {review === null ? null : (
          <div ref={reviewRef} tabIndex={-1} className="outline-none">
            <ChangeReview
              heading={review.heading}
              change={review.change}
              csrf={view.csrf}
              onCancel={() => setReview(null)}
              onDone={(result) => window.location.assign(review.next(result))}
              onRefused={refused}
            >
              <Text>{review.note}</Text>
            </ChangeReview>
          </div>
        )}
        <div>
          <a
            href={realmConsoleHref(view, held.id)}
            className={buttonVariants({ variant: 'outline' })}
          >
            {t('admin.realms.realm.open')}
          </a>
        </div>
      </div>

      <section
        aria-labelledby="realm-details-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="realm-details-heading">
          {t('admin.realms.details')}
        </Heading>
        <KeyValueList
          aria-labelledby="realm-details-heading"
          items={[
            {
              key: 'id',
              label: t('admin.realms.field.id'),
              value: held.id,
              mono: true,
            },
            {
              key: 'state',
              label: t('admin.realms.field.state'),
              value: stateName(held.enabled),
            },
            {
              key: 'issuer',
              label: t('admin.realms.field.issuer'),
              value: held.issuer ?? t('admin.realms.issuer.none'),
              mono: held.issuer !== null,
            },
            {
              key: 'issuer-host',
              label: t('admin.realms.field.issuer-host'),
              value: primary ?? t('admin.realms.issuer.none'),
              mono: primary !== null,
            },
            {
              key: 'created',
              label: t('admin.realms.field.created'),
              value: time(held.createdAt),
            },
          ]}
        />
        <Text className="text-muted-foreground text-sm">
          {t('admin.realms.issuer-host.note')}
        </Text>
      </section>

      <section
        aria-labelledby="realm-hosts-heading"
        className="flex flex-col gap-4"
      >
        <Heading level={2} id="realm-hosts-heading">
          {t('admin.realms.hosts.heading')}
        </Heading>
        <Text>{t('admin.realms.hosts.body')}</Text>
        {endpoints.length === 0 ? (
          <Text data-empty>{t('admin.realms.hosts.none')}</Text>
        ) : (
          <ul
            aria-labelledby="realm-hosts-heading"
            className="flex max-w-2xl flex-col gap-2"
          >
            {endpoints.map(({ host }) => (
              <li
                key={host}
                data-host={host}
                className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
              >
                <code className="font-mono text-sm wrap-anywhere">{host}</code>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  aria-label={t('admin.realms.host.remove-named', { host })}
                  onClick={() => reviewRemoveHost(host)}
                >
                  {t('admin.realms.host.remove')}
                </Button>
              </li>
            ))}
          </ul>
        )}
        <HostForm
          key={hostForm.key}
          initial={hostForm.host}
          problem={hostForm.problem}
          locked={busy}
          onReview={reviewAddHost}
        />
      </section>

      {held.operator ? (
        <section
          aria-labelledby="realm-operator-heading"
          className="flex flex-col gap-3"
        >
          <Heading level={2} id="realm-operator-heading">
            {t('admin.realms.operator.heading')}
          </Heading>
          <Text>{t('admin.realms.operator.body')}</Text>
        </section>
      ) : (
        <>
          <section
            aria-labelledby="realm-sandbox-heading"
            className="flex flex-col gap-4"
          >
            <Heading level={2} id="realm-sandbox-heading">
              {t('admin.realms.sandbox.heading')}
            </Heading>
            {live !== null ? (
              <Text data-paired={live.id}>
                {t('admin.realms.sandbox.is-one')}{' '}
                <Link href={usersHref(view, realmPath(live.id))}>
                  {t('admin.realms.sandbox.open-live', { realm: live.name })}
                </Link>
              </Text>
            ) : sandbox !== null ? (
              <Text data-paired={sandbox.id}>
                {t('admin.realms.sandbox.has-one')}{' '}
                <Link href={usersHref(view, realmPath(sandbox.id))}>
                  {t('admin.realms.sandbox.open-sandbox', {
                    realm: sandbox.name,
                  })}
                </Link>
              </Text>
            ) : (
              <RealmForm
                key={sandboxForm.key}
                heading={t('admin.realms.sandbox.create')}
                body={t('admin.realms.sandbox.body', { realm: held.name })}
                initial={sandboxForm.draft}
                problems={sandboxForm.refusal.problems}
                notice={sandboxForm.refusal.notice}
                locked={busy}
                onReview={reviewSandbox}
              />
            )}
          </section>

          <section
            aria-labelledby="realm-state-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={2} id="realm-state-heading">
              {held.enabled
                ? t('admin.realms.disable.heading')
                : t('admin.realms.enable.heading')}
            </Heading>
            <Text>
              {held.enabled
                ? t('admin.realms.disable.effect')
                : t('admin.realms.enable.effect')}
            </Text>
            <div>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={reviewSwitch}
              >
                {held.enabled
                  ? t('admin.realms.disable.open')
                  : t('admin.realms.enable.open')}
              </Button>
            </div>
          </section>

          <section
            aria-labelledby="realm-delete-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={2} id="realm-delete-heading">
              {t('admin.realms.delete.heading')}
            </Heading>
            <Text>{t('admin.realms.delete.body')}</Text>
            {sandbox !== null ? (
              <Text>
                {t('admin.realms.delete.sandbox-first')}{' '}
                <Link href={usersHref(view, realmPath(sandbox.id))}>
                  {t('admin.realms.sandbox.open-sandbox', {
                    realm: sandbox.name,
                  })}
                </Link>
              </Text>
            ) : etag === null ? (
              <Alert variant="warning">{t('admin.realms.stale')}</Alert>
            ) : (
              <div>
                <Button
                  type="button"
                  variant="destructive"
                  disabled={busy || moved}
                  onClick={() => setConfirming(true)}
                >
                  {t('admin.realms.delete.open')}
                </Button>
              </div>
            )}
          </section>
        </>
      )}

      {confirming ? (
        <ConfirmDialog
          title={t('admin.realms.delete.confirm-title', { realm: held.name })}
          phrase={held.name}
          confirmLabel={t('admin.realms.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.realms.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function RealmDoneNotice({
  done,
}: {
  readonly done: Exclude<RealmsDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.realms.done.created')}</ChangeOutcome>;
    case 'sandbox-created':
      return (
        <ChangeOutcome>{t('admin.realms.done.sandbox-created')}</ChangeOutcome>
      );
    case 'host-added':
      return <ChangeOutcome>{t('admin.realms.done.host-added')}</ChangeOutcome>;
    case 'host-removed':
      return (
        <ChangeOutcome>{t('admin.realms.done.host-removed')}</ChangeOutcome>
      );
    case 'disabled':
      return <ChangeOutcome>{t('admin.realms.done.disabled')}</ChangeOutcome>;
    case 'enabled':
      return <ChangeOutcome>{t('admin.realms.done.enabled')}</ChangeOutcome>;
  }
}
