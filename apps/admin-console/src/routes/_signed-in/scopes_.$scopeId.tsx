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
import { MappersTab } from '../../components/mappers';
import {
  localesOf,
  OpenTo,
  type ScopeDraft,
  scopeDraftOf,
  ScopeForm,
  scopePatchOf,
  scopePath,
  useScopeLabel,
  useScopePreview,
} from '../../components/scopes';
import { previewOperation } from '../../components/step-up';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadScope,
  SCOPE_TABS,
  type ScopesDone,
  type ScopeTab,
  type ScopeView,
} from '../../server/scopes';
import { useConsoleView } from '../_signed-in';

const scope = createServerOnlyFn(loadScope);

/**
 * A scope's page, `/scopes/<id>` (#702, ADR-020 §3): its facts and two tabs.
 * Settings: the form of its consent text by locale, its sensitive flag and
 * the clients it is open to, and its deletion behind a typed confirmation. A
 * system scope keeps its meaning: its form changes the consent text alone,
 * and it is never deleted. Mappers (`?tab=mappers`, #704): the token mappers
 * that add claims or an audience to every token the scope is granted to, with
 * their preview.
 *
 * Every change is a security operation. Review asks the admin API for the
 * change's preview (`scopes.preview`), whose diff the review shows, and Save
 * runs it through the step-up. A change and a deletion name the scope's
 * version as the page read it (`If-Match`), so a change made since is
 * refused, never overwritten.
 */
export const Route = createFileRoute('/_signed-in/scopes_/$scopeId')({
  loader: ({ params }) => scope(params.scopeId),
  shouldReload: false,
  head: ({ matches, loaderData }) => {
    const translator = headTranslator(matches);
    const tab =
      loaderData?.kind === 'shown'
        ? tabName(translator.t, loaderData.tab)
        : undefined;
    const title = pageTitle(
      translator,
      translator.t('admin.scopes.scope.title'),
      tab
    );
    return { meta: [{ title }] };
  },
  component: ScopePage,
});

function ScopePage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="scopes">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/scopes')}>
            {t('admin.scopes.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <ScopeScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="scope-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="scope-heading"
              heading={t('admin.scopes.not-found.heading')}
              body={t('admin.scopes.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="scope-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="scope-heading">
              {t('admin.scopes.scope.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.scopes.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownScope = Extract<ScopeView, { readonly kind: 'shown' }>;

/**
 * A tab's name, on the tab and in the page's title. It takes `t` and is no
 * hook, since a route's `head` runs outside the page's components. Each key is
 * written out, so the catalog check reads it.
 */
function tabName(t: Translator['t'], tab: ScopeTab): string {
  switch (tab) {
    case 'settings':
      return t('admin.scopes.tab.settings');
    case 'mappers':
      return t('admin.scopes.tab.mappers');
  }
}

interface ScopeReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: ScopesDone;
  readonly note: string;
}

function ScopeScreen({
  data,
  view,
}: {
  readonly data: ShownScope;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const scopeLabel = useScopeLabel();
  const scopePreview = useScopePreview(
    data.kind === 'shown' ? data.clients : null
  );
  const { scope: held, etag } = data;
  const [review, setReview] = useState<ScopeReview | null>(null);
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
  const path = { realmId: data.realm.id, scopeId: held.id };

  const done = useCallback(() => {
    if (review === null) return;
    window.location.assign(
      review.done === 'deleted'
        ? usersHref(view, '/scopes', { done: 'deleted' })
        : usersHref(view, scopePath(held.id), { done: review.done })
    );
  }, [review, view, held.id]);

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  /** Ask the admin API what the patch changes and needs, then open its review. */
  const previewUpdate = async (body: Record<string, unknown>) => {
    setPreviewError(null);
    setPreviewing(true);
    const answer = await previewOperation(
      { operation: 'scopes.update', request: { path, body } },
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
    // The preview read the scope as it is stored now. One another admin changed since this page
    // loaded would take a patch made from the old one: the page says so, and reviews nothing.
    if (answer.preview.etag !== etag) {
      setMoved(true);
      return;
    }
    const preview = scopePreview(answer.preview);
    setReview({
      heading: t('admin.scopes.update.review'),
      done: 'updated',
      note: t('admin.scopes.update.effect'),
      change: {
        operation: 'scopes.update',
        // The save names the version the page read, which the preview read too.
        request: { path, headers: { 'if-match': answer.preview.etag }, body },
        preview,
        labels: Object.fromEntries(
          preview.changes.map((change) => [
            change.path,
            scopeLabel(change.path) ?? change.path,
          ])
        ),
      },
    });
  };

  const reviewUpdate = (draft: ScopeDraft): boolean => {
    const body = scopePatchOf(held, draft);
    if (Object.keys(body).length === 0) return false;
    void previewUpdate(body);
    return true;
  };

  const reviewDelete = () => {
    setConfirming(false);
    setReview({
      heading: t('admin.scopes.delete.review'),
      done: 'deleted',
      note: t('admin.scopes.delete.body'),
      change: describedChange(
        'scopes.delete',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'scope',
            label: scopeLabel('scope') ?? 'scope',
            before: held.scope,
            after: null,
            // The catalog no longer narrows who gets the scope.
            direction: 'loosening',
          },
        ]
      ),
    });
  };

  return (
    <section aria-labelledby="scope-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="scope-heading"
        heading={held.scope}
        body={
          held.system
            ? t('admin.scopes.scope.system-body', { realm: data.realm.name })
            : t('admin.scopes.scope.body', { realm: data.realm.name })
        }
      />
      {data.done === null ? null : <ScopeDoneNotice done={data.done} />}
      {moved ? (
        <Alert variant="warning">
          {t('admin.scopes.moved')}{' '}
          <a href={usersHref(view, scopePath(held.id))}>
            {t('admin.users.moved-action')}
          </a>
        </Alert>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.scopes.stale')}</Alert>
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
        aria-labelledby="scope-details-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="scope-details-heading">
          {t('admin.scopes.details')}
        </Heading>
        <KeyValueList
          aria-labelledby="scope-details-heading"
          items={[
            {
              key: 'id',
              label: t('admin.scopes.field.id'),
              value: held.id,
              mono: true,
            },
            {
              key: 'scope',
              label: t('admin.scopes.field.scope'),
              value: held.scope,
              mono: true,
            },
            {
              key: 'kind',
              label: t('admin.scopes.field.kind'),
              value: held.system
                ? t('admin.scopes.kind.system')
                : t('admin.scopes.kind.added'),
            },
            {
              key: 'texts',
              label: t('admin.scopes.field.texts'),
              value: (
                <ul className="flex flex-col gap-1">
                  {localesOf(held.text).map((locale) => (
                    <li key={locale} data-locale={locale}>
                      <code className="font-mono">{locale}</code>{' '}
                      <span className="wrap-anywhere">{held.text[locale]}</span>
                    </li>
                  ))}
                </ul>
              ),
            },
            {
              key: 'sensitive',
              label: t('admin.scopes.field.sensitive'),
              value: held.sensitive
                ? t('admin.scopes.sensitive.yes')
                : t('admin.scopes.sensitive.no'),
            },
            {
              key: 'clients',
              label: t('admin.scopes.field.clients'),
              value: <OpenTo clients={held.clients} />,
            },
            {
              key: 'created',
              label: t('admin.scopes.field.created'),
              value: time(held.createdAt),
            },
            {
              key: 'updated',
              label: t('admin.scopes.field.updated'),
              value: time(held.updatedAt),
            },
          ]}
        />
      </section>
      <nav
        aria-label={t('admin.scopes.tabs')}
        className="border-border flex flex-wrap gap-x-4 gap-y-2 border-b pb-2"
      >
        {SCOPE_TABS.map((tab) => (
          <a
            key={tab}
            href={usersHref(
              view,
              scopePath(held.id),
              tab === 'settings' ? {} : { tab }
            )}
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
          <>
            <ScopeForm
              heading={
                held.system
                  ? t('admin.scopes.update.system-heading')
                  : t('admin.scopes.update.heading')
              }
              initial={scopeDraftOf(held)}
              creating={false}
              system={held.system}
              choices={data.clients}
              locked={busy || !versioned}
              onReview={reviewUpdate}
            />
            {held.system ? null : (
              <section
                aria-labelledby="scope-delete-heading"
                className="flex flex-col gap-3"
              >
                <Heading level={2} id="scope-delete-heading">
                  {t('admin.scopes.delete.heading')}
                </Heading>
                <Text>{t('admin.scopes.delete.body')}</Text>
                <div>
                  <Button
                    type="button"
                    variant="destructive"
                    disabled={busy || !versioned}
                    onClick={() => setConfirming(true)}
                  >
                    {t('admin.scopes.delete.open')}
                  </Button>
                </div>
              </section>
            )}
          </>
        ) : null}
        {data.tab === 'mappers' && data.mappers !== null ? (
          <MappersTab
            panel={data.mappers}
            view={view}
            realmId={data.realm.id}
            hrefOf={(done) =>
              usersHref(view, scopePath(held.id), {
                tab: 'mappers',
                ...(done === undefined ? {} : { done }),
              })
            }
          />
        ) : null}
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.scopes.delete.confirm-title', { scope: held.scope })}
          phrase={held.scope}
          confirmLabel={t('admin.scopes.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.scopes.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function ScopeDoneNotice({
  done,
}: {
  readonly done: Exclude<ScopesDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.scopes.done.created')}</ChangeOutcome>;
    case 'updated':
      return <ChangeOutcome>{t('admin.scopes.done.updated')}</ChangeOutcome>;
  }
}
