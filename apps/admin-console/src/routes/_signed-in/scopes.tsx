import { Button, Card, Heading, KeyValueList, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  ScreenHeading,
  useUtcTime,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  clientsOf,
  FALLBACK_LOCALE,
  OpenTo,
  type ScopeDraft,
  scopeDraftOf,
  ScopeForm,
  scopePath,
  textOf,
  useNewScopeFields,
} from '../../components/scopes';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { loadScopes, type ScopesView } from '../../server/scopes';
import { useConsoleView } from '../_signed-in';

const scopes = createServerOnlyFn(loadScopes);

/**
 * The scope catalog page, `/scopes` (#702, ADR-020 §3): the realm's scopes,
 * newest first, a page at a time, the system scopes marked, each with its
 * English consent text, whether it is sensitive and the clients it is open
 * to, and each linking to its page, where it is changed and deleted. A new
 * scope is a security operation, through its diff and the step-up: an entry
 * of the catalog narrows which clients get the scope.
 */
export const Route = createFileRoute('/_signed-in/scopes')({
  loader: () => scopes(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.scopes.title')) },
      ],
    };
  },
  component: ScopesPage,
});

function ScopesPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="scopes">
      <section aria-labelledby="scopes-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="scopes-heading"
          heading={t('admin.scopes.heading')}
          body={t('admin.scopes.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <ScopesScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.scopes.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownScopes = Extract<ScopesView, { readonly kind: 'shown' }>;

type Editing =
  | { readonly kind: 'create'; readonly draft: ScopeDraft }
  | {
      readonly kind: 'review';
      readonly draft: ScopeDraft;
      readonly change: ProposedChange;
    };

function ScopesScreen({
  data,
  view,
}: {
  readonly data: ShownScopes;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const newScopeFields = useNewScopeFields(
    data.kind === 'shown' ? data.clients : null
  );
  const [editing, setEditing] = useState<Editing | null>(null);
  // The review takes the focus when it opens.
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editing?.kind === 'review') reviewRef.current?.focus();
  }, [editing?.kind]);

  const done = useCallback(
    (result: DoneResult) => {
      const created = result.data as { readonly id?: unknown } | null;
      // The new scope's page, as the admin API now holds it.
      window.location.assign(
        typeof created?.id === 'string'
          ? usersHref(view, scopePath(created.id), { done: 'created' })
          : usersHref(view, '/scopes')
      );
    },
    [view]
  );

  const reviewCreate = (draft: ScopeDraft): boolean => {
    setEditing({
      kind: 'review',
      draft,
      change: describedChange(
        'scopes.create',
        {
          path: { realmId: data.realm.id },
          body: {
            scope: draft.scope,
            text: textOf(draft),
            sensitive: draft.sensitive,
            clients: clientsOf(draft),
          },
        },
        data.security,
        newScopeFields(draft)
      ),
    });
    return true;
  };

  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.scopes.done.deleted')}</ChangeOutcome>
      ) : null}
      {editing?.kind === 'review' ? (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={t('admin.scopes.create.review')}
            change={editing.change}
            csrf={view.csrf}
            onCancel={() =>
              setEditing({ kind: 'create', draft: editing.draft })
            }
            onDone={done}
          >
            <Text>{t('admin.scopes.create.effect')}</Text>
          </ChangeReview>
        </div>
      ) : null}
      {editing?.kind === 'create' ? (
        <ScopeForm
          heading={t('admin.scopes.create.heading')}
          initial={editing.draft}
          creating
          system={false}
          choices={data.clients}
          locked={false}
          onReview={reviewCreate}
          onCancel={() => setEditing(null)}
        />
      ) : null}
      {editing === null ? (
        <div>
          <Button
            type="button"
            onClick={() =>
              setEditing({ kind: 'create', draft: scopeDraftOf(null) })
            }
          >
            {t('admin.scopes.create.open')}
          </Button>
        </div>
      ) : null}
      <ScopeList data={data} view={view} />
    </>
  );
}

/** The scopes of the page, each a card that links to the scope's page. */
function ScopeList({
  data,
  view,
}: {
  readonly data: ShownScopes;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const listId = useId();
  const next =
    data.nextCursor === null
      ? null
      : usersHref(view, '/scopes', { cursor: data.nextCursor });
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.scopes.list')}
      </Heading>
      {data.scopes.length === 0 ? (
        <Text data-empty>{t('admin.scopes.empty.page')}</Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {data.scopes.map((scope) => {
            const headingId = `${listId}-${scope.id}`;
            return (
              <li key={scope.id}>
                <Card className="flex flex-col gap-3 p-4" data-scope={scope.id}>
                  <Heading
                    level={3}
                    id={headingId}
                    className="font-mono text-base break-all"
                  >
                    <a
                      href={usersHref(view, scopePath(scope.id))}
                      className="text-primary-text underline underline-offset-4"
                    >
                      {scope.scope}
                    </a>
                  </Heading>
                  <KeyValueList
                    aria-labelledby={headingId}
                    items={[
                      {
                        key: 'kind',
                        label: t('admin.scopes.field.kind'),
                        value: scope.system
                          ? t('admin.scopes.kind.system')
                          : t('admin.scopes.kind.added'),
                      },
                      {
                        key: 'text',
                        label: t('admin.scopes.field.text-in', {
                          locale: FALLBACK_LOCALE,
                        }),
                        value: scope.text[FALLBACK_LOCALE] ?? '',
                      },
                      {
                        key: 'sensitive',
                        label: t('admin.scopes.field.sensitive'),
                        value: scope.sensitive
                          ? t('admin.scopes.sensitive.yes')
                          : t('admin.scopes.sensitive.no'),
                      },
                      {
                        key: 'clients',
                        label: t('admin.scopes.field.clients'),
                        value: <OpenTo clients={scope.clients} />,
                      },
                      {
                        key: 'updated',
                        label: t('admin.scopes.field.updated'),
                        value: time(scope.updatedAt),
                      },
                    ]}
                  />
                </Card>
              </li>
            );
          })}
        </ul>
      )}
      {next === null ? null : (
        <a
          href={next}
          className="text-primary-text underline underline-offset-4"
        >
          {t('admin.administration.next-page')}
        </a>
      )}
    </section>
  );
}
