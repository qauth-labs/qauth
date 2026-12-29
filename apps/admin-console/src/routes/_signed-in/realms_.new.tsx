import { Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useEffect, useRef, useState } from 'react';

import {
  ChangeReview,
  describedChange,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  type RefusedResult,
  ScreenHeading,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  NO_REALM,
  type RealmDraft,
  RealmForm,
  realmPath,
  type RealmRefusal,
  RealmsOperatorOnly,
  SplitFirst,
  useNewRealmFields,
  useRealmRefusal,
} from '../../components/realms';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { loadNewRealm, type NewRealmView } from '../../server/realms';
import { useConsoleView } from '../_signed-in';

const newRealm = createServerOnlyFn(loadNewRealm);

/**
 * A new realm, `/realms/new` (#1505, ADR-019 Decision 1): its name and its
 * issuer, whose host is the realm's for good; the form says so, and that the
 * operator sets up its DNS and TLS, before anything is saved. Creating a
 * realm is a security operation: the review of the change, then the step-up.
 * A name, an issuer or a host the admin API refuses comes back to its field.
 *
 * While the operator realm is the only one, the page explains the
 * operator-realm split in place of the form, since the admin API takes no
 * second realm before it.
 */
export const Route = createFileRoute('/_signed-in/realms_/new')({
  loader: () => newRealm(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.realms.create.title')
          ),
        },
      ],
    };
  },
  component: NewRealmPage,
});

function NewRealmPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="realms">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/realms')}>
            {t('admin.realms.back')}
          </Link>
        </p>
        <section
          aria-labelledby="new-realm-heading"
          className="flex flex-col gap-6"
        >
          <ScreenHeading
            id="new-realm-heading"
            heading={t('admin.realms.create.title')}
            body={t('admin.realms.create.page-body')}
          />
          {data.kind === 'shown' ? (
            data.operatorAlone && !data.formAsked ? (
              <SplitFirst view={view}>
                <Text>
                  {t('admin.realms.split.unseen')}{' '}
                  <Link href={usersHref(view, '/realms/new', { form: 'open' })}>
                    {t('admin.realms.split.unseen-action')}
                  </Link>
                </Text>
              </SplitFirst>
            ) : (
              <NewRealm data={data} view={view} />
            )
          ) : data.kind === 'operator-only' ? (
            <RealmsOperatorOnly />
          ) : (
            <ListFailureNotice
              failure={data}
              refused={t('admin.realms.refused')}
            />
          )}
        </section>
      </div>
    </ConsoleShell>
  );
}

type Editing =
  | {
      readonly kind: 'form';
      readonly draft: RealmDraft;
      readonly refusal: RealmRefusal;
    }
  | {
      readonly kind: 'review';
      readonly draft: RealmDraft;
      readonly change: ProposedChange;
    };

const NOTHING_REFUSED: RealmRefusal = { problems: {} };

function NewRealm({
  data,
  view,
}: {
  readonly data: Extract<NewRealmView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const fieldsOf = useNewRealmFields();
  const refusalOf = useRealmRefusal(view, t('admin.realms.create.conflict'));
  const [editing, setEditing] = useState<Editing>({
    kind: 'form',
    draft: NO_REALM,
    refusal: NOTHING_REFUSED,
  });
  // The review takes the focus when it opens.
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editing.kind === 'review') reviewRef.current?.focus();
  }, [editing.kind]);

  const done = useCallback(
    (result: DoneResult) => {
      const created = result.data as { readonly id?: unknown } | null;
      // The new realm's page, as the admin API now holds it.
      window.location.assign(
        typeof created?.id === 'string'
          ? usersHref(view, realmPath(created.id), { done: 'created' })
          : usersHref(view, '/realms')
      );
    },
    [view]
  );

  if (editing.kind === 'form') {
    return (
      <RealmForm
        heading={t('admin.realms.create.heading')}
        body={t('admin.realms.create.body')}
        initial={editing.draft}
        problems={editing.refusal.problems}
        notice={editing.refusal.notice}
        locked={false}
        onReview={(draft) =>
          setEditing({
            kind: 'review',
            draft,
            change: describedChange(
              'realms.create',
              // Under the operator realm's path, whatever realm the pages act on.
              {
                path: { realmId: view.realm.id },
                body: { name: draft.name, issuer: draft.issuer },
              },
              data.security,
              fieldsOf(draft)
            ),
          })
        }
      />
    );
  }
  const { draft, change } = editing;
  const back = (refusal: RealmRefusal) =>
    setEditing({ kind: 'form', draft, refusal });
  const refused = (result: RefusedResult) => {
    const refusal = refusalOf(result, draft);
    if (refusal !== undefined) back(refusal);
  };
  return (
    <div ref={reviewRef} tabIndex={-1} className="outline-none">
      <ChangeReview
        heading={t('admin.realms.create.review')}
        change={change}
        csrf={view.csrf}
        onCancel={() => back(NOTHING_REFUSED)}
        onDone={done}
        onRefused={refused}
      >
        <Text>{t('admin.realms.create.effect')}</Text>
      </ChangeReview>
    </div>
  );
}
