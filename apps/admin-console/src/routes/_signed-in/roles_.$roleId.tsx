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
  type DescribedField,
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
  type RoleDraft,
  RoleForm,
  rolePath,
  useRoleKind,
  useRoleLabel,
} from '../../components/roles-groups';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  loadRole,
  type RolesDone,
  type RoleView,
} from '../../server/roles-groups';
import { useConsoleView } from '../_signed-in';

const role = createServerOnlyFn(loadRole);

/**
 * A role's page, `/roles/<id>` (#683, ADR-020 §2 D): its facts, the form of
 * its name and description, and its deletion behind a typed confirmation.
 * Both are security operations, through their diff and the step-up: a role's
 * name is what a mapper (#703) carries into a token, and deleting a role takes
 * it from every account that holds it and every group that carries it. Each
 * names the role's version as the page read it (`If-Match`), so a change made
 * since is refused, never overwritten. A client role's client never changes.
 */
export const Route = createFileRoute('/_signed-in/roles_/$roleId')({
  loader: ({ params }) => role(params.roleId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.realm-roles.role.title')
          ),
        },
      ],
    };
  },
  component: RolePage,
});

function RolePage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="roles">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/roles')}>
            {t('admin.realm-roles.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <RoleScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="role-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="role-heading"
              heading={t('admin.realm-roles.not-found.heading')}
              body={t('admin.realm-roles.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="role-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="role-heading">
              {t('admin.realm-roles.role.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.realm-roles.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownRole = Extract<RoleView, { readonly kind: 'shown' }>;

interface RoleReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: RolesDone;
  readonly note?: string;
}

function RoleScreen({
  data,
  view,
}: {
  readonly data: ShownRole;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const roleKind = useRoleKind();
  const roleLabel = useRoleLabel();
  const { role: held, etag } = data;
  const [review, setReview] = useState<RoleReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [moved, setMoved] = useState(false);
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review !== null) reviewRef.current?.focus();
  }, [review]);
  const versioned = etag !== null && !moved;
  const path = { realmId: data.realm.id, roleId: held.id };

  const done = useCallback(() => {
    if (review === null) return;
    window.location.assign(
      review.done === 'deleted'
        ? usersHref(view, '/roles', { done: 'deleted' })
        : usersHref(view, rolePath(held.id), { done: review.done })
    );
  }, [review, view, held.id]);

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  const reviewUpdate = (draft: RoleDraft) => {
    const fields: DescribedField[] = [];
    const body: Record<string, string | null> = {};
    if (draft.name !== held.name) {
      body['name'] = draft.name;
      fields.push({
        path: 'name',
        label: t('admin.realm-roles.field.name'),
        before: held.name,
        after: draft.name,
        direction: 'neutral',
      });
    }
    const description = draft.description === '' ? null : draft.description;
    if (description !== held.description) {
      body['description'] = description;
      fields.push({
        path: 'description',
        label: t('admin.realm-roles.field.description'),
        before: held.description,
        after: description,
        direction: 'neutral',
      });
    }
    if (fields.length === 0) return false;
    setReview({
      heading: t('admin.realm-roles.update.review'),
      done: 'updated',
      note:
        body['name'] === undefined
          ? undefined
          : t('admin.realm-roles.update.rename-effect'),
      change: describedChange(
        'roles.update',
        { path, headers: { 'if-match': etag ?? '' }, body },
        data.security,
        fields
      ),
    });
    return true;
  };

  const reviewDelete = () => {
    setConfirming(false);
    setReview({
      heading: t('admin.realm-roles.delete.review'),
      done: 'deleted',
      note: t('admin.realm-roles.delete.body'),
      change: describedChange(
        'roles.delete',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'role',
            label: t('admin.realm-roles.diff.role'),
            before: roleLabel(held),
            after: null,
            direction: 'tightening',
          },
        ]
      ),
    });
  };

  return (
    <section aria-labelledby="role-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="role-heading"
        heading={roleLabel(held)}
        body={t('admin.realm-roles.role.body', { realm: data.realm.name })}
      />
      {data.done === null ? null : <RoleDoneNotice done={data.done} />}
      {moved ? (
        <Alert variant="warning">
          {t('admin.realm-roles.moved')}{' '}
          <a href={usersHref(view, rolePath(held.id))}>
            {t('admin.users.moved-action')}
          </a>
        </Alert>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.realm-roles.stale')}</Alert>
      ) : null}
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
            {review.note === undefined ? null : <Text>{review.note}</Text>}
          </ChangeReview>
        </div>
      )}
      <section
        aria-labelledby="role-details-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="role-details-heading">
          {t('admin.realm-roles.details')}
        </Heading>
        <KeyValueList
          aria-labelledby="role-details-heading"
          items={[
            {
              key: 'id',
              label: t('admin.realm-roles.field.id'),
              value: held.id,
              mono: true,
            },
            {
              key: 'name',
              label: t('admin.realm-roles.field.name'),
              value: held.name,
              mono: true,
            },
            {
              key: 'kind',
              label: t('admin.realm-roles.field.kind'),
              value: roleKind(held),
            },
            {
              key: 'description',
              label: t('admin.realm-roles.field.description'),
              value:
                held.description ?? t('admin.realm-roles.description.none'),
            },
            {
              key: 'created',
              label: t('admin.realm-roles.field.created'),
              value: time(held.createdAt),
            },
            {
              key: 'updated',
              label: t('admin.realm-roles.field.updated'),
              value: time(held.updatedAt),
            },
          ]}
        />
        {held.client_id === null ? (
          <p>
            <a
              href={usersHref(view, '/users', { role: held.id })}
              className="text-primary-text underline underline-offset-4"
            >
              {t('admin.realm-roles.holders')}
            </a>
          </p>
        ) : null}
      </section>
      <RoleForm
        heading={t('admin.realm-roles.update.heading')}
        initial={{
          name: held.name,
          description: held.description ?? '',
          clientId: held.client_id ?? '',
        }}
        creating={false}
        locked={review !== null || !versioned}
        onReview={reviewUpdate}
      />
      <section
        aria-labelledby="role-delete-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="role-delete-heading">
          {t('admin.realm-roles.delete.heading')}
        </Heading>
        <Text>{t('admin.realm-roles.delete.body')}</Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={review !== null || !versioned}
            onClick={() => setConfirming(true)}
          >
            {t('admin.realm-roles.delete.open')}
          </Button>
        </div>
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.realm-roles.delete.confirm-title', {
            role: held.name,
          })}
          phrase={held.name}
          confirmLabel={t('admin.realm-roles.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.realm-roles.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function RoleDoneNotice({
  done,
}: {
  readonly done: Exclude<RolesDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return (
        <ChangeOutcome>{t('admin.realm-roles.done.created')}</ChangeOutcome>
      );
    case 'updated':
      return (
        <ChangeOutcome>{t('admin.realm-roles.done.updated')}</ChangeOutcome>
      );
  }
}
