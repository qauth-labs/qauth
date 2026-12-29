import {
  Button,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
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
  type RoleDraft,
  RoleForm,
  rolePath,
  useRoleKind,
} from '../../components/roles-groups';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { loadRoles, type RolesView } from '../../server/roles-groups';
import { useConsoleView } from '../_signed-in';

const roles = createServerOnlyFn(loadRoles);

/**
 * The roles page, `/roles` (#683, ADR-020 §2 D): the realm's roles, realm
 * roles and client roles, newest first, a page at a time, narrowed to one
 * client's roles by a `GET` form. Each links to its page, where it is changed
 * and deleted. A new role is a write, through its diff: a role no account
 * holds asserts nothing in a token. No role holds another: there are no
 * composite roles.
 */
export const Route = createFileRoute('/_signed-in/roles')({
  loader: () => roles(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.realm-roles.title')),
        },
      ],
    };
  },
  component: RolesPage,
});

function RolesPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="roles">
      <section
        aria-labelledby="realm-roles-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="realm-roles-heading"
          heading={t('admin.realm-roles.heading')}
          body={t('admin.realm-roles.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <RolesScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realm-roles.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownRoles = Extract<RolesView, { readonly kind: 'shown' }>;

type Editing =
  | { readonly kind: 'create'; readonly draft: RoleDraft }
  | {
      readonly kind: 'review';
      readonly draft: RoleDraft;
      readonly change: ProposedChange;
    };

const NO_ROLE: RoleDraft = { name: '', description: '', clientId: '' };

function RolesScreen({
  data,
  view,
}: {
  readonly data: ShownRoles;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const [editing, setEditing] = useState<Editing | null>(null);
  // The review takes the focus when it opens.
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editing?.kind === 'review') reviewRef.current?.focus();
  }, [editing?.kind]);

  const done = useCallback(
    (result: DoneResult) => {
      const created = result.data as { readonly id?: unknown } | null;
      // The new role's page, as the admin API now holds it.
      window.location.assign(
        typeof created?.id === 'string'
          ? usersHref(view, rolePath(created.id), { done: 'created' })
          : usersHref(view, '/roles')
      );
    },
    [view]
  );

  const reviewCreate = (draft: RoleDraft): boolean => {
    const fields: DescribedField[] = [
      {
        path: 'name',
        label: t('admin.realm-roles.field.name'),
        before: null,
        after: draft.name,
        direction: 'neutral',
      },
      {
        path: 'client',
        label: t('admin.realm-roles.field.kind'),
        before: null,
        after:
          draft.clientId === ''
            ? t('admin.realm-roles.kind.realm')
            : t('admin.realm-roles.kind.client', { client: draft.clientId }),
        direction: 'neutral',
      },
      ...(draft.description === ''
        ? []
        : [
            {
              path: 'description',
              label: t('admin.realm-roles.field.description'),
              before: null,
              after: draft.description,
              direction: 'neutral' as const,
            },
          ]),
    ];
    setEditing({
      kind: 'review',
      draft,
      change: describedChange(
        'roles.create',
        {
          path: { realmId: data.realm.id },
          body: {
            name: draft.name,
            ...(draft.description === ''
              ? {}
              : { description: draft.description }),
            ...(draft.clientId === '' ? {} : { client_id: draft.clientId }),
          },
        },
        data.security,
        fields
      ),
    });
    return true;
  };

  const filtered = data.clientId !== null;
  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.realm-roles.done.deleted')}</ChangeOutcome>
      ) : null}
      {editing?.kind === 'review' ? (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={t('admin.realm-roles.create.review')}
            change={editing.change}
            csrf={view.csrf}
            onCancel={() =>
              setEditing({ kind: 'create', draft: editing.draft })
            }
            onDone={done}
          >
            <Text>{t('admin.realm-roles.create.effect')}</Text>
          </ChangeReview>
        </div>
      ) : null}
      {editing?.kind === 'create' ? (
        <RoleForm
          heading={t('admin.realm-roles.create.heading')}
          initial={editing.draft}
          creating
          locked={false}
          onReview={reviewCreate}
          onCancel={() => setEditing(null)}
        />
      ) : null}
      {editing === null ? (
        <div>
          <Button
            type="button"
            onClick={() => setEditing({ kind: 'create', draft: NO_ROLE })}
          >
            {t('admin.realm-roles.create.open')}
          </Button>
        </div>
      ) : null}
      {data.roles.length === 0 &&
      !filtered &&
      data.firstPage &&
      data.nextCursor === null ? (
        <section
          aria-labelledby="realm-roles-empty-heading"
          className="flex flex-col gap-2"
        >
          <Heading level={2} id="realm-roles-empty-heading">
            {t('admin.realm-roles.empty.heading')}
          </Heading>
          <Text>
            {t('admin.realm-roles.empty.body', { realm: data.realm.name })}
          </Text>
        </section>
      ) : (
        <>
          <ClientFilter data={data} view={view} />
          <RoleList data={data} view={view} />
        </>
      )}
    </>
  );
}

/** The client filter: a `GET` form to this page, so the list it shows has an address. */
function ClientFilter({
  data,
  view,
}: {
  readonly data: ShownRoles;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <form
      method="get"
      action="/roles"
      role="search"
      aria-label={t('admin.realm-roles.filter.label')}
      className="flex flex-col gap-3"
    >
      {view.selected.id === view.realm.id ? null : (
        <input type="hidden" name="realm" value={view.selected.id} />
      )}
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={id}>{t('admin.realm-roles.filter.client')}</Label>
        <Input
          id={id}
          name="client_id"
          defaultValue={data.clientId ?? ''}
          autoComplete="off"
          spellCheck={false}
          maxLength={255}
          aria-describedby={`${id}-help`}
          className="font-mono sm:max-w-96"
        />
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {t('admin.realm-roles.filter.help')}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Button type="submit" variant="outline">
          {t('admin.realm-roles.filter.submit')}
        </Button>
        {data.clientId === null ? null : (
          <Link href={usersHref(view, '/roles')}>
            {t('admin.realm-roles.filter.clear')}
          </Link>
        )}
      </div>
    </form>
  );
}

/** The roles of the page, each a card that links to the role's page. */
function RoleList({
  data,
  view,
}: {
  readonly data: ShownRoles;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const roleKind = useRoleKind();
  const listId = useId();
  const next =
    data.nextCursor === null
      ? null
      : usersHref(view, '/roles', {
          ...(data.clientId === null ? {} : { client_id: data.clientId }),
          cursor: data.nextCursor,
        });
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.realm-roles.list')}
      </Heading>
      {data.roles.length === 0 ? (
        <Text data-empty>
          {data.clientId === null
            ? t('admin.realm-roles.empty.page')
            : t('admin.realm-roles.empty.filtered', { client: data.clientId })}
        </Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {data.roles.map((role) => {
            const headingId = `${listId}-${role.id}`;
            return (
              <li key={role.id}>
                <Card className="flex flex-col gap-3 p-4" data-role={role.id}>
                  <Heading
                    level={3}
                    id={headingId}
                    className="font-mono text-base break-all"
                  >
                    <a
                      href={usersHref(view, rolePath(role.id))}
                      className="text-primary-text underline underline-offset-4"
                    >
                      {role.name}
                    </a>
                  </Heading>
                  <KeyValueList
                    aria-labelledby={headingId}
                    items={[
                      {
                        key: 'kind',
                        label: t('admin.realm-roles.field.kind'),
                        value: roleKind(role),
                      },
                      {
                        key: 'description',
                        label: t('admin.realm-roles.field.description'),
                        value:
                          role.description ??
                          t('admin.realm-roles.description.none'),
                      },
                      {
                        key: 'updated',
                        label: t('admin.realm-roles.field.updated'),
                        value: time(role.updatedAt),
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
