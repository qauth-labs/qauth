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
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import {
  attributesOf,
  type GroupDraft,
  groupDraftOf,
  GroupForm,
  groupPath,
  useGroupFields,
  useRoleLabel,
} from '../../components/roles-groups';
import { usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import { type GroupsView, loadGroups } from '../../server/roles-groups';
import { useConsoleView } from '../_signed-in';

const groups = createServerOnlyFn(loadGroups);

/**
 * The groups page, `/groups` (#683, ADR-020 §2 D): the realm's flat groups,
 * newest first, each with the roles it carries, and a new group, through its
 * diff and the step-up: a group carries roles to its members, and a default
 * group to every account created from then on, so its creation is a security
 * operation. A group holds no group: groups are flat.
 */
export const Route = createFileRoute('/_signed-in/groups')({
  loader: () => groups(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.groups.title')) },
      ],
    };
  },
  component: GroupsPage,
});

function GroupsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="groups">
      <section aria-labelledby="groups-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="groups-heading"
          heading={t('admin.groups.heading')}
          body={t('admin.groups.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <GroupsScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.groups.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type ShownGroups = Extract<GroupsView, { readonly kind: 'shown' }>;

type Editing =
  | { readonly kind: 'create'; readonly draft: GroupDraft }
  | {
      readonly kind: 'review';
      readonly draft: GroupDraft;
      readonly change: ProposedChange;
    };

function GroupsScreen({
  data,
  view,
}: {
  readonly data: ShownGroups;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const groupFields = useGroupFields();
  const [editing, setEditing] = useState<Editing | null>(null);
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (editing?.kind === 'review') reviewRef.current?.focus();
  }, [editing?.kind]);

  const done = useCallback(
    (result: DoneResult) => {
      const created = result.data as { readonly id?: unknown } | null;
      window.location.assign(
        typeof created?.id === 'string'
          ? usersHref(view, groupPath(created.id), { done: 'created' })
          : usersHref(view, '/groups')
      );
    },
    [view]
  );

  const reviewCreate = (draft: GroupDraft): boolean => {
    const attributes = attributesOf(draft);
    setEditing({
      kind: 'review',
      draft,
      change: describedChange(
        'groups.create',
        {
          path: { realmId: data.realm.id },
          body: {
            name: draft.name,
            ...(draft.description === ''
              ? {}
              : { description: draft.description }),
            ...(Object.keys(attributes).length === 0 ? {} : { attributes }),
            ...(draft.isDefault ? { default: true } : {}),
          },
        },
        data.security,
        groupFields(null, draft)
      ),
    });
    return true;
  };

  return (
    <>
      {data.done === 'deleted' ? (
        <ChangeOutcome>{t('admin.groups.done.deleted')}</ChangeOutcome>
      ) : null}
      {editing?.kind === 'review' ? (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={t('admin.groups.create.review')}
            change={editing.change}
            csrf={view.csrf}
            onCancel={() =>
              setEditing({ kind: 'create', draft: editing.draft })
            }
            onDone={done}
          >
            <Text>
              {editing.draft.isDefault
                ? t('admin.groups.create.default-effect')
                : t('admin.groups.create.effect')}
            </Text>
          </ChangeReview>
        </div>
      ) : null}
      {editing?.kind === 'create' ? (
        <GroupForm
          heading={t('admin.groups.create.heading')}
          initial={editing.draft}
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
              setEditing({ kind: 'create', draft: groupDraftOf(null) })
            }
          >
            {t('admin.groups.create.open')}
          </Button>
        </div>
      ) : null}
      {data.groups.length === 0 &&
      data.firstPage &&
      data.nextCursor === null ? (
        <section
          aria-labelledby="groups-empty-heading"
          className="flex flex-col gap-2"
        >
          <Heading level={2} id="groups-empty-heading">
            {t('admin.groups.empty.heading')}
          </Heading>
          <Text>
            {t('admin.groups.empty.body', { realm: data.realm.name })}
          </Text>
        </section>
      ) : (
        <GroupList data={data} view={view} />
      )}
    </>
  );
}

/** The groups of the page, each a card that links to the group's page. */
function GroupList({
  data,
  view,
}: {
  readonly data: ShownGroups;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const roleLabel = useRoleLabel();
  const listId = useId();
  const next =
    data.nextCursor === null
      ? null
      : usersHref(view, '/groups', { cursor: data.nextCursor });
  return (
    <section aria-labelledby={listId} className="flex flex-col gap-3">
      <Heading level={2} id={listId}>
        {t('admin.groups.list')}
      </Heading>
      {data.groups.length === 0 ? (
        <Text data-empty>{t('admin.groups.empty.page')}</Text>
      ) : (
        <ul className="flex flex-col gap-3">
          {data.groups.map((group) => {
            const headingId = `${listId}-${group.id}`;
            return (
              <li key={group.id}>
                <Card className="flex flex-col gap-3 p-4" data-group={group.id}>
                  <Heading
                    level={3}
                    id={headingId}
                    className="text-base break-all"
                  >
                    <a
                      href={usersHref(view, groupPath(group.id))}
                      className="text-primary-text underline underline-offset-4"
                    >
                      {group.name}
                    </a>
                  </Heading>
                  <KeyValueList
                    aria-labelledby={headingId}
                    items={[
                      {
                        key: 'description',
                        label: t('admin.groups.field.description'),
                        value:
                          group.description ??
                          t('admin.realm-roles.description.none'),
                      },
                      {
                        key: 'roles',
                        label: t('admin.groups.field.roles'),
                        value:
                          group.roles.length === 0
                            ? t('admin.groups.roles.none')
                            : group.roles.map(roleLabel).join(', '),
                      },
                      {
                        key: 'default',
                        label: t('admin.groups.field.default'),
                        value: group.default
                          ? t('admin.groups.default.yes')
                          : t('admin.groups.default.no'),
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
