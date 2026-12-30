import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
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
  type GroupMember,
  groupMemberOf,
  MemberMarks,
  memberPhrase,
  useMemberFields,
} from '../../components/group-members';
import {
  GroupRequiredActions,
  RequiredActionJob,
} from '../../components/required-actions';
import {
  attributesOf,
  byRoleOrder,
  type GroupDraft,
  groupDraftOf,
  GroupForm,
  groupPath,
  PickForm,
  useGroupFields,
  useRoleLabel,
} from '../../components/roles-groups';
import { userPath, usersHref } from '../../components/users';
import type { ConsoleView } from '../../server/console-data';
import {
  type GroupsDone,
  type GroupView,
  loadGroup,
} from '../../server/roles-groups';
import { useConsoleView } from '../_signed-in';

const group = createServerOnlyFn(loadGroup);

/**
 * A group's page, `/groups/<id>` (#683, ADR-020 §2 D): its settings, the
 * roles it carries, its members and the member picker, and its deletion.
 * Every change is a security operation, through its diff and the step-up: a
 * group gives every member the roles it carries.
 *
 * - The settings form changes its name, description, attributes and whether
 *   it is a default group, naming the group's version as the page read it
 *   (`If-Match`), so a change made since is refused, never overwritten.
 * - A role is added from the realm's roles, or taken away, one at a time.
 * - The member picker searches the realm's accounts (`?q=`, a `GET` form, so
 *   its results have an address) and adds one; a member is taken out from the
 *   list. Members are a page at a time, newest first.
 * - Deleting it, behind a typed confirmation, takes its roles from its
 *   members; the accounts stay.
 * - An action is required of every member (#700): the action picked, a
 *   confirmation, then its diff. It is a write, which runs at once, as a job
 *   the admin API runs in batches; the page loads again on the job
 *   (`?job=<id>`), whose state and counts it shows as read once, with a link
 *   that reads them again.
 *
 * An assignment names the state as it is (`*`): its approval binds the state
 * it was filed against. Once a change ran, the page loads again (`?done=`).
 */
export const Route = createFileRoute('/_signed-in/groups_/$groupId')({
  loader: ({ params }) => group(params.groupId),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.groups.group.title')
          ),
        },
      ],
    };
  },
  component: GroupPage,
});

function GroupPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="groups">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/groups')}>
            {t('admin.groups.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <GroupScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="group-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="group-heading"
              heading={t('admin.groups.not-found.heading')}
              body={t('admin.groups.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="group-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="group-heading">
              {t('admin.groups.group.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.groups.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownGroup = Extract<GroupView, { readonly kind: 'shown' }>;

interface GroupReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: GroupsDone;
  readonly note?: string;
}

function GroupScreen({
  data,
  view,
}: {
  readonly data: ShownGroup;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const roleLabel = useRoleLabel();
  const groupFields = useGroupFields();
  const { group: held, etag } = data;
  const [review, setReview] = useState<GroupReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [moved, setMoved] = useState(false);
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review !== null) reviewRef.current?.focus();
  }, [review]);
  const versioned = etag !== null && !moved;
  const busy = review !== null;
  const realmId = data.realm.id;
  const path = { realmId, groupId: held.id };
  const carried = [...held.roles].sort(byRoleOrder);
  const carriedLabels = carried.map(roleLabel);
  // The page as it stands, with the member picker's search kept: a change from its results reloads it.
  const here = (query: Readonly<Record<string, string>> = {}) =>
    usersHref(view, groupPath(held.id), query);

  const done = useCallback(
    (result: DoneResult) => {
      if (review === null) return;
      if (review.done === 'job-started') {
        // The page loads again on the job it started, or on the one that runs already.
        const jobId = (result.data as { id?: unknown } | null | undefined)?.id;
        window.location.assign(
          usersHref(view, groupPath(held.id), {
            ...(typeof jobId === 'string' ? { job: jobId } : {}),
            done: 'job-started',
          })
        );
        return;
      }
      window.location.assign(
        review.done === 'deleted'
          ? usersHref(view, '/groups', { done: 'deleted' })
          : usersHref(view, groupPath(held.id), {
              ...(data.search === null ? {} : { q: data.search.q }),
              done: review.done,
            })
      );
    },
    [review, view, held.id, data.search]
  );

  const refused = useCallback((result: RefusedResult) => {
    if (result.status !== 412) return;
    setMoved(true);
    setReview(null);
  }, []);

  const reviewSettings = (draft: GroupDraft) => {
    const before = groupDraftOf(held);
    const fields = groupFields(before, draft);
    if (fields.length === 0) return false;
    const body: Record<string, unknown> = {};
    if (draft.name !== before.name) body['name'] = draft.name;
    if (draft.description !== before.description) {
      body['description'] = draft.description === '' ? null : draft.description;
    }
    if (draft.isDefault !== before.isDefault) body['default'] = draft.isDefault;
    if (fields.some((field) => field.path.startsWith('attributes.'))) {
      // Merge-patch replaces the attributes whole: the form holds every one of them.
      body['attributes'] = attributesOf(draft);
    }
    setReview({
      heading: t('admin.groups.update.review'),
      done: 'updated',
      note:
        draft.isDefault && !before.isDefault
          ? t('admin.groups.update.default-effect')
          : undefined,
      change: describedChange(
        'groups.update',
        { path, headers: { 'if-match': etag ?? '' }, body },
        data.security,
        fields
      ),
    });
    return true;
  };

  const reviewRole = (roleId: string, carry: boolean) => {
    const role =
      carried.find((entry) => entry.id === roleId) ??
      data.roles?.find((entry) => entry.id === roleId);
    if (role === undefined) return;
    const after = carry
      ? [...carried, role].sort(byRoleOrder).map(roleLabel)
      : carried.filter((entry) => entry.id !== roleId).map(roleLabel);
    setReview({
      heading: carry
        ? t('admin.groups.roles.add-review')
        : t('admin.groups.roles.remove-review'),
      done: carry ? 'role-added' : 'role-removed',
      note: carry
        ? t('admin.groups.roles.add-effect', { role: roleLabel(role) })
        : t('admin.groups.roles.remove-effect', { role: roleLabel(role) }),
      change: describedChange(
        carry ? 'groups.roles.assign' : 'groups.roles.remove',
        { path: { ...path, roleId }, headers: { 'if-match': '*' } },
        data.security,
        [
          {
            path: 'roles',
            label: t('admin.groups.field.roles'),
            before: carriedLabels,
            after,
            // Every member gains the role, or loses what the group gave it.
            direction: carry ? 'loosening' : 'tightening',
          },
        ]
      ),
    });
  };

  const memberFields = useMemberFields();
  const reviewMember = (member: GroupMember, add: boolean) => {
    setReview({
      heading: add
        ? t('admin.groups.members.add-review')
        : t('admin.groups.members.remove-review'),
      done: add ? 'member-added' : 'member-removed',
      note:
        carried.length === 0
          ? undefined
          : add
            ? t('admin.groups.members.add-effect', {
                role: carriedLabels.join(', '),
              })
            : t('admin.groups.members.remove-effect', {
                role: carriedLabels.join(', '),
              }),
      change: describedChange(
        add ? 'groups.members.add' : 'groups.members.remove',
        { path: { ...path, userId: member.id }, headers: { 'if-match': '*' } },
        data.security,
        memberFields(member, add)
      ),
    });
  };

  const reviewDelete = () => {
    setConfirming(false);
    setReview({
      heading: t('admin.groups.delete.review'),
      done: 'deleted',
      note: t('admin.groups.delete.body'),
      change: describedChange(
        'groups.delete',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'group',
            label: t('admin.groups.diff.group'),
            before: held.name,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
    });
  };

  // The members, counted when the page read them all: the job's diff says how many it asks.
  const memberCount =
    data.members !== null && data.membersFirstPage && data.membersNext === null
      ? data.members.length
      : null;

  const offered = (data.roles ?? [])
    .filter((role) => !carried.some((entry) => entry.id === role.id))
    .sort(byRoleOrder);
  const attributes = Object.entries(held.attributes).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0
  );
  return (
    <section aria-labelledby="group-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="group-heading"
        heading={held.name}
        body={t('admin.groups.group.body', { realm: data.realm.name })}
      />
      {data.done === null ? null : <GroupDoneNotice done={data.done} />}
      {moved ? (
        <Alert variant="warning">
          {t('admin.groups.moved')}{' '}
          <a href={here()}>{t('admin.users.moved-action')}</a>
        </Alert>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.groups.stale')}</Alert>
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
      {data.job === null || data.jobId === null ? null : (
        <RequiredActionJob
          job={data.job}
          subject={view.subject}
          againHref={here({ job: data.jobId })}
        />
      )}
      <section
        aria-labelledby="group-details-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="group-details-heading">
          {t('admin.groups.details')}
        </Heading>
        <KeyValueList
          aria-labelledby="group-details-heading"
          items={[
            {
              key: 'id',
              label: t('admin.groups.field.id'),
              value: held.id,
              mono: true,
            },
            {
              key: 'description',
              label: t('admin.groups.field.description'),
              value:
                held.description ?? t('admin.realm-roles.description.none'),
            },
            {
              key: 'default',
              label: t('admin.groups.field.default'),
              value: held.default
                ? t('admin.groups.default.yes')
                : t('admin.groups.default.no'),
            },
            {
              key: 'attributes',
              label: t('admin.groups.field.attributes'),
              value:
                attributes.length === 0 ? (
                  t('admin.groups.attributes.none')
                ) : (
                  <ul className="flex flex-col gap-1">
                    {attributes.map(([name, value]) => (
                      <li key={name}>
                        <code className="font-mono">{name}</code>{' '}
                        <span className="break-all">{value}</span>
                      </li>
                    ))}
                  </ul>
                ),
            },
            {
              key: 'created',
              label: t('admin.groups.field.created'),
              value: time(held.createdAt),
            },
            {
              key: 'updated',
              label: t('admin.groups.field.updated'),
              value: time(held.updatedAt),
            },
          ]}
        />
      </section>
      <section
        aria-labelledby="group-roles-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="group-roles-heading">
          {t('admin.groups.roles.heading')}
        </Heading>
        <Text>{t('admin.groups.roles.body')}</Text>
        {carried.length === 0 ? (
          <Text>{t('admin.groups.roles.none')}</Text>
        ) : (
          <ul
            className="flex flex-col gap-2"
            aria-labelledby="group-roles-heading"
          >
            {carried.map((role) => (
              <li
                key={role.id}
                className="flex flex-wrap items-center justify-between gap-2"
                data-carried={role.id}
              >
                <a
                  href={usersHref(
                    view,
                    `/roles/${encodeURIComponent(role.id)}`
                  )}
                  className="text-primary-text font-mono break-all underline underline-offset-4"
                >
                  {roleLabel(role)}
                </a>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => reviewRole(role.id, false)}
                  aria-label={t('admin.groups.roles.remove-label', {
                    role: roleLabel(role),
                  })}
                >
                  {t('admin.groups.roles.remove')}
                </Button>
              </li>
            ))}
          </ul>
        )}
        {data.roles === null ? (
          <Text>{t('admin.groups.roles.unreadable')}</Text>
        ) : data.roles.length === 0 ? (
          <Text>{t('admin.users.roles.realm-none')}</Text>
        ) : offered.length === 0 ? (
          <Text>{t('admin.groups.roles.all-carried')}</Text>
        ) : (
          <PickForm
            label={t('admin.groups.roles.add')}
            help={t('admin.groups.roles.add-help')}
            options={offered.map((role) => ({
              value: role.id,
              label: roleLabel(role),
            }))}
            locked={busy}
            onReview={(roleId) => reviewRole(roleId, true)}
          />
        )}
      </section>
      <Members data={data} view={view} busy={busy} onRemove={reviewMember} />
      <MemberPicker data={data} view={view} busy={busy} onAdd={reviewMember} />
      <GroupRequiredActions
        groupName={held.name}
        security={data.security}
        realmId={realmId}
        groupId={held.id}
        memberCount={memberCount}
        busy={busy}
        onReview={(job) => setReview({ ...job, done: 'job-started' })}
      />
      <GroupForm
        heading={t('admin.groups.update.heading')}
        initial={groupDraftOf(held)}
        locked={busy || !versioned}
        onReview={reviewSettings}
      />
      <section
        aria-labelledby="group-delete-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="group-delete-heading">
          {t('admin.groups.delete.heading')}
        </Heading>
        <Text>{t('admin.groups.delete.body')}</Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={busy || !versioned}
            onClick={() => setConfirming(true)}
          >
            {t('admin.groups.delete.open')}
          </Button>
        </div>
      </section>
      {confirming ? (
        <ConfirmDialog
          title={t('admin.groups.delete.confirm-title', { group: held.name })}
          phrase={held.name}
          confirmLabel={t('admin.groups.delete.confirm')}
          onConfirm={reviewDelete}
          onCancel={() => setConfirming(false)}
        >
          <p>{t('admin.groups.delete.body')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** The group's members, a page at a time, newest first: each links to its account and is taken out from here. */
function Members({
  data,
  view,
  busy,
  onRemove,
}: {
  readonly data: ShownGroup;
  readonly view: ConsoleView;
  readonly busy: boolean;
  readonly onRemove: (member: GroupMember, add: false) => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const next =
    data.membersNext === null
      ? null
      : usersHref(view, groupPath(data.group.id), {
          ...(data.search === null ? {} : { q: data.search.q }),
          cursor: data.membersNext,
        });
  return (
    <section
      aria-labelledby="group-members-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="group-members-heading">
        {t('admin.groups.members.heading')}
      </Heading>
      {data.members === null ? (
        <Text>{t('admin.groups.members.unreadable')}</Text>
      ) : data.members.length === 0 ? (
        <Text data-empty>
          {data.membersFirstPage
            ? t('admin.groups.members.none')
            : t('admin.groups.members.page-empty')}
        </Text>
      ) : (
        <ul
          className="flex flex-col gap-2"
          aria-labelledby="group-members-heading"
        >
          {data.members.map((member) => {
            const named = groupMemberOf(member.userId, member.account);
            return (
              <li
                key={member.userId}
                className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                data-member={member.userId}
              >
                <span className="flex min-w-0 flex-col gap-0.5">
                  <a
                    href={usersHref(view, userPath(member.userId), {
                      tab: 'groups',
                    })}
                    className="text-primary-text break-all underline underline-offset-4"
                  >
                    {named.label}
                  </a>
                  <MemberMarks member={named} />
                  <Text as="span" size="sm" tone="muted">
                    {t('admin.groups.members.added', {
                      time: time(member.addedAt),
                    })}
                  </Text>
                </span>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => onRemove(named, false)}
                  aria-label={t('admin.groups.members.remove-label', {
                    person: memberPhrase(named),
                  })}
                >
                  {t('admin.groups.members.remove')}
                </Button>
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

/**
 * The member picker: a `GET` form that searches the realm's accounts by name
 * or address, and the accounts it found, each added from here. An account
 * that belongs to the group already is marked, and offers nothing.
 */
function MemberPicker({
  data,
  view,
  busy,
  onAdd,
}: {
  readonly data: ShownGroup;
  readonly view: ConsoleView;
  readonly busy: boolean;
  readonly onAdd: (member: GroupMember, add: true) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const search = data.search;
  return (
    <section aria-labelledby={`${id}-heading`} className="flex flex-col gap-3">
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.groups.picker.heading')}
      </Heading>
      <form
        method="get"
        action={groupPath(data.group.id)}
        role="search"
        aria-label={t('admin.groups.picker.label')}
        className="flex flex-col gap-3"
      >
        {view.selected.id === view.realm.id ? null : (
          <input type="hidden" name="realm" value={view.selected.id} />
        )}
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-q`}>{t('admin.groups.picker.query')}</Label>
          <Input
            id={`${id}-q`}
            name="q"
            type="search"
            defaultValue={search?.q ?? ''}
            autoComplete="off"
            spellCheck={false}
            maxLength={255}
            aria-describedby={`${id}-help`}
            className="sm:max-w-96"
          />
          <p id={`${id}-help`} className="text-muted-foreground text-sm">
            {t('admin.groups.picker.help')}
          </p>
        </div>
        <div>
          {/* A search loads the page again: not while a review is open, which it would drop. */}
          <Button type="submit" variant="outline" disabled={busy}>
            {t('admin.groups.picker.submit')}
          </Button>
        </div>
      </form>
      {search === null ? null : search.failed ? (
        <Text data-empty>{t('admin.groups.picker.failed')}</Text>
      ) : search.results.length === 0 ? (
        <Text data-empty>
          {t('admin.groups.picker.none', { phrase: search.q })}
        </Text>
      ) : (
        <>
          <ul
            className="flex flex-col gap-2"
            aria-label={t('admin.groups.picker.results')}
          >
            {search.results.map(({ account, member }) => {
              const named = groupMemberOf(account.id, account);
              return (
                <li
                  key={account.id}
                  className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                  data-found={account.id}
                >
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <span className="break-all">{named.label}</span>
                    <MemberMarks member={named} />
                  </span>
                  {member === true ? (
                    <Text as="span" size="sm" tone="muted">
                      {t('admin.groups.picker.member')}
                    </Text>
                  ) : (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={busy}
                      onClick={() => onAdd(named, true)}
                      aria-label={t('admin.groups.picker.add-label', {
                        person: memberPhrase(named),
                      })}
                    >
                      {t('admin.groups.picker.add')}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
          {search.more ? <Text>{t('admin.groups.picker.more')}</Text> : null}
        </>
      )}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function GroupDoneNotice({
  done,
}: {
  readonly done: Exclude<GroupsDone, 'deleted'>;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'created':
      return <ChangeOutcome>{t('admin.groups.done.created')}</ChangeOutcome>;
    case 'updated':
      return <ChangeOutcome>{t('admin.groups.done.updated')}</ChangeOutcome>;
    case 'role-added':
      return <ChangeOutcome>{t('admin.groups.done.role-added')}</ChangeOutcome>;
    case 'role-removed':
      return (
        <ChangeOutcome>{t('admin.groups.done.role-removed')}</ChangeOutcome>
      );
    case 'member-added':
      return (
        <ChangeOutcome>{t('admin.groups.done.member-added')}</ChangeOutcome>
      );
    case 'member-removed':
      return (
        <ChangeOutcome>{t('admin.groups.done.member-removed')}</ChangeOutcome>
      );
    case 'job-started':
      return (
        <ChangeOutcome>{t('admin.groups.done.job-started')}</ChangeOutcome>
      );
  }
}
