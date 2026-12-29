import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { SecurityMap } from '../server/administration';
import type { AccessView } from '../server/roles-groups';
import { describedChange, ListFailureNotice } from './administration';
import {
  byRoleOrder,
  groupPath,
  PickForm,
  rolePath,
  useRoleLabel,
} from './roles-groups';
import type { UserReview } from './user-credentials';

/**
 * THE ROLES AND GROUPS TABS of an account's page (#683, ADR-020 §2 D). The
 * Roles tab shows every role the account holds, directly or through one of
 * its groups (`users.roles.list`), assigns a realm or client role directly
 * and removes a direct one; a role held through a group is taken away on the
 * group's page. The Groups tab shows the groups it belongs to, adds it to one
 * and takes it out of one. Each change is a security operation, through its
 * diff and the step-up: it changes what the account's tokens may carry once
 * a mapper (#703) carries roles into them. Each names the state as it is
 * (`*`): its approval binds the state it was filed against.
 */

interface AccessTabProps {
  readonly access: AccessView;
  readonly security: SecurityMap;
  readonly realmId: string;
  readonly userId: string;
  /** The page's link to another page of the realm, which keeps `?realm=`. */
  readonly href: (path: string) => string;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly busy: boolean;
  readonly onReview: (review: UserReview) => void;
}

/** The Roles tab: every role the account holds, and its direct roles' assignment and removal. */
export function RolesTab({
  access,
  security,
  realmId,
  userId,
  href,
  busy,
  onReview,
}: AccessTabProps) {
  const { t } = useTranslator();
  const roleLabel = useRoleLabel();
  if (access.kind !== 'shown') {
    return (
      <section
        aria-labelledby="user-roles-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-roles-heading">
          {t('admin.users.roles.heading')}
        </Heading>
        <ListFailureNotice
          failure={access}
          refused={t('admin.users.roles.refused')}
        />
      </section>
    );
  }
  const held = [...access.access.roles].sort(byRoleOrder);
  const direct = held.filter((role) => role.direct);
  const directLabels = direct.map(roleLabel);
  const groupName = (groupId: string) =>
    access.access.groups.find((group) => group.id === groupId)?.name ?? groupId;

  const review = (
    role: AdminSchemas.AdminRealmRoleReference,
    assign: boolean
  ) => {
    const after = assign
      ? [...direct, role].sort(byRoleOrder).map(roleLabel)
      : direct.filter((entry) => entry.id !== role.id).map(roleLabel);
    const through = held.find((entry) => entry.id === role.id)?.groups ?? [];
    onReview({
      heading: assign
        ? t('admin.users.roles.assign-review')
        : t('admin.users.roles.remove-review'),
      done: assign ? 'role-assigned' : 'role-removed',
      note:
        !assign && through.length > 0
          ? t('admin.users.roles.still-held', {
              group: through.map(groupName).join(', '),
            })
          : undefined,
      change: describedChange(
        assign ? 'users.roles.assign' : 'users.roles.remove',
        {
          path: { realmId, userId, roleId: role.id },
          headers: { 'if-match': '*' },
        },
        security,
        [
          {
            path: 'roles',
            label: t('admin.users.roles.direct'),
            before: directLabels,
            after,
            direction: assign ? 'loosening' : 'tightening',
          },
        ]
      ),
    });
  };

  const offered = (access.roles ?? [])
    .filter((role) => !direct.some((entry) => entry.id === role.id))
    .sort(byRoleOrder);
  return (
    <>
      <section
        aria-labelledby="user-roles-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-roles-heading">
          {t('admin.users.roles.heading')}
        </Heading>
        <Text>{t('admin.users.roles.body')}</Text>
        {held.length === 0 ? (
          <Text>{t('admin.users.roles.none')}</Text>
        ) : (
          <ul
            className="flex flex-col gap-2"
            aria-labelledby="user-roles-heading"
          >
            {held.map((role) => (
              <li
                key={role.id}
                className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                data-held={role.id}
                data-direct={String(role.direct)}
              >
                <span className="flex min-w-0 flex-col gap-0.5">
                  <a
                    href={href(rolePath(role.id))}
                    className="text-primary-text font-mono break-all underline underline-offset-4"
                  >
                    {roleLabel(role)}
                  </a>
                  <Text as="span" size="sm" tone="muted">
                    {role.direct && role.groups.length > 0
                      ? t('admin.users.roles.direct-and-through', {
                          group: role.groups.map(groupName).join(', '),
                        })
                      : role.direct
                        ? t('admin.users.roles.directly')
                        : t('admin.users.roles.through', {
                            group: role.groups.map(groupName).join(', '),
                          })}
                  </Text>
                </span>
                {role.direct ? (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() => review(role, false)}
                    aria-label={t('admin.users.roles.remove-label', {
                      role: roleLabel(role),
                    })}
                  >
                    {t('admin.users.roles.remove')}
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section
        aria-labelledby="user-roles-assign-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-roles-assign-heading">
          {t('admin.users.roles.assign-heading')}
        </Heading>
        {access.roles === null ? (
          <Text>{t('admin.users.roles.unreadable')}</Text>
        ) : access.roles.length === 0 ? (
          <Text>{t('admin.users.roles.realm-none')}</Text>
        ) : offered.length === 0 ? (
          <Text>{t('admin.users.roles.all-held')}</Text>
        ) : (
          <PickForm
            label={t('admin.users.roles.assign')}
            help={t('admin.users.roles.assign-help')}
            options={offered.map((role) => ({
              value: role.id,
              label: roleLabel(role),
            }))}
            locked={busy}
            onReview={(roleId) => {
              const role = offered.find((entry) => entry.id === roleId);
              if (role !== undefined) review(role, true);
            }}
          />
        )}
      </section>
    </>
  );
}

/** The Groups tab: the groups the account belongs to, and joining and leaving one. */
export function GroupsTab({
  access,
  security,
  realmId,
  userId,
  href,
  busy,
  onReview,
}: AccessTabProps) {
  const { t } = useTranslator();
  const roleLabel = useRoleLabel();
  if (access.kind !== 'shown') {
    return (
      <section
        aria-labelledby="user-groups-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-groups-heading">
          {t('admin.users.groups.heading')}
        </Heading>
        <ListFailureNotice
          failure={access}
          refused={t('admin.users.roles.refused')}
        />
      </section>
    );
  }
  const memberOf = access.access.groups;
  const names = memberOf.map((group) => group.name);
  const byName = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  // The roles each group gives, as `users.roles.list` says the account holds them through it.
  const rolesThrough = (groupId: string) =>
    access.access.roles.filter((role) => role.groups.includes(groupId));
  const carriedBy = (groupId: string) =>
    access.groups?.find((group) => group.id === groupId)?.roles ?? null;

  // What joining or leaving gives or takes, as the group carries it.
  const groupNote = (groupId: string, join: boolean): string | undefined => {
    const roles = join ? carriedBy(groupId) : rolesThrough(groupId);
    if (roles === null || roles.length === 0) return undefined;
    const role = [...roles].sort(byRoleOrder).map(roleLabel).join(', ');
    return join
      ? t('admin.users.groups.join-effect', { role })
      : t('admin.users.groups.leave-effect', { role });
  };

  const review = (
    group: { readonly id: string; readonly name: string },
    join: boolean
  ) => {
    onReview({
      heading: join
        ? t('admin.users.groups.join-review')
        : t('admin.users.groups.leave-review'),
      done: join ? 'group-joined' : 'group-left',
      note: groupNote(group.id, join),
      change: describedChange(
        join ? 'groups.members.add' : 'groups.members.remove',
        {
          path: { realmId, groupId: group.id, userId },
          headers: { 'if-match': '*' },
        },
        security,
        [
          {
            path: 'groups',
            label: t('admin.users.groups.field'),
            before: [...names].sort(byName),
            after: join
              ? [...names, group.name].sort(byName)
              : names.filter((name) => name !== group.name).sort(byName),
            direction: join ? 'loosening' : 'tightening',
          },
        ]
      ),
    });
  };

  const offered = (access.groups ?? [])
    .filter((group) => !memberOf.some((entry) => entry.id === group.id))
    .sort((a, b) => byName(a.name, b.name));
  return (
    <GroupsTabBody
      memberOf={memberOf}
      offered={offered}
      unreadable={access.groups === null}
      realmHasNone={access.groups?.length === 0}
      rolesThrough={rolesThrough}
      carriedBy={carriedBy}
      href={href}
      busy={busy}
      onReview={review}
    />
  );
}

function GroupsTabBody({
  memberOf,
  offered,
  unreadable,
  realmHasNone,
  rolesThrough,
  carriedBy,
  href,
  busy,
  onReview,
}: {
  readonly memberOf: AdminSchemas.AdminAccountAccess['groups'];
  readonly offered: readonly AdminSchemas.AdminGroup[];
  readonly unreadable: boolean;
  /** Whether the realm holds no group at all. */
  readonly realmHasNone: boolean;
  readonly rolesThrough: (
    groupId: string
  ) => readonly AdminSchemas.AdminHeldRole[];
  readonly carriedBy: (
    groupId: string
  ) => readonly AdminSchemas.AdminRealmRoleReference[] | null;
  readonly href: (path: string) => string;
  readonly busy: boolean;
  readonly onReview: (
    group: { readonly id: string; readonly name: string },
    join: boolean
  ) => void;
}) {
  const { t } = useTranslator();
  const roleLabel = useRoleLabel();
  const sorted = [...memberOf].sort((a, b) =>
    a.name < b.name ? -1 : a.name > b.name ? 1 : 0
  );
  return (
    <>
      <section
        aria-labelledby="user-groups-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-groups-heading">
          {t('admin.users.groups.heading')}
        </Heading>
        <Text>{t('admin.users.groups.body')}</Text>
        {sorted.length === 0 ? (
          <Text>{t('admin.users.groups.none')}</Text>
        ) : (
          <ul
            className="flex flex-col gap-2"
            aria-labelledby="user-groups-heading"
          >
            {sorted.map((group) => {
              const roles = [...rolesThrough(group.id)].sort(byRoleOrder);
              return (
                <li
                  key={group.id}
                  className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
                  data-member-of={group.id}
                >
                  <span className="flex min-w-0 flex-col gap-0.5">
                    <a
                      href={href(groupPath(group.id))}
                      className="text-primary-text break-all underline underline-offset-4"
                    >
                      {group.name}
                    </a>
                    <Text as="span" size="sm" tone="muted">
                      {roles.length === 0
                        ? t('admin.users.groups.no-roles')
                        : t('admin.users.groups.roles', {
                            role: roles.map(roleLabel).join(', '),
                          })}
                    </Text>
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={busy}
                    onClick={() => onReview(group, false)}
                    aria-label={t('admin.users.groups.leave-label', {
                      group: group.name,
                    })}
                  >
                    {t('admin.users.groups.leave')}
                  </Button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
      <section
        aria-labelledby="user-groups-join-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-groups-join-heading">
          {t('admin.users.groups.join-heading')}
        </Heading>
        {unreadable ? (
          <Text>{t('admin.users.groups.unreadable')}</Text>
        ) : realmHasNone ? (
          <Text>{t('admin.users.groups.realm-none')}</Text>
        ) : offered.length === 0 ? (
          <Text>{t('admin.users.groups.all-joined')}</Text>
        ) : (
          <PickForm
            label={t('admin.users.groups.join')}
            help={t('admin.users.groups.join-help')}
            options={offered.map((group) => {
              const carried = carriedBy(group.id);
              return {
                value: group.id,
                label:
                  carried === null || carried.length === 0
                    ? group.name
                    : t('admin.users.groups.option', {
                        group: group.name,
                        role: [...carried]
                          .sort(byRoleOrder)
                          .map(roleLabel)
                          .join(', '),
                      }),
              };
            })}
            locked={busy}
            onReview={(groupId) => {
              const group = offered.find((entry) => entry.id === groupId);
              if (group !== undefined) onReview(group, true);
            }}
          />
        )}
      </section>
    </>
  );
}
