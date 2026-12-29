import type { AdminSchemas } from '@qauth-labs/admin';
import {
  ADMIN_PERMISSION_CATALOG,
  type AdminPermissionClass,
  type AdminPermissionEntry,
} from '@qauth-labs/shared-admin-settings';
import {
  Button,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { useCallback, useId, useState } from 'react';

import {
  BUILT_IN_ROLES,
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
  type DoneResult,
  ListFailureNotice,
  NativeCheckbox,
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
  type AdminRolesView,
  loadAdminRoles,
} from '../../server/administration';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const adminRoles = createServerOnlyFn(loadAdminRoles);

/** A custom role's name, as the admin API takes it: lower-case words joined by single hyphens. */
const ROLE_NAME_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
/** The longest custom role name. */
const ROLE_NAME_MAX_LENGTH = 64;

/** The permission classes, in the picker's order. */
const CLASSES: readonly AdminPermissionClass[] = ['read', 'write', 'security'];

/** The permissions a role may list: every one not retired, in catalog order. */
const ACTIVE_PERMISSIONS = ADMIN_PERMISSION_CATALOG.permissions.filter(
  (permission) => permission.retiredIn === null
);

/**
 * The admin roles page, `/admin-roles` (#679): the built-in roles, read-only,
 * each with what it holds, and the realm's custom roles, each a set of
 * permissions from the catalog (`@qauth-labs/shared-admin-settings`,
 * generated from the auth server's registry). An admin creates a custom
 * role with the permission picker, changes its permissions, disables,
 * enables and deletes it. Each change shows its diff and runs through the
 * step-up, with an approval.
 */
export const Route = createFileRoute('/_signed-in/admin-roles')({
  loader: () => adminRoles(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.roles.title')) },
      ],
    };
  },
  component: AdminRolesPage,
});

function AdminRolesPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="admin-roles">
      <section aria-labelledby="roles-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="roles-heading"
          heading={t('admin.roles.heading')}
          body={t('admin.roles.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <RolesScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.roles.refused')}
          />
        )}
        <BuiltInRoles />
      </section>
    </ConsoleShell>
  );
}

/** The class's name, as a heading of the picker. Each key is written out, for the catalog check. */
function useClassName(): (permissionClass: AdminPermissionClass) => string {
  const { t } = useTranslator();
  return (permissionClass) => {
    switch (permissionClass) {
      case 'read':
        return t('admin.roles.class.read');
      case 'write':
        return t('admin.roles.class.write');
      case 'security':
        return t('admin.roles.class.security');
    }
  };
}

/** The built-in roles: read-only, defined in code by the admin API, each with what it holds. */
function BuiltInRoles() {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {t('admin.roles.built-in.heading')}
      </Heading>
      <Text>{t('admin.roles.built-in.body')}</Text>
      <ul className="flex flex-col gap-3">
        {BUILT_IN_ROLES.map((role) => (
          <li key={role.name}>
            <Card
              className="flex flex-col gap-2 p-4"
              data-built-in-role={role.name}
            >
              <Heading level={3} className="font-mono text-base">
                {role.name}
              </Heading>
              <Text>{role.description}</Text>
              <PermissionList
                ids={role.permissionIds}
                summary={t('admin.roles.holds', {
                  count: role.permissionIds.length,
                })}
              />
            </Card>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** A role's permissions, folded: a `details`, so it opens without JavaScript. */
function PermissionList({
  ids,
  summary,
}: {
  readonly ids: readonly string[];
  readonly summary: string;
}) {
  return (
    <details className="text-sm">
      <summary className="text-foreground min-h-6 cursor-pointer font-medium">
        {summary}
      </summary>
      <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1">
        {ids.map((id) => (
          <li key={id}>
            <code className="font-mono">{id}</code>
          </li>
        ))}
      </ul>
    </details>
  );
}

type Editing =
  | { readonly kind: 'create' }
  | { readonly kind: 'edit'; readonly role: AdminSchemas.AdminRole }
  | {
      readonly kind: 'review';
      readonly heading: string;
      readonly change: ProposedChange;
      readonly apply: (result: DoneResult) => string;
    };

function RolesScreen({
  data,
  view,
}: {
  readonly data: Extract<AdminRolesView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const realmId = data.realm.id;
  const [roles, setRoles] = useState<readonly AdminSchemas.AdminRole[]>(
    data.roles
  );
  // The editor `?edit=<role id>` opened: Edit loads the page again for it (`openEditor`).
  const [editing, setEditing] = useState<Editing | null>(() => {
    const role = data.roles.find((entry) => entry.id === data.edit);
    return role === undefined ? null : { kind: 'edit', role };
  });
  const [outcome, setOutcome] = useState<string | null>(null);
  const listId = useId();

  const begin = (next: Editing | null) => {
    setOutcome(null);
    setEditing(next);
  };
  const done = useCallback(
    (result: DoneResult) => {
      if (editing?.kind !== 'review') return;
      setOutcome(editing.apply(result));
      setEditing(null);
    },
    [editing]
  );
  const held = (value: boolean) =>
    value ? t('admin.roles.held') : t('admin.roles.not-held');
  const replaced = (result: DoneResult) => {
    const role = result.data as AdminSchemas.AdminRole;
    setRoles((current) =>
      current.map((entry) => (entry.id === role.id ? role : entry))
    );
  };

  const reviewCreate = (name: string, permissions: readonly string[]) => {
    begin({
      kind: 'review',
      heading: t('admin.roles.create.review'),
      change: describedChange(
        'adminRoles.create',
        { path: { realmId }, body: { name, permissions: [...permissions] } },
        data.security,
        [
          {
            path: 'name',
            label: t('admin.roles.field.name'),
            before: null,
            after: name,
            direction: 'neutral',
          },
          {
            path: 'permissions',
            label: t('admin.roles.field.permissions'),
            before: null,
            after: [...permissions],
            direction: 'neutral',
          },
        ]
      ),
      apply: (result) => {
        const role = result.data as AdminSchemas.AdminRole;
        setRoles((current) => [...current, role]);
        return t('admin.roles.created', { role: role.name });
      },
    });
  };

  /**
   * Open a role's editor by loading the page again, with `?edit=<role id>`: an edit sends the
   * role's whole permission list, and the admin API offers no role's ETag to send instead of `*`,
   * so the editor and its diff start from the role as stored now, not as this page first read it.
   * A change made since by another admin is then in the diff, never undone unseen.
   */
  const openEditor = (role: AdminSchemas.AdminRole) => {
    const url = new URL(window.location.href);
    url.searchParams.set('edit', role.id);
    window.location.assign(`${url.pathname}${url.search}`);
  };

  const reviewEdit = (
    role: AdminSchemas.AdminRole,
    permissions: readonly string[]
  ) => {
    const before = new Set(role.permissions);
    const after = new Set(permissions);
    const fields: DescribedField[] = ADMIN_PERMISSION_CATALOG.permissions
      .filter(
        (permission) => before.has(permission.id) !== after.has(permission.id)
      )
      .map((permission) => ({
        path: `permissions.${permission.id}`,
        label: permission.id,
        before: held(before.has(permission.id)),
        after: held(after.has(permission.id)),
        direction: after.has(permission.id) ? 'loosening' : 'tightening',
      }));
    begin({
      kind: 'review',
      heading: t('admin.roles.edit.review', { role: role.name }),
      change: describedChange(
        'adminRoles.update',
        {
          path: { realmId, roleId: role.id },
          headers: { 'if-match': '*' },
          body: { permissions: [...permissions] },
        },
        data.security,
        fields
      ),
      apply: (result) => {
        replaced(result);
        return t('admin.roles.updated', { role: role.name });
      },
    });
  };

  const reviewState = (role: AdminSchemas.AdminRole) => {
    const disable = !role.disabled;
    const enabledText = (disabled: boolean) =>
      disabled
        ? t('admin.roles.state.disabled')
        : t('admin.roles.state.enabled');
    begin({
      kind: 'review',
      heading: disable
        ? t('admin.roles.disable.review', { role: role.name })
        : t('admin.roles.enable.review', { role: role.name }),
      change: describedChange(
        'adminRoles.update',
        {
          path: { realmId, roleId: role.id },
          headers: { 'if-match': '*' },
          body: { disabled: disable },
        },
        data.security,
        [
          {
            path: 'disabled',
            label: t('admin.roles.field.state'),
            before: enabledText(role.disabled),
            after: enabledText(disable),
            direction: disable ? 'tightening' : 'loosening',
          },
        ]
      ),
      apply: (result) => {
        replaced(result);
        return disable
          ? t('admin.roles.disabled', { role: role.name })
          : t('admin.roles.enabled', { role: role.name });
      },
    });
  };

  const reviewDelete = (role: AdminSchemas.AdminRole) => {
    begin({
      kind: 'review',
      heading: t('admin.roles.delete.review', { role: role.name }),
      change: describedChange(
        'adminRoles.delete',
        { path: { realmId, roleId: role.id }, headers: { 'if-match': '*' } },
        data.security,
        [
          {
            path: 'role',
            label: t('admin.roles.field.role'),
            before: role.name,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
      apply: () => {
        setRoles((current) => current.filter((entry) => entry.id !== role.id));
        return t('admin.roles.deleted', { role: role.name });
      },
    });
  };

  return (
    <>
      {outcome === null ? null : <ChangeOutcome>{outcome}</ChangeOutcome>}
      {editing?.kind === 'review' ? (
        <ChangeReview
          heading={editing.heading}
          change={editing.change}
          csrf={view.csrf}
          onCancel={() => setEditing(null)}
          onDone={done}
        />
      ) : null}
      {editing?.kind === 'create' || editing?.kind === 'edit' ? (
        <RoleEditor
          view={view}
          role={editing.kind === 'edit' ? editing.role : undefined}
          onCancel={() => setEditing(null)}
          onReview={(name, permissions) =>
            editing.kind === 'edit'
              ? reviewEdit(editing.role, permissions)
              : reviewCreate(name, permissions)
          }
        />
      ) : null}
      <section aria-labelledby={listId} className="flex flex-col gap-3">
        <Heading level={2} id={listId}>
          {t('admin.roles.custom.heading')}
        </Heading>
        {editing === null ? (
          <div>
            <Button type="button" onClick={() => begin({ kind: 'create' })}>
              {t('admin.roles.create.open')}
            </Button>
          </div>
        ) : null}
        {roles.length === 0 ? (
          <Text>{t('admin.roles.none')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {roles.map((role) => {
              const headingId = `${listId}-${role.id}`;
              return (
                <li key={role.id}>
                  <Card
                    className="flex flex-col gap-3 p-4"
                    data-custom-role={role.name}
                  >
                    <Heading
                      level={3}
                      id={headingId}
                      className="font-mono text-base"
                    >
                      {role.name}
                    </Heading>
                    <KeyValueList
                      aria-labelledby={headingId}
                      items={[
                        {
                          key: 'state',
                          label: t('admin.roles.field.state'),
                          value: role.disabled
                            ? t('admin.roles.state.disabled')
                            : t('admin.roles.state.enabled'),
                        },
                        {
                          key: 'updated',
                          label: t('admin.roles.field.updated'),
                          value: time(role.updatedAt),
                        },
                      ]}
                    />
                    <PermissionList
                      ids={role.permissions}
                      summary={t('admin.roles.holds', {
                        count: role.permissions.length,
                      })}
                    />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={editing !== null}
                        aria-label={t('admin.roles.edit.label', {
                          role: role.name,
                        })}
                        onClick={() => openEditor(role)}
                      >
                        {t('admin.roles.edit.open')}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={editing !== null}
                        aria-label={
                          role.disabled
                            ? t('admin.roles.enable.label', { role: role.name })
                            : t('admin.roles.disable.label', {
                                role: role.name,
                              })
                        }
                        onClick={() => reviewState(role)}
                      >
                        {role.disabled
                          ? t('admin.roles.enable.open')
                          : t('admin.roles.disable.open')}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={editing !== null}
                        aria-label={t('admin.roles.delete.label', {
                          role: role.name,
                        })}
                        onClick={() => reviewDelete(role)}
                      >
                        {t('admin.roles.delete.open')}
                      </Button>
                    </div>
                  </Card>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </>
  );
}

/**
 * A custom role's editor: its name, for a new role, and the permission
 * picker, the catalog's permissions by class. A permission only an
 * operator-realm admin uses (`operatorRealmOnly`) is offered on the operator
 * realm alone: a realm-local admin's grant that lists it gives nothing by it.
 * A role that already lists one keeps it on the picker, so it can be taken
 * out.
 */
function RoleEditor({
  view,
  role,
  onReview,
  onCancel,
}: {
  readonly view: ConsoleView;
  readonly role?: AdminSchemas.AdminRole;
  readonly onReview: (name: string, permissions: readonly string[]) => void;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const className = useClassName();
  const headingId = useId();
  const nameId = useId();
  const [name, setName] = useState(role?.name ?? '');
  const [chosen, setChosen] = useState<ReadonlySet<string>>(
    new Set(role?.permissions ?? [])
  );
  const [nameError, setNameError] = useState<string | undefined>();
  const [pickError, setPickError] = useState<string | undefined>();
  const operator = view.selected.operator;
  const offered = (permission: AdminPermissionEntry) =>
    operator || !permission.operatorRealmOnly || chosen.has(permission.id);
  const toggle = (id: string, on: boolean) => {
    setChosen((current) => {
      const next = new Set(current);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
  };
  const review = () => {
    const builtIn = BUILT_IN_ROLES.some((entry) => entry.name === name);
    const nameProblem =
      role !== undefined
        ? undefined
        : !ROLE_NAME_PATTERN.test(name) || name.length > ROLE_NAME_MAX_LENGTH
          ? t('admin.roles.name-invalid')
          : builtIn
            ? t('admin.roles.name-built-in')
            : undefined;
    // A retired permission grants nothing and no role may list it: an edit leaves it out.
    const permissions = ACTIVE_PERMISSIONS.map(
      (permission) => permission.id
    ).filter((id) => chosen.has(id));
    const pickProblem =
      permissions.length === 0 ? t('admin.roles.pick-one') : undefined;
    setNameError(nameProblem);
    setPickError(pickProblem);
    if (nameProblem !== undefined || pickProblem !== undefined) return;
    onReview(name, permissions);
  };
  return (
    <section
      aria-labelledby={headingId}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
    >
      <Heading level={2} id={headingId}>
        {role === undefined
          ? t('admin.roles.create.heading')
          : t('admin.roles.edit.heading', { role: role.name })}
      </Heading>
      {role === undefined ? (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={nameId}>{t('admin.roles.field.name')}</Label>
          <Input
            id={nameId}
            value={name}
            maxLength={ROLE_NAME_MAX_LENGTH}
            autoComplete="off"
            spellCheck={false}
            aria-invalid={nameError === undefined ? undefined : true}
            aria-describedby={`${nameId}-help`}
            onChange={(event) => setName(event.target.value)}
            className="max-w-80 font-mono"
          />
          <p
            id={`${nameId}-help`}
            className={
              nameError
                ? 'text-destructive text-sm'
                : 'text-muted-foreground text-sm'
            }
          >
            {nameError ?? t('admin.roles.name-help')}
          </p>
        </div>
      ) : null}
      <Text>
        {operator
          ? t('admin.roles.picker.operator')
          : t('admin.roles.picker.realm')}
      </Text>
      {pickError === undefined ? null : (
        <p role="alert" className="text-destructive text-sm">
          {pickError}
        </p>
      )}
      {CLASSES.map((permissionClass) => {
        const permissions = ACTIVE_PERMISSIONS.filter(
          (permission) =>
            permission.class === permissionClass && offered(permission)
        );
        if (permissions.length === 0) return null;
        return (
          <fieldset
            key={permissionClass}
            className="flex flex-col gap-3"
            data-permission-class={permissionClass}
          >
            <legend className="text-foreground mb-2 font-semibold">
              {className(permissionClass)}
            </legend>
            {permissions.map((permission) => (
              <NativeCheckbox
                key={permission.id}
                checked={chosen.has(permission.id)}
                onChange={(on) => toggle(permission.id, on)}
                description={
                  permission.operatorRealmOnly
                    ? t('admin.roles.permission.operator-only', {
                        description: permission.description,
                      })
                    : permission.description
                }
              >
                <code className="font-mono">{permission.id}</code>
              </NativeCheckbox>
            ))}
          </fieldset>
        );
      })}
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={review}>
          {t('admin.administration.review')}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </section>
  );
}
