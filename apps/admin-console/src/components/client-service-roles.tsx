import type { AdminSchemas } from '@qauth-labs/admin';
import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { SecurityMap } from '../server/administration';
import { type ServiceAccountRoles, takesServiceRoles } from '../server/clients';
import { describedChange, ListFailureNotice } from './administration';
import type { AskedReview } from './client-review';
import { byRoleOrder, PickForm, rolePath, useRoleLabel } from './roles-groups';

/**
 * THE SERVICE-ACCOUNT ROLES on a client's Roles tab (#1511, ADR-020 §2 D): the
 * roles the client holds as itself (`clients.serviceAccountRoles.list`), which
 * a `client_credentials` token of it carries once a role mapper puts them into
 * a claim. Assigning one and taking one away are security operations, through
 * the diff and the step-up, as an account's roles are; each names the state as
 * it is (`*`), and its approval binds the state it was filed against.
 *
 * Only a client with the `client_credentials` grant is given one. A client
 * that lost the grant keeps its roles, in no token, and the tab still takes
 * them away.
 */
export function ServiceAccountRolesSection({
  client,
  realmId,
  data,
  security,
  href,
  locked,
  onReview,
}: {
  readonly client: Pick<
    AdminSchemas.AdminClient,
    'id' | 'client_id' | 'grantTypes' | 'metadataDocument'
  >;
  readonly realmId: string;
  readonly data: ServiceAccountRoles;
  readonly security: SecurityMap;
  /** The page's link to another page of the realm, which keeps `?realm=`. */
  readonly href: (path: string) => string;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly locked: boolean;
  readonly onReview: (
    asked: AskedReview,
    done: 'service-role-assigned' | 'service-role-removed'
  ) => void;
}) {
  const { t } = useTranslator();
  const roleLabel = useRoleLabel();
  const takes = takesServiceRoles(client);
  const heading = (
    <>
      <Heading level={2} id="service-roles-heading">
        {t('admin.clients.service-roles.heading')}
      </Heading>
      <Text>{t('admin.clients.service-roles.body')}</Text>
    </>
  );
  if (data.held.kind !== 'shown') {
    return (
      <section
        aria-labelledby="service-roles-heading"
        className="flex flex-col gap-3"
      >
        {heading}
        <ListFailureNotice
          failure={data.held}
          refused={t('admin.clients.service-roles.refused')}
        />
      </section>
    );
  }
  const held = [...data.held.roles].sort(byRoleOrder);
  const labels = held.map(roleLabel);
  const review = (
    role: AdminSchemas.AdminRealmRoleReference,
    assign: boolean
  ) =>
    onReview(
      {
        heading: assign
          ? t('admin.clients.service-roles.assign-review')
          : t('admin.clients.service-roles.remove-review'),
        note: assign
          ? t('admin.clients.service-roles.assign-effect')
          : t('admin.clients.service-roles.remove-effect'),
        change: describedChange(
          assign
            ? 'clients.serviceAccountRoles.assign'
            : 'clients.serviceAccountRoles.remove',
          {
            path: { realmId, clientId: client.id, roleId: role.id },
            headers: { 'if-match': '*' },
          },
          security,
          [
            {
              path: 'roles',
              label: t('admin.clients.service-roles.heading'),
              before: labels,
              after: assign
                ? [...held, role].sort(byRoleOrder).map(roleLabel)
                : held.filter((entry) => entry.id !== role.id).map(roleLabel),
              direction: assign ? 'loosening' : 'tightening',
            },
          ]
        ),
      },
      assign ? 'service-role-assigned' : 'service-role-removed'
    );
  const offered = (data.offered ?? [])
    .filter((role) => !held.some((entry) => entry.id === role.id))
    .sort(byRoleOrder);
  return (
    <section
      aria-labelledby="service-roles-heading"
      className="flex flex-col gap-3"
    >
      {heading}
      {held.length === 0 ? (
        <Text>{t('admin.clients.service-roles.none')}</Text>
      ) : (
        <ul
          className="flex flex-col gap-2"
          aria-labelledby="service-roles-heading"
        >
          {held.map((role) => (
            <li
              key={role.id}
              className="border-border flex flex-wrap items-center justify-between gap-2 border-b pb-2"
              data-service-role={role.id}
            >
              <a
                href={href(rolePath(role.id))}
                className="text-primary-text font-mono break-all underline underline-offset-4"
              >
                {roleLabel(role)}
              </a>
              <Button
                type="button"
                variant="outline"
                disabled={locked}
                onClick={() => review(role, false)}
                aria-label={t('admin.users.roles.remove-label', {
                  role: roleLabel(role),
                })}
              >
                {t('admin.users.roles.remove')}
              </Button>
            </li>
          ))}
        </ul>
      )}
      {!takes ? (
        <Text className="text-muted-foreground text-sm" data-takes-no-role="">
          {client.metadataDocument !== null
            ? t('admin.clients.service-roles.cimd')
            : held.length === 0
              ? t('admin.clients.service-roles.no-grant')
              : t('admin.clients.service-roles.dormant')}
        </Text>
      ) : data.offered === null ? (
        <Text>{t('admin.users.roles.unreadable')}</Text>
      ) : data.offered.length === 0 ? (
        <Text>{t('admin.users.roles.realm-none')}</Text>
      ) : offered.length === 0 ? (
        <Text>{t('admin.clients.service-roles.all-held')}</Text>
      ) : (
        <PickForm
          label={t('admin.clients.service-roles.assign')}
          help={t('admin.clients.service-roles.assign-help')}
          options={offered.map((role) => ({
            value: role.id,
            label: roleLabel(role),
          }))}
          locked={locked}
          onReview={(roleId) => {
            const role = offered.find((entry) => entry.id === roleId);
            if (role !== undefined) review(role, true);
          }}
        />
      )}
    </section>
  );
}
