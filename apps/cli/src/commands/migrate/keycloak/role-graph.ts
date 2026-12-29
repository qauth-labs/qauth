import { roleNameSchema } from '@qauth-labs/shared-validation';

import { CliError } from '../../../errors';
import type { KeycloakRealm, KeycloakRole } from './export-model';

/**
 * The roles of an export as Keycloak holds them (#1338): a graph, since a
 * composite role holds others. QAuth has none (ADR-020 §2 D), so whoever gets
 * a composite gets every role it reaches, each on its own, and holds the same
 * roles as in Keycloak.
 */

/** A role by its name, and by its client's `client_id` when it is a client role: as a realm file names one. */
export interface RoleReference {
  readonly role: string;
  readonly client_id?: string;
}

/** Roles as Keycloak writes them for a group, a user or a composite. */
export interface NamedRoles {
  readonly realm?: readonly string[] | null | undefined;
  readonly client?:
    | Readonly<Record<string, readonly string[] | null>>
    | null
    | undefined;
}

export const referencesOf = ({
  realm,
  client,
}: NamedRoles): RoleReference[] => [
  ...(realm ?? []).map((role) => ({ role })),
  ...Object.entries(client ?? {}).flatMap(([client_id, roles]) =>
    (roles ?? []).map((role) => ({ role, client_id }))
  ),
];

/** `reference` in words: `staff`, or `orders/approve` for a client role. */
export const shownRole = ({ role, client_id }: RoleReference): string =>
  client_id === undefined ? role : `${client_id}/${role}`;

/**
 * What identifies a role. A name in Keycloak may hold a `/`, so
 * {@link shownRole} would take the realm role `orders/approve` for the role
 * `approve` of `orders`.
 */
const keyOf = ({ role, client_id }: RoleReference): string =>
  JSON.stringify([client_id ?? null, role]);

/**
 * What becomes of a role: `carried` over to `realm.json`; Keycloak's `own`,
 * with nothing in QAuth to open; the right to `admin`ister Keycloak; or
 * `left` out, for a reason its own line gives.
 */
export type RoleFate = 'carried' | 'own' | 'admin' | 'left';

/** The realm's clients, as far as their roles need them. */
export interface RoleClients {
  /** Those in `realm.json`: a client role belongs to a client of the realm. */
  readonly converted: ReadonlySet<string>;
  /** Those Keycloak made for itself. */
  readonly own: ReadonlySet<string>;
}

/** The roles a list of roles comes to, each once: composites and what they reach. */
export interface RoleExpansion {
  readonly carried: readonly RoleReference[];
  readonly admin: readonly RoleReference[];
  readonly left: readonly RoleReference[];
}

/** The realm roles Keycloak makes in every realm, beside the default one. */
const OWN_ROLES: ReadonlySet<string> = new Set([
  'offline_access',
  'uma_authorization',
]);

/** The realm roles of `master` that administer the whole server. */
const MASTER_ADMIN_ROLES: ReadonlySet<string> = new Set([
  'admin',
  'create-realm',
]);

/** Keycloak's own clients whose roles concern a person's own account, or nobody. */
const NO_ADMIN_CLIENTS: ReadonlySet<string> = new Set([
  'account',
  'account-console',
  'admin-cli',
  'broker',
  'security-admin-console',
]);

/**
 * The name of the role every account holds, which stands for the default
 * ones: `default-roles-<realm>`, unless the realm was renamed since or had a
 * role of that name.
 */
export const defaultRoleOf = (realm: KeycloakRealm): string =>
  realm.defaultRole?.name ?? `default-roles-${realm.realm.toLowerCase()}`;

export class RoleGraph {
  readonly defaultRole: string;
  readonly #isMaster: boolean;
  readonly #clients: RoleClients;
  readonly #roles = new Map<string, KeycloakRole>();

  constructor(realm: KeycloakRealm, clients: RoleClients) {
    this.defaultRole = defaultRoleOf(realm);
    this.#isMaster = realm.realm === 'master';
    this.#clients = clients;
    for (const role of realm.roles?.realm ?? [])
      this.#add({ role: role.name }, role);
    for (const [client_id, roles] of Object.entries(
      realm.roles?.client ?? {}
    )) {
      for (const role of roles) this.#add({ role: role.name, client_id }, role);
    }
  }

  #add(reference: RoleReference, role: KeycloakRole): void {
    const key = keyOf(reference);
    if (this.#roles.has(key)) {
      throw new CliError(
        'The export lists a role twice, which Keycloak never writes: export the realm again.'
      );
    }
    this.#roles.set(key, role);
  }

  /** The role as the export holds it, if it does. */
  find(reference: RoleReference): KeycloakRole | undefined {
    return this.#roles.get(keyOf(reference));
  }

  fateOf(reference: RoleReference): RoleFate {
    const { role, client_id } = reference;
    if (client_id !== undefined && this.#clients.own.has(client_id)) {
      return NO_ADMIN_CLIENTS.has(client_id) ? 'own' : 'admin';
    }
    if (client_id === undefined) {
      if (role === this.defaultRole || OWN_ROLES.has(role)) return 'own';
      if (this.#isMaster && MASTER_ADMIN_ROLES.has(role)) return 'admin';
    } else if (!this.#clients.converted.has(client_id)) {
      return 'left';
    }
    return this.find(reference) !== undefined &&
      roleNameSchema.safeParse(role).success
      ? 'carried'
      : 'left';
  }

  /**
   * Every role `references` come to: themselves, and all that their composites
   * reach, as Keycloak's `RoleUtils.expandCompositeRoles` finds them. A role
   * that administers Keycloak within another such role is not listed again.
   */
  expand(references: readonly RoleReference[]): RoleExpansion {
    const found: Record<RoleFate, RoleReference[]> = {
      carried: [],
      own: [],
      admin: [],
      left: [],
    };
    const seen = new Set<string>();
    const visit = (
      reference: RoleReference,
      within: RoleFate | undefined
    ): void => {
      const key = keyOf(reference);
      if (seen.has(key)) return;
      seen.add(key);
      const fate = this.fateOf(reference);
      if (fate !== 'admin' || within !== 'admin') found[fate].push(reference);
      for (const inner of referencesOf(this.find(reference)?.composites ?? {}))
        visit(inner, fate);
    };
    for (const reference of references) visit(reference, undefined);
    return { carried: found.carried, admin: found.admin, left: found.left };
  }
}
