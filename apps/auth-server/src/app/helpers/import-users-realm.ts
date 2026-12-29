import { UPSTREAM_OIDC_TYPE_PATTERN } from '@qauth-labs/fastify-plugin-federation';
import {
  type ProfileField,
  profileValueProblem,
  storedProfileText,
} from '@qauth-labs/shared-user-profile';

import type { ImportRecord } from './import-users-record';

/**
 * WHAT A RECORD NAMES, FOUND IN THE REALM (#1343; ADR-017 F1d): a record names
 * providers, roles, groups and profile fields as people do, and the realm has
 * them, or not. What it has is planned for the account. What it lacks is left
 * out of the account and listed in the report beside it: the person is
 * imported all the same, and the operator sees what is missing.
 *
 * Two things are never left out in silence and never guessed:
 *
 * - **An identity counts under one issuer.** The link is made under the issuer
 *   of the realm's provider. When the record names another, it is not made: a
 *   subject of one issuer may be somebody else's at another.
 * - **An account needs a way in.** A record with no password whose links
 *   cannot be made is not imported.
 */

/** A role of the realm, or of one of its clients. */
interface RealmRole {
  readonly id: string;
  readonly name: string;
  /** The `client_id` of a client role's client, or `null` for a realm role. */
  readonly clientId: string | null;
}

/** What records of a batch may name, as the realm has it now. */
export interface ImportRealm {
  /** The upstream OpenID Connect providers, on or off, by type. */
  readonly providers: readonly {
    readonly type: string;
    readonly issuer: string;
    /** Whether an account made through the provider counts as verified (ADR-020 §3). */
    readonly marksVerified: boolean;
  }[];
  readonly roles: readonly RealmRole[];
  readonly groups: readonly {
    readonly id: string;
    readonly name: string;
    readonly isDefault: boolean;
  }[];
  /** The fields of the realm's user profile schema (#697). */
  readonly fields: readonly ProfileField[];
  /** Whether the server signs people in with passkeys, as the environment says. */
  readonly passkeys: boolean;
}

/** An identity at an upstream provider, as a credential stores it. */
export interface UpstreamIdentity {
  /** The provider's type, `oidc_` and its alias. */
  readonly type: string;
  readonly subject: string;
}

/** An identity to link to the account. */
export interface PlannedLink extends UpstreamIdentity {
  readonly issuer: string;
  /** Whether the identity counts as verified, so that a sign-in through it asks for no code. */
  readonly verified: boolean;
}

/** What a record's names came to in the realm. */
export interface PlannedExtras {
  readonly links: readonly PlannedLink[];
  readonly requiredActions: NonNullable<ImportRecord['requiredActions']>;
  /** The ids of the roles to give. */
  readonly roles: readonly string[];
  /** The ids of the groups to be in. */
  readonly groups: readonly string[];
  /** The ids of the realm's default groups that the record leaves the account out of. */
  readonly notGroups: readonly string[];
  readonly attributes: readonly {
    readonly name: string;
    readonly value: string;
  }[];
}

/** Why something a record holds is not on its account. */
export type LeftOutReason =
  /** The realm has no upstream OpenID Connect provider with the alias. */
  | 'unknown_provider'
  /** The realm's provider with the alias has another issuer than the link names. */
  | 'issuer_differs'
  /** Another account holds the identity. */
  | 'upstream_identity_exists'
  | 'unknown_role'
  | 'unknown_group'
  /** The realm's user profile schema has no such field. */
  | 'unknown_attribute'
  /** The field does not take the value. */
  | 'invalid_attribute'
  /** A new password is asked of an account that has none. */
  | 'no_password'
  /** A passkey is asked for, and this environment does not say the server takes any. */
  | 'passkeys_off';

/** Something of a record that its account does not have. */
export interface LeftOut {
  readonly member:
    | 'upstream_links'
    | 'required_actions'
    | 'roles'
    | 'groups'
    | 'attributes';
  /** The alias, the action, the role, the group or the field; never a value of the person's. */
  readonly name: string;
  readonly client_id?: string;
  readonly reason: LeftOutReason;
}

/** Whether planning the record asks the realm for anything. */
export const namesRealm = (record: ImportRecord): boolean =>
  record.upstreamLinks !== undefined ||
  record.requiredActions !== undefined ||
  record.roles !== undefined ||
  record.groups !== undefined ||
  record.attributes !== undefined;

/** One text per identity, to look it up by. */
export const identityKey = ({ type, subject }: UpstreamIdentity): string =>
  JSON.stringify([type, subject]);

/** The identities a record names, by the types their providers have in a realm. */
export const identitiesOf = (record: ImportRecord): UpstreamIdentity[] =>
  (record.upstreamLinks ?? []).map(({ alias, subject }) => ({
    type: `oidc_${alias}`,
    subject,
  }));

/** The issuer in a stored provider config, which the upstream OpenID Connect client compares byte for byte. */
export function issuerOf(config: unknown): string | undefined {
  const issuer = (config as { readonly issuer?: unknown } | null)?.issuer;
  return typeof issuer === 'string' ? issuer : undefined;
}

/** Whether a provider of `type` is one a record can name by its alias. */
export const isNamedProvider = (type: string): boolean =>
  UPSTREAM_OIDC_TYPE_PATTERN.test(type);

/**
 * Plan what `record` gives its account beside the password, the names and the
 * authenticator app.
 *
 * @param taken - the keys ({@link identityKey}) of identities an account holds
 */
export function planExtras(
  realm: ImportRealm,
  record: ImportRecord,
  taken: ReadonlyMap<string, string>
): { readonly planned: PlannedExtras; readonly leftOut: readonly LeftOut[] } {
  const leftOut: LeftOut[] = [];

  const links: PlannedLink[] = [];
  for (const { alias, subject, issuer } of record.upstreamLinks ?? []) {
    const type = `oidc_${alias}`;
    const provider = realm.providers.find(
      (candidate) => candidate.type === type
    );
    const reason =
      provider === undefined
        ? 'unknown_provider'
        : issuer !== undefined && issuer !== provider.issuer
          ? 'issuer_differs'
          : taken.has(identityKey({ type, subject }))
            ? 'upstream_identity_exists'
            : undefined;
    if (provider === undefined || reason !== undefined) {
      leftOut.push({
        member: 'upstream_links',
        name: alias,
        reason: reason ?? 'unknown_provider',
      });
      continue;
    }
    links.push({
      type,
      subject,
      issuer: provider.issuer,
      // The source proved the identity, or it is all the account is known by
      // and the realm takes the provider's word for its accounts (ADR-020 §3),
      // as it does for one that signs up through it. Never so beside a
      // password whose address nobody proved: whoever set that password need
      // not be the person the provider knows.
      verified:
        record.identityProved ||
        (record.passwordHash === undefined && provider.marksVerified),
    });
  }

  const requiredActions = (record.requiredActions ?? []).filter((action) => {
    const reason =
      action === 'update_password' && record.passwordHash === undefined
        ? 'no_password'
        : action === 'setup_passkey' && !realm.passkeys
          ? 'passkeys_off'
          : undefined;
    if (reason !== undefined)
      leftOut.push({ member: 'required_actions', name: action, reason });
    return reason === undefined;
  });

  const roles = (record.roles ?? []).flatMap(({ role, clientId }) => {
    const found = realm.roles.find(
      (candidate) =>
        candidate.name === role && candidate.clientId === (clientId ?? null)
    );
    if (found !== undefined) return [found.id];
    leftOut.push({
      member: 'roles',
      name: role,
      ...(clientId === undefined ? {} : { client_id: clientId }),
      reason: 'unknown_role',
    });
    return [];
  });

  const groups = (record.groups ?? []).flatMap((name) => {
    const found = realm.groups.find((candidate) => candidate.name === name);
    if (found !== undefined) return [found.id];
    leftOut.push({ member: 'groups', name, reason: 'unknown_group' });
    return [];
  });

  const attributes = Object.entries(record.attributes ?? {}).flatMap(
    ([name, text]) => {
      const field = realm.fields.find((candidate) => candidate.name === name);
      const value = field === undefined ? text : storedProfileText(field, text);
      const reason =
        field === undefined
          ? 'unknown_attribute'
          : profileValueProblem(field, value) === undefined
            ? undefined
            : 'invalid_attribute';
      if (reason === undefined) return [{ name, value }];
      leftOut.push({ member: 'attributes', name, reason });
      return [];
    }
  );

  return {
    planned: {
      links,
      requiredActions,
      roles,
      groups,
      notGroups:
        record.groups === undefined
          ? []
          : realm.groups.flatMap(({ id, isDefault }) =>
              isDefault && !groups.includes(id) ? [id] : []
            ),
      attributes,
    },
    leftOut,
  };
}
