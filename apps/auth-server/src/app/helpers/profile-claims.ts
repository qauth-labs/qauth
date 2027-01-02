import {
  assertedProfileValue,
  DISPLAY_NAME_FIELD,
  type ProfileAttributeRow,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { type AccountNameParts, joinedNameOf } from './account-name';
import type { RealmRow } from './request-realm';

/**
 * OIDC `profile`-scope claim release (OIDC Core §5.4, issue #755).
 *
 * The ID token and the userinfo response release the same profile claims for
 * the same grant, so both call {@link resolveProfileClaimsForScopes}: the
 * authorization_code and device_code grants (the grants that sign an ID token)
 * with the grant's scopes, and userinfo with the access token's `scope`. Before
 * #755 the ID token carried `name` whatever was granted, while userinfo already
 * required `profile`.
 *
 * QAuth asserts one profile claim today, `name`. A profile claim added later
 * goes here, so both release points pick it up together.
 *
 * Access tokens carry no profile claim under any scope.
 */
export type ProfileClaims = { name: string } | Record<string, never>;

/** The OIDC scope that releases the profile claims (OIDC Core §5.4). */
export const PROFILE_SCOPE = 'profile';

/**
 * The person's display name, the OIDC `name` claim (OIDC Core §5.1): what the
 * `name` field of the realm's user profile schema holds for the account
 * (#1094), and, when the realm has no such field or it holds nothing, the
 * first and last name an admin or an import gave. `undefined` when the account
 * has neither, so the claim is omitted rather than emitted empty.
 *
 * Of the field, only its editor's word counts, as an attribute mapper reads it
 * (`assertedProfileValue`): a value an upstream provider sent is the person's
 * once they send the form with it, and a wallet's is a wallet mapper's to
 * release.
 */
export function displayNameOf(
  account: AccountNameParts,
  fields: readonly ProfileField[],
  rows: readonly ProfileAttributeRow[]
): string | undefined {
  const field = fields.find(
    (candidate) => candidate.name === DISPLAY_NAME_FIELD
  );
  return (
    (field === undefined ? undefined : assertedProfileValue(field, rows)) ??
    joinedNameOf(account)
  );
}

/**
 * The display name of the realm's account `user` ({@link displayNameOf}), read
 * now. The account's attributes are read only when the realm has the field.
 *
 * @param realm - the request's realm row, whose policies name the fields: no
 *   query of its own
 */
export async function readDisplayNameOf(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  realm: RealmRow,
  user: AccountNameParts & { readonly id: string }
): Promise<string | undefined> {
  const { fields } = server.policyStore.ofRealm(realm).policies.userProfile;
  const rows = fields.some((field) => field.name === DISPLAY_NAME_FIELD)
    ? await server.repositories.userAttributes.listForAccount(realm.id, user.id)
    : [];
  return displayNameOf(user, fields, rows);
}

/**
 * The profile claims a token or response with `grantedScopes` may carry:
 * `name` when `profile` was granted and the account has a name, nothing
 * otherwise. The name is read now, so a change is in the next ID token and
 * userinfo response.
 *
 * An unavailable claim is absent from the result, never present as
 * `undefined`, so spreading the result adds no key (OIDC Core §5.3.2 permits
 * omitting unavailable claims).
 *
 * @param realm - the request's realm row, whose policies name the fields: no
 *   query of its own
 */
export async function resolveProfileClaimsForScopes(
  server: Pick<FastifyInstance, 'repositories' | 'policyStore'>,
  realm: RealmRow,
  user: AccountNameParts & { readonly id: string },
  grantedScopes: Iterable<string>
): Promise<ProfileClaims> {
  if (![...grantedScopes].includes(PROFILE_SCOPE)) return {};
  const name = await readDisplayNameOf(server, realm, user);
  return name === undefined ? {} : { name };
}
