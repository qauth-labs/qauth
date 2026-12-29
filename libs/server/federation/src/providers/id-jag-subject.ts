/**
 * An enterprise ID-JAG subject's link to an account (ADR-011 gate 14, #432):
 * the `user_credentials` row the jwt-bearer grant resolves an assertion's
 * `(iss, sub)` by. Its `provider_type` is `oidc_` followed by the issuer
 * identifier, as the allowlist (`ID_JAG_TRUSTED_ISSUERS`) canonicalised it;
 * its `external_sub` is the `sub`. An operator writes it through the admin
 * API (`users.idJagSubjects.create`); no sign-in writes one, and no sign-in
 * reads one.
 *
 * The type alone tells such a row apart: an issuer identifier is an `http`
 * or `https` URL, so the type holds `://`, while an upstream provider's type
 * is `oidc_` and an alias of lower-case letters, digits and underscores
 * (`UPSTREAM_OIDC_TYPE_PATTERN`, and the CHECK of migration 0060). A row
 * written by hand before #432 is told apart the same way, whatever its
 * `credential_data` holds.
 *
 * Such a row is no way to sign in: it does not count as a way into the
 * account, a factor, a linked account or the primary identity.
 */

/** The `credential_data` of a link the admin API writes: no sign-in reads it. */
export const ID_JAG_SUBJECT_CREDENTIAL_DATA = Object.freeze({
  kind: 'id_jag',
} as const);

/** The prefix of the type, before the issuer identifier. */
const PREFIX = 'oidc_';

/** An enterprise subject's type: `oidc_` and an `http` or `https` URL. */
const ID_JAG_SUBJECT_TYPE = /^oidc_https?:\/\//;

/** The `provider_type` under which `issuer`'s subjects are linked. */
export function idJagSubjectType(issuer: string): string {
  return `${PREFIX}${issuer}`;
}

/** Whether `providerType` is an enterprise ID-JAG subject's link. */
export function isIdJagSubjectType(providerType: string): boolean {
  return ID_JAG_SUBJECT_TYPE.test(providerType);
}

/** The issuer identifier of an enterprise subject's type; `undefined` for any other type. */
export function idJagSubjectIssuer(providerType: string): string | undefined {
  return isIdJagSubjectType(providerType)
    ? providerType.slice(PREFIX.length)
    : undefined;
}
