import type {
  AdminApproval,
  EventCategory,
  EventDataOf,
  EventEnvelope,
  JsonObject,
  RegisteredEventType,
  SecretFieldPath,
} from '@qauth-labs/shared-events';
import type {
  AgentTaskDetail,
  RedirectTargetRefusal,
} from '@qauth-labs/shared-validation';
import type { InferInsertModel, InferSelectModel } from 'drizzle-orm';

import type {
  AdminAuditActChain,
  AdminAuditApproval,
  AdminAuditDiff,
  FieldAnnotations,
} from '../lib/admin-audit/types';
import type { EventPosition } from '../lib/events/position';
import type { adminAuditLog } from '../lib/schema/admin-audit';
import type { oauthConsents } from '../lib/schema/consents';
import type {
  apiKeys,
  oauthClients,
  oauthClientSecrets,
} from '../lib/schema/core';
import type {
  AdminActorKind,
  AdminAuditOutcome,
  AdminOperationClass,
  RealmKeyStatus,
} from '../lib/schema/enums';
import type { EventDeliveryStatus } from '../lib/schema/event-deliveries';
import type { userAttributes, userCredentials } from '../lib/schema/identity';
import type {
  realmKeyDenylist,
  realmKeys,
  realmPublicKeys,
} from '../lib/schema/keys';
import type { oid4vpRequestStates } from '../lib/schema/oid4vp';
import type {
  sessionClients,
  SessionRevokedReason,
  sessions,
} from '../lib/schema/sessions';
import type {
  authorizationCodes,
  emailVerificationTokens,
  refreshTokens,
} from '../lib/schema/tokens';
import type { DbClient, DbTransaction } from './database';

/**
 * OAuth client types
 */
export type OAuthClient = InferSelectModel<typeof oauthClients>;
export type NewOAuthClient = InferInsertModel<typeof oauthClients>;
/**
 * Fields an application write may change. `suspended` / `suspendedAt` are left
 * out on purpose (ANT-2026-DR5XI3LV): a suspension is operator state, set and
 * lifted only by the operator tooling (`scripts/client-suspension.ts`), so no
 * route can write it through `update`, not even by mistake. So is
 * `notValidBefore` (#1111), which only the triggers of migration 0085 move. `idJagTargets` is
 * left out for the same reason (#434): only the `db:seed-oauth-clients`
 * manifest writes a client's ID-JAG targets. `webauthnAllowedOrigins` is left
 * out too (#467): the operator sets a client's passkey origins through the
 * same manifest. So is `dpopBoundAccessTokens` (#480): a client that could
 * clear it could obtain the bearer tokens its operator meant to refuse. And
 * `clientCredentialsScopes` (#891): an owner who could clear it could mint
 * tokens without a user for the scopes its users grant it. And
 * `spawnAllowlist` (#1687) and `registeredRights` (#1701): only a realm file's
 * entry says which agent types an agent type may start, and the most it may hold.
 * And `eventAudiences` (#1678): only an operator says what a client may report.
 */
export type UpdateOAuthClient = Partial<
  Omit<
    NewOAuthClient,
    | 'id'
    | 'createdAt'
    | 'realmId'
    | 'suspended'
    | 'suspendedAt'
    | 'notValidBefore'
    | 'unusedSince'
    | 'idJagTargets'
    | 'spawnAllowlist'
    | 'registeredRights'
    | 'eventAudiences'
    | 'webauthnAllowedOrigins'
    | 'dpopBoundAccessTokens'
    | 'clientCredentialsScopes'
    // #593: the verified domain is admin state (`clients.update`, a security
    // operation), so no owner or self-registration path may write it.
    | 'verifiedDomain'
    // #631: first-partyness is operator-set (ADR-017 Decision 2). Only the
    // seed manifest, the system-client provisioner and, later, a
    // `qauth:admin:security` operation write these, none through `update`.
    | 'firstPartyProfile'
    | 'firstPartyPolicy'
    | 'firstPartyReason'
    // #640: the hosted flows are operator-set too (ADR-017 Decision 8), so a
    // client cannot allow its own sign-up.
    | 'hostedFlows'
    // #643: so is the registration's bot challenge (ADR-017 Decision 7), so a
    // client cannot lift its own.
    | 'registrationChallenge'
    // #656: so is the management API's allowlist (ADR-017 Decision 12), so
    // no client can make its own tokens management tokens.
    | 'managementApiAccess'
    // #632: a client's own token lifetimes are admin state, written only by
    // the admin API's client operations, so no owner can lengthen them.
    | 'accessTokenLifespanSeconds'
    | 'refreshTokenLifespanSeconds'
    // #750: so is a client's own introspection budget, so no owner can
    // raise it.
    | 'introspectionRateLimit'
    // #1241: checked against what the realm signs with only by dynamic
    // registration, the admin API and the realm file, so no owner path
    // writes it unchecked.
    | 'idTokenSignedResponseAlg'
    // #1511: a client's own sign-in policy is admin state too, so no owner
    // can lift what an admin asks of the people who sign in to it.
    | 'signInPolicy'
  >
> & {
  updatedAt?: number;
};

/**
 * The columns the admin API's client operations write (#632, ADR-019
 * Decision 7): a client's settings, its operator-set trust (the first-party
 * profile, its policy and reason, the verified domain, DPoP binding, the
 * `client_credentials` scopes, the agent fields, the environment), its own
 * token lifetimes and introspection budget (#750), its own sign-in policy
 * (#1511), and its suspension.
 * Left out: the identity and ownership of the row, its secret (rotated by
 * DEV-04), and what only the seed manifest writes (ID-JAG
 * targets, the agent types an agent type may start and the rights it may hold, the resources it may report about, passkey origins, hosted flows, the registration challenge, the
 * audience, the management API's allowlist) or what records how it was made (`metadata`,
 * `dynamicRegisteredAt`, `provisionedByOperator`). The repository drops any
 * other key at run time too.
 */
export type AdminUpdateOAuthClient = Partial<
  Pick<
    NewOAuthClient,
    | 'name'
    | 'description'
    | 'redirectUris'
    | 'postLogoutRedirectUris'
    | 'backchannelLogoutUri'
    | 'backchannelLogoutUriSource'
    | 'backchannelLogoutSessionRequired'
    | 'scopes'
    | 'clientCredentialsScopes'
    | 'grantTypes'
    | 'responseTypes'
    | 'tokenEndpointAuthMethod'
    | 'jwks'
    | 'jwksUri'
    | 'requirePkce'
    | 'dpopBoundAccessTokens'
    | 'environment'
    | 'isAgent'
    | 'maxAgentMode'
    | 'verifiedDomain'
    | 'firstPartyProfile'
    | 'firstPartyPolicy'
    | 'firstPartyReason'
    | 'accessTokenLifespanSeconds'
    | 'refreshTokenLifespanSeconds'
    | 'introspectionRateLimit'
    | 'idTokenSignedResponseAlg'
    | 'signInPolicy'
    | 'enabled'
    | 'suspended'
    | 'suspendedAt'
  >
>;

/**
 * The columns a realm-file import writes when it changes a client the
 * operator manages (#531, ADR-019 Decision 11): every member of a realm
 * file's client entry, which is the whole client as the seed manifest writes
 * it. The admin API's columns but the lifetimes, the introspection budget
 * and the suspension, which a realm file does not carry, and what only the seed manifest wrote before
 * (the ID-JAG targets, the agent types an agent type may start and the rights it may hold, the resources a client may report about, the passkey
 * origins, the hosted flows, the registration challenge, the audience, the management API's allowlist). Left out: the identity and ownership
 * of the row, its secret, its suspension and how it was made. The repository
 * drops any other key at run time too.
 */
export type ImportUpdateOAuthClient = Partial<
  Pick<
    NewOAuthClient,
    | 'name'
    | 'description'
    | 'redirectUris'
    | 'postLogoutRedirectUris'
    | 'backchannelLogoutUri'
    | 'backchannelLogoutUriSource'
    | 'backchannelLogoutSessionRequired'
    | 'scopes'
    | 'clientCredentialsScopes'
    | 'audience'
    | 'grantTypes'
    | 'responseTypes'
    | 'tokenEndpointAuthMethod'
    | 'idJagTargets'
    | 'spawnAllowlist'
    | 'registeredRights'
    | 'eventAudiences'
    | 'jwks'
    | 'jwksUri'
    | 'webauthnAllowedOrigins'
    | 'requirePkce'
    | 'dpopBoundAccessTokens'
    | 'environment'
    | 'isAgent'
    | 'maxAgentMode'
    | 'verifiedDomain'
    | 'firstPartyProfile'
    | 'firstPartyPolicy'
    | 'firstPartyReason'
    | 'hostedFlows'
    | 'registrationChallenge'
    | 'managementApiAccess'
    | 'idTokenSignedResponseAlg'
    | 'signInPolicy'
  >
>;

/** A page of a realm's clients, filtered (#632). */
export interface RealmClientFilter {
  /**
   * Keep the clients whose `client_id` or name holds this text, compared
   * case-insensitively and literally: `%`, `_` and a backslash match themselves.
   */
  readonly search?: string;
}

/**
 * Static developer API key types (ADR-008 §6, issue #97).
 */
export type ApiKey = InferSelectModel<typeof apiKeys>;

/** A client's secret (#606): its argon2id hash, label and times. */
export type OAuthClientSecret = InferSelectModel<typeof oauthClientSecrets>;
export type NewApiKey = InferInsertModel<typeof apiKeys>;

/**
 * Email verification token types
 */
export type EmailVerificationToken = InferSelectModel<
  typeof emailVerificationTokens
>;
export type NewEmailVerificationToken = InferInsertModel<
  typeof emailVerificationTokens
>;

/**
 * Identity-model types (ADR-002, #228). The attribute row types carry a `Row`
 * suffix to avoid colliding with the federation lib's `UserAttribute`
 * interface (the provider-facing shape) at shared import sites.
 */
export type UserCredential = InferSelectModel<typeof userCredentials>;
/**
 * A credential for an account that exists. Never its primary identity: the
 * users repository writes that one with the account (#846).
 */
export type NewUserCredential = Omit<
  InferInsertModel<typeof userCredentials>,
  'isPrimary'
>;
export type UserAttributeRow = InferSelectModel<typeof userAttributes>;
export type NewUserAttributeRow = InferInsertModel<typeof userAttributes>;

/**
 * Input shape for {@link UserAttributesRepository.upsertMany} — mirrors the
 * federation `UserAttribute` interface but speaks DB units (`expiresAt` as
 * epoch-ms) and lives here so infra-db never imports from server libs.
 */
export interface UpsertUserAttributeInput {
  source: string;
  attrKey: string;
  attrValue: string;
  verified: boolean;
  expiresAt?: number | null;
  /**
   * What the attribute rests on (`user_attributes.provenance`). Written as
   * given on insert AND on conflict, so a re-presented credential replaces the
   * provenance of the rows it rewrites. Absent means NULL.
   */
  provenance?: Record<string, unknown> | null;
}

/**
 * One credential of an account as `user_credential_proofs` returns it
 * (migration 0070, #1052): what it is and what it proves, and nothing secret.
 */
export interface CredentialProofRow {
  readonly id: string;
  readonly providerType: string;
  readonly isPrimary: boolean;
  readonly disabledAt: number | null;
  /** The address of a password credential; `null` for any other type. */
  readonly identifier: string | null;
  /**
   * Of `credential_data`, only the keys that say what it proves, where set:
   * `email_verified`, `user_verified`, `kind` and an upstream identity's
   * `verified`.
   */
  readonly proofData: {
    readonly email_verified?: unknown;
    readonly user_verified?: unknown;
    readonly kind?: unknown;
    readonly verified?: unknown;
  };
}

/**
 * Repository for `user_credentials` (one row per authentication method per
 * user; ADR-002 §Decision.2).
 */
export interface UserCredentialsRepository {
  create(data: NewUserCredential, tx?: DbClient): Promise<UserCredential>;
  /**
   * The account's primary identity (ADR-015 Decision 8, #846), or `undefined`
   * when it has none; a credential of another realm is none.
   */
  findPrimaryByUserId(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  /** A credential of the realm by id; another realm's is answered as unknown (#489). */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  findByRealmProviderSub(
    realmId: string,
    providerType: string,
    externalSub: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  findByUserIdAndType(
    userId: string,
    providerType: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  /**
   * Every credential in a realm carrying this `external_sub`, ACROSS provider
   * types (#235/#238).
   *
   * The account-store read behind `SubjectAccountLookup.byAssertedIdentifier`
   * (ADR-009 / #300). Deliberately not restricted to one provider type: an
   * account may hold a password credential and a wallet credential under the
   * same identifier, and returning only the wallet ones would hide ADR-009's
   * second bootstrap case — an existing password account with no wallet
   * binding — turning a takeover attempt into a "no account found" the caller
   * might register over.
   */
  findAllByRealmAndExternalSub(
    realmId: string,
    externalSub: string,
    tx?: DbClient
  ): Promise<UserCredential[]>;
  /** Every credential a user holds, of every provider type (#639). */
  findAllByUserId(userId: string, tx?: DbClient): Promise<UserCredential[]>;
  /**
   * The credentials the realm's account `userId` holds, as an operator's
   * verification shows them (#1052): through `user_credential_proofs`
   * (migration 0070), so a role that may not read the table, the admin
   * role, reads what each proves and nothing secret. In no set order.
   */
  findProofsByUserId(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<CredentialProofRow[]>;

  /**
   * The credentials of the realm's accounts `userIds`, each as the admin
   * API's user list and read show it (#1322), by user and then id: the
   * columns the admin role may read, never `credential_data`.
   * `identifier` is a password's address, or an enterprise ID-JAG subject's
   * `sub` (#432), and `null` for any other type.
   * Ids that are not UUIDs, and accounts of another realm, hold none.
   */
  listSummariesByUserIds(
    realmId: string,
    userIds: readonly string[],
    tx?: DbClient
  ): Promise<CredentialSummaryRow[]>;

  /**
   * Which password credentials of the realm's accounts `userIds` still hold a
   * PBKDF2 hash an import took over (#1342), as credential id to the format's
   * name (`pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`). Read through
   * `user_credentials_imported_hash_formats` (migration 0122), so the admin
   * role, which reads no `credential_data`, learns the name and nothing of the
   * hash. Any other credential is absent. Ids that are not UUIDs hold none.
   */
  findImportedHashFormats(
    realmId: string,
    userIds: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlyMap<string, string>>;

  /**
   * The identifiers (`external_sub`) of the realm's account `userId`'s
   * credentials of `providerType`, disabled ones included, each with when it
   * was disabled: the columns the admin role may read, never
   * `credential_data`. The approval factor judges from them which passkeys an
   * approver may approve with, in the admin API's approval list as on the
   * approval page (#623). Ids that are not UUIDs hold none.
   */
  listIdentifiersByUserIdAndType(
    realmId: string,
    userId: string,
    providerType: string,
    tx?: DbClient
  ): Promise<CredentialIdentifierRow[]>;

  /**
   * Remove one passkey or authenticator app of an admin account of the realm
   * (#1320), through `admin_credentials_remove` (migration 0096): only while
   * the account is a person's and holds an admin grant not revoked, so the
   * admin API removes no other account's credential, and no password.
   * `passkey` holds a passkey's `transports` and `backup_eligible`, the
   * fields its event names the authenticator from, and is `null` for an
   * authenticator app. `undefined` when nothing was removed.
   */
  removeAdminCredential(
    realmId: string,
    userId: string,
    credentialId: string,
    tx?: DbClient
  ): Promise<
    | {
        readonly id: string;
        readonly providerType: string;
        readonly passkey: Readonly<Record<string, unknown>> | null;
      }
    | undefined
  >;
  /**
   * The credentials of the realm's account `userId` as the admin API's
   * removal of one reads them (#1323), by id, through
   * `user_credentials_for_removal` (migration 0100): the admin role holds no
   * `SELECT` on `credential_data`, and reads here nothing secret of it.
   */
  listForRemoval(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<CredentialRemovalRow[]>;
  /**
   * Remove one passkey, authenticator app, upstream identity or wallet
   * binding of the realm's account `userId` (`users.passkeys.delete`,
   * `users.totp.delete`, `users.linkedAccounts.delete`, #1323), through
   * `users_remove_credential` (migration 0100): never a password, and only
   * while the account is a person's that holds no admin grant not revoked;
   * an admin's credentials change through {@link removeAdminCredential}.
   * `undefined` when nothing was removed.
   */
  removeUserCredential(
    realmId: string,
    userId: string,
    credentialId: string,
    tx: DbClient
  ): Promise<
    { readonly id: string; readonly providerType: string } | undefined
  >;
  /**
   * Link the enterprise ID-JAG subject `subject` of the issuer `issuer` (the
   * identifier the allowlist canonicalised) to the realm's account `userId`
   * (`users.idJagSubjects.create`, #432), through `users_link_id_jag_subject`
   * (migration 0105): the row the jwt-bearer grant resolves the subject by,
   * its type `oidc_<issuer>`, never the account's primary identity, and only
   * while the account is a person's that holds no admin grant not revoked.
   * `undefined` when the account does not pass that guard.
   *
   * @throws UniqueConstraintError when the realm links the pair already, to
   *   this account or another
   */
  linkIdJagSubject(
    realmId: string,
    userId: string,
    issuer: string,
    subject: string,
    tx: DbClient
  ): Promise<{ readonly id: string; readonly createdAt: number } | undefined>;
  /**
   * Remove the enterprise ID-JAG subject's link `credentialId` of the realm's
   * account `userId` (`users.idJagSubjects.delete`, #432), through
   * `users_unlink_id_jag_subject` (migration 0105), whatever its issuer, under
   * the same guard as {@link linkIdJagSubject}. `undefined` when nothing was
   * removed.
   */
  unlinkIdJagSubject(
    realmId: string,
    userId: string,
    credentialId: string,
    tx: DbClient
  ): Promise<
    | {
        readonly id: string;
        readonly providerType: string;
        readonly externalSub: string;
      }
    | undefined
  >;
  /**
   * The realm's links of the enterprise ID-JAG subjects `pairs`, each
   * `(provider_type, external_sub)`, whichever account holds one (#432): the
   * columns the admin role may read, never `credential_data`. A pair whose
   * type is not an enterprise subject's is skipped. By provider type, then id.
   */
  findIdJagSubjectLinks(
    realmId: string,
    pairs: readonly {
      readonly providerType: string;
      readonly externalSub: string;
    }[],
    tx?: DbClient
  ): Promise<IdJagSubjectLinkRow[]>;
  /**
   * Change the address the password of the realm's account `userId` signs in
   * with (`users.identifiers.update`, #1323), through
   * `users_change_password_identifier` (migration 0100): the new address is
   * unconfirmed until its mailbox proves it, the old one's verification
   * tokens stop and the account's set-up or reset link goes. A wallet linked
   * under the old address moves to the new one, unless another wallet row
   * holds that (migration 0144). `identifier` is normalized (lower case,
   * trimmed). Only a person's account that holds no admin grant not revoked.
   *
   * @returns the password credential's id, or `undefined` when nothing
   * changed: no such password, the same address, or an account the function
   * keeps
   * @throws a unique violation (23505) of
   * `idx_user_credentials_realm_provider_sub_unique` when another account's
   * password signs in with the address; the caller's transaction is then
   * aborted
   */
  changePasswordIdentifier(
    realmId: string,
    userId: string,
    identifier: string,
    tx: DbClient
  ): Promise<string | undefined>;
  /**
   * Replace the address `from` that the password of the realm's account
   * `userId` signs in with by `to`, which its mailbox just proved: the
   * person's own change through the account API (`account.addressChange.confirm`,
   * #690), through `users_change_own_password_identifier` (migration 0119).
   * The password's `email_verified` and the self-reported `email` attribute
   * turn true with the new address, the old one's verification tokens stop
   * and the account's set-up or reset link goes. A wallet linked under `from`
   * moves to `to`, as in {@link changePasswordIdentifier}. `to` is normalized
   * (lower case, trimmed). Only an enabled person's account, an admin's
   * included (ADR-020 §4).
   *
   * @returns the password credential's id, or `undefined` when nothing
   * changed: no such password, one that no longer signs in with `from`, the
   * same address, or an account the function keeps
   * @throws a unique violation (23505) of
   * `idx_user_credentials_realm_provider_sub_unique` when another account's
   * password signs in with the address; the caller's transaction is then
   * aborted
   */
  changeOwnPasswordIdentifier(
    realmId: string,
    userId: string,
    change: { readonly from: string; readonly to: string },
    tx: DbClient
  ): Promise<string | undefined>;
  /** Every credential a user holds for one provider type (#238). */
  findAllByUserIdAndType(
    userId: string,
    providerType: string,
    tx?: DbClient
  ): Promise<UserCredential[]>;
  /**
   * Replace a credential's `credential_data` wholesale (#238).
   *
   * Used by account linking to RE-bind an existing wallet credential row when
   * the same account links a re-issued credential. A whole-object replace rather
   * than a targeted `jsonb_set` because the wallet shape is written as a unit by
   * `buildWalletCredentialData`, and a partial update could leave a binding and
   * an issuer that came from two different credentials.
   *
   * @throws NotFoundError if the credential does not exist.
   */
  updateCredentialData(
    id: string,
    credentialData: Record<string, unknown>,
    tx?: DbClient
  ): Promise<UserCredential>;
  setEmailVerified(id: string, tx?: DbClient): Promise<UserCredential>;
  /**
   * Replace the password of the realm's `password` credential `id` (#642),
   * in one statement: `passwordData` is the password's part of
   * `credential_data` as the password provider builds it
   * (`buildPasswordCredentialData`: `password_hash`, `email_verified`,
   * `password_set_at` and, when there is one, `password_normalization`). It
   * replaces those keys (one `passwordData` does not carry is dropped), keeps every
   * other key, and clears the failure ladder's disabled mark (#615). A second
   * factor's credential is never touched: only a `password` row matches.
   *
   * With `expectedPasswordHash`, the row matches only while its
   * `password_hash` is that one, read in the statement itself: a change
   * checked against a hash that a concurrent writer (a reset) replaced since
   * writes nothing (#844).
   *
   * @returns the credential; `undefined` when the realm holds no `password`
   *   credential `id`, or its hash is not `expectedPasswordHash`
   */
  updatePassword(
    realmId: string,
    id: string,
    passwordData: Readonly<Record<string, unknown>>,
    tx?: DbClient,
    options?: { readonly expectedPasswordHash?: string }
  ): Promise<UserCredential | undefined>;
  /**
   * Replace the stored hash of the password the realm's account `userId`
   * keeps (#1342), only while it still is `expectedPasswordHash`: a
   * compare-and-swap in one statement, so of two sign-ins that verified the
   * same hash one replaces it, and a reset or a change in between is never
   * overwritten.
   *
   * `replacement` is the hash's part of `credential_data`
   * (`buildReplacedPasswordHash` of `@qauth-labs/server-federation`), merged
   * over it. Everything else of the credential stays: whether its address is
   * verified, when the password was set and a disabled mark, since the
   * password itself is the same. A new password is
   * {@link UserCredentialsRepository.updatePassword}'s.
   *
   * @returns whether this call replaced the hash
   */
  replacePasswordHash(
    realmId: string,
    userId: string,
    expectedPasswordHash: string,
    replacement: Readonly<Record<string, unknown>>,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * The password credentials of the realm that still hold a PBKDF2 hash an
   * import took over (#1342), by credential id, at most `limit` of them after
   * the credential `after`: what `db:import-users --retire-imported-hashes`
   * walks. It reads the hash, for {@link UserCredentialsRepository.replacePasswordHash}
   * to compare with, so only a role that reads `credential_data` runs it.
   */
  listImportedPasswordHashes(
    realmId: string,
    page: { readonly after?: string; readonly limit: number },
    tx?: DbClient
  ): Promise<ImportedPasswordHashRow[]>;
  /**
   * Set the hard action's disabled mark on the credential `(realm,
   * provider type, external_sub)` names (ADR-017 Decision 7, #615), only
   * when it has none. The mark starts with its owner not told
   * ({@link recordDisabledNotice}).
   *
   * With `expectedPasswordHash`, only while the credential's
   * `credential_data.password_hash` still is that hash: a password that
   * replaced the one the caller judged stays usable.
   *
   * @returns the credential when this call set the mark; `undefined` when no
   *   such credential exists, it was marked already, or its hash is not
   *   `expectedPasswordHash`
   */
  setDisabledAt(
    realmId: string,
    providerType: string,
    externalSub: string,
    disabledAt: number,
    tx?: DbClient,
    options?: { readonly expectedPasswordHash?: string }
  ): Promise<UserCredential | undefined>;
  /**
   * Record that the owner was told at `at` of the mark set at `disabledAt` on
   * the credential `id`. A mark cleared or set again meanwhile is another one,
   * whose owner was not told.
   *
   * @returns whether that mark still stood
   */
  recordDisabledNotice(
    realmId: string,
    id: string,
    disabledAt: number,
    at: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Take the TOTP time step `step` for the account (#653): `true` when this
   * call moved the last accepted step of the account's enabled TOTP up to
   * `step`; `false` when it was at `step` or later already, the TOTP is
   * disabled, or the account holds none.
   */
  acceptTotpStep(
    realmId: string,
    userId: string,
    step: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Bind a TOTP to the account (#653), replacing the one it holds and
   * clearing its disabled mark, in one statement.
   *
   * @returns the credential; `undefined` when the realm's `(totp, user id)`
   *   row is another user's
   */
  upsertTotp(
    input: {
      readonly realmId: string;
      readonly userId: string;
      readonly credentialData: Readonly<Record<string, unknown>>;
      readonly at: number;
      /**
       * When the TOTP stops being new (#1064), or `null` for one that never
       * is: a rewrite replaces the old secret's window with the new one's.
       */
      readonly newUntil?: number | null;
    },
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  /**
   * Clear the disabled mark of the credential `(realm, provider type,
   * external_sub)` names (#615): a successful sign-in while the hard action
   * is unarmed, or the owner's reset (#642).
   *
   * @returns the credential when this call cleared a mark; `undefined` when
   *   no such credential exists or it held none
   */
  clearDisabledAt(
    realmId: string,
    providerType: string,
    externalSub: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  /**
   * Lock the user's row until `tx` ends (#670), so changes to one account's
   * set of credentials (a link, an unlink and its last-credential check)
   * serialize. `false` when the realm has no such user.
   */
  lockUser(realmId: string, userId: string, tx: DbClient): Promise<boolean>;
  /**
   * Delete one credential of the realm by id (#670): an unlinked upstream
   * identity. Another realm's is not deleted.
   *
   * @returns the deleted credential, or `undefined` when there was none
   */
  deleteById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<UserCredential | undefined>;
  /**
   * Who holds each of `externalSubs` under one provider type in the realm,
   * as `external_sub` to user id; one nobody holds is absent. One query for
   * the batch, for the operator's import (#648), which asks about addresses
   * by the hundred. Nothing of the credential itself is read.
   */
  findHoldersByProviderSubs(
    realmId: string,
    providerType: string,
    externalSubs: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlyMap<string, string>>;
}

/**
 * One password credential that still holds an imported PBKDF2 hash
 * ({@link UserCredentialsRepository.listImportedPasswordHashes}, #1342).
 */
export interface ImportedPasswordHashRow {
  readonly id: string;
  readonly userId: string;
  readonly passwordHash: string;
}

/**
 * One credential's identifier and disabled time
 * ({@link UserCredentialsRepository.listIdentifiersByUserIdAndType}, #623).
 */
export interface CredentialIdentifierRow {
  readonly externalSub: string;
  readonly disabledAt: number | null;
}

/**
 * One credential of an account as the admin API's user list shows it
 * ({@link UserCredentialsRepository.listSummariesByUserIds}, #1322).
 */
export interface CredentialSummaryRow {
  readonly id: string;
  readonly userId: string;
  readonly providerType: string;
  readonly isPrimary: boolean;
  readonly disabledAt: number | null;
  readonly createdAt: number;
  /** A password's address, an enterprise ID-JAG subject's `sub` (#432); `null` for any other type. */
  readonly identifier: string | null;
}

/**
 * One enterprise ID-JAG subject's link
 * ({@link UserCredentialsRepository.findIdJagSubjectLinks}, #432).
 */
export interface IdJagSubjectLinkRow {
  readonly id: string;
  readonly userId: string;
  /** `oidc_<issuer>`. */
  readonly providerType: string;
  /** The subject's `sub` at its issuer. */
  readonly externalSub: string;
  readonly createdAt: number;
}

/**
 * One credential of an account as the admin API's removal reads it
 * ({@link UserCredentialsRepository.listForRemoval}, #1323): nothing secret.
 */
export interface CredentialRemovalRow {
  readonly id: string;
  readonly providerType: string;
  /** The failure-ladder mark: when the credential was disabled, or `null`. */
  readonly disabledAt: number | null;
  /** Until when the credential is new (#1064), or `null` when it never was. */
  readonly newUntil: number | null;
  /** Whether it is an upstream identity (`credential_data.kind` `upstream`). */
  readonly upstream: boolean;
  /**
   * Of a passkey, its `transports` and `backup_eligible`, which its removal
   * event names the authenticator from; `null` for any other type.
   */
  readonly passkey: Readonly<Record<string, unknown>> | null;
}

/** One attribute of an account as the admin API reads it (#1322). */
export interface AccountAttributeRow {
  readonly key: string;
  readonly value: string;
  readonly source: string;
  readonly verified: boolean;
  readonly expiresAt: number | null;
}

/**
 * Repository for `user_attributes` (claims as data; ADR-002 §Decision.3).
 */
export interface UserAttributesRepository {
  /**
   * Every attribute of the realm's account `userId`, by key, then source
   * (#1322): what the admin API's read of an account shows. An account of
   * another realm, and an id that is not a UUID, hold none.
   */
  listForAccount(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<AccountAttributeRow[]>;
  upsertMany(
    userId: string,
    attrs: readonly UpsertUserAttributeInput[],
    tx?: DbClient
  ): Promise<UserAttributeRow[]>;
  findVerifiedByUserIdAndKey(
    userId: string,
    attrKey: string,
    tx?: DbClient
  ): Promise<UserAttributeRow[]>;
  /** Every row one source holds for a user, verified or not. */
  findByUserIdAndSource(
    userId: string,
    source: string,
    tx?: DbClient
  ): Promise<UserAttributeRow[]>;
  setVerified(
    userId: string,
    source: string,
    attrKey: string,
    verified: boolean,
    tx?: DbClient
  ): Promise<UserAttributeRow | undefined>;
  /**
   * Mark one row verified by a proof of its own: `proof` is added to the
   * row's `provenance`, whose other keys stay.
   */
  setProved(
    userId: string,
    source: string,
    attrKey: string,
    proof: Readonly<Record<string, unknown>>,
    tx?: DbClient
  ): Promise<UserAttributeRow | undefined>;
  /**
   * Write one profile value of a person's account of the realm (#697),
   * through `user_attributes_set_profile_value` (migration 0123): `value`
   * under `source`, the editor's, unverified, and the field's rows of the
   * other profile sources deleted, an import's `imported` one (#1343)
   * included, so one row holds it; `null` deletes them all. The admin role
   * holds no write on `user_attributes`. The database refuses another
   * source, and a key that is not a field name or names a claim the server
   * sets itself.
   *
   * @returns whether the realm holds the account as a person's account
   */
  setProfileValue(
    realmId: string,
    userId: string,
    attrKey: string,
    source: 'self_reported' | 'admin_reported',
    value: string | null,
    tx: DbClient
  ): Promise<boolean>;
}

/**
 * Refresh token types inferred from schema
 */
export type RefreshToken = InferSelectModel<typeof refreshTokens>;
/**
 * A new refresh token. `familySessionExpiresAt` is required (null when no
 * browser session started the family), so a rotation that forgets to copy the
 * family's session end fails to compile rather than dropping the session's cap
 * (#552). So are `authTime` and `amr` (null when no sign-in backs the family,
 * or it proved no method), so a rotation cannot drop the sign-in its tokens
 * assert (#662), and `upstream` (null when no upstream provider's proof signed
 * the user in), so a rotation cannot drop the provider they name (#1176). And
 * `consentBasis`, which the column's lack of a default
 * makes required, so a rotation cannot turn an administrative family into a
 * user one and lift its bounds (#958). And `treeId` and `grantedAud` (both null
 * when the family belongs to no Authority Tree), so a rotation cannot take a
 * family out of its tree or lift the bound on its audience (#1672). And
 * `authorizationDetails` (null when its grant has none), so a rotation cannot
 * drop what the person approved (#1695). And `agentId` (null when its grant names
 * no agent), so a rotation cannot drop the agent its tree roots in (#1696).
 */
export type NewRefreshToken = InferInsertModel<typeof refreshTokens> & {
  familySessionExpiresAt: number | null;
  authTime: number | null;
  amr: string[] | null;
  upstream: string | null;
  treeId: string | null;
  grantedAud: string[] | null;
  authorizationDetails: AgentTaskDetail[] | null;
  agentId: string | null;
};

/**
 * Authorization code types inferred from schema
 */
export type AuthorizationCode = InferSelectModel<typeof authorizationCodes>;
export type NewAuthorizationCode = InferInsertModel<typeof authorizationCodes>;

/**
 * Base repository interface for common CRUD operations
 * This provides a consistent interface for all repositories
 * Implementations should follow this pattern to reduce code duplication
 */
export interface BaseRepository<TSelect, TInsert, TUpdate> {
  /** Create a new entity */
  create(data: TInsert, tx?: DbClient): Promise<TSelect>;
  /** Find an entity by ID @returns Entity if found, undefined otherwise */
  findById(id: string, tx?: DbClient): Promise<TSelect | undefined>;
  /** Find an entity by ID, throwing an error if not found @throws NotFoundError if entity is not found */
  findByIdOrThrow(id: string, tx?: DbClient): Promise<TSelect>;
  /** Update an entity by ID @throws NotFoundError if entity is not found */
  update(id: string, data: TUpdate, tx?: DbClient): Promise<TSelect>;
  /** Delete an entity by ID @returns True if deleted, false if not found */
  delete(id: string, tx?: DbClient): Promise<boolean>;
}

/**
 * {@link BaseRepository} for a table whose rows each belong to one realm
 * (ADR-019 Decision 1, #489).
 *
 * Every method that takes an id takes the realm first, as a required argument:
 * an id read from a request, a token, a code or a cookie names a row only in
 * the realm the request was resolved to. A row of another realm is answered as
 * no row (`undefined`, `false` or `NotFoundError`), from the same single query
 * an unknown id gets, so neither the answer nor its timing tells the caller
 * that the id exists elsewhere.
 */
/**
 * One page of a list read by keyset (#524): at most `limit` rows, ordered by a
 * time column and then the row id, both descending, starting after the row
 * `after` names. The API's cursor carries `after`; a list never pages by
 * offset, which skips or repeats rows when rows are added between two reads.
 */
export interface KeysetPage {
  /** Most rows to return. */
  readonly limit: number;
  /** The time (epoch milliseconds) and id of the last row of the previous page. */
  readonly after?: { readonly at: number; readonly id: string };
}

export interface RealmScopedRepository<TSelect, TInsert, TUpdate> {
  /** Create a new entity; its realm is in `data` */
  create(data: TInsert, tx?: DbClient): Promise<TSelect>;
  /** Find an entity of the realm by ID @returns Entity if found, undefined otherwise */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<TSelect | undefined>;
  /** Find an entity of the realm by ID @throws NotFoundError if the realm has no such entity */
  findByIdOrThrow(realmId: string, id: string, tx?: DbClient): Promise<TSelect>;
  /** Update an entity of the realm by ID @throws NotFoundError if the realm has no such entity */
  update(
    realmId: string,
    id: string,
    data: TUpdate,
    tx?: DbClient
  ): Promise<TSelect>;
  /** Delete an entity of the realm by ID @returns True if deleted, false if not found */
  delete(realmId: string, id: string, tx?: DbClient): Promise<boolean>;
}

/**
 * Who can change a client's redirect URIs, from how its row was made (#914):
 *
 * - `cimd` — its Client ID Metadata Document, which its owner publishes;
 * - `operator` — the operator (`provisioned_by_operator`: the seed manifest,
 *   the system client, or migration 0023's backfill);
 * - `developer` — the developer who owns it, through `/api/clients`;
 * - `dynamic` — RFC 7591 dynamic registration, which cannot change a client
 *   after it registered;
 * - `other` — none of these marks: a row written by hand, or a developer's
 *   client whose developer was deleted.
 */
export type RedirectUriSource =
  | 'cimd'
  | 'operator'
  | 'developer'
  | 'dynamic'
  | 'other';

/**
 * Why the operator's listing names a stored redirect URI: the consent screen
 * cannot show it (a {@link RedirectTargetRefusal}, #914), or its query carries
 * a parameter of the authorization response (`response_parameter`, #929),
 * which every registration path refuses since OAuth 2.1
 * (draft-ietf-oauth-v2-1@17 §2.3) forbids it.
 */
export type UnshowableRedirectUriReason =
  | RedirectTargetRefusal
  | 'response_parameter';

/**
 * A stored redirect URI the consent screen cannot show, or whose query
 * carries an authorization response parameter, and why (#914, #929).
 */
export interface UnshowableRedirectUri {
  uri: string;
  reason: UnshowableRedirectUriReason;
}

/**
 * A client with at least one redirect URI the consent screen cannot show, or
 * whose query carries an authorization response parameter (#914, #929).
 */
export interface ClientWithUnshowableRedirectUris {
  /** `oauth_clients.id`. */
  id: string;
  realmId: string;
  realmName: string;
  clientId: string;
  source: RedirectUriSource;
  /** Only the URIs the listing names, in their stored order. */
  redirectUris: UnshowableRedirectUri[];
}

/** What {@link OAuthClientsRepository.findUnshowableRedirectUris} found. */
export interface UnshowableRedirectUriScan {
  /** Ordered by realm name, then client id. */
  clients: ClientWithUnshowableRedirectUris[];
  /** How many clients were read. */
  scanned: number;
  /** False when the deadline stopped the scan before every client was read. */
  complete: boolean;
}

/** Which clients {@link OAuthClientsRepository.findUnshowableRedirectUris} reads. */
export interface UnshowableRedirectUriScanOptions {
  /** Only this realm's clients; every realm's when absent. */
  realmId?: string;
  /**
   * When to stop, in epoch milliseconds: no page of clients is read once it
   * has passed, and the result says `complete: false`. A boot check sets one,
   * so a large table never holds the boot; the operator command reads all.
   */
  deadline?: number;
}

/**
 * OAuth clients repository interface: realm-scoped CRUD plus lookups by the
 * public `client_id` and by owning developer
 */
export interface OAuthClientsRepository extends RealmScopedRepository<
  OAuthClient,
  NewOAuthClient,
  UpdateOAuthClient
> {
  /**
   * Find an OAuth client by client ID within a realm
   */
  findByClientId(
    realmId: string,
    clientId: string,
    tx?: DbClient
  ): Promise<OAuthClient | undefined>;
  /**
   * Those of `clientIds` that name an agent type of the realm now
   * (`isAgentType`, #1687), each with its name, in no order. An id of no
   * client, of a client of another realm or of one that is no agent type is not
   * among them.
   */
  agentTypesAmong(
    realmId: string,
    clientIds: readonly string[],
    tx?: DbClient
  ): Promise<Pick<OAuthClient, 'clientId' | 'name'>[]>;
  /**
   * List the OAuth clients owned by a developer, newest first.
   *
   * Ownership is scoped by `oauth_clients.developer_id`. Clients created via
   * open dynamic registration (RFC 7591) have a null `developer_id` and are
   * therefore never returned here.
   */
  listByDeveloper(
    realmId: string,
    developerId: string,
    tx?: DbClient
  ): Promise<OAuthClient[]>;

  /**
   * One page of the OAuth clients a developer owns, newest first: the rows
   * {@link listByDeveloper} returns, by `created_at` and then `id`, both
   * descending (#524).
   */
  pageByDeveloper(
    realmId: string,
    developerId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<OAuthClient[]>;

  /**
   * Give the client named `clientId` in every realm exactly `audience` where
   * it differs, in one statement, and return how many rows changed (#524).
   * The system client's boot step only: not realm-scoped, since the system
   * client has the same configured `client_id` in every realm, and never
   * called with an id from a request.
   */
  setAudienceInEveryRealm(
    clientId: string,
    audience: readonly string[],
    tx?: DbClient
  ): Promise<number>;

  /**
   * Find an OAuth client of the realm by ID and lock its row until the
   * transaction `tx` ends (`SELECT … FOR UPDATE`), for a write that is
   * conditional on what it read (#524, `If-Match`).
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<OAuthClient | undefined>;

  /**
   * Find an OAuth client of the realm by ID and lock its row
   * `FOR NO KEY UPDATE` until `tx` ends (#632): the admin API's client
   * operations read through this. It does not block the key-share lock a
   * token insert's foreign-key check takes on the row, so removing a
   * first-party profile can wait for the client's token lock
   * (`revokeAllForClient`) without a deadlock (#631).
   */
  findByIdForAdminUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<OAuthClient | undefined>;

  /**
   * One page of every OAuth client of the realm, whoever owns it, newest first
   * (#632): the admin API's list. Ordered by `created_at` and then `id`, both
   * descending, starting after `page.after`. NEVER used by a developer route:
   * the developer API lists by {@link pageByDeveloper} alone (ADR-012
   * Decision 4).
   */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    filter?: RealmClientFilter,
    tx?: DbClient
  ): Promise<OAuthClient[]>;

  /**
   * Create a client an admin registered (#632): `data` as given, the
   * operator-set columns included, which {@link create} writes empty. The
   * database's CHECKs still hold the first-party rules.
   *
   * @throws UniqueConstraintError if the realm already has the `client_id`
   */
  createByAdmin(data: NewOAuthClient, tx?: DbClient): Promise<OAuthClient>;

  /**
   * Take the locks that {@link delete}, and an update of `isAgent`,
   * `maxAgentMode` or `suspended`, takes before it writes, for every client of
   * the realm in `clientIds` at once (#1725). Such a write may end nodes of
   * Authority Trees, and holds their trees until `tx` ends. So a transaction that
   * writes several clients calls this first, before any row of a token is locked
   * and any event is recorded.
   */
  lockForNodesEnd(
    realmId: string,
    clientIds: readonly string[],
    tx: DbClient
  ): Promise<void>;

  /**
   * What the client `clientId` of the realm may have, for a token that starts a node
   * of an Authority Tree in `tx` (#1725). It is read once the client's token lock is
   * held, shared and until `tx` ends. {@link lockForNodesEnd} takes that lock for
   * itself alone. So a write that ends the client's nodes either came first, and is
   * what this reads, or waits, and then finds the new one.
   *
   * @returns `undefined` when the realm has no such client any more
   */
  lockForTreeToken(
    realmId: string,
    clientId: string,
    tx: DbClient
  ): Promise<
    Pick<OAuthClient, 'isAgent' | 'maxAgentMode' | 'suspended'> | undefined
  >;

  /**
   * Update a client as the admin API does (#632): the columns of
   * {@link AdminUpdateOAuthClient} only, every other key dropped.
   *
   * @throws NotFoundError if the realm has no such OAuth client
   */
  updateByAdmin(
    realmId: string,
    id: string,
    data: AdminUpdateOAuthClient,
    tx?: DbClient
  ): Promise<OAuthClient>;

  /**
   * Update a client as a realm-file import does (#531): the columns of
   * {@link ImportUpdateOAuthClient} only, every other key dropped, and
   * `updated_at`.
   *
   * @throws NotFoundError if the realm has no such OAuth client
   */
  updateByImport(
    realmId: string,
    id: string,
    data: ImportUpdateOAuthClient,
    tx?: DbClient
  ): Promise<OAuthClient>;

  /**
   * Count the OAuth clients owned by a developer: the rows
   * {@link listByDeveloper} would return, without loading them. Used to
   * enforce the per-developer client ceiling before a create.
   */
  countByDeveloper(
    realmId: string,
    developerId: string,
    tx?: DbClient
  ): Promise<number>;

  /**
   * Whether a client of the realm that `developerId` does not own names
   * `value` as one of its audiences, as one of its ID-JAG targets or as its
   * `client_id` (a CIMD client's is an `https` URL) (#605). A token of such a client is issued for `value`
   * today, so a developer may not register it as their resource server.
   */
  namesAudienceOfOthers(
    realmId: string,
    developerId: string,
    value: string,
    tx?: DbClient
  ): Promise<boolean>;

  /**
   * The scopes of `scopes` that a client of the realm `developerId` does not
   * own lists among its own (#605), each once, in no order.
   */
  scopesListedByOthers(
    realmId: string,
    developerId: string,
    scopes: readonly string[],
    tx?: DbClient
  ): Promise<string[]>;

  /**
   * Idempotently materialise a Client ID Metadata Document (CIMD) client.
   *
   * CIMD clients are keyed by their (realm_id, client_id) URL. On conflict
   * the mutable, document-derived fields are refreshed from the latest
   * validated metadata document; the row is otherwise left untouched. This
   * is NOT open registration: the row is keyed by the URL itself, so
   * re-resolving the same client_id updates one row rather than creating
   * new ones. The row exists only to satisfy the auth-code / refresh-token
   * foreign keys, and {@link deleteUnusedCimdClients} removes one that was
   * never used.
   */
  upsertCimdClient(data: NewOAuthClient, tx?: DbClient): Promise<OAuthClient>;

  /** Record that a CIMD client obtained a token: the purge below leaves it alone. */
  markCimdClientUsed(id: string, tx?: DbClient): Promise<void>;

  /**
   * Delete the CIMD clients of every realm stored before `unusedBefore` (epoch
   * ms) that never obtained a token and that nothing names or configures.
   * Returns how many. Not realm-scoped on purpose: the hourly purge calls it.
   */
  deleteUnusedCimdClients(unusedBefore: number): Promise<number>;

  /**
   * The clients holding a redirect URI the consent screen cannot show
   * (`redirectTarget` in shared-validation, #914) or whose query carries an
   * authorization response parameter (`authorizationResponseParameterIn`,
   * #929): the operator's listing command and the boot warning. Reads every realm's clients unless
   * `options.realmId` names one, a page at a time; not realm-scoped by
   * default on purpose, and never called with a value from a request.
   */
  findUnshowableRedirectUris(
    options?: UnshowableRedirectUriScanOptions,
    tx?: DbClient
  ): Promise<UnshowableRedirectUriScan>;

  /**
   * The `native_backend` clients whose stored first-party policy says
   * `pkce_required: false` (ADR-017 Decision 2, question 11; #664), for the
   * boot warning that names each: their codes from the authorization
   * challenge endpoint are bound to the client alone. Every realm's, in realm
   * name then client id order, at most `limit` of them. Each row carries the
   * fields `resolveFirstPartyProfile` reads, so the caller names only a
   * client whose profile resolves. Never called with a value from a request.
   */
  findPkceWaivingClients(
    limit: number,
    tx?: DbClient
  ): Promise<NativeBackendClient[]>;

  /**
   * The `native_backend` clients whose access tokens are not DPoP-bound
   * (ADR-017 Decision 10, question 24; #716), for the boot warning that names
   * each: those with `dpop_bound_access_tokens` false, or every one while
   * `dpopEnabled` (`DPOP_ENABLED`) is false, since no client is DPoP-bound
   * then. Every realm's, in realm name then client id order, at most `limit`
   * of them, with the fields `resolveFirstPartyProfile` reads. Never called
   * with a value from a request.
   */
  findBearerNativeBackendClients(
    options: { readonly dpopEnabled: boolean; readonly limit: number },
    tx?: DbClient
  ): Promise<NativeBackendClient[]>;

  /**
   * The agent clients (`is_agent`), for the boot warnings about those that
   * break the Authority Tree's rules (ADR-014; #1660, #1673): every realm's,
   * those with a `max_agent_mode` first, then in id order, at most `limit` of
   * them, with what names a client and the settings `authorityTreeReadiness`
   * reads. Never called with a value from a request.
   */
  findAgentClients(
    limit: number,
    tx?: DbClient
  ): Promise<AgentClientSettings[]>;
}

/** The settings of an agent client {@link OAuthClientsRepository.findAgentClients} found. */
export interface AgentClientSettings {
  realmName: string;
  clientId: string;
  isAgent: boolean;
  maxAgentMode: OAuthClient['maxAgentMode'];
  tokenEndpointAuthMethod: OAuthClient['tokenEndpointAuthMethod'];
  /** `true` for a client with a key set of its own, else null: the set itself is not read. */
  jwks: true | null;
  jwksUri: OAuthClient['jwksUri'];
  grantTypes: OAuthClient['grantTypes'];
  scopes: OAuthClient['scopes'];
  dpopBoundAccessTokens: OAuthClient['dpopBoundAccessTokens'];
}

/**
 * A client {@link OAuthClientsRepository.findPkceWaivingClients} or
 * {@link OAuthClientsRepository.findBearerNativeBackendClients} found.
 */
export interface NativeBackendClient {
  realmName: string;
  clientId: string;
  firstPartyProfile: string | null;
  firstPartyPolicy: unknown;
  tokenEndpointAuthMethod: string;
  grantTypes: string[];
  developerId: string | null;
  isAgent: boolean;
  dynamicRegisteredAt: number | null;
  metadata: Record<string, unknown> | null;
}

/**
 * Email verification tokens repository interface
 */
export interface EmailVerificationTokensRepository {
  /**
   * Create a new email verification token
   */
  create(
    data: NewEmailVerificationToken,
    tx?: DbClient
  ): Promise<EmailVerificationToken>;
  /**
   * Find an unused, unexpired token by its token hash, among the tokens of the
   * realm's credentials (#489): the table has no realm column, its credential
   * has one. A token of another realm is answered as an unknown one.
   */
  findByTokenHash(
    realmId: string,
    tokenHash: string,
    tx?: DbClient
  ): Promise<EmailVerificationToken | undefined>;
  /**
   * Mark a token as used
   */
  /** CAS single-use (#258): undefined when the token was already used. */
  markUsed(
    id: string,
    tx?: DbClient
  ): Promise<EmailVerificationToken | undefined>;
  /**
   * Invalidate all active tokens for a credential (#230: credential-keyed)
   */
  invalidateCredentialTokens(
    credentialId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Delete expired tokens
   */
  deleteExpired(tx?: DbClient): Promise<EmailVerificationToken[]>;
}

/** What revoking the refresh family an authorization code started found and did. */
export interface RefreshFamilyRevocation {
  /** The family the code's redemption started; `null` when it started none. */
  readonly familyId: string | null;
  /** How many of the family's tokens this call revoked. */
  readonly revokedCount: number;
}

/**
 * What a sweep of a person's refresh tokens does to their Authority Trees (ADR-014
 * decision 1, #1726).
 *
 * A person who signs out keeps their agents, and every other sweep answers a danger
 * or a grant that is gone. Both use the same methods, so each caller says which one
 * it is, and there is no default.
 */
export interface TreeRule {
  /**
   * - `end`: the sweep revokes the families of trees as any other, and a tree ends
   *   with its own.
   * - `spare`: it leaves them alone while their client is an agent. The trees of a
   *   client that is none any more end (ADR-015 Question 1), and so does a family
   *   without a `tree_id`, whoever holds it.
   */
  readonly trees: 'spare' | 'end';
}

/** What ending a person's grant to one client revoked ({@link RefreshTokensRepository.revokeAllForUserAndClient}). */
export interface ClientGrantRevocation {
  /** How many refresh tokens this call revoked. */
  readonly revokedCount: number;
  /**
   * The Authority Trees those tokens belonged to, each once. A tree ends when the
   * transaction commits, and its tokens then belong on the denylist (#1711).
   */
  readonly treeIds: readonly string[];
}

/** The session a refresh family is linked to ({@link RefreshTokensRepository.findFamilySession}). */
export interface FamilySession {
  /** The session's id, the `sid` its ID tokens carry. */
  readonly id: string;
  /** The session's absolute end, in epoch ms. */
  readonly expiresAt: number;
  /** When the session was ended, in epoch ms; `null` while it is not. */
  readonly revokedAt: number | null;
}

/** What {@link RefreshTokensRepository.revokeFamiliesOfRealmActiveSince} revoked. */
export interface RealmFamiliesRevocation {
  /** How many families lost a token to this call. */
  readonly families: number;
  /** How many tokens this call revoked. */
  readonly tokens: number;
}

/**
 * One live refresh-token family of a client, as the client's sessions list
 * shows it (#625): never a token's value or hash. A family is live while one
 * of its tokens is neither revoked nor expired; the fields come from that
 * token, the newest when a family has more than one.
 */
export interface ClientRefreshFamily {
  /** The family's id, kept by every rotation. */
  readonly familyId: string;
  /** The user the family was issued to. */
  readonly userId: string;
  /** The scopes its live token carries. */
  readonly scopes: readonly string[];
  /** When the family started, in epoch ms (`family_created_at`). */
  readonly createdAt: number;
  /**
   * When the family was last used, in epoch ms: when its live token was
   * issued by a rotation. `null` while the token the family started with has
   * not been used.
   */
  readonly lastUsedAt: number | null;
  /** When its live token expires, in epoch ms. */
  readonly expiresAt: number;
}

/** What a refresh token was rotated into ({@link RefreshTokensRepository.lockRotation}). */
export interface RefreshRotation {
  /** When the token was rotated, in epoch ms. The repeat of a refresh does not change it. */
  readonly rotatedAt: number;
  /** The live token that names the rotated one as the one it replaced. */
  readonly successor: RefreshToken;
}

/**
 * Refresh tokens repository interface
 *
 * Every method that revokes ends an Authority Tree it leaves without a live
 * refresh token (ADR-015 Decision 1, #1711): the trigger
 * `refresh_tokens_end_tree_at_commit` walks the tree when the transaction commits,
 * so a walk that fails shows there. No method has to ask for it. Give a tree's
 * family no reason that `AGENT_TREE_END_REASONS` lacks.
 */
export interface RefreshTokensRepository {
  /**
   * Create a new refresh token
   */
  create(data: NewRefreshToken, tx?: DbClient): Promise<RefreshToken>;
  /**
   * Find a token by its token hash
   * Only returns tokens that are not revoked and not expired
   *
   * Only a token issued to a client of `realmId` is found (#489). The table
   * has no realm column: the client pins the realm, so a token of another
   * realm's client is answered as an unknown one.
   */
  findByTokenHash(
    realmId: string,
    tokenHash: string,
    tx?: DbClient
  ): Promise<RefreshToken | undefined>;
  /**
   * Find a token by its token hash regardless of `revoked`/`expiresAt`.
   *
   * Used by the refresh-token rotation flow to detect replay of an
   * already-revoked token (OAuth 2.1 §4.3.1 / RFC 9700 §2.2.2). Callers
   * MUST apply their own liveness and freshness checks.
   *
   * Realm-scoped through the token's client, as {@link findByTokenHash} is: a
   * token of another realm never reaches the replay logic, so presenting it
   * cannot revoke that realm's family.
   */
  findByTokenHashIncludingRevoked(
    realmId: string,
    tokenHash: string,
    tx?: DbClient
  ): Promise<RefreshToken | undefined>;
  /**
   * The session of `realmId` a refresh family is linked to in
   * `session_refresh_families` (#958, #1144), or `undefined` when the family
   * has no link in the realm. An administrative family is linked to the
   * session behind its code, a browser session or a logout-only one; a
   * logout-only session's other families are linked too. The link is deleted
   * with the session, so a purged session finds none.
   */
  findFamilySession(
    realmId: string,
    familyId: string,
    tx?: DbClient
  ): Promise<FamilySession | undefined>;
  /**
   * The logout-only session (#1144) of `realmId` that the refresh family is
   * linked to, when the family's end leaves it nothing: it is not ended, and
   * no family linked to it holds an unrevoked token that has not expired.
   * `undefined` otherwise, for a browser's session too, which its cookie
   * still holds.
   */
  findLogoutOnlySessionLeftBy(
    realmId: string,
    familyId: string,
    tx?: DbClient
  ): Promise<{ readonly id: string; readonly userId: string } | undefined>;
  /**
   * Find all active tokens for a user
   * Returns tokens that are not revoked and not expired
   */
  findByUserId(userId: string, tx?: DbClient): Promise<RefreshToken[]>;
  /**
   * Revoke a token by ID
   * Sets revoked=true, revokedAt=now, and optional revocation reason
   */
  revoke(id: string, reason?: string, tx?: DbClient): Promise<RefreshToken>;
  /**
   * Revoke a token by ID only if it is still live: a compare-and-set on
   * `revoked = false`.
   *
   * Refresh-token rotation uses this instead of `revoke`. Two concurrent
   * presentations of one token serialise on the row lock; Postgres then
   * re-evaluates the predicate for the second, finds `revoked = true`, and
   * updates nothing. The caller treats that as a replay.
   *
   * @returns The revoked row, or `undefined` when the token was already
   *   revoked (or does not exist).
   */
  revokeIfActive(
    id: string,
    reason: string,
    tx?: DbClient
  ): Promise<RefreshToken | undefined>;
  /**
   * What `token`, one of an Authority Tree, was rotated into (ADR-015 Decision 2,
   * #1729), with its row and its successor's locked until `tx` ends.
   *
   * `undefined` when the token was revoked for another reason than its rotation,
   * and when the tree's live token does not name it as the one it replaced: its
   * successor was used, or its family has ended.
   *
   * It takes the locks of a rotation in their order, the person's and the
   * client's shared, and then the row of `token` before its successor's. So the
   * requests that present one token take turns here, and each reads what the one
   * before it committed.
   */
  lockRotation(
    token: RefreshToken,
    tx: DbClient
  ): Promise<RefreshRotation | undefined>;
  /**
   * Take the user's token lock exclusively until `tx` ends, as every revocation
   * below does: each rotation of the user's tokens under way has committed, and
   * the next one waits. For a revocation that starts elsewhere than at a refresh
   * token, such as the end of an Authority Tree (ADR-014 §6, #1702). Take it
   * before any row of a token is locked. The rest of `tx` has the time bulk work
   * has, since such an end must not be given up.
   */
  lockForRevocation(userId: string, tx: DbClient): Promise<void>;
  /**
   * Take the user's token lock shared until `tx` ends, as a rotation does: a
   * revocation that holds it ({@link lockForRevocation}) has committed, and the next
   * one waits, and then finds what `tx` wrote. For a grant that starts what such a
   * revocation has to find, such as an Authority Tree (ADR-014 §6, #1727). Take it
   * after the row of the grant's code, before every other lock, and read what the
   * revocation wrote only after it.
   */
  lockForIssue(userId: string, tx: DbClient): Promise<void>;
  /**
   * Take the token lock, shared, of each client the user has an unrevoked refresh
   * token of, and of its realm, until `tx` ends. For an end of several families at
   * once (#1727), after {@link lockForRevocation}: a revocation of every token of such
   * a client or of the realm locks the same rows in an order of its own, and without
   * this the two could deadlock.
   */
  lockClientsForRevocation(userId: string, tx: DbClient): Promise<void>;
  /**
   * {@link lockClientsForRevocation} for the clients of the trees the user roots in one
   * agent (#1704). It waits for no other client: the end of an agent must not.
   */
  lockClientsOfAgentForRevocation(
    userId: string,
    agentId: string,
    tx: DbClient
  ): Promise<void>;
  /**
   * Revoke all tokens in a refresh-token family.
   *
   * Triggered when a revoked token is replayed: the whole family (every
   * rotation descended from the initial token) is revoked in a single
   * statement. Already-revoked rows are left untouched so the original
   * `revokedReason` is preserved for audit.
   *
   * @returns Count of rows whose state was changed by this call.
   */
  revokeFamily(
    familyId: string,
    reason?: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke the family an authorization code's redemption started, found
   * through the first token's `authorizationCodeId`.
   *
   * Triggered when a spent code is redeemed again (OAuth 2.1 §4.1.3).
   * Already-revoked rows keep their original `revokedReason`.
   *
   * @returns The family the code started (`null` when none) and the count of
   *   rows whose state was changed by this call.
   */
  revokeFamilyByAuthorizationCode(
    authorizationCodeId: string,
    reason: string,
    tx?: DbClient
  ): Promise<RefreshFamilyRevocation>;
  /**
   * Revoke all active tokens for a user
   * Useful for "logout all sessions" functionality
   *
   * @returns How many it revoked.
   */
  revokeAllForUser(
    userId: string,
    reason: string,
    rule: TreeRule,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke the refresh families the given sign-ins of a user opened
   * (#1064): every unrevoked token, expired ones too, of each family of the
   * user one of whose tokens carries one of `authTimes`, the `auth_time` of
   * each sign-in's browser session.
   *
   * @returns Count of rows revoked by this call.
   */
  revokeFamiliesOfSignIns(
    userId: string,
    authTimes: readonly number[],
    reason: string,
    rule: TreeRule,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke the refresh families the codes of one session started (#1144):
   * every unrevoked token of the user, expired ones too, of each family
   * `session_refresh_families` links to `sessionId`. A logout-only
   * session's families are linked, and so is a family the administrative
   * consent started from any session (#958), at the code exchange that
   * starts them.
   *
   * @returns Count of rows revoked by this call.
   */
  revokeFamiliesOfSession(
    userId: string,
    sessionId: string,
    reason: string,
    rule: TreeRule,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke every active refresh token one user holds for one client.
   *
   * Consent revocation calls this: withdrawing a grant must also end the
   * refresh tokens minted under it, or the client keeps refreshing on a grant
   * that no longer exists.
   */
  revokeAllForUserAndClient(
    userId: string,
    oauthClientId: string,
    reason: string,
    tx?: DbClient
  ): Promise<ClientGrantRevocation>;
  /**
   * Revoke every unrevoked refresh token, expired ones too, that a user's agents hold
   * outside every Authority Tree (ADR-015 Decision 1, #1727): of a client that says
   * it is an agent, with no `tree_id`. No end of a tree reaches such a family, and
   * its tokens could start one.
   *
   * @returns How many families had a token that worked.
   */
  revokeAgentFamiliesOutsideTrees(
    userId: string,
    reason: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke every unrevoked refresh token of a user, expired ones too, whose
   * sign-in went through one upstream provider (`upstream`, its type, which
   * every rotation keeps).
   *
   * @returns Count of rows revoked by this call.
   */
  revokeAllForUserAndUpstream(
    userId: string,
    upstream: string,
    reason: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke every refresh token of one client not already revoked, for every
   * user, expired ones included, under the
   * client's exclusive token lock, which every rotation and every insert of
   * the client's tokens holds shared (#631: removing a client's first-party
   * profile ends every family it holds).
   *
   * @returns Count of rows revoked by this call.
   */
  revokeAllForClient(
    oauthClientId: string,
    reason: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * One page of a client's live refresh-token families in the realm (#625),
   * newest family first (`family_created_at`, then `family_id`), after
   * `page.after`, whose `at` is a family's start. A family is live while one of its tokens is neither revoked
   * nor expired. Empty for a client of another realm.
   */
  pageLiveFamiliesOfClient(
    realmId: string,
    oauthClientId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<ClientRefreshFamily[]>;
  /**
   * Revoke one live family of a client in the realm (#625): every unrevoked,
   * unexpired token of it, under the user's revocation lock, as
   * {@link revokeFamily} does. A family of another client, or of a client of
   * another realm, is left alone, and so is an expired one, which is over
   * already.
   *
   * @returns Count of rows revoked by this call: 0 when the client holds no
   *   live token of that family
   */
  revokeFamilyOfClient(
    realmId: string,
    oauthClientId: string,
    familyId: string,
    reason: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke the families one client holds from one sign-in of a user (#625):
   * every unrevoked token, expired ones too, of each family of the client one
   * of whose tokens carries `authTime` as its `auth_time`, or which
   * `session_refresh_families` links to `sessionId`, as
   * {@link revokeFamiliesOfSignIns} and {@link revokeFamiliesOfSession} find
   * a sign-in's families for every client. The families the sign-in opened
   * for other clients stay. `authTime` `null` finds families by the link
   * alone.
   *
   * @returns Count of rows revoked by this call.
   */
  revokeClientFamiliesOfSignIn(
    userId: string,
    oauthClientId: string,
    signIn: { readonly sessionId: string; readonly authTime: number | null },
    reason: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke every refresh-token family of a realm's clients that was used
   * since `since` (epoch ms): each unrevoked token, expired ones too, of each
   * family one of whose tokens was created, or last used, at or after it.
   * `null` revokes every family of the realm. Emergency key retirement calls
   * it (#551): the families issued while the retired key was active go, with
   * every Authority Tree they carry, which survives a sign-out but not this.
   * A family from before, not used since, stays.
   *
   * Under the realm's exclusive token lock, which every issue and rotation
   * of the realm's clients holds shared: a rotation in flight commits first,
   * and its new token is revoked with its family. One lock, however many
   * clients the realm has.
   */
  revokeFamiliesOfRealmActiveSince(
    realmId: string,
    since: number | null,
    reason: string,
    tx?: DbClient
  ): Promise<RealmFamiliesRevocation>;
  /**
   * Count the realm's live refresh-token families created or used since
   * `since` (epoch ms), every one with `null`: what
   * {@link revokeFamiliesOfRealmActiveSince} would end now, for an admin to
   * read before a key is retired (#1510). A family is live while one of its
   * tokens is neither revoked nor expired at `now`.
   */
  countFamiliesOfRealmActiveSince(
    realmId: string,
    since: number | null,
    now: number,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Revoke the realm's refresh-token families started at or after
   * `run.startedSince` by a sign-in made by `run.signedInThrough` (both epoch
   * ms; the family's `auth_time`): what a session that a realm-wide sign-out
   * had not reached yet opened while it ran (#1510). A family of a person who
   * signed in after it stays. One with no sign-in time, a sign-up's or a
   * reset's, goes when the logout-only session behind it, begun by then too,
   * has ended (#1144). Under the realm's exclusive token lock, as
   * {@link revokeFamiliesOfRealmActiveSince}.
   */
  revokeFamiliesOpenedDuringSignOut(
    realmId: string,
    run: { readonly startedSince: number; readonly signedInThrough: number },
    reason: string,
    tx?: DbClient
  ): Promise<RealmFamiliesRevocation>;
  /**
   * Delete the families whose every token has expired, whole. A rotated token
   * is kept while its family has a live token, so replay detection lasts as
   * long as the family. Returns count of deleted tokens.
   */
  deleteExpired(tx?: DbClient): Promise<number>;
}

/**
 * OAuth consent types
 */
export type OAuthConsent = InferSelectModel<typeof oauthConsents>;
export type NewOAuthConsent = InferInsertModel<typeof oauthConsents>;

/**
 * The columns of a consent's client that the consent lists join in: its
 * `client_id` and declared name, and what the auth server's client display
 * rules read to say who the client is from its own records (#915).
 */
export interface ConsentClientColumns {
  clientClientId: string;
  clientName: string;
  clientMetadata: Record<string, unknown> | null;
  clientDynamicRegisteredAt: number | null;
  /** When the realm first stored the client. */
  clientCreatedAt: number;
  clientProvisionedByOperator: boolean;
  clientVerifiedDomain: string | null;
}

/**
 * A consent with its client, without the resources it remembers: for a caller
 * that does not show them, since they are the large part of the row.
 */
export type ConsentSummary = Omit<OAuthConsent, 'resourceScopes'> &
  ConsentClientColumns;

/**
 * OAuth consents repository interface.
 *
 * Consents are scoped to (userId, oauthClientId). A single active
 * (not revoked) row exists per pair; re-consent merges scopes into the same
 * row. Revocation sets `revokedAt` rather than deleting, so history is kept.
 */
export interface OAuthConsentsRepository {
  /** Create a consent row (insert). Caller is responsible for uniqueness. */
  create(data: NewOAuthConsent, tx?: DbClient): Promise<OAuthConsent>;
  /** Fetch the active (non-revoked) consent for a (user, client) pair of the realm. */
  findActive(
    realmId: string,
    userId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<OAuthConsent | undefined>;
  /**
   * `findActive`, holding a shared lock on the row until `tx` ends.
   *
   * `findActive` is a snapshot: a revocation can commit between it and
   * whatever the caller writes on the strength of the consent. A caller that
   * issues something under the consent re-reads it with this and writes in
   * the same `tx`. `revoke` updates the row, so it either waits for `tx` to
   * end, or has already committed and no row is returned.
   */
  findActiveForShare(
    realmId: string,
    userId: string,
    oauthClientId: string,
    tx: DbClient
  ): Promise<OAuthConsent | undefined>;
  /** List all active consents a user of the realm holds. */
  listActiveForUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<OAuthConsent[]>;
  /**
   * The users among `userIds` whose active consent for the client includes
   * `scope` (#625): those who shared what the scope releases with it, such
   * as their name with `profile`. Ids of another realm, or with no such
   * consent, are left out.
   */
  listUsersGranting(
    realmId: string,
    oauthClientId: string,
    userIds: readonly string[],
    scope: string,
    tx?: DbClient
  ): Promise<string[]>;
  /**
   * List all active consents for a user *with* their client metadata joined
   * in a single query. Used by the revocation UI to render client name and
   * client_id without a per-row findById fan-out.
   */
  listActiveForUserWithClient(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<Array<OAuthConsent & ConsentClientColumns>>;
  /**
   * Count the active consents of a user of the realm: the rows
   * {@link listActiveForUserWithClient} would return, without loading them
   * (#692).
   */
  countActiveForUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * One page of {@link listActiveForUserWithClient}'s rows, by `id` alone,
   * descending: by when each consent was first given, since a re-grant
   * rewrites `granted_at` and keeps the row (#524). `page.after.at` is not read.
   */
  pageActiveForUserWithClient(
    realmId: string,
    userId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<Array<OAuthConsent & ConsentClientColumns>>;
  /** The same page as {@link pageActiveForUserWithClient}, without the resources. */
  pageActiveSummariesForUser(
    realmId: string,
    userId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<ConsentSummary[]>;
  /**
   * One active consent of the user in the realm, by its id, or `undefined`:
   * another user's and another realm's are not found.
   */
  findActiveSummaryForUser(
    realmId: string,
    userId: string,
    id: string,
    tx?: DbClient
  ): Promise<ConsentSummary | undefined>;
  /**
   * Grant/update consent for (user, client).
   *
   * If an active row exists, its `scopes` array is replaced with the union
   * of old ∪ new and `grantedAt` is refreshed. Otherwise a new row is
   * inserted. `scopes` are merged the same way into the `resourceScopes`
   * entry of each of `resources`, the RFC 8707 resources they were approved
   * for.
   *
   * The record is bounded (`CONSENT_MAX_RESOURCES`,
   * `CONSENT_RESOURCE_SCOPES_TARGET_BYTES`): `resources` are always stored,
   * and past the bound other resources are forgotten, so the user is asked
   * about them again. `scopes` never shrinks.
   */
  upsertGrant(
    realmId: string,
    userId: string,
    oauthClientId: string,
    scopes: string[],
    resources?: readonly string[],
    tx?: DbClient
  ): Promise<OAuthConsent>;
  /**
   * Revoke an active consent row of the realm by id (owner must be checked by
   * caller). @throws NotFoundError when the realm has no such active row.
   */
  revoke(realmId: string, id: string, tx?: DbClient): Promise<OAuthConsent>;
}

/**
 * Authorization codes repository interface
 */
export interface AuthorizationCodesRepository {
  /**
   * Create a new authorization code
   */
  create(data: NewAuthorizationCode, tx?: DbClient): Promise<AuthorizationCode>;
  /**
   * Find an authorization code by its code value
   * Only returns codes that are not used and not expired
   *
   * Only a code issued to a client of `realmId` is found (#489): the client
   * pins the realm, so a code of another realm is answered as an unknown one
   * (`invalid_grant`).
   */
  findByCode(
    realmId: string,
    code: string,
    tx?: DbClient
  ): Promise<AuthorizationCode | undefined>;
  /**
   * Find an authorization code by its code value regardless of `used` and
   * `expiresAt`.
   *
   * The token endpoint uses this to recognise a second redemption of a spent
   * code (OAuth 2.1 §4.1.3). Callers MUST apply their own single-use and
   * expiry checks. Realm-scoped as {@link findByCode} is (#489): a code of
   * another realm, spent or not, is not found.
   */
  findByCodeIncludingUsed(
    realmId: string,
    code: string,
    tx?: DbClient
  ): Promise<AuthorizationCode | undefined>;
  /**
   * Mark a code as used
   * Sets used=true and usedAt=now
   */
  markUsed(id: string, tx?: DbClient): Promise<AuthorizationCode>;
  /**
   * Invalidate all unredeemed codes for a user
   * Useful for security events (logout, password change, account compromise)
   */
  invalidateForUser(userId: string, tx?: DbClient): Promise<number>;
  /**
   * Invalidate all unredeemed codes a user holds for one client
   * (consent revocation). Returns count of invalidated codes.
   */
  invalidateForUserAndClient(
    userId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Invalidate all unredeemed codes a user holds from sign-ins through one
   * upstream provider (`upstream`, its type). Returns count of invalidated
   * codes.
   */
  invalidateForUserAndUpstream(
    userId: string,
    upstream: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Invalidate all unredeemed codes a user holds for an Authority Tree that
   * roots in one agent (#1704: the end of the agent's trees). Returns count of
   * invalidated codes.
   */
  invalidateForUserAndAgent(
    userId: string,
    agentId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Invalidate every unredeemed code of one client, whatever its user
   * (#893: suspending the client ends them, so lifting the suspension brings
   * none back). Returns count of invalidated codes.
   */
  invalidateForClient(oauthClientId: string, tx?: DbClient): Promise<number>;
  /**
   * Invalidate every unredeemed code of a realm's clients, or only those
   * minted at or after `since` (epoch ms), as a realm-wide sign-out starts
   * (#1510). Call it before the realm's refresh families are revoked in the
   * same transaction: a redemption in flight holds its code's row and then
   * waits for the realm's token lock, so the other order would deadlock with
   * it. Returns count of invalidated codes.
   */
  invalidateForRealm(
    realmId: string,
    since: number | null,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Invalidate every unredeemed code of a user that one of `sessionIds`
   * minted (#1064). Returns count of invalidated codes.
   */
  invalidateForSessions(
    userId: string,
    sessionIds: readonly string[],
    tx?: DbClient
  ): Promise<number>;
  /**
   * Delete expired codes
   * Returns count of deleted codes
   */
  deleteExpired(tx?: DbClient): Promise<number>;
}

/**
 * Static developer API keys repository (ADR-008 §6, issue #97).
 *
 * Persists environment-gated developer API keys. The environment GATE itself
 * (`resolveEnvironmentPolicy(...).staticApiKeysAllowed`) lives at the route
 * layer — this repository is unconditional storage. The plaintext key is never
 * persisted: callers pass a pre-computed argon2id `keyHash` plus the non-secret
 * `prefix` / `last4` display handles, exactly as client secrets are stored.
 */
export interface ApiKeysRepository {
  /**
   * Create a new API key row. `keyHash` MUST be pre-hashed (argon2id); the
   * plaintext is never handed to the repository.
   *
   * @throws UniqueConstraintError if `prefix` collides (astronomically unlikely)
   */
  create(data: NewApiKey, tx?: DbClient): Promise<ApiKey>;
  /**
   * Find an API key by its public lookup `prefix`. Returns the row regardless
   * of revocation state — the caller checks `revokedAt` after the constant-time
   * hash verification so a revoked vs unknown prefix are indistinguishable by
   * timing. Returns undefined when no row matches.
   */
  findByPrefix(
    realmId: string,
    prefix: string,
    tx?: DbClient
  ): Promise<ApiKey | undefined>;
  /**
   * List the API keys scoped to a client, newest first. Includes revoked keys
   * (callers mask them); the route projects to non-secret fields only. At most
   * `limit` rows, and a key that works is left out only when more than `limit`
   * do.
   */
  listByClient(
    realmId: string,
    clientId: string,
    limit: number,
    tx?: DbClient
  ): Promise<ApiKey[]>;
  /** Count a client's keys that still work: not revoked. */
  countActiveByClient(
    realmId: string,
    clientId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Count the keys of the realm a developer owns that still work: not
   * revoked (#692).
   */
  countActiveByDeveloper(
    realmId: string,
    developerId: string,
    tx?: DbClient
  ): Promise<number>;
  /**
   * One page of {@link listByClient}'s rows, by `created_at` and then `id`,
   * both descending (#524).
   */
  pageByClient(
    realmId: string,
    clientId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<ApiKey[]>;
  /**
   * Find a single API key of the realm by id, or undefined.
   */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<ApiKey | undefined>;
  /**
   * Revoke a key of the realm by id (idempotent soft-delete): sets `revokedAt`
   * if not already set. Returns the updated row, or undefined when no row
   * matches.
   */
  revoke(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<ApiKey | undefined>;
  /**
   * Best-effort touch of `lastUsedAt` after a successful authentication. Never
   * throws on a missing row.
   */
  touchLastUsed(id: string, tx?: DbClient): Promise<void>;
}

/** What adding a client secret stores (#606): the hash, never the plaintext. */
export interface NewOAuthClientSecret {
  realmId: string;
  /** The client's row id, `oauth_clients.id`. */
  clientId: string;
  /** argon2id hash of the new secret. */
  secretHash: string;
  label: string;
}

/** What {@link OAuthClientSecretsRepository.retire} did. */
export type ClientSecretRetirement =
  | { readonly outcome: 'retired'; readonly secret: OAuthClientSecret }
  | { readonly outcome: 'not_found' }
  | { readonly outcome: 'last' };

/**
 * A client's secrets (#606, ADR-020 §3): at most two, each with its label,
 * creation time and last use. Storage only: who may add or retire one, and
 * when, is the auth server's (`helpers/client-secrets.ts`).
 *
 * `add` and `retire` also keep `oauth_clients.client_secret_hash` equal to
 * one of the client's secrets, in the same transaction, for the nodes of the
 * previous release during a rolling upgrade: `add` leaves it on the secret
 * the client already held, and `retire` moves it off the retired one to the
 * secret left. The trigger `oauth_clients_secret_sync`
 * (migration 0102) leaves the table as it is for such a write. They take the
 * caller's transaction, in which the caller holds the client's row lock.
 *
 * Every read is scoped by the realm and the client's row: a secret of another
 * client or realm is not found.
 */
export interface OAuthClientSecretsRepository {
  /** The client's secrets, newest first, hashes included: for authentication and the service. */
  listByClient(
    realmId: string,
    clientId: string,
    tx?: DbClient
  ): Promise<OAuthClientSecret[]>;
  /**
   * One page of {@link listByClient}'s rows, by `created_at` and then `id`,
   * both descending: the lists of the developer and admin APIs.
   */
  pageByClient(
    realmId: string,
    clientId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<OAuthClientSecret[]>;
  /**
   * Add a secret in the client's free slot and make the client's
   * `client_secret_hash` its hash. Undefined when the client holds two
   * secrets already (a concurrent add included: the slot's unique constraint
   * refuses it).
   */
  add(
    data: NewOAuthClientSecret,
    tx: DbTransaction
  ): Promise<OAuthClientSecret | undefined>;
  /**
   * Retire one of the client's secrets: its row, and its hash, are deleted,
   * and the client's `client_secret_hash` becomes the newest secret left.
   * Refuses (`last`) to retire the client's only secret: a client that
   * authenticates with a secret keeps one.
   */
  retire(
    realmId: string,
    clientId: string,
    secretId: string,
    tx: DbTransaction
  ): Promise<ClientSecretRetirement>;
  /**
   * Record that the secret authenticated its client at `now` (epoch ms). Writes
   * only when its last use is unknown or a minute old or more, so a busy
   * client does not write on every request. Never throws on a missing row.
   */
  touchLastUsed(id: string, now: number, tx?: DbClient): Promise<void>;
}

/**
 * Outbound OID4VP presentation-request state types (ADR-004, issue #233).
 */
export type Oid4vpRequestState = InferSelectModel<typeof oid4vpRequestStates>;
export type NewOid4vpRequestState = InferInsertModel<
  typeof oid4vpRequestStates
>;

/**
 * The Response Code (#405, OID4VP 1.0 §8.2 / §14.2) as the repository is
 * allowed to see it: its SHA-256 digest and its own deadline, handed to the
 * redemption so both are written by the statement that consumes the row.
 *
 * The code itself never reaches the repository, for the reason the raw
 * `state` never does — `codeHash` MUST be `hashOid4vpResponseCode(code)` from
 * `@qauth-labs/server-federation`, and the repository stores nothing else.
 * `codeExpiresAt` is epoch ms, deliberately not derived from the row's
 * `expiresAt` (see `responseCodeExpiresAt` in the schema for why).
 */
export interface NewOid4vpResponseCode {
  /** SHA-256 hex digest of the Response Code that goes into the `redirect_uri`. */
  codeHash: string;
  /** The code's own expiry, epoch ms — the return leg's deadline. */
  codeExpiresAt: number;
}

/**
 * Repository for `oid4vp_request_states` — the single-use, expiring correlator
 * behind the OID4VP `direct_post` response endpoint (ADR-004, issue #233).
 *
 * Deliberately NARROW. There is no `findByStateHash`, and adding one would be a
 * regression: a read-then-write caller ("look it up, check it, then mark it
 * used") is precisely the race this repository exists to make impossible, and an
 * innocent-looking finder is how that pattern gets reintroduced. The only way to
 * observe a row is to CONSUME it — see {@link Oid4vpRequestStatesRepository.redeem}.
 * The same holds of the Response Code (#405): there is no `findByResponseCode`;
 * {@link Oid4vpRequestStatesRepository.redeemResponseCode} consumes the code,
 * and that is the only way to learn which row it named.
 */
export interface Oid4vpRequestStatesRepository {
  /**
   * Persist a presentation request that is about to be sent to a wallet.
   *
   * `stateHash` MUST be the SHA-256 digest of the `state` that goes on the wire
   * (`hashOid4vpState` in `@qauth-labs/server-federation`); the raw `state` is
   * never handed to the repository. `nonce` IS stored in the clear — #234 has to
   * compare it against the Key Binding JWT byte-for-byte.
   */
  create(
    data: NewOid4vpRequestState,
    tx?: DbClient
  ): Promise<Oid4vpRequestState>;
  /**
   * ATOMICALLY consume a request state, exactly once.
   *
   * One guarded `UPDATE ... WHERE state_hash = $1 AND redeemed_at IS NULL AND
   * expires_at > $now RETURNING *`. The guard lives in the statement, so two
   * concurrent posts carrying the same `state` are serialized by the row lock
   * and exactly one of them sees a returned row — no transaction, no advisory
   * lock, and no window between a check and a write.
   *
   * The same statement writes the Response Code's digest and deadline (#405):
   * `responseCode` is minted by the caller BEFORE redemption and lands on the
   * row in the one write that consumes it, so a code exists exactly when a
   * redemption happened and there is no second statement that could fail
   * between the two. It is written for EVERY redeemed row — one shape, no
   * branch — and whether the code is then EMITTED is the caller's decision,
   * read off the returned row's `sameDevice`; for a cross-device row the
   * digest names a secret nobody holds.
   *
   * @returns the redeemed row, or `undefined` when the state is unknown,
   * expired, or already consumed. Those three are DELIBERATELY indistinguishable
   * to the caller so the endpoint's rejection cannot be used to enumerate
   * request states. A state of another realm than `realmId`, the request's, is
   * unknown too (#489): it is neither matched nor consumed.
   */
  redeem(
    realmId: string,
    stateHash: string,
    responseCode: NewOid4vpResponseCode,
    tx?: DbClient
  ): Promise<Oid4vpRequestState | undefined>;
  /**
   * ATOMICALLY consume a request state by its encryption `kid` (#377 Phase C)
   * — the SECOND correlator, for a `direct_post.jwt` response that carries no
   * cleartext `state`.
   *
   * The same single guarded `UPDATE` as {@link redeem}, on
   * `response_encryption_kid` instead of `state_hash`, with the same
   * consequences: exactly one caller sees a row, and unknown, expired and
   * already-consumed are one indistinguishable `undefined`. The row is consumed
   * BEFORE the ciphertext is decrypted, on purpose — a decrypt that failed
   * against a still-live row would let a caller retry until something opened.
   *
   * The `kid` is attacker-controlled (OID4VP 1.0 §14.5) and is an OPAQUE lookup
   * index here: a match proves only that a row with that `kid` was live. The
   * binding that is trusted is the `state` inside the decrypted payload,
   * checked against the returned row's `stateHash` by the caller.
   *
   * The returned row is the row AS CONSUMED, and this is the ONE hand-off of
   * the private key: the same statement that sets `redeemed_at` NULLs
   * `response_encryption_kid`, `response_encryption_private_jwk` and
   * `response_encryption_key_protection` in the table, and projects their
   * pre-update values into the result. The key's only job ends when the row is
   * consumed, and a key that outlives its response is pure exposure — a later
   * database dump plus retained POST bodies would decrypt historical
   * presentations. The caller must decrypt from the returned value; no second
   * read can ever produce it. {@link redeem} clears the same three columns
   * (a consumed row keeps no key whichever correlator consumed it) but returns
   * them NULL, because the cleartext path has no use for a key.
   *
   * There is deliberately no `findByEncryptionKid`, for the reason the module
   * JSDoc gives: the only way to observe a row is to consume it.
   *
   * Writes the Response Code exactly as {@link redeem} does (#405), in the same
   * statement as the erasure: `responseCode` is on the row the instant it is
   * consumed, whichever correlator consumed it.
   */
  redeemByEncryptionKid(
    realmId: string,
    kid: string,
    responseCode: NewOid4vpResponseCode,
    tx?: DbClient
  ): Promise<Oid4vpRequestState | undefined>;
  /**
   * ATOMICALLY consume a Response Code (#405) — the THIRD correlator, presented
   * back by the BROWSER on the same-device return leg rather than by the
   * wallet — and learn which request it named.
   *
   * One guarded `UPDATE ... WHERE response_code_hash = $1 AND
   * response_code_redeemed_at IS NULL AND response_code_expires_at > $now AND
   * redeemed_at IS NOT NULL AND same_device = true SET response_code_redeemed_at
   * = $now RETURNING state_hash`. Five predicates, each load-bearing: the digest
   * finds the row; the marker makes the code single-use under concurrency
   * (row lock, as with {@link redeem}); the code's OWN deadline bounds the
   * return leg, independently of the request's `expires_at`; `redeemed_at IS
   * NOT NULL` says a code is only good on a row a wallet actually answered;
   * and `same_device = true` says a code that was never emitted — every
   * cross-device row carries a digest it never sent anywhere — can never be
   * presented, whatever a caller manages to guess.
   *
   * Returns ONLY `stateHash`, never the row: the return route needs the one
   * value that joins the code to a browser flow, and the encrypted-response
   * columns must never be projected on a path the browser drives. Unknown,
   * expired, replayed, cross-device and never-answered are ONE `undefined`, so
   * the landing page cannot be used to enumerate codes.
   *
   * Consuming, not finding — the code is SPENT by this call whatever the
   * caller does next, which is what lets a foreign-session landing burn it
   * (HAIP 1.0 §5.1) and guarantees the initiating flow can then never
   * complete. There is deliberately no `findByResponseCode`.
   */
  redeemResponseCode(
    realmId: string,
    codeHash: string,
    tx?: DbClient
  ): Promise<{ stateHash: string } | undefined>;
  /**
   * Delete expired rows. Cleanup only — expiry is already enforced by
   * {@link Oid4vpRequestStatesRepository.redeem}'s guard, so this never affects
   * whether a state is accepted.
   *
   * A row is expired only when BOTH its deadlines have passed: `expires_at`
   * (the request's) and, where one was written, `response_code_expires_at`
   * (the code's, #405). A request answered at its last second carries a code
   * that outlives it, and sweeping the row would turn a wallet's on-time
   * answer into a return leg that finds nothing.
   *
   * @returns count of deleted rows.
   */
  deleteExpired(tx?: DbClient): Promise<number>;
}

/**
 * Realm key types (ADR-019 Decision 9, issue #461).
 */
export type NewRealmKey = InferInsertModel<typeof realmKeys>;
export type RealmPublicKey = InferSelectModel<typeof realmPublicKeys>;
/** A published RSA key in use, with its realm's name: {@link RealmPublicKeysRepository.listShortRsaKeysInUse}. */
export type RealmRsaKeyInUse = RealmPublicKey & { readonly realmName: string };
/** A `realm_key_denylist` row: a `kid` an emergency retirement denied (#551). */
export type DeniedRealmKey = InferSelectModel<typeof realmKeyDenylist>;

/**
 * The three `realm_keys` columns that hold wrapped key material. Only
 * {@link RealmKeysRepository.getWrappedForSigner} returns them.
 */
export type RealmKeyWrappedColumn = 'ciphertext' | 'iv' | 'wrappedDek';

/**
 * A full `realm_keys` row, wrapped material included. Returned only by
 * {@link RealmKeysRepository.getWrappedForSigner}.
 */
export type WrappedRealmKey = InferSelectModel<typeof realmKeys>;

/**
 * A `realm_keys` row without its wrapped material: what every list and find
 * method returns. `kekRef` and `aadVersion` stay: they name how the key was
 * wrapped, not what it is.
 */
export type RealmKey = Omit<WrappedRealmKey, RealmKeyWrappedColumn>;

/**
 * Input of {@link RealmKeysRepository.create}: the key row, plus the public
 * JWK when the purpose is published.
 *
 * The public row's `realmId`, `kid`, `purpose`, `algorithm`, `status`,
 * `publishAt` and `unpublishAt` are copied from `key`, so the two rows cannot
 * disagree at creation. A published key therefore needs `publishAt`.
 * Symmetric purposes (cookie HMAC, data at rest, webhook secrets) pass no
 * `publicJwk` and get no public row.
 */
export type NewRealmKeyInput =
  | {
      key: NewRealmKey & { publishAt: number };
      publicJwk: Record<string, unknown>;
    }
  | { key: NewRealmKey; publicJwk?: undefined };

/**
 * Filter for {@link RealmKeysRepository.listByRealm}. An omitted field does not
 * filter; `scopeId: null` selects unscoped keys only.
 */
export interface RealmKeyFilter {
  purpose?: string;
  scopeId?: string | null;
  status?: RealmKeyStatus;
}

/**
 * One rotation step for {@link RealmKeysRepository.updateStatus} (#547):
 *
 * - `active` — a `next` key starts to sign at `activateAt`;
 * - `retired` — an `active` key stops signing at `retireAt`. A published key
 *   leaves its JWKS at `unpublishAt`; an unpublished one passes `null`.
 */
export type RealmKeyStatusChange =
  | { status: 'active'; activateAt: number }
  | { status: 'retired'; retireAt: number; unpublishAt: number | null };

/** How many `realm_keys` rows one KEK reference wraps (#545). */
export interface RealmKeyKekRefCount {
  kekRef: string;
  rows: number;
}

/** A key the KEK rotation re-wraps (#545): its row id, realm and `kid`. */
export interface RealmKeyRewrapCandidate {
  id: string;
  realmId: string;
  kid: string;
}

/**
 * A key's new wrapped data key for {@link RealmKeysRepository.replaceWrappedDek}
 * (#545), and the wrap the row must still hold for the write to happen.
 */
export interface RealmKeyWrappedDekChange {
  /** The `kek_ref` the row must still hold. */
  fromKekRef: string;
  /** The `wrapped_dek` the row must still hold, byte for byte. */
  fromWrappedDek: Buffer;
  /** The new `wrapped_dek`: the same data key, wrapped under the new KEK. */
  wrappedDek: Buffer;
  /** The new `kek_ref`. */
  kekRef: string;
}

/**
 * The published keys of each realm (`realm_public_keys`): public material that
 * every service role reads (#491, #495), unlike `realm_keys`.
 */
export interface RealmPublicKeysRepository {
  /**
   * Every published key of a realm, whatever its status or publication
   * window, ordered by purpose, `publish_at` and `kid`.
   */
  listByRealm(realmId: string, tx?: DbClient): Promise<RealmPublicKey[]>;
  /**
   * The RSA keys in use (`active` or `next`) in every realm whose modulus has
   * at most `ceil(maxModulusBits / 8)` octets, with each realm's name,
   * ordered by realm name and `kid`.
   *
   * The boot warning for RSA keys shorter than 3072 bits reads it (#1251). The
   * filter is on the length of the JWK's `n`, which holds the modulus in the
   * fewest octets (RFC 7518 §2), so it keeps longer keys out of the read; the
   * caller computes each key's exact length.
   */
  listShortRsaKeysInUse(
    maxModulusBits: number,
    tx?: DbClient
  ): Promise<RealmRsaKeyInUse[]>;
  /**
   * The `kid`s emergency retirements denied (`realm_key_denylist`, #551), in
   * every realm, ordered by realm and `kid`: what each process's denylist
   * reads, through its Redis copy, every few seconds. Those of the last 30
   * days (`KEY_DENYLIST_WINDOW_MS`), and any older one whose published key is
   * not marked compromised, so the list does not grow with every retirement
   * ever made.
   */
  listDenied(tx?: DbClient): Promise<DeniedRealmKey[]>;
  /**
   * How many emergency retirements the realm has had since `since` (epoch ms),
   * a hybrid set retired together counted once.
   */
  countRetirementsSince(
    realmId: string,
    since: number,
    tx?: DbClient
  ): Promise<number>;
  /**
   * Every key of a realm, the ones that are never published too, as an admin
   * may see it (#1510): which key, what for, its state and its dates, ordered
   * by purpose, creation and `kid`. Read through `realm_keys_metadata`
   * (migration 0127), which only the admin role executes and which names no
   * column of a key's material: the role still reads nothing of `realm_keys`.
   */
  listMetadata(realmId: string, tx?: DbClient): Promise<RealmKeyMetadata[]>;
}

/**
 * What {@link RealmPublicKeysRepository.listMetadata} answers of one key
 * (#1510): never its material, nor what wraps it. The times are epoch ms.
 */
export interface RealmKeyMetadata {
  readonly kid: string;
  readonly purpose: string;
  /** The owner of a scoped key: a webhook subscription or an upstream provider. */
  readonly scopeId: string | null;
  readonly algorithm: string;
  readonly status: RealmKeyStatus;
  /** Shared by the keys of one hybrid set. */
  readonly pairId: string | null;
  readonly createdAt: number;
  /** When it is published; `null` for a key that never is. */
  readonly publishAt: number | null;
  readonly activateAt: number | null;
  readonly retireAt: number | null;
  readonly unpublishAt: number | null;
  readonly compromisedAt: number | null;
}

/**
 * Realm keys repository (ADR-019 Decision 9, issue #461).
 *
 * The signer's view of `realm_keys` and `realm_public_keys`. Only the signer's
 * database user may read `realm_keys` (#498), and in code the same rule holds
 * one level up: {@link RealmKeysRepository.getWrappedForSigner} is the only
 * method that selects `ciphertext`, `iv` or `wrapped_dek`. Every other method
 * returns {@link RealmKey}, which has no wrapped columns, and a unit test fails
 * when a new method selects one.
 */
export interface RealmKeysRepository {
  /**
   * Store a key, and its public row when `publicJwk` is given, in ONE
   * transaction (a savepoint when `tx` is an outer transaction): either both
   * rows exist afterwards or neither does.
   *
   * @throws UniqueConstraintError on a `kid` already used in the realm
   * (`realm_keys_realm_id_kid_unique`), a second `active` key for the same
   * realm, purpose, scope and algorithm (`idx_realm_keys_one_active`), or,
   * for a hybrid set's ML-DSA or SLH-DSA partner, a second `active` partner
   * of the same set and algorithm (`idx_realm_keys_one_active_partner`, #1235)
   */
  readonly create: (
    input: NewRealmKeyInput,
    tx?: DbClient
  ) => Promise<RealmKey>;
  /** Find a key by `kid` within a realm, without its wrapped material. */
  readonly findByKid: (
    realmId: string,
    kid: string,
    tx?: DbClient
  ) => Promise<RealmKey | undefined>;
  /**
   * List a realm's keys, oldest first, without their wrapped material.
   * Optionally narrowed by purpose, scope and status.
   */
  readonly listByRealm: (
    realmId: string,
    filter?: RealmKeyFilter,
    tx?: DbClient
  ) => Promise<RealmKey[]>;
  /**
   * Up to `limit` ids of the realms that hold at least one key, in ascending
   * order, after `afterRealmId` (from the first when `null`): the realms the
   * key rotation job (#542) pages through.
   */
  listRealmIds(
    afterRealmId: string | null,
    limit: number,
    tx?: DbClient
  ): Promise<string[]>;
  /**
   * The keys the signer's readiness check unwraps (#500), without their
   * wrapped material: for each KEK reference that a key in use (`active` or
   * `next`) is wrapped under, in any realm, the newest such key. At most
   * `limit` keys, ordered by KEK reference.
   */
  listKekCanaries(limit: number, tx?: DbClient): Promise<RealmKey[]>;
  /**
   * Every `realm_public_keys` row of a realm, whatever its status or
   * publication window, ordered by purpose, `publish_at` and `kid`. The signer
   * builds the realm's JWKS and verification keys from them (#464). Public
   * material only: the table's CHECKs refuse a private JWK member.
   */
  listPublicByRealm(realmId: string, tx?: DbClient): Promise<RealmPublicKey[]>;
  /**
   * Whether a realm other than `realmId` publishes a key whose public JWK has
   * every member of `identity` (its key type and public value, such as
   * `{ kty, crv, x }`), whatever its status or window: two realms never share a
   * key (#491).
   */
  anotherRealmPublishes(
    realmId: string,
    identity: Readonly<Record<string, string>>,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * The ONE method that returns wrapped key material: the full row, for the
   * signer to unwrap. Takes the realm id as well as the `kid`, so a `kid` from
   * one realm never opens another realm's key.
   */
  getWrappedForSigner(
    realmId: string,
    kid: string,
    tx?: DbClient
  ): Promise<WrappedRealmKey | undefined>;
  /**
   * Move one key a step through its rotation (#547): `next` → `active`, or
   * `active` → `retired`. A key in any other status is left as it is, so two
   * rotations that race cannot both move it. The status reaches the key's
   * public row through its foreign key; a retirement also writes the public
   * row's `unpublish_at`. Both rows change in ONE transaction (a savepoint
   * inside `tx`).
   *
   * @returns the updated key, or `undefined` when the realm holds no key with
   *   `kid` in the status the step starts from.
   */
  readonly updateStatus: (
    realmId: string,
    kid: string,
    change: RealmKeyStatusChange,
    tx?: DbClient
  ) => Promise<RealmKey | undefined>;
  /**
   * Retire a key in an emergency (#551): mark it `compromised` at
   * `compromisedAt`, whatever its status, end its signing (`retire_at`) and
   * its retention and JWKS window (`unpublish_at`, on both rows) at that
   * moment, never before its publication, and put its `kid` on the denylist
   * (`realm_key_denylist`). All in ONE transaction (a savepoint inside `tx`).
   *
   * @returns the updated key, or `undefined` when the realm holds no key with
   *   `kid`, or holds it compromised already.
   */
  readonly markCompromised: (
    realmId: string,
    kid: string,
    compromisedAt: number,
    tx?: DbClient
  ) => Promise<RealmKey | undefined>;
  /**
   * Delete every key of one scope: a webhook subscription's secrets or an
   * upstream provider's client-assertion keys (#547). Their public rows go
   * with them (foreign key, `ON DELETE CASCADE`). An unscoped key never
   * matches, since its `scope_id` is NULL.
   *
   * @returns the `kid`s of the deleted keys.
   */
  readonly deleteByScope: (
    realmId: string,
    purpose: string,
    scopeId: string,
    tx?: DbClient
  ) => Promise<string[]>;
  /**
   * Take the realm's key lock for the rest of the transaction `tx`: a
   * transaction-level advisory lock, released at commit or rollback. The key
   * boot step (#485) holds it while it imports and creates a realm's keys, so
   * nodes that boot together do that one at a time.
   */
  readonly lockRealm: (realmId: string, tx: DbClient) => Promise<void>;
  /**
   * How many keys of any status, in every realm, each KEK reference wraps,
   * ordered by reference: what the KEK rotation (#545) reports, and finishes
   * only when no key is left on the old reference.
   */
  countByKekRef(tx?: DbClient): Promise<RealmKeyKekRefCount[]>;
  /**
   * Up to `limit` keys of any status, in every realm, whose data key the KEK
   * reference `kekRef` wraps, by row id in ascending order, after the row
   * `afterId` (from the first when `null`): the pages the KEK rotation (#545)
   * reads. No wrapped columns.
   */
  listByKekRef(
    kekRef: string,
    afterId: string | null,
    limit: number,
    tx?: DbClient
  ): Promise<RealmKeyRewrapCandidate[]>;
  /**
   * Write a key's data key wrapped under a new KEK (#545): `wrapped_dek` and
   * `kek_ref` only, in one statement, and only when the row still holds
   * `change.fromKekRef` and `change.fromWrappedDek`, so a key another writer
   * moved or replaced first is left as it is. `ciphertext`, `iv` and
   * `aad_version` are not touched. It writes wrapped material and reads none
   * back.
   *
   * @returns the updated key without its wrapped material, or `undefined` when
   *   the row no longer held that wrap
   */
  replaceWrappedDek(
    realmId: string,
    kid: string,
    change: RealmKeyWrappedDekChange,
    tx?: DbClient
  ): Promise<RealmKey | undefined>;
}

/**
 * Browser session types (ADR-019 Decision 3, issue #468).
 */
export type Session = InferSelectModel<typeof sessions>;
export type SessionClient = InferSelectModel<typeof sessionClients>;

/**
 * A `session_clients` row with the public identity of its client (issue
 * #550): what a session list shows and what a revocation returns, so a caller
 * names the client without reading `oauth_clients` again.
 */
export interface SessionClientDetail extends SessionClient {
  /** The client's public `client_id`. */
  clientId: string;
  /** The client's display name (`oauth_clients.name`). */
  clientName: string;
}

/**
 * What the revocations of {@link SessionsRepository} return for each session
 * they end: the ended row and the `session_clients` rows deleted with it
 * (issue #549), the clients the session served, which back-channel logout
 * notifies. A registry row whose client is gone by the time it is read is
 * left out: there is no client to notify.
 */
export interface RevokedSession {
  session: Session;
  clients: SessionClientDetail[];
}

/**
 * Why one client's part of a session ended (#625), as the back-channel
 * logout notice records it: an admin ended it, or the client's own developer.
 */
export type ClientSessionEndReason = 'admin' | 'client_owner';

/**
 * One client's part of a session that ended (#625): the session, which stays
 * live for every other client it served, and the registry row deleted.
 */
export interface EndedClientSession {
  session: Session;
  /** The client as the registry held it; `null` when only its unredeemed codes were spent. */
  client: SessionClientDetail | null;
}

/** What one batch of {@link SessionsRepository.endClientSessions} did. */
export interface EndedClientSessionsBatch {
  /** The parts it ended, in session id order. */
  ended: EndedClientSession[];
  /** The session id the next batch starts after; `null` when it selected none. */
  last: string | null;
  /** How many it selected: fewer than its limit ends the run. */
  selected: number;
}

/**
 * A session as a list shows it (issue #550): the row, whatever its state, and
 * the clients its registry holds, oldest first. An ended session holds none:
 * its revocation deleted them.
 */
export interface ListedSession {
  session: Session;
  clients: SessionClientDetail[];
}

/**
 * A place in a newest-first session list: the `created_at` and `id` of the
 * last row a page showed. The next page starts after it.
 */
export interface SessionListPosition {
  createdAt: number;
  id: string;
}

/** One page of a session list. */
export interface SessionListPage {
  /** The most rows to return. */
  limit: number;
  /** Start after this row; from the newest when absent. */
  after?: SessionListPosition;
}

/**
 * A page of a user's live sessions, most recently used first: the
 * `last_seen_at` and `id` of the last row a page showed. The next page starts
 * after it.
 */
export interface LiveSessionListPosition {
  lastSeenAt: number;
  id: string;
}

/** Which page of {@link SessionsRepository.listLiveForRealm} to read. */
export interface LiveRealmSessionListPage extends SessionListPage {
  /** The time, in epoch milliseconds, the sessions must be live at. */
  now: number;
  /** `SESSION_COOKIE_TTL` in milliseconds, as {@link LiveSessionListPage} takes it. */
  defaultMaxLifespanMs: number;
}

/** Which page of {@link SessionsRepository.listEndedForRealm} to read. */
export interface EndedSessionListPage {
  /** The most rows to return. */
  limit: number;
  /** Start after this row, by when it ended; from the last one ended when absent. */
  after?: { readonly revokedAt: number; readonly id: string };
}

/**
 * One client told of a session's end by back-channel logout, and where the
 * delivery stands ({@link SessionsRepository.listLogoutDeliveries}, #1510).
 */
export interface SessionLogoutDelivery {
  readonly sessionId: string;
  /** The client's public `client_id`. */
  readonly clientId: string;
  /** When the notice was written, with the session's end, in epoch ms. */
  readonly queuedAt: number;
  /**
   * The delivery, or `null` while no node of the delivery role took the
   * notice up: it was just written, no such node runs, or the client no
   * longer takes one.
   */
  readonly delivery: {
    readonly status: EventDeliveryStatus;
    readonly attempts: number;
    /** When the next attempt is due, in epoch ms, while it is pending. */
    readonly nextAttemptAt: number;
    /** The HTTP status the client last answered; `null` when it answered none. */
    readonly lastStatusCode: number | null;
    /** Why the last attempt failed, as a short class such as `timeout`. */
    readonly lastErrorClass: string | null;
    /** When it was delivered or given up, in epoch ms; `null` while it is pending. */
    readonly finishedAt: number | null;
  } | null;
}

/** Which page of {@link SessionsRepository.listLiveForUser} to read. */
export interface LiveSessionListPage {
  /** The most rows to return. */
  limit: number;
  /** The time, in epoch milliseconds, the sessions must be live at. */
  now: number;
  /**
   * The absolute lifespan of a session in a realm with no `sso_max_lifespan`,
   * in milliseconds: `SESSION_COOKIE_TTL`.
   */
  defaultMaxLifespanMs: number;
  /** Start after this row; from the most recently used when absent. */
  after?: LiveSessionListPosition;
}

/** Whose session {@link SessionsRepository.revoke} may end. */
export interface RevokeSessionFilter {
  /** End the session only when it is this user's. */
  userId?: string;
}

/** Which of a user's sessions {@link SessionsRepository.revokeForUser} ends. */
export interface RevokeUserSessionsFilter {
  /** Keep this session: the one the request that signs out everywhere else came from. */
  exceptId?: string;
  /**
   * End only the sessions created before this time, in epoch milliseconds: a
   * password reset ends the sessions older than the new password.
   */
  createdBefore?: number;
}

/** One batch of {@link SessionsRepository.revokeRealmBatch}. */
export interface RevokeRealmSessionsBatch {
  /** Start after this session id; from the first when absent. */
  after?: string;
  /**
   * End only sessions created at or before this time, in epoch milliseconds:
   * the time the whole run started, so a sign-in during the run survives it.
   */
  createdThrough: number;
  /**
   * End only sessions used at or after this time (`last_seen_at`), in epoch
   * milliseconds. Every live session when absent.
   */
  activeSince?: number;
  /** The most sessions to end. */
  limit: number;
}

/** One batch of {@link SessionsRepository.revokeLapsedBatch}. */
export interface RevokeLapsedSessionsBatch {
  /** The time to judge the ends at, in epoch milliseconds. */
  now: number;
  /**
   * `SESSION_COOKIE_TTL` in milliseconds: the maximum lifespan of a session
   * in a realm that sets no `sso_max_lifespan`, as the session service
   * applies it.
   */
  defaultMaxLifespanMs: number;
  /** Start after this session id; from the first when absent. */
  after?: string;
  /** The most sessions to end. */
  limit: number;
}

/** What one batch of a bulk revocation did. */
export interface RevokedSessionsBatch {
  /** The sessions this batch ended, in id order. */
  ended: RevokedSession[];
  /**
   * The id the next batch starts after: the last session this batch
   * selected. `null` when it selected none, which ends the run.
   */
  last: string | null;
  /** How many sessions the batch selected: fewer than its limit ends the run. */
  selected: number;
}

/** One batch of {@link SessionsRepository.deleteEnded}. */
export interface DeleteEndedSessionsBatch {
  /**
   * Delete the rows revoked before this time, in epoch milliseconds. A row
   * past `expires_at` that was never marked ended is kept: its end has not
   * reached the listeners yet.
   */
  before: number;
  /** Start after this session id; from the first when absent. */
  after?: string;
  /** The most rows to delete. */
  limit: number;
}

/** What one batch of {@link SessionsRepository.deleteEnded} did. */
export interface DeletedSessionsBatch {
  deleted: number;
  /** The id the next batch starts after; `null` when the batch selected no row. */
  last: string | null;
  /** How many rows the batch selected: fewer than its limit ends the run. */
  selected: number;
}

/**
 * Input of {@link SessionsRepository.create}. The id is not accepted: the
 * database makes it (`uuidv7()`), and it becomes the session's `sid`. Nor are
 * the revocation columns: a session starts live.
 */
export type NewSession = Omit<
  InferInsertModel<typeof sessions>,
  'id' | 'revokedAt' | 'revokedReason'
>;

/** Options of {@link SessionsRepository.updateLastSeen}. */
export interface UpdateSessionLastSeenOptions {
  /**
   * Write only when the stored `last_seen_at` is at least this many
   * milliseconds old. Defaults to 0, which always writes.
   */
  minIntervalMs?: number;
}

/**
 * Browser sessions repository (ADR-019 Decision 3, issue #468).
 *
 * Storage only. Whether a session counts as signed in (the realm's idle limit,
 * the cache in front of Postgres) is the session service's call (#469).
 *
 * Every method that names a session or a user also takes the realm id, and
 * its statement filters on it (ADR-019 Decision 1). A session of another realm
 * is never found, touched, ended or listed; to the caller it does not exist.
 */
export interface SessionsRepository {
  /**
   * Store a new, live session. The realm comes from `data.realmId`; the
   * database refuses a user of another realm (`sessions_user_realm_fk`).
   *
   * @returns the stored row; its `id` is the session's `sid`
   */
  create(data: NewSession, tx?: DbClient): Promise<Session>;
  /**
   * Find a session by id within a realm, whatever its state: a revoked or
   * expired row is returned as stored, for the caller to judge.
   *
   * @returns the row, or `undefined` when the realm holds no session with that id
   */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<Session | undefined>;
  /**
   * Set `last_seen_at` to now on a live session: one conditional `UPDATE` that
   * skips a revoked or expired row, and a row seen less than
   * `options.minIntervalMs` ago. Of several nodes touching one session within
   * the interval, only the first writes.
   *
   * @returns `true` when this call wrote the row
   */
  updateLastSeen(
    realmId: string,
    id: string,
    options?: UpdateSessionLastSeenOptions,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * End a session: one guarded `UPDATE` that sets `revoked_at` and
   * `revoked_reason` on a row not yet revoked. An expired row may still be
   * revoked, with `expired` or any other reason.
   *
   * In the same transaction it deletes the session's `session_clients` rows
   * (issue #549), an ended session holding no client, and returns them: the
   * one complete list of the clients it served, which back-channel logout
   * reads. A list read before the call could miss a code being minted
   * meanwhile, whose row {@link recordClient} commits before this `UPDATE`
   * proceeds; the `DELETE` that follows sees it. It also spends the
   * session's unredeemed authorization codes, so none is redeemed into an ID
   * token whose `sid` names the ended session.
   *
   * Runs READ COMMITTED; a `tx` passed in must be READ COMMITTED too, or the
   * `DELETE` reads the snapshot from before the `UPDATE` waited. A `tx` at
   * another level is refused with an error before anything is written.
   *
   * With `filter.userId`, only that user's session is ended: a session of
   * another user is left as it is, as if the realm held none.
   *
   * @returns the ended row and the clients it served, or `undefined` when the
   * realm holds no such session (of that user, with `filter.userId`) or it was
   * already revoked. A second call changes nothing and keeps the first reason.
   */
  revoke(
    realmId: string,
    id: string,
    reason: SessionRevokedReason,
    filter?: RevokeSessionFilter,
    tx?: DbClient
  ): Promise<RevokedSession | undefined>;
  /**
   * A user's live sessions in a realm, newest first: not revoked and before
   * `expires_at`. Served by the partial index `idx_sessions_realm_user_active`.
   */
  listActiveForUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<Session[]>;
  /**
   * A user's sessions in a realm whose sign-in bound or proved the new
   * credential `credentialId` (#1064; `new_credential_ids`), newest first:
   * live or ended alike, for as long as an ended one is kept
   * (`SESSION_RETENTION_DAYS`), since the refresh families a sign-in opened
   * outlive its browser session.
   */
  listNamingCredential(
    realmId: string,
    userId: string,
    credentialId: string,
    tx?: DbClient
  ): Promise<Session[]>;
  /**
   * Name the new credential `credentialId` on the session `sessionId` of
   * `userId` (#1064; `new_credential_ids`): a factor bound under the session
   * after its sign-in proved only the password, such as the account API's
   * authenticator app enrolment (#1109), is one the session opened, so a
   * removal while it is new ends the session and the refresh families of its
   * sign-in, as it ends those of a sign-in that bound one. Live or ended
   * alike: the families outlive the browser session.
   *
   * @returns `true` when the session names the credential now, this call or
   *   an earlier one having added it (a rebind keeps the credential's id);
   *   `false` when it is no session of that user in the realm, or names as
   *   many other credentials as a session may (`SESSION_NEW_CREDENTIALS_MAX`)
   */
  nameNewCredential(
    realmId: string,
    sessionId: string,
    userId: string,
    credentialId: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Record that a live session served a client (issue #549): the
   * `session_clients` row back-channel logout reads, written in the
   * transaction that mints the authorization code. A session that served the
   * client before keeps its one row and its first time.
   *
   * The session row is locked `FOR SHARE` until `tx` ends, so a concurrent
   * {@link revoke} either waits and then deletes (and returns) the row
   * written here, or committed first and this call finds no live session.
   * Hence `tx` is required, a transaction (not the root client), and READ
   * COMMITTED: outside a transaction the lock would end with the statement.
   *
   * @returns `true` when the realm holds the session live (not revoked, before
   * `expires_at`), the client is one of the same realm, and the row is stored;
   * `false`, writing nothing, otherwise. The caller then issues no code, so
   * every code minted from a session is among the clients its revocation
   * returns.
   */
  recordClient(
    realmId: string,
    sessionId: string,
    oauthClientId: string,
    tx: DbTransaction
  ): Promise<boolean>;
  /**
   * Lock one session of the realm `FOR SHARE` until `tx` ends, as
   * {@link recordClient} does, and record nothing: a concurrent
   * {@link revoke} waits for `tx`, then spends the codes written in it.
   *
   * @returns whether the realm holds the session live (not revoked, before
   * `expires_at`)
   */
  lockLive(
    realmId: string,
    sessionId: string,
    tx: DbTransaction
  ): Promise<boolean>;
  /**
   * The clients one live session of the realm served, oldest first. Empty for
   * a session of another realm, and for one revoked or past `expires_at`. The
   * idle limit is the session service's call and is not judged here.
   */
  listClientsForSession(
    realmId: string,
    sessionId: string,
    tx?: DbClient
  ): Promise<SessionClient[]>;
  /**
   * The registry rows of every live session of one user in the realm (not
   * revoked, before `expires_at`), oldest first.
   */
  listClientsForUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<SessionClient[]>;
  /**
   * The registry rows of one client (its `oauth_clients.id`) across the
   * realm's live sessions, oldest first. A session past `expires_at` keeps its
   * rows until it is revoked or its row deleted, but is not listed.
   */
  listSessionsForClient(
    realmId: string,
    oauthClientId: string,
    tx?: DbClient
  ): Promise<SessionClient[]>;
  /**
   * One page of a user's sessions in the realm, newest first (`created_at`,
   * then `id`), whatever their state: live, past an end, or revoked, until
   * {@link deleteEnded} removes them. Each comes with the clients its
   * registry holds; a revoked one with none. Empty for a user of another
   * realm.
   */
  listForUser(
    realmId: string,
    userId: string,
    page: SessionListPage,
    tx?: DbClient
  ): Promise<ListedSession[]>;
  /**
   * One page of a user's live sessions in the realm at `page.now`, most
   * recently used first (`last_seen_at`, then `id`): not revoked, before
   * their absolute end and before their realm's idle limit, the ends
   * {@link revokeLapsedBatch} marks. Each comes with the clients its registry
   * holds. Empty for a user of another realm. A session used between two
   * pages moves up the list, so a later page may leave it out: the list
   * answers where the person is signed in now, not a fixed snapshot.
   */
  listLiveForUser(
    realmId: string,
    userId: string,
    page: LiveSessionListPage,
    tx?: DbClient
  ): Promise<ListedSession[]>;
  /**
   * Count a user's live sessions in the realm at `at.now`: every row
   * {@link listLiveForUser} would page through, without loading them (#692).
   */
  countLiveForUser(
    realmId: string,
    userId: string,
    at: Pick<LiveSessionListPage, 'now' | 'defaultMaxLifespanMs'>,
    tx?: DbClient
  ): Promise<number>;
  /**
   * One page of the realm's live sessions at `page.now`, whoever's they are,
   * by when they began, newest first (`created_at`, then `id`), each with the
   * clients its registry holds (#1510). Live by the rules
   * {@link listLiveForUser} lists by. Not in the order of their last use,
   * which moves while a reader pages.
   */
  listLiveForRealm(
    realmId: string,
    page: LiveRealmSessionListPage,
    tx?: DbClient
  ): Promise<ListedSession[]>;
  /**
   * One page of the realm's ended sessions, the one that ended last first
   * (`revoked_at`, then `id`), until {@link deleteEnded} removes them (#1510).
   */
  listEndedForRealm(
    realmId: string,
    page: EndedSessionListPage,
    tx?: DbClient
  ): Promise<Session[]>;
  /**
   * Count the realm's live sessions at `at.now` (#1510), every row
   * {@link listLiveForRealm} would page through, or only those used at or
   * after `at.activeSince`.
   */
  countLiveForRealm(
    realmId: string,
    at: Pick<LiveSessionListPage, 'now' | 'defaultMaxLifespanMs'> & {
      readonly activeSince?: number;
    },
    tx?: DbClient
  ): Promise<number>;
  /**
   * The clients the ends of the realm's sessions `sessionIds` were told to by
   * back-channel logout (#624), each with where its delivery stands (#1510):
   * by session, oldest first. Nothing for a session that is live, is another
   * realm's, or served no client with a `backchannel_logout_uri`, and nothing
   * once the retention deleted the notice. Read through
   * `session_logout_deliveries` (migration 0127), which only the admin role
   * executes: it reads no event itself.
   *
   * @throws RangeError for more than `SESSION_LOGOUT_DELIVERIES_MAX` sessions
   */
  listLogoutDeliveries(
    realmId: string,
    sessionIds: readonly string[],
    tx?: DbClient
  ): Promise<SessionLogoutDelivery[]>;
  /**
   * One page of the realm's sessions that served a client (its
   * `oauth_clients.id`), newest first, each with all the clients its
   * registry holds. Only sessions not yet revoked are listed: a revocation
   * deletes the registry rows, and one a previous release made during a
   * rolling upgrade, which left them, does not count. Empty for a client of
   * another realm.
   */
  listForClient(
    realmId: string,
    oauthClientId: string,
    page: SessionListPage,
    tx?: DbClient
  ): Promise<ListedSession[]>;
  /**
   * End one client's part of a session of the realm (#625), and leave the
   * session live for every other client it served: in one READ COMMITTED
   * transaction, lock the session's row as a revocation does, delete the
   * client's registry row, spend the client's unredeemed codes of the
   * session, and write the client its back-channel logout notice
   * (`user.client_session_ended`) when it has a `backchannel_logout_uri`. A
   * sign-in in flight that holds the row for a new code of the client commits
   * first, and its code is spent here; one that starts afterwards is a new
   * grant. A session that never served the client but is behind an unredeemed
   * code of it, such as a device's approved request not collected yet, has
   * that code spent, with no notice; the part returned names no `client`.
   *
   * @returns the part it ended, or `undefined` when the realm holds no
   *   unrevoked session with that id that served the client or is behind an
   *   unredeemed code of it
   */
  endClientSession(
    realmId: string,
    sessionId: string,
    oauthClientId: string,
    reason: ClientSessionEndReason,
    tx?: DbClient
  ): Promise<EndedClientSession | undefined>;
  /**
   * End one client's part of one batch of the realm's unrevoked sessions
   * (#625), in session id order after `batch.after`, as
   * {@link endClientSession} ends one: the rows are locked in id order, as
   * every bulk revocation locks them. A caller ends them all by calling again
   * after `last` until a batch selects fewer than its limit.
   */
  endClientSessions(
    realmId: string,
    oauthClientId: string,
    reason: ClientSessionEndReason,
    batch: { readonly after: string | null; readonly limit: number },
    tx?: DbClient
  ): Promise<EndedClientSessionsBatch>;
  /**
   * End a user's sessions in the realm that are not yet revoked, with one
   * reason, as {@link revoke} ends one: the rows are locked in id order,
   * revoked, their registry rows deleted and returned, their unredeemed codes
   * spent, all in one READ COMMITTED transaction. A session past an end that
   * {@link revokeLapsedBatch} has not marked yet is ended with this reason
   * too.
   *
   * A `tx` passed in must be READ COMMITTED, as for {@link revoke}.
   *
   * @returns the sessions this call ended, in id order; one another call
   * ended first is not among them
   */
  revokeForUser(
    realmId: string,
    userId: string,
    reason: SessionRevokedReason,
    filter?: RevokeUserSessionsFilter,
    tx?: DbClient
  ): Promise<RevokedSession[]>;
  /**
   * End one batch of the realm's sessions not yet revoked, in id order after
   * `batch.after`: one short READ COMMITTED transaction, as {@link revoke}
   * ends one session. A caller ends a whole realm batch after batch, so no
   * transaction holds more than `batch.limit` rows. In a `tx`, which must be
   * READ COMMITTED, a deadlock is the caller's to run again.
   */
  revokeRealmBatch(
    realmId: string,
    reason: SessionRevokedReason,
    batch: RevokeRealmSessionsBatch,
    tx?: DbClient
  ): Promise<RevokedSessionsBatch>;
  /**
   * Mark one batch of sessions, of every realm, that are past an end but not
   * yet revoked: past the absolute end (`expires_at`, or the realm's current
   * `sso_max_lifespan` from creation, `SESSION_COOKIE_TTL` without one) as
   * `expired`, past the realm's idle limit (`sso_idle_timeout` from
   * `last_seen_at`) as `idle`, whichever came first. The rules are the
   * session service's, so the rows marked are sessions it already treats as
   * absent. `revoked_at` is `batch.now`, the time of the mark, so the
   * retention of {@link deleteEnded} counts from it. Otherwise as
   * {@link revokeRealmBatch}.
   */
  revokeLapsedBatch(
    batch: RevokeLapsedSessionsBatch
  ): Promise<RevokedSessionsBatch>;
  /**
   * Delete one batch of rows, of every realm, that were revoked or passed
   * `expires_at` before `batch.before`, in id order after `batch.after`. A
   * live session is never deleted. The rows' registry rows go with them
   * (cascade), and their codes lose the session (`ON DELETE SET NULL`).
   */
  deleteEnded(batch: DeleteEndedSessionsBatch): Promise<DeletedSessionsBatch>;
}

/** A stored `admin_audit_log` row (ADR-019 Decision 7, issue #448). */
export type AdminAuditRecord = InferSelectModel<typeof adminAuditLog>;

/**
 * One admin operation, as its caller records it with
 * {@link AdminAuditLogRepository.appendAdminAudit}. The repository adds the
 * chain columns (`seq`, `prev_hash`, `row_hash`) and the time.
 */
export interface AdminAuditEntry {
  /** The realm the operation targeted. Its chain receives the row. */
  realmId: string;
  actorKind: AdminActorKind;
  /**
   * An account id for a human admin, the account's user id for a service
   * account (#522), the operating-system user for the break-glass CLI or a
   * host tool.
   */
  actorId: string;
  /**
   * The realm the actor's account lives in. Required for a human admin or a
   * service account, and `null` for the host-side kinds.
   */
  actorRealmId: string | null;
  /**
   * The full act chain, when the actor acted for a user: every link, each with
   * the claims {@link AdminAuditActClaim} names. Other members are not stored.
   */
  actChain?: AdminAuditActChain | null;
  /** The permission catalog id of the operation, such as `realms.policies.write`. */
  operationId: string;
  operationClass: AdminOperationClass;
  /** Ids of the effects that make the operation what it is (ADR-019 Decision 7). */
  effects?: readonly string[];
  outcome: AdminAuditOutcome;
  /**
   * The change, with the annotations that name the resource's secret fields.
   * It is stored only through `maskSecrets`, never as given.
   */
  diff?: { change: AdminAuditDiff; annotations: FieldAnnotations } | null;
  /** The approvals the operation ran on, with the members their type names only. */
  approvals?: readonly AdminAuditApproval[];
  /** The approval's `op_hash` (32 bytes): SHA-256 of its canonical request with its nonce. */
  requestDigest?: Buffer | null;
  /** The id under which QAuth logged the request, at most 128 characters. */
  traceId?: string | null;
}

/**
 * The audit row of one call an admin made with an act-chain token (#523): an
 * account API operation, with no effect, diff, approval or request digest.
 */
export interface AdminActChainCallEntry {
  /** The realm of the user acted for: its chain receives the row. */
  realmId: string;
  /** The token's `jti`: its `admin_act_sessions` row decides the actor and the act chain. */
  tokenJti: string;
  /** The admin's account, as the token's row names it. */
  actorId: string;
  /** The realm of the admin's account, as the token's row names it. */
  actorRealmId: string;
  /** The user, and the admin with its `sub`, `iss` and `client_id`. */
  actChain: AdminAuditActChain;
  /** The account API operation, such as `account.consents.list`. */
  operationId: string;
  operationClass: AdminOperationClass;
  outcome: AdminAuditOutcome;
  /** The id under which QAuth logged the request, at most 128 characters. */
  traceId?: string | null;
}

/**
 * The audit row of one decision on an approval, given on the approval page
 * (#617): an account's `approvals.approve` or `approvals.deny`, of class
 * `security`, whose effects and request digest are the approval's own.
 */
export interface AdminApprovalDecisionEntry {
  /** The realm the approval acts on: its chain receives the row. */
  realmId: string;
  /** The approval decided on. */
  approvalId: string;
  /** The approver's account. */
  actorId: string;
  /** The realm of the approver's account. */
  actorRealmId: string;
  operationId: 'approvals.approve' | 'approvals.deny';
  outcome: AdminAuditOutcome;
  /**
   * The approval's effects, as its classification holds them. The row is
   * hashed with these; the database writes the approval's own, so any others
   * fail the stored row's hash check.
   */
  effects: readonly string[];
  /** The approval's `op_hash`, which the database writes from the approval the same way. */
  requestDigest: Buffer;
  diff?: AdminAuditEntry['diff'];
  approvals?: AdminAuditEntry['approvals'];
  /** The id under which QAuth logged the request, at most 128 characters. */
  traceId?: string | null;
}

/** Why {@link AdminAuditLogRepository.verifyAdminAuditChain} stopped at a row. */
export type AdminAuditChainBreakReason =
  /** The row's `seq` is not the one after the row (or the checkpoint) before it. */
  | 'sequence_mismatch'
  /** The row's `prev_hash` is not the `row_hash` of the row (or checkpoint) before it. */
  | 'prev_hash_mismatch'
  /** The row's content does not hash to its `row_hash`: the row was changed. */
  | 'row_hash_mismatch'
  /** The row's JSON columns hold a value that cannot be hashed. */
  | 'unhashable_row';

/**
 * The result of {@link AdminAuditLogRepository.verifyAdminAuditChain}. Hashes
 * are lowercase hex.
 */
export type AdminAuditChainReport =
  | {
      ok: true;
      realmId: string;
      /** How many rows were checked. */
      rowsChecked: number;
      /** The checkpoint the chain was checked from, or `null` from the first row. */
      checkpoint: { seq: number; rowHash: string } | null;
      /** The newest row, or `null` when the realm has no retained row. */
      head: { seq: number; rowHash: string } | null;
    }
  | {
      ok: false;
      realmId: string;
      /** How many rows verified before the break. */
      rowsChecked: number;
      checkpoint: { seq: number; rowHash: string } | null;
      /** The first row that does not verify. */
      break: {
        seq: number;
        reason: AdminAuditChainBreakReason;
        /** The `seq` the row should have had, for a `sequence_mismatch`. */
        expectedSeq?: number;
      };
    };

/**
 * Called inside the transaction right after a row is inserted. The event
 * outbox writer plugs in here (ADR-019 Decision 8): it writes the event that
 * mirrors the row in the same transaction, and an error it throws rolls back
 * the row and the change with it.
 */
export type AdminAuditAfterAppend = (
  tx: DbTransaction,
  record: AdminAuditRecord
) => Promise<void>;

/** Options of `createAdminAuditLogRepository`. */
export interface AdminAuditLogOptions {
  /** See {@link AdminAuditAfterAppend}. */
  afterAppend?: AdminAuditAfterAppend;
  /** The clock for `created_at`, in epoch milliseconds. Defaults to `Date.now`. */
  now?: () => number;
  /** Rows read per query while verifying, a positive integer. Defaults to 500. */
  verifyBatchSize?: number;
}

/**
 * The admin audit log (ADR-019 Decision 7, issue #448): append-only, one hash
 * chain per target realm.
 */
export interface AdminAuditLogRepository {
  /**
   * Append one row to the target realm's chain, in the caller's transaction,
   * so the row commits or rolls back with the change it records.
   *
   * Takes the realm's chain lock (`pg_advisory_xact_lock`) until the
   * transaction ends, so appends to one realm form one linear chain. Under
   * REPEATABLE READ or SERIALIZABLE, an append that raced another fails on the
   * primary key instead; retry the transaction. Because the lock lasts to the
   * end of the transaction, append last; a transaction that appends to
   * several realms appends in a fixed order (by realm id), or two such
   * transactions can deadlock.
   *
   * After the insert it hashes the row as Postgres returned it and throws if
   * that differs from the hash it wrote, so a row the chain would reject later
   * never commits.
   *
   * @throws TypeError on an entry that cannot be stored: an id that is not a
   *   UUID, a missing or extra `actorRealmId`, a digest that is not 32 bytes,
   *   a text longer than its column, an act chain without a `sub`, or a JSON
   *   value outside the I-JSON model.
   */
  appendAdminAudit(
    tx: DbTransaction,
    entry: AdminAuditEntry
  ): Promise<AdminAuditRecord>;

  /**
   * Append the row of one call an admin made with an act-chain token (#523),
   * in the caller's transaction, through the functions of migration 0082, so
   * a role that holds nothing on the log can write it: the account API
   * (`api`). The database takes the realm's chain lock, as
   * {@link appendAdminAudit} does, and inserts the row only when its actor
   * and act chain are those of the token's `admin_act_sessions` row in the
   * realm, its operation is an account API operation, and its time, the
   * database's clock, falls between a minute before the token was issued and
   * ten minutes after it ended, so a call admitted while the token lived keeps
   * its row. The stored row is hashed and checked as {@link appendAdminAudit}
   * checks it.
   *
   * @throws TypeError on an entry {@link appendAdminAudit} would refuse, and
   *   on an operation that is not the account API's
   * @throws Error when the database inserted no row: no such token in the
   *   realm, an act chain that is not its row's, or a token long gone
   */
  appendActChainCall(
    tx: DbTransaction,
    entry: AdminActChainCallEntry
  ): Promise<AdminAuditRecord>;

  /**
   * Append the row of one decision on an approval, given on the approval page
   * (#617), in the caller's transaction, through the chain-head function of
   * migration 0082 and the append function of migration 0093, so a role that
   * holds nothing on the log can write it: the web role. The database takes
   * the realm's chain lock and tells the time, as for
   * {@link appendActChainCall}, and inserts the row only when it matches what
   * the approval holds by then: a refused answer (`approvals.approve`,
   * `denied`) records no approval and no change; a given approval
   * (`approvals.approve`, `succeeded`) is one the approval holds, by this
   * actor, with this credential and time; a declined approval
   * (`approvals.deny`, `succeeded`) is `denied`. The stored row is hashed and
   * checked as {@link appendAdminAudit} checks it.
   *
   * @throws TypeError on an entry {@link appendAdminAudit} would refuse
   * @throws Error when the database inserted no row: the row does not match
   *   the approval
   */
  appendApprovalDecision(
    tx: DbTransaction,
    entry: AdminApprovalDecisionEntry
  ): Promise<AdminAuditRecord>;

  /**
   * Check a realm's chain from its oldest retained row to its newest, and
   * report the first row that breaks it.
   *
   * The chain starts at `seq` 1 and the genesis hash, or, after a prune, at
   * the newest checkpoint. Every row must follow the one before it in `seq`,
   * carry its hash as `prev_hash`, and hash to its own `row_hash`. Reads run
   * in one REPEATABLE READ transaction, so a concurrent append or prune
   * cannot produce a false break.
   */
  verifyAdminAuditChain(realmId: string): Promise<AdminAuditChainReport>;
}

/**
 * One event as its emitter hands it to {@link EventsRepository.emit}: the
 * envelope of the event contract (`@qauth-labs/shared-events`) without `id`,
 * `time` and `category`. The repository makes the id (a UUIDv7) and the time,
 * and takes the category from the type's registry entry.
 */
export interface EmitEvent<
  Type extends RegisteredEventType = RegisteredEventType,
> {
  /** A registered event type. */
  type: Type;
  /** The id of the realm the event happened in. */
  realm: string;
  actor?: EventEnvelope['actor'];
  subject?: EventEnvelope['subject'];
  client?: EventEnvelope['client'];
  request?: EventEnvelope['request'];
  /** The type's own payload, as its schema in the registry describes it. */
  data: EventDataOf<Type>;
}

/**
 * The row {@link EventsRepository.emit} stores for a checked event: every
 * column but `xid` and `seq`, which Postgres sets, and, for an admin event,
 * the chain's `prevHash` and `hash` the call computed.
 */
export interface EventRowToWrite {
  readonly id: string;
  readonly realmId: string;
  readonly category: EventCategory;
  readonly type: string;
  readonly time: number;
  readonly actorType: string | null;
  readonly actorId: string | null;
  readonly actorDelegationChain: readonly string[] | null;
  readonly subjectType: string | null;
  readonly subjectId: string | null;
  readonly clientId: string | null;
  readonly requestId: string | null;
  readonly requestIp: string | null;
  readonly requestUserAgent: string | null;
  readonly data: Readonly<Record<string, unknown>>;
  readonly schemaVersion: number;
  readonly prevHash?: Buffer;
  readonly hash?: Buffer;
}

/** How {@link EventsRepository.emit} stores the row. */
export interface EmitOptions {
  /**
   * Stores the checked row in place of the repository's own `INSERT`, in the
   * same transaction (a savepoint of it, for an admin event): for a role that
   * holds no `INSERT` on `events` and writes its one event through a function
   * of its own, which checks the row (the delivery role's
   * `webhook.subscription_disabled`, #538). An admin row is read back and
   * checked against the chain as it is after the repository's own insert.
   */
  readonly write?: (tx: DbTransaction, row: EventRowToWrite) => Promise<void>;
  /**
   * When it happened, in epoch ms, for an event that is stored later than that;
   * now unless it says otherwise. The envelope's `time` and its id have it.
   */
  readonly at?: number;
}

/** An event read back from the store, with its place in the realm's stream. */
export interface StoredEvent {
  /** The position of this event: reading on from it returns the events after it. */
  position: EventPosition;
  /** The envelope, as it was emitted. */
  event: EventEnvelope;
}

/**
 * Narrowing of {@link EventsRepository.readAfter}. Every member is optional
 * and they combine with AND. A position does not depend on them: a reader may
 * change its filters and read on from the same position.
 */
export interface EventReadFilters {
  /** Only events of these types. An empty list matches no event. */
  types?: readonly string[];
  category?: EventCategory;
  /** Only events about this subject (`subject.id`). */
  subjectId?: string;
  /** Only events whose request came through this client (`client.id`). */
  clientId?: string;
  /** Only events whose `time` is at or after this, in epoch milliseconds. */
  fromTime?: number;
  /** Only events whose `time` is before this, in epoch milliseconds (#706). */
  toTime?: number;
  /** Only events whose actor is this (`actor.id`): a user id, a `client_id` or an operating-system user (#706). */
  actorId?: string;
  /**
   * Only events whose request came from this IP address (`request.ip`),
   * compared as addresses, so two spellings of one IPv6 address match (#706).
   * It must be an IPv4 or IPv6 address: Postgres refuses any other text.
   */
  requestIp?: string;
  /**
   * Only admin events about this target (#706): the `data.target.id` of an
   * admin change, or the `subject.id` of an admin event that names a subject.
   */
  targetId?: string;
}

/**
 * Which of an account's events {@link EventsRepository.readSecurityLog}
 * reads (#689): an event matches when its type is a match's `type` and, when
 * the match names `data`, its data contains that object (Postgres `@>`).
 */
export interface SecurityLogMatch {
  readonly type: string;
  /** Members the event's data must hold, each with this value (JSON containment). */
  readonly data?: Readonly<Record<string, string>>;
}

/** One read of an account's security log (#689). */
export interface SecurityLogRead {
  /** The events to read. An empty list reads none. */
  readonly matches: readonly SecurityLogMatch[];
  /** Only events at or after this, in epoch milliseconds: the start of the realm's window. */
  readonly fromTime: number;
  /** Only events before this one, newest first: the last entry of the page before. */
  readonly before?: { readonly time: number; readonly id: string };
  /** At most this many, from 1 to 1000 (`SECURITY_LOG_READ_LIMIT_MAX`). */
  readonly limit: number;
}

/** The time of the oldest event a realm keeps, per category, in epoch milliseconds; `null` when it keeps none. */
export type OldestEventsKept = Readonly<Record<EventCategory, number | null>>;

/** One read of a realm's stream. */
export interface EventPage {
  /** The events after the position read from, oldest first, at most the limit. */
  events: StoredEvent[];
  /**
   * Where to read on from: the last event's position when the page is full,
   * else the read's horizon. Never before the position read from.
   */
  next: EventPosition;
}

/**
 * Where {@link EventsRepository.readStream} starts: a position a read of the
 * realm returned, `earliest`, the oldest place from which nothing the read
 * covers has been deleted, or `latest`, the end of what can be read now.
 */
export type EventStreamStart = EventPosition | 'earliest' | 'latest';

/** One read of {@link EventsRepository.readStream}. */
export type EventStreamPage =
  | {
      readonly expired: false;
      /** The events after the start, oldest first, at most the limit. */
      readonly events: StoredEvent[];
      /**
       * Where to read on from: the last event's position when the page is
       * full, else the read's horizon. Never before the start.
       */
      readonly next: EventPosition;
    }
  | {
      /**
       * Retention has deleted an event after the position read from, of a
       * category the read covers: reading on would skip it. Nothing was read.
       */
      readonly expired: true;
    };

/**
 * Where the event store hands each event once its transaction has committed
 * (ADR-019 Decision 8, issue #541): the auth server's OpenTelemetry log
 * export. Telemetry, not delivery: it has no delivery guarantee, and an event
 * the process loses between the commit and the hand-over is not sent again.
 * The event API and webhooks read the store and carry the guarantee.
 */
export interface EventTelemetrySink {
  /**
   * Take one committed event, the envelope as it was stored. Called after the
   * COMMIT, never inside the transaction. It must return at once (it queues)
   * and never throw; an error it throws anyway is ignored.
   */
  record(event: EventEnvelope): void;
}

/** Options of `createEventsRepository`. */
export interface EventsRepositoryOptions {
  /** The clock for an event's `time` and id, in epoch milliseconds. Defaults to `Date.now`. */
  now?: () => number;
  /** Admin rows read per query while verifying the chain, a positive integer. Defaults to 500. */
  verifyBatchSize?: number;
  /**
   * Hand each committed event to this sink. With it, the repository makes
   * the root database report its commits (see {@link EventsRepository}).
   * Without it, nothing leaves the store but through its reads.
   */
  telemetry?: EventTelemetrySink;
}

/**
 * One admin change, as an admin operation records it with
 * {@link EventsRepository.emitAdminEvent} (ADR-020 §3, issue #459). The
 * repository builds the masked diff from `before` and `after` and writes one
 * `admin.change_applied` event.
 */
export interface AdminEventInput {
  /** The realm the operation changed: the chain the event joins. */
  realm: string;
  /**
   * Who made the change: an admin (`user`), a service account (`client`), or
   * an operator on the server host (`operator_cli`, with the operating-system
   * user; see `operatorCliActor`). Required: an admin change always has one.
   */
  actor: NonNullable<EventEnvelope['actor']>;
  /** The operation's id in the permission catalog, such as `realms.policies.write`. */
  operation: string;
  /** What the operation changed, such as `{ type: 'client', id: clientId }`. */
  target: { type: string; id: string };
  /** The target before the operation, or `null` when the operation created it. */
  before: JsonObject | null;
  /** The target after the operation, or `null` when the operation deleted it. */
  after: JsonObject | null;
  /**
   * Fields the operation marks secret, by path inside the target (`smtp.password`,
   * `webhooks.*.secret`), each masked whatever it holds, a flag included. A
   * field whose name looks like a secret is masked without a mark.
   */
  secretFields?: readonly SecretFieldPath[];
  /** The approvals the operation ran on, both of a two-admin operation. */
  approvals?: readonly AdminApproval[];
  /** The OAuth client the request came through, when there was one. */
  client?: EventEnvelope['client'];
  /** The HTTP request, when there was one. */
  request?: EventEnvelope['request'];
}

/**
 * A point of a realm's admin chain: an admin row's `seq` and its `hash`, in
 * lowercase hex. {@link EventsRepository.verifyChain} starts after one.
 */
export interface EventChainPoint {
  seq: bigint;
  hash: string;
}

/** Why {@link EventsRepository.verifyChain} stopped at a row. */
export type EventChainBreakReason =
  /**
   * The row's `prev_hash` is not the `hash` of the admin row before it (or of
   * the point verified from): a row before it was removed, or changed and
   * given a new hash.
   */
  | 'prev_hash_mismatch'
  /** The row's envelope does not hash to its `hash`: the row was changed. */
  | 'hash_mismatch'
  /** The row cannot be read back into an envelope that hashes. */
  | 'unreadable_row'
  /**
   * No admin row of the realm is at the point verified from: it was removed
   * by something other than retention, which keeps the point it deletes as
   * the realm's anchor.
   */
  | 'anchor_missing'
  /**
   * The row at the point verified from no longer carries the point's hash,
   * or no longer hashes to it: it, or the chain up to it, was rewritten.
   */
  | 'anchor_mismatch';

/** The result of {@link EventsRepository.verifyChain}. */
export type EventChainReport =
  | {
      ok: true;
      realmId: string;
      /** The point the chain was verified from. */
      from: EventChainPoint;
      /** How many admin rows were checked. */
      rowsChecked: number;
      /**
       * The newest admin row, with its event id, or `null` when no admin row
       * follows `from`. Kept outside the database, it is the point a later
       * verification starts from: that run fails when the chain up to it was
       * cut or rewritten. It reads no row before the point, so a single row
       * changed there shows only in a run from the start. Rows cut after it
       * leave no break; the next head is then older than expected.
       */
      head: (EventChainPoint & { id: string }) | null;
    }
  | {
      ok: false;
      realmId: string;
      from: EventChainPoint;
      /** How many admin rows verified before the break. */
      rowsChecked: number;
      /**
       * The first admin row that does not verify. `id` is `null` when the row
       * at the point verified from is missing.
       */
      break: { id: string | null; seq: bigint; reason: EventChainBreakReason };
    };

/** What the `user.imported` event of an account records (#648). */
export interface ImportedAccount {
  /** The account's identifier at the source, or `null` when the record gave none. */
  readonly sourceSubject: string | null;
  /** Whether the record said the source proved the account's primary identity. */
  readonly identityProved: boolean;
}

/**
 * The event store (ADR-019 Decision 8, ADR-018 §3, issue #457): the
 * transactional outbox and the event log in one append-only table.
 *
 * ## The write rule
 *
 * An event is written in the transaction of the change it records, so both
 * commit or neither does. A caller that has a transaction passes it to
 * {@link emit}. A caller without one (a change that is a single statement, or
 * an event that records no change, such as a refused sign-in) calls
 * {@link emitInOwnTransaction}, which writes the event in a short transaction
 * of its own. Never open a transaction only to emit after it commits: the
 * change could commit and the event be lost.
 *
 * ## The read rule and its lag
 *
 * Every read takes a realm id; there is no read across realms.
 * {@link readAfter} returns only events whose writing transaction is older
 * than every transaction still open, so a reader never skips an event that
 * commits late. The price is lag: one long-open transaction that has written
 * anything, on any database of the Postgres server, holds back every event
 * written after it began until it ends. {@link oldestUnreadEventAge} measures
 * that wait; the auth server publishes it as the gauge
 * `qauth_events_oldest_unread_age_seconds`.
 *
 * ## Telemetry
 *
 * With a telemetry sink in its options, the repository hands every event it
 * wrote to the sink once the event's transaction has committed: right after
 * the insert for {@link emitInOwnTransaction}, and after the outermost COMMIT
 * for {@link emit}. An event whose transaction or savepoint rolls back is
 * never handed over. The sink never reads the store. Only a transaction
 * opened on the root database the repository was made with can report its
 * commit; an event emitted in any other is stored but not handed over.
 */
export interface EventsRepository {
  /**
   * Write one event in the caller's transaction (a `DbTransaction`, never the
   * root database), so it commits or rolls back with the change it records.
   *
   * The event is checked against the registry first (`parseEvent`): its type
   * must be registered, its `data` must match the type's schema and the
   * payload rules, and its subject the type's. Nothing is written when it
   * fails.
   *
   * The insert returns nothing, so a role granted only `INSERT` on `events`
   * can write a user event.
   *
   * An event of an `admin` type joins the realm's admin chain: the call takes
   * the realm's chain lock (`pg_advisory_xact_lock`) until the transaction
   * ends, reads the chain head, and stores `prev_hash` and `hash` with the
   * row, then reads the row back and throws if it does not hash as written,
   * so a row the chain would reject never commits. It reads the head and the
   * row through the functions `events_admin_chain_head` and `events_own_row`
   * (migration 0033), so a writer needs `EXECUTE` on them besides `INSERT`,
   * and no `SELECT` on `events`. Because the lock lasts to the end of the transaction,
   * emit an admin event last; a transaction that writes admin events to
   * several realms writes them in a fixed order (by realm id), or two such
   * transactions can deadlock. Under REPEATABLE READ or SERIALIZABLE, an
   * admin event that raced another fails instead of forking the chain, on
   * `idx_events_chain_link` (23505) or with a serialization failure (40001);
   * retry the transaction. {@link emitInOwnTransaction} runs an admin event
   * under READ COMMITTED.
   *
   * @returns the event id, a UUIDv7
   * @throws {EventValidationError} on an unknown type, a payload that fails
   *   its schema or the payload rules, or a text Postgres cannot store (a NUL
   *   character)
   */
  emit<Type extends RegisteredEventType>(
    tx: DbTransaction,
    event: EmitEvent<Type>,
    options?: EmitOptions
  ): Promise<string>;

  /**
   * Write one event in a transaction of its own: the write rule's path for a
   * caller without a transaction. Checked like {@link emit}.
   *
   * @returns the event id, a UUIDv7
   * @throws {EventValidationError} as {@link emit} does
   */
  emitInOwnTransaction<Type extends RegisteredEventType>(
    event: EmitEvent<Type>
  ): Promise<string>;

  /**
   * Record one admin change as an `admin.change_applied` event (ADR-020 §3,
   * issue #459), in the caller's transaction, so it commits or rolls back with
   * the change. Every admin operation calls it, the command-line tools on the
   * server host included; nothing turns it off.
   *
   * It builds the diff from `before` and `after` (`shortenedAdminDiff`):
   * changed fields only, nested objects diffed, arrays whole, every secret
   * field `***`. A change too large for one diff does not fail the operation:
   * the diff lists the first changes, and `omittedChanges` counts the rest.
   * The event then joins the realm's admin chain as {@link emit}
   * writes any admin event.
   *
   * @returns the event id, a UUIDv7
   * @throws {TypeError} on a target that is not plain JSON, or a secret field
   *   mark with an empty segment
   * @throws {EventValidationError} as {@link emit} does
   */
  emitAdminEvent(tx: DbTransaction, input: AdminEventInput): Promise<string>;

  /**
   * Check a realm's admin chain after a point, oldest row first, and report
   * the first admin row that breaks it.
   *
   * Every admin row after `from`, in `seq` order, must carry the `hash` of the
   * row before it (the point's hash, for the first) as `prev_hash`, and its
   * envelope must hash to its own `hash`. A changed row breaks the chain at
   * that row; a removed one at the row after it. A point after the start must
   * still be an admin row of the realm with that hash and an envelope that
   * hashes to it (`anchor_missing`, `anchor_mismatch`). No row before the
   * point is read: a run from a kept head shows a chain cut back or rewritten
   * up to it, but a single row changed before it shows only in a run from the
   * start. Reads run in one REPEATABLE READ transaction, so a concurrent write
   * cannot produce a false break. They read the table, so run it as a role
   * that may: a writing role holds no `SELECT` on `events` (#827).
   *
   * The retention job (#536) deletes the oldest admin rows and keeps the
   * last one it deleted as the realm's anchor (`event_chain_anchors`), in the
   * same transaction. A run starts from the anchor when it is given no point,
   * or a point at or before the anchor, which retention has deleted: the
   * report's `from` is then the anchor, and the oldest row left must carry
   * the anchor's hash as its `prev_hash`, so a changed anchor breaks the
   * chain there. A point at the anchor's `seq` with another hash is an
   * `anchor_mismatch`. The anchor's own row is gone, so it is not read; one
   * still there must match it. The reading role needs `SELECT` on
   * `event_chain_anchors` too.
   *
   * @param realmId - the realm whose chain to check
   * @param from - where to start: the head an earlier verification returned.
   *   Defaults to the realm's anchor, or, before retention has deleted any
   *   admin row, the chain's start, `seq` 0 and 32 zero bytes.
   * @throws {TypeError} on a realm id that is not a UUID, or a point whose
   *   hash is not 64 hex digits
   */
  verifyChain(
    realmId: string,
    from?: EventChainPoint
  ): Promise<EventChainReport>;

  /**
   * Read a realm's events after a position, oldest first, in `(xid, seq)`
   * order.
   *
   * Only events whose `xid` is older than the read's snapshot xmin
   * (`pg_snapshot_xmin(pg_current_snapshot())`) are returned. Every
   * transaction below it has ended, so no event can appear before the last
   * one returned later on, and reading on from `next` never skips or repeats
   * one. The horizon and the rows come from one statement, one snapshot.
   *
   * @param realmId - the realm to read; required, there is no read across realms
   * @param position - where to read on from: `eventStreamStart(realmId)`, or
   *   a `position` or `next` this realm's reads returned
   * @param limit - the most events to return, from 1 to 1000
   * @throws {EventPositionError} on a position that does not parse or belongs
   *   to another realm
   * @throws {TypeError} on a realm id that is not a UUID, or a limit out of range
   */
  readAfter(
    realmId: string,
    position: EventPosition,
    limit: number,
    filters?: EventReadFilters
  ): Promise<EventPage>;

  /**
   * Read a realm's events from a start, oldest first, in `(xid, seq)` order,
   * as the event API serves them (ADR-018 §3, issue #539): the read rule of
   * {@link readAfter}, and a cursor older than retention is refused rather
   * than read past.
   *
   * The rows come through `events_read_page` and `events_read_window_end`
   * (migration 0084; the `events_read_page` of migration 0115, which takes
   * the filters by actor, address, target and end time, #706), so a role
   * that holds no `SELECT` on `events`, such as `admin`, may read them; it
   * needs `EXECUTE` on both and `SELECT` on `event_retention_marks`.
   *
   * A read scans at most `EVENT_STREAM_WINDOW` (5000) rows after its start,
   * whatever its filters match. A filtered page shorter than its limit, of a
   * full window, answers the window's last row as `next`: a page may be
   * short, or empty, while more events follow.
   *
   * The categories a read covers are those its filters allow: `category`,
   * and the categories of the listed `types`. A trigger on `events` keeps,
   * per realm and category, the position of the newest row deleted (the
   * mark). A position before the mark of a covered category has missed an
   * event: the read answers `{ expired: true }`. `earliest` starts at the
   * newest mark of the covered categories, or the stream's start when
   * retention has deleted none of them, and is never expired; rows of a
   * covered category still stored before that mark are not read from it.
   * `latest` starts at the read's horizon and returns no event. The
   * horizon, the marks and the rows come from one statement, one snapshot,
   * so a deletion that commits during the read is seen whole or not at all.
   *
   * @param realmId - the realm to read; required, there is no read across realms
   * @param from - where to start: a position this realm's reads returned,
   *   `earliest` or `latest`
   * @param limit - the most events to return, from 1 to 1000
   * @param client - the database or transaction to read on; the root
   *   database when omitted
   * @throws {EventPositionError} on a position that does not parse or belongs
   *   to another realm
   * @throws {TypeError} on a realm id that is not a UUID, a limit out of
   *   range, or a `fromTime` or `toTime` that is not epoch milliseconds
   */
  readStream(
    realmId: string,
    from: EventStreamStart,
    limit: number,
    filters?: EventReadFilters,
    client?: DbClient
  ): Promise<EventStreamPage>;

  /**
   * Whether a position that came from outside in the plain form may be read
   * (issue #1868): it parses, and its transaction is not after the limit that
   * migration 0146 recorded (`event_plain_cursor_limits`). Releases before
   * 0.4.2 answered that form, and nothing authenticates it: past the limit, a
   * reader could only have made it up, or have it from a node of such a
   * release that still ran after the migration.
   *
   * It does not look at the realm: {@link readStream} refuses a position of
   * another one. A position the server sealed itself needs no such check.
   * It needs `SELECT` on `event_plain_cursor_limits`; without its row, no
   * plain position is accepted.
   *
   * @param position - the text to check
   * @param client - the database or transaction to read on; the root database when omitted
   */
  acceptsPlainPosition(position: string, client?: DbClient): Promise<boolean>;

  /**
   * How long, in seconds, the oldest committed event that readers cannot take
   * yet has waited: an event held back because a transaction older than it
   * is still open. 0 when no event is held back.
   *
   * Not an event read: it returns one number for the whole store and no
   * event, so it takes no realm.
   */
  oldestUnreadEventAge(): Promise<number>;

  /**
   * The time of the oldest event the realm still keeps, per category (#706):
   * how far back a read from `earliest` reaches, after retention (#536). Read
   * through `events_oldest_kept` (migration 0115), so `admin`, which holds no
   * `SELECT` on `events`, may call it; it needs `EXECUTE` on it.
   *
   * @param client - the database or transaction to read on; the root database when omitted
   * @throws {TypeError} on a realm id that is not a UUID
   */
  oldestKept(realmId: string, client?: DbClient): Promise<OldestEventsKept>;

  /**
   * One page of an account's security log (#689): the account's own user
   * events of the realm (`subject` the user) that `read` matches, newest
   * first, by time and then id. Read through `events_security_log_page`
   * (migration 0118), so `api`, which holds no `SELECT` on `events`, may
   * call it; it needs `EXECUTE` on it.
   *
   * @throws {TypeError} on a realm or user id that is not a UUID, a time
   *   that is not epoch milliseconds, or a limit out of range
   */
  readSecurityLog(
    realmId: string,
    userId: string,
    read: SecurityLogRead
  ): Promise<EventEnvelope[]>;

  /**
   * One of the account's own user events of the realm, by id (#689): the
   * entry a "this wasn't me" names; `undefined` when the event is not the
   * account's, or is gone. Read through `events_security_log_entry`
   * (migration 0118).
   *
   * @throws {TypeError} on an id that is not a UUID
   */
  findSecurityLogEntry(
    realmId: string,
    userId: string,
    eventId: string
  ): Promise<EventEnvelope | undefined>;

  /**
   * Of `sids`, the browser sessions whose sign-in the account already
   * reported (#689): those an event of `reportType` about the account names
   * in its data's `sid`. Read through `events_security_log_reported`
   * (migration 0118).
   *
   * @param client - the database or transaction to read on; the root database when omitted
   * @throws {TypeError} on a realm or user id that is not a UUID
   */
  reportedSessions(
    realmId: string,
    userId: string,
    reportType: string,
    sids: readonly string[],
    client?: DbClient
  ): Promise<Set<string>>;

  /**
   * In `tx`, take the lock of a report of the account's session `sid` (#689),
   * held until `tx` ends, and answer whether the session's sign-in was
   * reported already ({@link reportedSessions}). Two reports of one sign-in
   * at once are serialised here: the second reads the first's event once it
   * commits, so a sign-in is reported once.
   *
   * @throws {TypeError} on a realm or user id that is not a UUID
   */
  lockSessionReport(
    realmId: string,
    userId: string,
    reportType: string,
    sid: string,
    tx: DbClient
  ): Promise<boolean>;
  /**
   * The accounts of the realm that `db:import-users` created (#648), as the
   * account's id to what its `user.imported` event records. Only what the
   * store still holds: an event past the realm's admin-event retention is
   * gone. An account deleted since is still listed.
   *
   * It reads `events` itself, which only the owner of the tables may: it is
   * for the import, which runs on the server host, never for a service role.
   */
  importedAccounts(
    realmId: string
  ): Promise<ReadonlyMap<string, ImportedAccount>>;
}
