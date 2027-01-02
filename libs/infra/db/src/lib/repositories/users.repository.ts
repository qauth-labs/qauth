import { createHash } from 'node:crypto';

import {
  isUniqueConstraintError,
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  and,
  desc,
  eq,
  gte,
  inArray,
  type InferInsertModel,
  type InferSelectModel,
  lt,
  or,
  type SQL,
  sql,
} from 'drizzle-orm';
import { z } from 'zod';

import type {
  KeysetPage,
  RealmScopedRepository,
  UserCredential,
} from '../../types';
import type { DbClient } from '../db';
import { oauthClients, users } from '../schema/core';
import { events } from '../schema/events';
import { userAttributes, userCredentials } from '../schema/identity';
import { userRoles } from '../schema/roles';
import { userInvitations } from '../schema/user-invitations';
import { lockAgentsOfOwner } from './agents.repository';
import { lockClientsForEnd } from './client-end-locks';
import { allowLongStatement } from './long-statement';
import { returnedRow } from './returned-row';
import { insertUserCredential } from './user-credentials.repository';

export type User = InferSelectModel<typeof users>;
export type NewUser = InferInsertModel<typeof users>;
/**
 * What an update may change. Not `notValidBefore`: the triggers of migration
 * 0044 set it when the account is disabled (#748), and no caller writes it.
 * Nor an operator's verification (#1052): only
 * {@link UsersRepository.recordOperatorVerification} records it. Nor whether
 * the account is a service account's (#522), which never changes. Nor when its
 * person ended all of its agent sessions (#1727), which
 * {@link UsersRepository.recordAgentSessionsRevoked} records.
 */
export type UpdateUser = Partial<
  Omit<
    NewUser,
    | 'id'
    | 'createdAt'
    | 'realmId'
    | 'notValidBefore'
    | 'operatorVerifiedAt'
    | 'operatorVerifiedBy'
    | 'claimedAt'
    | 'isServiceAccount'
    | 'agentSessionsRevokedAt'
  >
> & {
  updatedAt?: number;
};

/**
 * The textual form of a PostgreSQL `uuid`: any 8-4-4-4-12 hex string.
 *
 * `users.id` is a `uuid` column. A value of any other shape can name no user,
 * and PostgreSQL rejects it as a query parameter (`22P02`, invalid input
 * syntax for type uuid), which surfaces as a 500. Callers pass ids taken from
 * outside the database — an access token's `sub` is a `client_id` on a
 * `client_credentials` token (#754) — so every id-keyed method answers "no such
 * user" for a malformed id before any round-trip.
 *
 * `z.guid()` rather than `z.uuid()`: the latter accepts only RFC 9562 version
 * and variant bits, and would make a row whose id PostgreSQL accepts — an
 * imported or hand-written id — unreachable.
 */
const userIdSchema = z.guid();

/** Whether `id` can be a `users.id` at all. */
function isUserIdShape(id: string): boolean {
  return userIdSchema.safeParse(id).success;
}

/** The constraint {@link UsersRepository.create} names when the id it was given is taken. */
export const USER_ID_CONSTRAINT = 'users_pkey';

/** The row `id` names in `realmId`: a user of another realm matches nothing (#489). */
function userOfRealm(realmId: string, id: string) {
  return and(eq(users.realmId, realmId), eq(users.id, id));
}

/** Lock the account `id` of the realm `FOR NO KEY UPDATE`, and say whether there is one. */
async function lockAccountForChange(
  tx: DbClient,
  realmId: string,
  id: string
): Promise<boolean> {
  const { rows } = await tx.execute<{ account_id: string }>(
    sql`select "account_id" from "users_lock_for_change"(${realmId}::uuid, ${id}::uuid)`
  );
  return rows.length > 0;
}

/**
 * Take the token locks of the person `id` and of the clients they own, before the
 * account is locked for its deletion (#1725, {@link lockClientsForEnd}), and before
 * those the rows of their agents, which go with it (#1715, {@link lockAgentsOfOwner}).
 *
 * The account's row comes first, and not `FOR UPDATE` yet: a change of the account
 * holds it so as it revokes the person's tokens, and a rotation that holds one of
 * the token locks still gets the row for its foreign key.
 */
async function lockTokensOfPerson(
  tx: DbClient,
  realmId: string,
  id: string,
  { agents }: { readonly agents: boolean }
): Promise<void> {
  await lockAccountForChange(tx, realmId, id);
  if (agents) await lockAgentsOfOwner(tx, realmId, id);
  await lockClientsForEnd(
    tx,
    and(eq(oauthClients.realmId, realmId), eq(oauthClients.developerId, id)),
    id
  );
}

/** `text` as a `LIKE` pattern that matches it literally, anywhere. */
function containsPattern(text: string): string {
  return `%${text.replace(/[\\%_]/g, (character) => `\\${character}`)}%`;
}

/**
 * What the admin API's user list keeps of a realm's accounts (#1322). Each
 * member set narrows the list; none set keeps every account. Times are epoch
 * milliseconds; an `…After` bound holds the time itself, a `…Before` bound
 * does not.
 */
export interface AdminUserFilter {
  /**
   * Keep the accounts whose first or last name, password identifier or
   * invitation address holds this text, compared case-insensitively and
   * literally (`%`, `_` and a backslash match themselves), and the account
   * whose id it is. A filter for an admin to find an account: nothing the
   * server decides is matched or merged by it.
   */
  readonly search?: string;
  readonly enabled?: boolean;
  /** Keep the accounts holding an attribute of this key, and value when given, from any source. */
  readonly attribute?: { readonly key: string; readonly value?: string };
  /** Keep the accounts holding this role (`user_roles`). */
  readonly roleId?: string;
  /** Keep the accounts holding a credential of this `provider_type`, disabled or not. */
  readonly credentialType?: string;
  readonly createdAfter?: number;
  readonly createdBefore?: number;
  /** Bounds on the last sign-in: an account that never signed in is outside both. */
  readonly lastSignInAfter?: number;
  readonly lastSignInBefore?: number;
}

/**
 * An account's set-up or reset link as the admin API shows it (#1322,
 * #1323): never its token's hash.
 */
export interface UserInvitationRow {
  readonly userId: string;
  /**
   * The contact address of an account with no password, normalized; `null`
   * for none (an account that holds a password, whose contact address is its
   * password's, or one an admin created with no address).
   */
  readonly address: string | null;
  /** How the live token went out: mailed, or copied to an admin (#1323). */
  readonly delivery: SetupLinkDelivery;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly usedAt: number | null;
}

/**
 * The names of an account (#625), from which a list shows its display name:
 * nothing else of the account.
 */
export interface UserProfileNames {
  readonly id: string;
  readonly firstName: string | null;
  readonly lastName: string | null;
}

/** How a set-up or reset link went out (#1323). */
export type SetupLinkDelivery = 'mail' | 'copy';

/** How many random bytes a set-up or reset link's token carries (#1322, #1323). */
export const SETUP_LINK_TOKEN_BYTES = 32;

/** The canonical form of a link token: 32 bytes in unpadded base64url. */
const SETUP_LINK_TOKEN_FORM = /^[A-Za-z0-9_-]{43}$/;

/**
 * The SHA-256 the database keeps of a set-up or reset link's token, or
 * `undefined` for a string that is not one in its canonical form: unpadded
 * base64url of {@link SETUP_LINK_TOKEN_BYTES} bytes. A token decoded from
 * another spelling of the same bytes is refused, so one token has one form.
 */
export function setupLinkTokenHash(token: string): Buffer | undefined {
  if (typeof token !== 'string' || !SETUP_LINK_TOKEN_FORM.test(token))
    return undefined;
  const bytes = Buffer.from(token, 'base64url');
  if (
    bytes.length !== SETUP_LINK_TOKEN_BYTES ||
    bytes.toString('base64url') !== token
  ) {
    return undefined;
  }
  return createHash('sha256').update(bytes).digest();
}

/**
 * A set-up or reset link that may still be redeemed (#1388), as
 * {@link UsersRepository.findRedeemableSetupLink} reads it: never its hash.
 */
export interface RedeemableSetupLink {
  readonly id: string;
  readonly userId: string;
  /** The contact address of an account with no password, normalized; `null` for none. */
  readonly address: string | null;
  readonly delivery: SetupLinkDelivery;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** A set-up link redeemed ({@link UsersRepository.redeemSetupLink}). */
export interface RedeemedSetupLink {
  readonly id: string;
  /** The address the link held when it was redeemed, `null` for none. */
  readonly address: string | null;
  /** How the link went out: a mailed one proved its address. */
  readonly delivery: SetupLinkDelivery;
}

/** A set-up or reset link an admin issues ({@link UsersRepository.issueSetupLink}). */
export interface NewSetupLink {
  /**
   * A new contact address for an account with no password, normalized; `null`
   * keeps the one the account's link held.
   */
  readonly address: string | null;
  readonly delivery: SetupLinkDelivery;
  /** SHA-256 over the token's bytes: never the token. */
  readonly tokenHash: Buffer;
  /** Epoch ms. */
  readonly createdAt: number;
  /** Epoch ms: within 7 days of `createdAt` mailed, a day copied. */
  readonly expiresAt: number;
}

/** An account an admin invites ({@link UsersRepository.invite}). */
export interface NewInvitedUser {
  readonly firstName: string | null;
  readonly lastName: string | null;
  /** Epoch ms: the account's `created_at` and `updated_at`, and the invitation's. */
  readonly createdAt: number;
  /** The invitation, when the account has a contact address; `null` for none. */
  readonly invitation: {
    /** Normalized: lower case, trimmed. */
    readonly address: string;
    /** SHA-256 over the set-up token's bytes: never the token. */
    readonly tokenHash: Buffer;
    readonly expiresAt: number;
  } | null;
}

/**
 * `EXISTS (query)`. Drizzle's `exists()` puts no parentheses around a raw
 * `sql` fragment, so `exists(sql\`select …\`)` renders as `exists select …`,
 * which PostgreSQL refuses.
 */
function existsRow(query: SQL): SQL {
  return sql`exists (${query})`;
}

/** The conditions of {@link AdminUserFilter} on `users`, realm-scoped. */
function adminUserConditions(
  realmId: string,
  filter: AdminUserFilter
): SQL | undefined {
  const conditions: (SQL | undefined)[] = [eq(users.realmId, realmId)];
  const search = filter.search;
  if (search !== undefined && search !== '') {
    const pattern = containsPattern(search);
    conditions.push(
      or(
        isUserIdShape(search) ? eq(users.id, search) : undefined,
        sql`${users.firstName} ILIKE ${pattern} ESCAPE '\\'`,
        sql`${users.lastName} ILIKE ${pattern} ESCAPE '\\'`,
        existsRow(
          sql`select 1 from ${userCredentials} where ${userCredentials.userId} = ${users.id} and ${userCredentials.realmId} = ${realmId} and ${userCredentials.providerType} = 'password' and ${userCredentials.externalSub} ILIKE ${pattern} ESCAPE '\\'`
        ),
        existsRow(
          sql`select 1 from ${userInvitations} where ${userInvitations.userId} = ${users.id} and ${userInvitations.realmId} = ${realmId} and ${userInvitations.address} ILIKE ${pattern} ESCAPE '\\'`
        )
      )
    );
  }
  if (filter.enabled !== undefined)
    conditions.push(eq(users.enabled, filter.enabled));
  if (filter.attribute !== undefined) {
    const { key, value } = filter.attribute;
    conditions.push(
      existsRow(
        sql`select 1 from ${userAttributes} where ${userAttributes.userId} = ${users.id} and ${userAttributes.attrKey} = ${key}${
          value === undefined
            ? sql``
            : sql` and ${userAttributes.attrValue} = ${value}`
        }`
      )
    );
  }
  if (filter.roleId !== undefined) {
    // A role id that is not a UUID names no role, and PostgreSQL would refuse it.
    if (!isUserIdShape(filter.roleId)) return sql`false`;
    conditions.push(
      existsRow(
        sql`select 1 from ${userRoles} where ${userRoles.userId} = ${users.id} and ${userRoles.roleId} = ${filter.roleId}`
      )
    );
  }
  if (filter.credentialType !== undefined) {
    conditions.push(
      existsRow(
        sql`select 1 from ${userCredentials} where ${userCredentials.userId} = ${users.id} and ${userCredentials.realmId} = ${realmId} and ${userCredentials.providerType} = ${filter.credentialType}`
      )
    );
  }
  if (filter.createdAfter !== undefined)
    conditions.push(gte(users.createdAt, filter.createdAfter));
  if (filter.createdBefore !== undefined)
    conditions.push(lt(users.createdAt, filter.createdBefore));
  if (filter.lastSignInAfter !== undefined) {
    conditions.push(gte(users.lastLoginAt, filter.lastSignInAfter));
  }
  if (filter.lastSignInBefore !== undefined) {
    conditions.push(lt(users.lastLoginAt, filter.lastSignInBefore));
  }
  return and(...conditions);
}

/**
 * The credential that creates an account: its primary identity (ADR-015
 * Decision 8 and question 13, #846). The account's realm is the user's.
 */
export interface NewPrimaryCredential {
  /** `user_credentials.provider_type`: `password`, `webauthn`, an upstream type, … */
  readonly providerType: string;
  /** `user_credentials.external_sub`: the method's subject identifier. */
  readonly externalSub: string;
  /** `user_credentials.credential_data`, as the method's provider shapes it; `{}` when absent. */
  readonly credentialData?: Readonly<Record<string, unknown>>;
}

/** A new account: the `users` row and its primary credential. */
export type CreatedUser = User & { readonly primaryCredential: UserCredential };

/**
 * Users repository: realm-scoped CRUD (#489) plus the last-login stamp. A user
 * id is taken from outside the database (a token's `sub`, a code, a session),
 * so every id-keyed method takes the realm the request was resolved to and
 * answers a user of another realm as it answers an unknown id.
 */
export interface UsersRepository extends Omit<
  RealmScopedRepository<User, NewUser, UpdateUser>,
  'create'
> {
  /**
   * Create an account: the `users` row and the credential that creates it,
   * marked as its primary identity (ADR-015 Decision 8, #846), in one
   * transaction. There is no other way to create a user through the
   * repositories, so no account-creation path can leave the mark out.
   *
   * With `tx`, both rows are written in the caller's transaction, and a
   * refusal of the credential leaves it to roll back; without, in a
   * transaction of their own.
   *
   * An `id` in `data` is kept as it is, and so becomes the account's `sub`:
   * for the operator's import (#1341), which asks {@link idsInUse} first.
   * Every other caller leaves it to the database.
   *
   * @throws UniqueConstraintError when the realm already holds the
   * credential's `(provider_type, external_sub)`, or, with the constraint
   * {@link USER_ID_CONSTRAINT}, when an account of any realm has the id:
   * nothing is created
   */
  create(
    data: NewUser,
    primary: NewPrimaryCredential,
    tx?: DbClient
  ): Promise<CreatedUser>;
  /**
   * Those of `ids` that no new account of the realm may take (#1341):
   *
   * - one that an account has, in any realm, since `users.id` is one key
   *   for them all;
   * - one that was an account of the realm, as an event the realm still keeps
   *   names it. A `sub` is never given to somebody else, and the new account
   *   would show the old one's events as its own;
   * - one that is the `client_id` of an app of the realm: a token whose `sub`
   *   is its `client_id` is the app's own, so the account's would pass for it.
   *
   * It reads `events` itself, which only the owner of the tables may: it is
   * for the import, which runs on the server host, never for a service role.
   */
  idsInUse(
    realmId: string,
    ids: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlySet<string>>;
  /**
   * Update the last login timestamp for a user of the realm
   */
  updateLastLogin(realmId: string, id: string, tx?: DbClient): Promise<User>;
  /**
   * Record the admin account `operatorAccountId`'s verification of an
   * enabled account of the realm (`users.verify`, ADR-015 Decision 8,
   * amended 2026-11-08; #1052): `operator_verified_at` takes the time now
   * and `operator_verified_by` `operator:<operatorAccountId>`, through
   * `users_record_operator_verification` (migration 0070), so the admin role
   * that runs it holds no `UPDATE` on `users`. Conditional: an account that
   * is gone, disabled or already verified by an operator is left as it is,
   * and `undefined` returned. Nothing else of the account changes, its
   * credentials and their `email_verified` included. The host's
   * `verify-account` command records its own form as the table's owner
   * (`account-verification/verify-account.ts`).
   */
  recordOperatorVerification(
    realmId: string,
    id: string,
    operatorAccountId: string,
    tx?: DbClient
  ): Promise<RecordedOperatorVerification | undefined>;
  /**
   * Lock the account `id` of the realm `FOR NO KEY UPDATE` until `tx` ends, before
   * its token lock, for {@link recordAgentSessionsRevoked} (#1727). Whoever disables
   * or deletes the account takes its row first and then its tokens, so the other
   * order could deadlock with that. A token that is being issued does not wait for
   * it. The rest of `tx` has the time bulk work has, as an end that must not be given
   * up needs.
   */
  lockForAgentSessionsRevoked(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<void>;
  /**
   * Record `at`, in epoch ms, as the time the person `id` of the realm last ended
   * every agent session of theirs (ADR-014 §6, #1727), or the database's time where
   * that is later: a server's clock dates a token, and the database's a code. The time
   * the account has is never moved back. Nothing else of the account changes. Call it after {@link lockForAgentSessionsRevoked} and,
   * in the same `tx`, `refreshTokens.lockForRevocation`, with a time read under both.
   */
  recordAgentSessionsRevoked(
    realmId: string,
    id: string,
    at: number,
    tx: DbClient
  ): Promise<void>;
  /**
   * Lock the account `id` of the realm `FOR UPDATE` in `tx`, for its deletion
   * (`users.delete`, #681, and a person's own, #692), through
   * `users_lock_for_deletion` (migration 0080): the admin role that deletes
   * holds no `UPDATE` on `users`, which a locking clause needs. Until `tx` ends nothing adds a row that refers to
   * the account (a session, a token, a credential, an admin grant), since
   * their foreign keys wait for the lock, so what the deletion's cascade
   * removes is what the caller saw after the lock.
   *
   * The token locks of the person and of the clients they own come before that
   * (#1725): the deletion ends their Authority Trees and may delete those clients,
   * and a rotation under way needs the account's row to commit. First of all the
   * row is locked as {@link lockForChange} locks it, which a rotation does not wait
   * for, and then the agents the person owns (#1715): until `tx` ends none is changed
   * or created, and no tree roots in one. So call it before any row of an agent or a
   * token is locked.
   *
   * @returns whether the realm holds the account: `false` for an unknown id,
   *   a malformed one and another realm's account alike
   */
  lockForDeletion(realmId: string, id: string, tx: DbClient): Promise<boolean>;
  /**
   * Delete the account `id` of the realm with the agents it owns, active or not, and,
   * through the schema's cascades, everything that hangs off it, through
   * `users_delete_account` (migrations 0080 and 0163), so that no role deletes an
   * account or an agent through a table grant. Each agent's handle stays taken in the
   * realm (#1715). The function deletes nothing for a service account's account or one
   * that holds an admin grant not revoked, whoever calls it. Call it after
   * {@link lockForDeletion} in the same transaction, once the account's
   * sessions are ended: the cascade removes their rows, and with them what a
   * later revocation would notify.
   *
   * @returns whether it deleted the account
   */
  deleteAccount(realmId: string, id: string, tx: DbClient): Promise<boolean>;
  /**
   * Whether the account `id` of the realm is one its person may delete
   * themselves (#692; ADR-020 §3), through `users_self_deletion_allowed`
   * (migration 0120): enabled, no service account's, holding no admin grant
   * not revoked, and owning no client a service account is bound to. It says
   * nothing of the realm's policy, which the caller reads, nor of the agents the
   * account owns (`agents.countActiveByOwner`), which its person can deactivate.
   *
   * @returns `false` for an unknown or malformed id and another realm's
   *   account as well
   */
  selfDeletionAllowed(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * Delete the account `id` of the realm at its person's own request (#692)
   * through `users_delete_own_account` (migrations 0120 and 0163): the API keys and
   * clients it owns as a developer in the realm and its agents, whose handles stay
   * taken there (#1715), then the account and, through the schema's cascades,
   * everything that hangs off it. The function reads {@link selfDeletionAllowed}'s
   * rule again under the account's lock, and whether an agent of it is active, and
   * deletes nothing for an account that does not meet both, whoever calls
   * it. Call it after {@link lockForDeletion} in the same transaction, once
   * the account's sessions are ended.
   *
   * @returns whether it deleted the account
   */
  deleteOwnAccount(realmId: string, id: string, tx: DbClient): Promise<boolean>;
  /**
   * Lock the account `id` of the realm and its password credential for
   * `identifier` `FOR UPDATE` in `tx`, while the account is unclaimed (#641;
   * ADR-017 Decision 8), through `users_lock_unclaimed` (migration 0104): its
   * primary credential is that password, whose address no one proved, no
   * operator verified it, and it is enabled, no service account's, holds no
   * admin grant not revoked and owns no client a service account is bound
   * to. Until `tx` ends nothing adds a row that refers to the account, and
   * nothing verifies it, so what {@link endUnclaimed} removes is what the
   * caller saw after the lock. It takes the token locks first that
   * {@link lockForDeletion} takes, and locks no agent: only an account that was
   * verified owns one, and that one is claimed (migration 0138).
   *
   * @returns whether the account is unclaimed and now locked: `false` for an
   *   unknown or malformed id, another realm's account, and an account that
   *   is not unclaimed alike
   */
  lockUnclaimed(
    realmId: string,
    id: string,
    identifier: string,
    tx: DbClient
  ): Promise<boolean>;
  /**
   * End the unclaimed account `id` of the realm (#641; ADR-017 Decision 8)
   * through `users_end_unclaimed` (migration 0104): the API keys and clients
   * it owns as a developer in the realm, then the account and, through the
   * schema's cascades, everything that hangs off it. The function reads
   * {@link lockUnclaimed}'s conditions again and deletes nothing for an
   * account that does not meet them, whoever calls it. Call it after
   * {@link lockUnclaimed} in the same transaction, once the account's
   * sessions are ended.
   *
   * @returns the successor, a new `uuidv7()` the address's new account takes,
   *   once it ended the account; `null` when it ended nothing
   */
  endUnclaimed(
    realmId: string,
    id: string,
    identifier: string,
    tx: DbClient
  ): Promise<string | null>;
  /**
   * A page of the realm's accounts for the admin API's list (#1322), newest
   * first by `created_at` and then `id`, kept by `filter`. Never another
   * realm's account.
   */
  pageForAdmin(
    realmId: string,
    page: KeysetPage,
    filter?: AdminUserFilter,
    tx?: DbClient
  ): Promise<User[]>;
  /**
   * The invitations of the realm's accounts `ids` (#1322), in no set order;
   * an account an admin did not invite with an address has none.
   */
  findInvitations(
    realmId: string,
    ids: readonly string[],
    tx?: DbClient
  ): Promise<UserInvitationRow[]>;
  /**
   * The contact address of the realm's account `userId` (ADR-020 §3, #690),
   * by the rule the admin API's `contactAddressOf` keeps: its password's
   * address, else its set-up or reset link's, else the self-reported `email`
   * attribute its mailbox proved; `null` for none. Every security notice of
   * the account goes there (#693). Through `users_own_contact_address`
   * (migration 0119), which the web and api roles, with no grant on
   * `user_invitations`, may call.
   */
  ownContactAddress(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<string | null>;
  /**
   * Replace the contact address `from` of the realm's account `userId`, one
   * without a password, by `to`, which its mailbox just proved: the person's
   * own change through the account API (`account.addressChange.confirm`,
   * #690), through `users_change_own_contact_address` (migration 0119). The
   * self-reported `email` attribute holds `to`, verified, and the account's
   * set-up or reset link stops. `to` is normalized (lower case, trimmed).
   *
   * @returns whether it changed: not when the contact address is no longer
   * `from`, the account holds a password, the addresses are one, or the
   * function keeps the account (disabled, or a service account's)
   */
  changeOwnContactAddress(
    realmId: string,
    userId: string,
    change: { readonly from: string | null; readonly to: string },
    tx: DbClient
  ): Promise<boolean>;
  /**
   * The names of the realm's accounts `ids` (#625), in no set order, for a
   * list that shows an account by its id and display name: no address, no
   * other column. An id the realm does not hold has none.
   */
  findProfileNames(
    realmId: string,
    ids: readonly string[],
    tx?: DbClient
  ): Promise<UserProfileNames[]>;
  /**
   * Create an account of the realm by invitation (`users.create`, #1322):
   * no password and no credential, its names, and its invitation when it has
   * a contact address, through `users_invite` (migration 0098). The admin
   * role holds no `INSERT` on `users`. Nothing looks for an account with the
   * same address: two accounts may hold one.
   */
  invite(
    realmId: string,
    data: NewInvitedUser,
    tx: DbClient
  ): Promise<{ readonly id: string; readonly createdAt: number }>;
  /**
   * Change the names of the account `id` of the realm (`users.update`,
   * #1322), through `users_update_profile` (migration 0098). A service
   * account's account is left as it is.
   *
   * @returns whether it changed the account
   */
  updateProfile(
    realmId: string,
    id: string,
    profile: {
      readonly firstName: string | null;
      readonly lastName: string | null;
    },
    tx: DbClient
  ): Promise<boolean>;
  /**
   * Lock the account `id` of the realm `FOR NO KEY UPDATE` in `tx`, for an
   * admin's change of it (#1322), through `users_lock_for_change` (migration
   * 0098): the admin role holds no `UPDATE` on `users`, which a locking
   * clause needs. A second change of the account waits for `tx`; a session,
   * a token or a credential of it does not.
   *
   * @returns whether the realm holds the account
   */
  lockForChange(realmId: string, id: string, tx: DbClient): Promise<boolean>;
  /**
   * Replace the set-up or reset link of the account `id` of the realm with a
   * new one (`users.links.send`, `users.links.copy`,
   * `users.identifiers.update`, #1323), through `users_issue_setup_link`
   * (migration 0100): the account's one live link from then on. Only an
   * enabled person's account that holds no admin grant not revoked gets one,
   * and a mailed one only when the account has an address to mail it to.
   *
   * @throws a `check_violation` (23514) of `users_issue_setup_link` when the
   * account may not get the link; the caller's transaction is then aborted
   */
  issueSetupLink(
    realmId: string,
    id: string,
    link: NewSetupLink,
    tx: DbClient
  ): Promise<void>;
  /**
   * The set-up or reset link `token` names in the realm while it may be
   * redeemed at `now` (#1388): unused, made at or before `now`, expiring
   * after it, through `user_invitations_find_redeemable` (migration 0101).
   * Reads and changes nothing, so opening a link spends nothing. `undefined`
   * for a token that is malformed, unknown, of another realm, used or
   * expired, alike, so a caller answers every one of them the same.
   */
  findRedeemableSetupLink(
    realmId: string,
    token: string,
    now: number,
    tx?: DbClient
  ): Promise<RedeemableSetupLink | undefined>;
  /**
   * Redeem the link `id` of the account `userId` in the realm at `now`, once
   * (#1388), through `user_invitations_redeem` (migration 0101), in the
   * transaction that stores the account's credential `newCredentialId`. The
   * function redeems it only while it may still be redeemed and the account
   * may still be set up through it: a person's enabled account of the realm,
   * with no live admin grant and no password, and for a mailed link no
   * credential at all but `newCredentialId`. `undefined` otherwise, for
   * every reason alike; the caller rolls its transaction back. Two
   * redemptions of one link wait on its row, and the second finds it used.
   */
  redeemSetupLink(
    realmId: string,
    id: string,
    userId: string,
    now: number,
    newCredentialId: string,
    tx: DbClient
  ): Promise<RedeemedSetupLink | undefined>;
  /**
   * Redeem the reset link `id` of the account `userId` in the realm at
   * `now`, once (#1388), through `user_invitations_redeem_reset` (migration
   * 0101), in the transaction that replaces the account's password
   * `passwordCredentialId`. The function redeems it only while it may still
   * be redeemed, the account is a person's enabled account of the realm with
   * no live admin grant, and the credential is the account's password.
   * Answers the link's delivery; `undefined` otherwise, for every reason
   * alike, and the caller rolls its transaction back.
   */
  redeemResetLink(
    realmId: string,
    id: string,
    userId: string,
    now: number,
    passwordCredentialId: string,
    tx: DbClient
  ): Promise<
    { readonly id: string; readonly delivery: SetupLinkDelivery } | undefined
  >;
  /**
   * Delete the unused set-up or reset link of the account `userId` of the
   * realm, when it holds a password, through `user_invitations_end`
   * (migration 0133), in the transaction that replaces that password: a link
   * made before must not replace it again.
   */
  endSetupLink(realmId: string, userId: string, tx: DbClient): Promise<void>;
  /**
   * Disable or enable the account `id` of the realm (`users.disable`,
   * `users.enable`, #1322), through `users_set_enabled` (migration 0098).
   * An account already in that state, a service account's account and one
   * that holds an admin grant not revoked are left as they are. Disabling
   * moves `not_valid_before` through the triggers of migration 0044; ending
   * the account's sessions and tokens is the caller's, in the same
   * transaction.
   *
   * @returns whether it changed the account
   */
  setEnabled(
    realmId: string,
    id: string,
    enabled: boolean,
    tx: DbClient
  ): Promise<boolean>;
}

/** The verification {@link UsersRepository.recordOperatorVerification} wrote. */
export interface RecordedOperatorVerification {
  readonly id: string;
  readonly operatorVerifiedAt: number;
  readonly operatorVerifiedBy: string;
}

/**
 * Insert the `users` row, mapping a conflict on an id the caller chose to
 * {@link UniqueConstraintError}: the row has no other unique key.
 */
async function insertUser(invoker: DbClient, data: NewUser): Promise<User> {
  try {
    return returnedRow(
      await invoker.insert(users).values(data).returning(),
      'users.create'
    );
  } catch (error) {
    if (isUniqueConstraintError(error))
      throw new UniqueConstraintError(USER_ID_CONSTRAINT, error);
    throw error;
  }
}

/**
 * Factory function that creates a users repository with CRUD operations
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository object with realm-scoped CRUD methods
 */
export function createUsersRepository(defaultDb: DbClient): UsersRepository {
  return {
    /**
     * Create a new identity anchor with its primary credential (#846). Since
     * #230 the users table carries no email or password fields — credentials
     * go through `user_credentials`, and duplicate registration is guarded
     * by the credentials unique index, not by the users insert.
     *
     * @param data - Identity-anchor data (realmId + optional profile fields)
     * @param primary - The credential that creates the account
     * @param tx - Optional transaction client
     * @returns Created user, with its primary credential
     */
    async create(
      data: NewUser,
      primary: NewPrimaryCredential,
      tx?: DbClient
    ): Promise<CreatedUser> {
      const write = async (invoker: DbClient): Promise<CreatedUser> => {
        const user = await insertUser(invoker, data);
        const primaryCredential = await insertUserCredential(invoker, {
          userId: user.id,
          realmId: user.realmId,
          providerType: primary.providerType,
          externalSub: primary.externalSub,
          credentialData: { ...primary.credentialData },
          isPrimary: true,
        });
        return { ...user, primaryCredential };
      };
      return tx === undefined ? defaultDb.transaction(write) : write(tx);
    },

    async idsInUse(
      realmId: string,
      ids: readonly string[],
      tx?: DbClient
    ): Promise<ReadonlySet<string>> {
      const asked = ids.filter(isUserIdShape);
      if (asked.length === 0) return new Set();
      const invoker = tx ?? defaultDb;
      const holders = await invoker
        .select({ id: users.id })
        .from(users)
        .where(inArray(users.id, asked));
      const clients = await invoker
        .select({ id: oauthClients.clientId })
        .from(oauthClients)
        .where(
          and(
            eq(oauthClients.realmId, realmId),
            inArray(oauthClients.clientId, asked)
          )
        );
      const former = await invoker
        .selectDistinct({ id: events.subjectId })
        .from(events)
        .where(
          and(
            eq(events.realmId, realmId),
            eq(events.subjectType, 'user'),
            inArray(events.subjectId, asked)
          )
        );
      return new Set(
        [...holders, ...clients, ...former].flatMap(({ id }) => id ?? [])
      );
    },

    /**
     * Find a user of the realm by ID
     *
     * @param realmId - Realm the request was resolved to
     * @param id - User ID
     * @param tx - Optional transaction client
     * @returns User if found, undefined otherwise — including for a user of
     * another realm, and for an id that is not a uuid, which is answered
     * without querying
     */
    async findById(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<User | undefined> {
      if (!isUserIdShape(id)) {
        return undefined;
      }
      const invoker = tx ?? defaultDb;
      const [user] = await invoker
        .select()
        .from(users)
        .where(userOfRealm(realmId, id))
        .limit(1);
      return user;
    },

    /**
     * Find a user of the realm by ID, throwing an error if not found
     *
     * @param realmId - Realm the request was resolved to
     * @param id - User ID
     * @param tx - Optional transaction client
     * @returns User
     * @throws NotFoundError if the realm has no such user
     */
    async findByIdOrThrow(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<User> {
      const user = await this.findById(realmId, id, tx);
      if (!user) {
        throw new NotFoundError('User', id);
      }
      return user;
    },

    /**
     * Update a user of the realm by ID
     *
     * @param realmId - Realm the request was resolved to
     * @param id - User ID
     * @param data - Fields to update
     * @param tx - Optional transaction client
     * @returns Updated user
     * @throws NotFoundError if the realm has no such user
     */
    async update(
      realmId: string,
      id: string,
      data: UpdateUser,
      tx?: DbClient
    ): Promise<User> {
      if (!isUserIdShape(id)) {
        throw new NotFoundError('User', id);
      }
      const invoker = tx ?? defaultDb;
      const updateData: UpdateUser = {
        ...data,
      };

      // Set updatedAt timestamp
      updateData.updatedAt = data.updatedAt ?? Date.now();

      const [user] = await invoker
        .update(users)
        .set(updateData)
        .where(userOfRealm(realmId, id))
        .returning();

      if (!user) {
        throw new NotFoundError('User', id);
      }

      return user;
    },

    /**
     * Update the last login timestamp for a user of the realm
     *
     * @param realmId - Realm the request was resolved to
     * @param id - User ID
     * @param tx - Optional transaction client
     * @returns Updated user
     * @throws NotFoundError if the realm has no such user
     */
    async updateLastLogin(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<User> {
      if (!isUserIdShape(id)) {
        throw new NotFoundError('User', id);
      }
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [user] = await invoker
        .update(users)
        .set({
          lastLoginAt: now,
          updatedAt: now,
        })
        .where(userOfRealm(realmId, id))
        .returning();

      if (!user) {
        throw new NotFoundError('User', id);
      }

      return user;
    },

    async recordOperatorVerification(
      realmId: string,
      id: string,
      operatorAccountId: string,
      tx?: DbClient
    ): Promise<RecordedOperatorVerification | undefined> {
      if (!isUserIdShape(id) || !isUserIdShape(operatorAccountId))
        return undefined;
      const invoker = tx ?? defaultDb;
      const { rows } = await invoker.execute<{
        // node-postgres reads a bigint as a string.
        operator_verified_at: string | number;
        operator_verified_by: string;
      }>(
        sql`select * from "users_record_operator_verification"(${realmId}::uuid, ${id}::uuid, ${operatorAccountId}::uuid, ${Date.now()})`
      );
      const [row] = rows;
      if (row === undefined) return undefined;
      return {
        id,
        operatorVerifiedAt: Number(row.operator_verified_at),
        operatorVerifiedBy: row.operator_verified_by,
      };
    },

    async lockForAgentSessionsRevoked(
      realmId: string,
      id: string,
      tx: DbClient
    ): Promise<void> {
      await allowLongStatement(tx);
      await tx
        .select({ id: users.id })
        .from(users)
        .where(userOfRealm(realmId, id))
        .for('no key update');
    },

    async recordAgentSessionsRevoked(
      realmId: string,
      id: string,
      at: number,
      tx: DbClient
    ): Promise<void> {
      await tx
        .update(users)
        .set({
          // GREATEST leaves a NULL out.
          agentSessionsRevokedAt: sql`greatest(${users.agentSessionsRevokedAt}, ${at}::bigint, floor(extract(epoch from clock_timestamp()) * 1000)::bigint)`,
        })
        .where(userOfRealm(realmId, id));
    },

    async lockForDeletion(
      realmId: string,
      id: string,
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      await lockTokensOfPerson(tx, realmId, id, { agents: true });
      const { rows } = await tx.execute<{ id: string }>(
        sql`select "id" from "users_lock_for_deletion"(${realmId}::uuid, ${id}::uuid)`
      );
      return rows.length > 0;
    },

    async deleteAccount(
      realmId: string,
      id: string,
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      const { rows } = await tx.execute<{ id: string }>(
        sql`select "id" from "users_delete_account"(${realmId}::uuid, ${id}::uuid)`
      );
      return rows.length > 0;
    },

    async selfDeletionAllowed(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      const { rows } = await (tx ?? defaultDb).execute<{ allowed: boolean }>(
        sql`select "users_self_deletion_allowed"(${realmId}::uuid, ${id}::uuid) as "allowed"`
      );
      return rows[0]?.allowed === true;
    },

    async deleteOwnAccount(
      realmId: string,
      id: string,
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      const { rows } = await tx.execute<{ id: string }>(
        sql`select "id" from "users_delete_own_account"(${realmId}::uuid, ${id}::uuid)`
      );
      return rows.length > 0;
    },

    async lockUnclaimed(
      realmId: string,
      id: string,
      identifier: string,
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      await lockTokensOfPerson(tx, realmId, id, { agents: false });
      const { rows } = await tx.execute<{ id: string }>(
        sql`select "id" from "users_lock_unclaimed"(${realmId}::uuid, ${id}::uuid, ${identifier}::varchar)`
      );
      return rows.length > 0;
    },

    async endUnclaimed(
      realmId: string,
      id: string,
      identifier: string,
      tx: DbClient
    ): Promise<string | null> {
      if (!isUserIdShape(id)) return null;
      const { rows } = await tx.execute<{ id: string; successor: string }>(
        sql`select "id", "successor" from "users_end_unclaimed"(${realmId}::uuid, ${id}::uuid, ${identifier}::varchar)`
      );
      return rows[0]?.successor ?? null;
    },

    async pageForAdmin(
      realmId: string,
      page: KeysetPage,
      filter: AdminUserFilter = {},
      tx?: DbClient
    ): Promise<User[]> {
      const invoker = tx ?? defaultDb;
      const after = page.after;
      return invoker
        .select()
        .from(users)
        .where(
          and(
            adminUserConditions(realmId, filter),
            after === undefined
              ? undefined
              : or(
                  lt(users.createdAt, after.at),
                  and(eq(users.createdAt, after.at), lt(users.id, after.id))
                )
          )
        )
        .orderBy(desc(users.createdAt), desc(users.id))
        .limit(page.limit);
    },

    async ownContactAddress(realmId, userId, tx) {
      if (!isUserIdShape(realmId) || !isUserIdShape(userId)) return null;
      const { rows } = await (tx ?? defaultDb).execute<{
        address: string | null;
      }>(
        sql`select "users_own_contact_address"(${realmId}::uuid, ${userId}::uuid) as "address"`
      );
      return rows[0]?.address ?? null;
    },

    async changeOwnContactAddress(realmId, userId, change, tx) {
      if (!isUserIdShape(realmId) || !isUserIdShape(userId)) return false;
      const { rows } = await tx.execute<{ changed: boolean }>(
        sql`select "users_change_own_contact_address"(${realmId}::uuid, ${userId}::uuid, ${change.from}::varchar, ${change.to}::varchar) as "changed"`
      );
      return rows[0]?.changed === true;
    },

    async findInvitations(
      realmId: string,
      ids: readonly string[],
      tx?: DbClient
    ): Promise<UserInvitationRow[]> {
      const shaped = ids.filter(isUserIdShape);
      if (shaped.length === 0) return [];
      const invoker = tx ?? defaultDb;
      return invoker
        .select({
          userId: userInvitations.userId,
          address: userInvitations.address,
          delivery: sql<SetupLinkDelivery>`${userInvitations.delivery}`,
          createdAt: userInvitations.createdAt,
          expiresAt: userInvitations.expiresAt,
          usedAt: userInvitations.usedAt,
        })
        .from(userInvitations)
        .where(
          and(
            eq(userInvitations.realmId, realmId),
            inArray(userInvitations.userId, shaped)
          )
        );
    },

    async findProfileNames(
      realmId: string,
      ids: readonly string[],
      tx?: DbClient
    ): Promise<UserProfileNames[]> {
      const shaped = [...new Set(ids.filter(isUserIdShape))];
      if (shaped.length === 0) return [];
      return (tx ?? defaultDb)
        .select({
          id: users.id,
          firstName: users.firstName,
          lastName: users.lastName,
        })
        .from(users)
        .where(and(eq(users.realmId, realmId), inArray(users.id, shaped)));
    },

    async invite(
      realmId: string,
      data: NewInvitedUser,
      tx: DbClient
    ): Promise<{ readonly id: string; readonly createdAt: number }> {
      const invitation = data.invitation;
      const { rows } = await tx.execute<{
        account_id: string;
        // node-postgres reads a bigint as a string.
        account_created_at: string | number;
      }>(
        sql`select * from "users_invite"(${realmId}::uuid, ${data.firstName}::varchar, ${data.lastName}::varchar, ${invitation?.address ?? null}::varchar, ${invitation?.tokenHash ?? null}::bytea, ${data.createdAt}::bigint, ${invitation?.expiresAt ?? null}::bigint)`
      );
      const row = returnedRow(rows, 'users.invite');
      return { id: row.account_id, createdAt: Number(row.account_created_at) };
    },

    async updateProfile(
      realmId: string,
      id: string,
      profile: {
        readonly firstName: string | null;
        readonly lastName: string | null;
      },
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      const { rows } = await tx.execute<{ account_id: string }>(
        sql`select "account_id" from "users_update_profile"(${realmId}::uuid, ${id}::uuid, ${profile.firstName}::varchar, ${profile.lastName}::varchar, ${Date.now()}::bigint)`
      );
      return rows.length > 0;
    },

    async lockForChange(
      realmId: string,
      id: string,
      tx: DbClient
    ): Promise<boolean> {
      return isUserIdShape(id) && lockAccountForChange(tx, realmId, id);
    },

    async issueSetupLink(
      realmId: string,
      id: string,
      link: NewSetupLink,
      tx: DbClient
    ): Promise<void> {
      await tx.execute(
        sql`select "link_id" from "users_issue_setup_link"(${realmId}::uuid, ${id}::uuid, ${link.address}::varchar, ${link.delivery}::varchar, ${link.tokenHash}::bytea, ${link.createdAt}::bigint, ${link.expiresAt}::bigint)`
      );
    },

    async findRedeemableSetupLink(
      realmId: string,
      token: string,
      now: number,
      tx?: DbClient
    ): Promise<RedeemableSetupLink | undefined> {
      const tokenHash = setupLinkTokenHash(token);
      if (
        tokenHash === undefined ||
        !isUserIdShape(realmId) ||
        !Number.isSafeInteger(now)
      ) {
        return undefined;
      }
      const { rows } = await (tx ?? defaultDb).execute<{
        link_id: string;
        user_id: string;
        address: string | null;
        delivery: string;
        // node-postgres reads a bigint as a string.
        created_at: string | number;
        expires_at: string | number;
      }>(
        sql`select "link_id", "user_id", "address", "delivery", "created_at", "expires_at" from "user_invitations_find_redeemable"(${realmId}::uuid, ${tokenHash}::bytea, ${now}::bigint)`
      );
      const [row] = rows;
      if (
        row === undefined ||
        (row.delivery !== 'mail' && row.delivery !== 'copy')
      ) {
        return undefined;
      }
      return {
        id: row.link_id,
        userId: row.user_id,
        address: row.address,
        delivery: row.delivery,
        createdAt: Number(row.created_at),
        expiresAt: Number(row.expires_at),
      };
    },

    async redeemSetupLink(
      realmId: string,
      id: string,
      userId: string,
      now: number,
      newCredentialId: string,
      tx: DbClient
    ): Promise<RedeemedSetupLink | undefined> {
      if (
        !isUserIdShape(realmId) ||
        !isUserIdShape(id) ||
        !isUserIdShape(userId) ||
        !isUserIdShape(newCredentialId) ||
        !Number.isSafeInteger(now)
      ) {
        return undefined;
      }
      const { rows } = await tx.execute<{
        link_id: string;
        address: string | null;
        delivery: string;
      }>(
        sql`select "link_id", "address", "delivery" from "user_invitations_redeem"(${realmId}::uuid, ${id}::uuid, ${userId}::uuid, ${now}::bigint, ${newCredentialId}::uuid)`
      );
      const [row] = rows;
      if (
        row === undefined ||
        (row.delivery !== 'mail' && row.delivery !== 'copy')
      ) {
        return undefined;
      }
      return { id: row.link_id, address: row.address, delivery: row.delivery };
    },

    async redeemResetLink(
      realmId: string,
      id: string,
      userId: string,
      now: number,
      passwordCredentialId: string,
      tx: DbClient
    ): Promise<
      { readonly id: string; readonly delivery: SetupLinkDelivery } | undefined
    > {
      if (
        !isUserIdShape(realmId) ||
        !isUserIdShape(id) ||
        !isUserIdShape(userId) ||
        !isUserIdShape(passwordCredentialId) ||
        !Number.isSafeInteger(now)
      ) {
        return undefined;
      }
      const { rows } = await tx.execute<{ link_id: string; delivery: string }>(
        sql`select "link_id", "delivery" from "user_invitations_redeem_reset"(${realmId}::uuid, ${id}::uuid, ${userId}::uuid, ${now}::bigint, ${passwordCredentialId}::uuid)`
      );
      const [row] = rows;
      if (
        row === undefined ||
        (row.delivery !== 'mail' && row.delivery !== 'copy')
      ) {
        return undefined;
      }
      return { id: row.link_id, delivery: row.delivery };
    },

    async endSetupLink(
      realmId: string,
      userId: string,
      tx: DbClient
    ): Promise<void> {
      if (!isUserIdShape(realmId) || !isUserIdShape(userId)) return;
      await tx.execute(
        sql`select "user_invitations_end"(${realmId}::uuid, ${userId}::uuid)`
      );
    },

    async setEnabled(
      realmId: string,
      id: string,
      enabled: boolean,
      tx: DbClient
    ): Promise<boolean> {
      if (!isUserIdShape(id)) return false;
      const { rows } = await tx.execute<{ account_id: string }>(
        sql`select "account_id" from "users_set_enabled"(${realmId}::uuid, ${id}::uuid, ${enabled}::boolean)`
      );
      return rows.length > 0;
    },

    /**
     * Delete a user of the realm by ID
     *
     * @param realmId - Realm the request was resolved to
     * @param id - User ID
     * @param tx - Optional transaction client
     * @returns True if deleted, false if the realm has no such user
     */
    async delete(realmId: string, id: string, tx?: DbClient): Promise<boolean> {
      if (!isUserIdShape(id)) {
        return false;
      }
      const invoker = tx ?? defaultDb;
      const [user] = await invoker
        .delete(users)
        .where(userOfRealm(realmId, id))
        .returning();
      return !!user;
    },
  };
}
