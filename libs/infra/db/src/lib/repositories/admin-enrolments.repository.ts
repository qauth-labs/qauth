import { createHash, randomBytes } from 'node:crypto';

import {
  and,
  eq,
  gt,
  type InferSelectModel,
  isNull,
  lte,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { uuidv7 } from '../events/uuidv7';
import { adminEnrolments } from '../schema/admin-enrolments';

/** A stored admin enrolment (issue #602): never its token, only the token's hash. */
export type AdminEnrolment = InferSelectModel<typeof adminEnrolments>;

/** How many random bytes an enrolment token holds (ADR-019 Decision 7, #602). */
export const ADMIN_ENROLMENT_TOKEN_BYTES = 32;

/** How long an enrolment token is valid by default: one hour, in ms. */
export const ADMIN_ENROLMENT_DEFAULT_TTL_MS = 60 * 60 * 1000;

/**
 * An enrolment token as the URL carries it: its 32 bytes in unpadded
 * base64url, 43 characters.
 */
const TOKEN_FORM = /^[A-Za-z0-9_-]{43}$/;

/** A row id: a malformed one is answered without a query. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The stored hash of an enrolment token: SHA-256 over its 32 bytes, or
 * `undefined` for a string that is not a token in its one canonical form, so a
 * second spelling of the same bytes never names the same row.
 */
export function adminEnrolmentTokenHash(token: string): Buffer | undefined {
  if (typeof token !== 'string' || !TOKEN_FORM.test(token)) return undefined;
  const bytes = Buffer.from(token, 'base64url');
  if (
    bytes.length !== ADMIN_ENROLMENT_TOKEN_BYTES ||
    bytes.toString('base64url') !== token
  ) {
    return undefined;
  }
  return createHash('sha256').update(bytes).digest();
}

/** A new enrolment, as {@link AdminEnrolmentsRepository.issue} takes it. */
export interface NewAdminEnrolment {
  /** The realm the account lives in. */
  readonly realmId: string;
  /**
   * The id of the admin account to create, from
   * {@link AdminEnrolmentsRepository.newAccountId}, when the caller must know
   * it before anything is written: the host's command records its run first.
   * Without it {@link AdminEnrolmentsRepository.issue} makes one: an admin
   * API handler, which audits after the write in the same transaction, calls
   * nothing that does not take its transaction.
   */
  readonly accountId?: string;
  /** Epoch ms: when the token is made. */
  readonly createdAt: number;
  /** Epoch ms: from this moment the token is refused. After `createdAt`. */
  readonly expiresAt: number;
}

/** The operator-realm split's database side, and its first admin's enrolment. */
export interface OperatorRealmSplit {
  /** The operator realm as it stands: the deployment's only realm but `newRealmId`. */
  readonly formerRealmId: string;
  /** The realm the split created in this transaction, which holds no account. */
  readonly newRealmId: string;
  /** Epoch ms: when the token is made. */
  readonly createdAt: number;
  /** Epoch ms: from this moment the token is refused. After `createdAt`, within a day. */
  readonly expiresAt: number;
  /** The admin whose call splits, an account of the former realm, or `null`. */
  readonly createdBy: string | null;
}

/** What {@link AdminEnrolmentsRepository.splitOperatorRealm} changed, and the token. */
export interface SplitOperatorRealm {
  /** The grants of the former realm's accounts it revoked, by id. */
  readonly revokedGrants: readonly string[];
  /** The new operator realm's first admin. */
  readonly accountId: string;
  readonly grantId: string;
  /** Epoch ms: when the grant was created, by the database's clock. */
  readonly grantCreatedAt: number;
  /** The token, base64url: the only copy. Put it in the enrolment URL and keep it nowhere. */
  readonly token: string;
}

/** What {@link AdminEnrolmentsRepository.issue} wrote, and the token it made. */
export interface IssuedAdminEnrolment {
  /** The account: a user of the realm with no password and no credential. */
  readonly account: {
    readonly id: string;
    readonly realmId: string;
    readonly createdAt: number;
  };
  readonly enrolment: AdminEnrolment;
  /**
   * The token, in the form the enrolment URL carries. It exists only here:
   * the row holds its hash. Print it once and keep it nowhere.
   */
  readonly token: string;
}

/** A new enrolment for an admin account that exists, as {@link AdminEnrolmentsRepository.reissue} takes it. */
export interface ReissuedAdminEnrolmentInput {
  /** The realm the account lives in. */
  readonly realmId: string;
  /** The admin account: a person's account of the realm that holds an admin grant not revoked. */
  readonly userId: string;
  /** Epoch ms: when the token is made. */
  readonly createdAt: number;
  /** Epoch ms: from this moment the token is refused. After `createdAt`, within a day. */
  readonly expiresAt: number;
}

/** What {@link AdminEnrolmentsRepository.reissue} wrote, and the token it made. */
export interface ReissuedAdminEnrolment {
  /** The new enrolment's id. */
  readonly enrolmentId: string;
  readonly expiresAt: number;
  /** The token, base64url: the only copy. Put it in the enrolment URL and keep it nowhere. */
  readonly token: string;
}

/**
 * An enrolment whose token may still be redeemed, as
 * {@link AdminEnrolmentsRepository.findRedeemable} reads it: never its hash.
 */
export interface RedeemableAdminEnrolment {
  readonly id: string;
  readonly realmId: string;
  readonly userId: string;
  readonly createdAt: number;
  readonly expiresAt: number;
}

/** An enrolment redeemed: the account to register a first passkey for. */
export interface RedeemedAdminEnrolment {
  readonly id: string;
  readonly realmId: string;
  readonly userId: string;
  readonly expiresAt: number;
  readonly usedAt: number;
}

/**
 * One-time admin enrolments (ADR-019 Decision 7, issue #602). See the table
 * (`schema/admin-enrolments.ts`).
 *
 * The repository makes and checks the tokens itself, so the token's form and
 * its hash live in one place: a caller hands the token as the URL carries it,
 * never a hash.
 */
export interface AdminEnrolmentsRepository {
  /** A fresh id for an admin account {@link issue} creates: a UUIDv7, nothing written. */
  newAccountId(): string;

  /**
   * Create the admin account, a user of the realm with no password and no
   * credential, and its enrolment: a token of
   * {@link ADMIN_ENROLMENT_TOKEN_BYTES} random bytes, of which only the hash
   * is written. Pass a transaction to write both with the account's grant.
   */
  issue(
    enrolment: NewAdminEnrolment,
    tx?: DbClient
  ): Promise<IssuedAdminEnrolment>;

  /**
   * Replace the enrolment of an admin account that exists with a new one
   * (#1320): a token of {@link ADMIN_ENROLMENT_TOKEN_BYTES} random bytes, of
   * which only the hash is written, through `admin_enrolments_reissue`
   * (migration 0096). The account's earlier enrolment, used or not, is gone.
   *
   * @throws a check violation (`admin_enrolments_reissue`) when the account
   *   is not a person's account of the realm holding an admin grant not
   *   revoked, or the enrolment does not expire within a day after it is made
   */
  reissue(
    input: ReissuedAdminEnrolmentInput,
    tx?: DbClient
  ): Promise<ReissuedAdminEnrolment>;

  /**
   * Delete the enrolment of an admin account that nobody has used, through
   * `admin_enrolments_withdraw` (migration 0137): its link opens nothing. A
   * used one stays. One being redeemed is waited for. Only a person's account
   * of the realm that holds an admin grant not revoked.
   *
   * @returns whether there was one
   */
  withdraw(
    account: { readonly realmId: string; readonly userId: string },
    tx?: DbClient
  ): Promise<boolean>;

  /**
   * The operator-realm split's database side (#694, ADR-019 Decision 1), in
   * one call: the operator flag moves from `formerRealmId` to `newRealmId`;
   * the live grants the former realm's accounts hold on every realm or on
   * another realm, which grant nothing from then on, are revoked; and the new
   * operator realm's first admin is enrolled: the account, with no password
   * and no credential, its enrolment, of whose token only the hash is
   * written, and its `security-admin` grant on every realm, created by
   * `createdBy`.
   *
   * It runs through `realms_split_operator` (migration 0088), since no role
   * clears the operator flag, or inserts accounts, enrolments or grants,
   * through a table grant. Call it in the transaction that created the new
   * realm, under the realm provisioning lock.
   *
   * @throws the database's `check_violation` unless the former realm is the
   *   operator realm and the deployment's only realm but the new one, which
   *   is no sandbox and holds no account; nothing is written
   */
  splitOperatorRealm(
    split: OperatorRealmSplit,
    tx?: DbClient
  ): Promise<SplitOperatorRealm>;

  /**
   * Redeem `token` for an account of the realm, once: one conditional update
   * marks it used when it is the realm's, unused and not yet expired at `now`,
   * and returns the account. `undefined` for a token that is malformed,
   * unknown, of another realm, used or expired, alike, so a caller answers
   * every one of them the same. A `now` before the enrolment was made (the
   * redeeming host's clock behind the enrolling host's) is refused too, and
   * the trigger refuses a token the database's own clock finds expired.
   */
  redeem(
    realmId: string,
    token: string,
    now: number,
    tx?: DbClient
  ): Promise<RedeemedAdminEnrolment | undefined>;

  /**
   * The enrolment `token` names in the realm while it may still be redeemed
   * at `now`: unused, made at or before `now`, expiring after it. Reads and
   * changes nothing, so the enrolment step (#621) checks a token when the
   * browser presents it and spends it only when the passkey is stored
   * ({@link redeemEnrolment}). `undefined` for a token that is malformed,
   * unknown, of another realm, used or expired, alike.
   */
  findRedeemable(
    realmId: string,
    token: string,
    now: number,
    tx?: DbClient
  ): Promise<RedeemableAdminEnrolment | undefined>;

  /**
   * Redeem the enrolment `id` of `userId` in the realm, once, as
   * {@link redeem} redeems a token: one conditional update marks it used
   * when it is unused and not yet expired at `now`. The enrolment step
   * (#621) calls it in the transaction that stores the account's first
   * passkey, with the id {@link findRedeemable} read for the token its
   * browser presented, so two passkeys never come of one token. `undefined`
   * for an enrolment that is unknown, of another account or realm, used or
   * expired, alike, and the trigger refuses one the database's own clock
   * finds expired.
   */
  redeemEnrolment(
    realmId: string,
    id: string,
    userId: string,
    now: number,
    tx?: DbClient
  ): Promise<RedeemedAdminEnrolment | undefined>;

  /** The account's enrolment, in the realm, or `undefined`. */
  findByUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<AdminEnrolment | undefined>;
}

/** A fresh token and its stored hash; the token's bytes are wiped once hashed. */
function newToken(): { token: string; tokenHash: Buffer } {
  const bytes = randomBytes(ADMIN_ENROLMENT_TOKEN_BYTES);
  const token = bytes.toString('base64url');
  const tokenHash = createHash('sha256').update(bytes).digest();
  bytes.fill(0);
  return { token, tokenHash };
}

/**
 * @param defaultDb - the database a call without a transaction runs on
 */
export function createAdminEnrolmentsRepository(
  defaultDb: DbClient
): AdminEnrolmentsRepository {
  return {
    newAccountId: () => uuidv7(),

    async issue(enrolment, tx) {
      if (!(enrolment.expiresAt > enrolment.createdAt)) {
        throw new RangeError('An admin enrolment expires after it is made');
      }
      if (
        !UUID.test(enrolment.realmId) ||
        (enrolment.accountId !== undefined && !UUID.test(enrolment.accountId))
      ) {
        throw new RangeError(
          'An admin enrolment names its realm and account by id'
        );
      }
      // As the database stores them: a UUID reads back in lower case.
      const realmId = enrolment.realmId.toLowerCase();
      const accountId = enrolment.accountId?.toLowerCase() ?? uuidv7();
      const { token, tokenHash } = newToken();
      // No credential row: the account cannot sign in until the enrolment
      // step registers its first passkey (#621). Through the function of
      // migration 0096, which the admin role executes and the host's command
      // runs as the owner, so both write alike.
      const { rows } = await (tx ?? defaultDb).execute<{
        enrolment_id: string;
        account_created_at: number | string;
      }>(
        sql`select "enrolment_id", "account_created_at" from "admin_enrolments_issue"(${realmId}::uuid, ${accountId}::uuid, ${tokenHash}, ${enrolment.createdAt}::bigint, ${enrolment.expiresAt}::bigint)`
      );
      const [row] = rows;
      if (row === undefined)
        throw new Error('The admin enrolment was not written');
      return {
        account: {
          id: accountId,
          realmId,
          createdAt: Number(row.account_created_at),
        },
        enrolment: {
          id: row.enrolment_id,
          realmId,
          userId: accountId,
          tokenHash,
          createdAt: enrolment.createdAt,
          expiresAt: enrolment.expiresAt,
          usedAt: null,
        },
        token,
      };
    },

    async reissue(input, tx) {
      if (!(input.expiresAt > input.createdAt)) {
        throw new RangeError('An admin enrolment expires after it is made');
      }
      if (!UUID.test(input.realmId) || !UUID.test(input.userId)) {
        throw new RangeError(
          'An admin enrolment names its realm and account by id'
        );
      }
      const { token, tokenHash } = newToken();
      const { rows } = await (tx ?? defaultDb).execute<{
        enrolment_id: string;
      }>(
        sql`select "enrolment_id" from "admin_enrolments_reissue"(${input.realmId}::uuid, ${input.userId}::uuid, ${tokenHash}, ${input.createdAt}::bigint, ${input.expiresAt}::bigint)`
      );
      const [row] = rows;
      if (row === undefined)
        throw new Error('The admin enrolment was not written');
      return {
        enrolmentId: row.enrolment_id,
        expiresAt: input.expiresAt,
        token,
      };
    },

    async withdraw({ realmId, userId }, tx) {
      if (!UUID.test(realmId) || !UUID.test(userId)) return false;
      const { rows } = await (tx ?? defaultDb).execute<{ withdrawn: number }>(
        sql`select "admin_enrolments_withdraw"(${realmId}::uuid, ${userId}::uuid) as "withdrawn"`
      );
      return Number(rows[0]?.withdrawn ?? 0) > 0;
    },

    async splitOperatorRealm(split, tx) {
      if (!(split.expiresAt > split.createdAt)) {
        throw new RangeError('An admin enrolment expires after it is made');
      }
      if (
        !UUID.test(split.formerRealmId) ||
        !UUID.test(split.newRealmId) ||
        (split.createdBy !== null && !UUID.test(split.createdBy))
      ) {
        throw new RangeError(
          'The operator-realm split names its realms and its creator by id'
        );
      }
      const accountId = uuidv7(split.createdAt);
      const bytes = randomBytes(ADMIN_ENROLMENT_TOKEN_BYTES);
      const token = bytes.toString('base64url');
      const tokenHash = createHash('sha256').update(bytes).digest();
      bytes.fill(0);
      const { rows } = await (tx ?? defaultDb).execute<{
        grant_id: string;
        grant_created_at: number | string;
        revoked_grant_ids: string[] | null;
      }>(
        sql`select "grant_id", "grant_created_at", "revoked_grant_ids"::text[] as "revoked_grant_ids" from "realms_split_operator"(${split.formerRealmId}::uuid, ${split.newRealmId}::uuid, ${accountId}::uuid, ${tokenHash}, ${split.createdAt}::bigint, ${split.expiresAt}::bigint, ${split.createdBy}::uuid)`
      );
      const [row] = rows;
      if (row === undefined)
        throw new Error('The operator-realm split wrote nothing');
      return {
        revokedGrants: row.revoked_grant_ids ?? [],
        accountId,
        grantId: row.grant_id,
        grantCreatedAt: Number(row.grant_created_at),
        token,
      };
    },

    async redeem(realmId, token, now, tx) {
      const tokenHash = adminEnrolmentTokenHash(token);
      if (tokenHash === undefined || !UUID.test(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(adminEnrolments)
        .set({ usedAt: now })
        .where(
          and(
            eq(adminEnrolments.tokenHash, tokenHash),
            eq(adminEnrolments.realmId, realmId),
            isNull(adminEnrolments.usedAt),
            lte(adminEnrolments.createdAt, now),
            gt(adminEnrolments.expiresAt, now)
          )
        )
        .returning({
          id: adminEnrolments.id,
          realmId: adminEnrolments.realmId,
          userId: adminEnrolments.userId,
          expiresAt: adminEnrolments.expiresAt,
          usedAt: adminEnrolments.usedAt,
        });
      if (row === undefined || row.usedAt === null) return undefined;
      return { ...row, usedAt: row.usedAt };
    },

    async findRedeemable(realmId, token, now, tx) {
      const tokenHash = adminEnrolmentTokenHash(token);
      if (tokenHash === undefined || !UUID.test(realmId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select({
          id: adminEnrolments.id,
          realmId: adminEnrolments.realmId,
          userId: adminEnrolments.userId,
          createdAt: adminEnrolments.createdAt,
          expiresAt: adminEnrolments.expiresAt,
        })
        .from(adminEnrolments)
        .where(
          and(
            eq(adminEnrolments.tokenHash, tokenHash),
            eq(adminEnrolments.realmId, realmId),
            isNull(adminEnrolments.usedAt),
            lte(adminEnrolments.createdAt, now),
            gt(adminEnrolments.expiresAt, now)
          )
        )
        .limit(1);
      return row;
    },

    async redeemEnrolment(realmId, id, userId, now, tx) {
      if (!UUID.test(realmId) || !UUID.test(id) || !UUID.test(userId))
        return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(adminEnrolments)
        .set({ usedAt: now })
        .where(
          and(
            eq(adminEnrolments.id, id),
            eq(adminEnrolments.realmId, realmId),
            eq(adminEnrolments.userId, userId),
            isNull(adminEnrolments.usedAt),
            lte(adminEnrolments.createdAt, now),
            gt(adminEnrolments.expiresAt, now)
          )
        )
        .returning({
          id: adminEnrolments.id,
          realmId: adminEnrolments.realmId,
          userId: adminEnrolments.userId,
          expiresAt: adminEnrolments.expiresAt,
          usedAt: adminEnrolments.usedAt,
        });
      if (row === undefined || row.usedAt === null) return undefined;
      return { ...row, usedAt: row.usedAt };
    },

    async findByUser(realmId, userId, tx) {
      if (!UUID.test(realmId) || !UUID.test(userId)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(adminEnrolments)
        .where(
          and(
            eq(adminEnrolments.realmId, realmId),
            eq(adminEnrolments.userId, userId)
          )
        )
        .limit(1);
      return row;
    },
  };
}
