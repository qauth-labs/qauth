import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  and,
  countDistinct,
  desc,
  eq,
  exists,
  getTableColumns,
  gt,
  gte,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  ne,
  notExists,
  or,
  type SQL,
  sql,
} from 'drizzle-orm';
import { alias } from 'drizzle-orm/pg-core';

import type {
  ClientGrantRevocation,
  ClientRefreshFamily,
  FamilySession,
  KeysetPage,
  NewRefreshToken,
  RealmFamiliesRevocation,
  RefreshFamilyRevocation,
  RefreshRotation,
  RefreshToken,
  RefreshTokensRepository,
  TreeRule,
} from '../../types';
import type { DbClient } from '../db';
import { oauthClients } from '../schema/core';
import { sessionRefreshFamilies, sessions } from '../schema/sessions';
import { authorizationCodes, refreshTokens } from '../schema/tokens';
import { allowLongStatement, withLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/**
 * Serialise refresh-token rotation against bulk revocation for one user.
 *
 * A bulk revocation (`revokeFamily`, `revokeAllForUser`,
 * `revokeAllForUserAndClient`) is a single `UPDATE ... WHERE revoked = false`.
 * Under READ COMMITTED it blocks on the parent row of a rotation that is in
 * flight, re-checks that row once the rotation commits, finds it already
 * revoked, and never sees the child the rotation inserted — so the child
 * stays live after replay detection, consent revocation or logout.
 *
 * A transaction-scoped advisory lock keyed on the user closes that window:
 * rotation holds it shared for the length of its transaction, every bulk
 * revocation holds it exclusive, so the revoking UPDATE takes its snapshot
 * only after each in-flight rotation has committed, and a rotation that
 * starts afterwards loses its compare-and-set on the revoked parent. Both
 * sides take it before any row lock, so they cannot deadlock. A NULL key
 * (no such token) locks nothing. The id is hashed as a `uuid` rendered to
 * text, so a caller's id string and the id read from a row always give the
 * same key whatever their spelling.
 *
 * A grant that starts an Authority Tree holds it shared too (#1727), so that the
 * end of all of a person's trees finds that one, or that grant finds the end.
 *
 * @param userId - Owner of the tokens: a user id, or a subquery resolving one
 */
export async function lockUserTokens(
  invoker: DbClient,
  mode: 'rotate' | 'revoke',
  userId: string | SQL
): Promise<void> {
  const key = sql`hashtextextended((${userId})::uuid::text, 0)`;
  await invoker.execute(
    mode === 'rotate'
      ? sql`select pg_advisory_xact_lock_shared(${key})`
      : sql`select pg_advisory_xact_lock(${key})`
  );
}

/**
 * Serialise refresh-token issuance and rotation against the revocation of
 * every token of one client (#631, removing its first-party profile).
 *
 * The client may hold tokens of thousands of users, so that revocation cannot
 * take each holder's lock above: one advisory lock per user would fill
 * Postgres's shared lock table. It takes one exclusive lock keyed on the
 * client instead, and every path that adds a token to a client's families
 * holds it shared until its transaction ends: rotation (`revokeIfActive`,
 * after the user's lock) and every insert (`create`). So the revoking UPDATE
 * takes its snapshot only after each rotation or new family in flight has
 * committed, and one that starts afterwards waits for the revocation to
 * commit: a rotation then loses its compare-and-set on the revoked parent.
 *
 * The key is namespaced, so it never meets a user's key, and the id is hashed
 * as a `uuid` rendered to text, as `lockUserTokens` does.
 *
 * An issue also holds the token lock of the client's realm shared, in the
 * same statement: the realm-wide sweep of emergency key retirement (#551)
 * takes that one lock exclusive, rather than one lock per client of the
 * realm, which a realm of thousands of clients would fill the lock table
 * with ({@link lockRealmTokens}).
 *
 * @param clientId - The client row's id, or a subquery resolving one
 */
export async function lockClientTokens(
  invoker: DbClient,
  mode: 'issue' | 'revoke',
  clientId: string | SQL
): Promise<void> {
  const key = sql`hashtextextended('qauth:client-tokens:' || (${clientId})::uuid::text, 0)`;
  if (mode === 'revoke') {
    await invoker.execute(sql`select pg_advisory_xact_lock(${key})`);
    return;
  }
  const realmKey = realmTokensKey(
    sql`(select ${oauthClients.realmId} from ${oauthClients} where ${oauthClients.id} = (${clientId})::uuid)`
  );
  await invoker.execute(
    sql`select pg_advisory_xact_lock_shared(${key}), pg_advisory_xact_lock_shared(${realmKey})`
  );
}

/** The token lock key of a realm: namespaced, the id hashed as a `uuid` rendered to text. */
function realmTokensKey(realmId: string | SQL): SQL {
  return sql`hashtextextended('qauth:realm-tokens:' || (${realmId})::uuid::text, 0)`;
}

/**
 * Serialise every refresh-token issue and rotation of a realm's clients
 * against a revocation of the realm's families (#551): one exclusive lock,
 * which every issue holds shared ({@link lockClientTokens}), however many
 * clients the realm has. The revoking UPDATE then takes its snapshot only
 * once each issue in flight has committed, and an issue that starts later
 * waits for the revocation to commit.
 */
async function lockRealmTokens(
  invoker: DbClient,
  realmId: string
): Promise<void> {
  await invoker.execute(
    sql`select pg_advisory_xact_lock(${realmTokensKey(realmId)})`
  );
}

/**
 * Read refresh-token rows of one realm's clients (#489). `refresh_tokens` has
 * no realm column: the client the token was issued to pins the realm, so the
 * read joins it and filters on its realm. A token of another realm is then no
 * row at all, from the same single query an unknown hash gets.
 */
function selectRealmTokens(
  invoker: DbClient,
  realmId: string,
  where: SQL | undefined
) {
  return invoker
    .select(getTableColumns(refreshTokens))
    .from(refreshTokens)
    .innerJoin(oauthClients, eq(refreshTokens.oauthClientId, oauthClients.id))
    .where(and(eq(oauthClients.realmId, realmId), where));
}

/**
 * The rows a sweep of a person's tokens may revoke under `rule`: each of them with
 * `end`, and with `spare` those no Authority Tree of an agent needs to go on. A
 * token without a `tree_id` is in no tree, and a client whose row says it is no
 * agent keeps none (ADR-015 Question 1). Whatever is not `spare` ends.
 */
function reachedUnder(invoker: DbClient, { trees }: TreeRule): SQL | undefined {
  if (trees !== 'spare') return undefined;
  return or(
    isNull(refreshTokens.treeId),
    notExists(
      invoker
        .select({ one: sql`1` })
        .from(oauthClients)
        .where(
          and(
            eq(oauthClients.id, refreshTokens.oauthClientId),
            eq(oauthClients.isAgent, true)
          )
        )
    )
  );
}

/**
 * Factory function that creates a refresh tokens repository
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository object with token methods
 */
export function createRefreshTokensRepository(
  defaultDb: DbClient
): RefreshTokensRepository {
  /** Take the token lock, shared, of each client that an unrevoked token of `held` was issued to. */
  const lockClientsOf = async (held: SQL | undefined, tx: DbClient) => {
    const clients = await tx
      .selectDistinct({ id: refreshTokens.oauthClientId })
      .from(refreshTokens)
      .where(and(held, eq(refreshTokens.revoked, false)))
      .orderBy(refreshTokens.oauthClientId);
    for (const { id } of clients) await lockClientTokens(tx, 'issue', id);
  };

  return {
    /**
     * Create a new refresh token
     *
     * @param data - Token data to create
     * @param tx - Optional transaction client
     * @returns Created token
     */
    async create(data: NewRefreshToken, tx?: DbClient): Promise<RefreshToken> {
      // The client's issuance lock, held to the end of the transaction, so a
      // revocation of every token of the client (`revokeAllForClient`) either
      // sees this token or runs before it (#631). A caller with no
      // transaction gets one opened here: in autocommit the lock would end
      // before the insert.
      const run = async (invoker: DbClient): Promise<RefreshToken> => {
        await lockClientTokens(invoker, 'issue', data.oauthClientId);
        const token = returnedRow(
          await invoker.insert(refreshTokens).values(data).returning(),
          'refreshTokens.create'
        );
        // A family's first token, from a code (#1144): when the code's session
        // is a logout-only one (a registration's, a reset's or an app's sign-in
        // at the authorization challenge endpoint, #665), link the family to
        // it, so ending that one session ends the family. A browser
        // session's families carry its `auth_time` instead, and the refresh
        // row itself names no session (#549). A family the administrative
        // consent started (#958) is linked to its session whatever the kind:
        // the refresh grant reads the link to end the family once that
        // session has ended (`findFamilySession`).
        if (
          data.authorizationCodeId !== undefined &&
          data.authorizationCodeId !== null
        ) {
          const anyKind = data.consentBasis === 'administrative';
          await invoker.execute(
            sql`insert into ${sessionRefreshFamilies} (${sql.identifier('session_id')}, ${sql.identifier('family_id')})
                select ${sessions.id}, ${data.familyId ?? token.familyId}::uuid
                  from ${authorizationCodes}
                  join ${sessions} on ${sessions.id} = ${authorizationCodes.sessionId}
                 where ${authorizationCodes.id} = ${data.authorizationCodeId}
                   ${anyKind ? sql`` : sql`and ${sessions.kind} <> 'browser'`}
                on conflict do nothing`
          );
        }
        return token;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Find a token by its token hash
     * Only returns tokens that are not revoked and not expired
     *
     * @param realmId - Realm the request was resolved to; a token issued to a
     * client of another realm is not found
     * @param tokenHash - SHA-256 hash of the token
     * @param tx - Optional transaction client
     * @returns Token if found and valid, undefined otherwise
     */
    async findByTokenHash(
      realmId: string,
      tokenHash: string,
      tx?: DbClient
    ): Promise<RefreshToken | undefined> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [result] = await selectRealmTokens(
        invoker,
        realmId,
        and(
          eq(refreshTokens.tokenHash, tokenHash),
          eq(refreshTokens.revoked, false),
          gt(refreshTokens.expiresAt, now)
        )
      ).limit(1);

      return result;
    },

    /**
     * Find a token by its token hash ignoring `revoked`/`expiresAt`.
     *
     * Used to detect replay of a revoked refresh token (OAuth 2.1 §4.3.1).
     * Callers MUST verify liveness/expiry before trusting the returned row.
     * Realm-scoped as {@link findByTokenHash} is, so a token of another realm
     * never reaches the replay logic that revokes its family.
     */
    async findByTokenHashIncludingRevoked(
      realmId: string,
      tokenHash: string,
      tx?: DbClient
    ): Promise<RefreshToken | undefined> {
      const invoker = tx ?? defaultDb;

      const [result] = await selectRealmTokens(
        invoker,
        realmId,
        eq(refreshTokens.tokenHash, tokenHash)
      ).limit(1);

      return result;
    },

    /**
     * The session of the realm a refresh family is linked to in
     * `session_refresh_families` (#958, #1144): its end and its revocation,
     * or `undefined` when the family has no link in the realm, such as once
     * the session purge has deleted the session and, by cascade, the link.
     *
     * Only an administrative family is linked to a browser session; a
     * logout-only session's families are linked too.
     *
     * @param realmId - the realm the request was resolved to; a session of
     *   another realm is not found
     * @param familyId - the family's `family_id`
     */
    async findFamilySession(
      realmId: string,
      familyId: string,
      tx?: DbClient
    ): Promise<FamilySession | undefined> {
      const invoker = tx ?? defaultDb;
      const [row] = await invoker
        .select({
          id: sessions.id,
          expiresAt: sessions.expiresAt,
          revokedAt: sessions.revokedAt,
        })
        .from(sessionRefreshFamilies)
        .innerJoin(sessions, eq(sessions.id, sessionRefreshFamilies.sessionId))
        .where(
          and(
            eq(sessionRefreshFamilies.familyId, familyId),
            eq(sessions.realmId, realmId)
          )
        )
        .limit(1);
      return row;
    },

    async findLogoutOnlySessionLeftBy(
      realmId: string,
      familyId: string,
      tx?: DbClient
    ): Promise<{ readonly id: string; readonly userId: string } | undefined> {
      const invoker = tx ?? defaultDb;
      const linked = alias(sessionRefreshFamilies, 'linked');
      const [row] = await invoker
        .select({ id: sessions.id, userId: sessions.userId })
        .from(sessionRefreshFamilies)
        .innerJoin(sessions, eq(sessions.id, sessionRefreshFamilies.sessionId))
        .where(
          and(
            eq(sessionRefreshFamilies.familyId, familyId),
            eq(sessions.realmId, realmId),
            ne(sessions.kind, 'browser'),
            isNull(sessions.revokedAt),
            notExists(
              invoker
                .select({ one: sql`1` })
                .from(linked)
                .innerJoin(
                  refreshTokens,
                  eq(refreshTokens.familyId, linked.familyId)
                )
                .where(
                  and(
                    eq(linked.sessionId, sessions.id),
                    eq(refreshTokens.revoked, false),
                    gt(refreshTokens.expiresAt, Date.now())
                  )
                )
            )
          )
        )
        .limit(1);
      return row;
    },

    /**
     * Find all active tokens for a user
     * Returns tokens that are not revoked and not expired
     *
     * @param userId - User ID to find tokens for
     * @param tx - Optional transaction client
     * @returns Array of active tokens for the user
     */
    async findByUserId(userId: string, tx?: DbClient): Promise<RefreshToken[]> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      return await invoker
        .select()
        .from(refreshTokens)
        .where(
          and(
            eq(refreshTokens.userId, userId),
            eq(refreshTokens.revoked, false),
            gt(refreshTokens.expiresAt, now)
          )
        );
    },

    /**
     * Revoke a token by ID
     * Sets revoked=true, revokedAt=now, and optional revocation reason
     *
     * @param id - Token ID to revoke
     * @param reason - Optional reason for revocation
     * @param tx - Optional transaction client
     * @returns Updated token
     * @throws NotFoundError if token is not found
     */
    async revoke(
      id: string,
      reason?: string,
      tx?: DbClient
    ): Promise<RefreshToken> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();

      const [token] = await invoker
        .update(refreshTokens)
        .set({
          revoked: true,
          revokedAt: now,
          revokedReason: reason ?? null,
        })
        .where(eq(refreshTokens.id, id))
        .returning();

      if (!token) {
        throw new NotFoundError('RefreshToken', id);
      }

      return token;
    },

    /**
     * Revoke a token only if it is still live (compare-and-set on
     * `revoked = false`), mirroring `authorizationCodes.markUsed`.
     *
     * This is the rotation step, so it takes the user's rotation lock (see
     * `lockUserTokens`) — meaningful only inside the caller's transaction,
     * which must also hold the child's insert.
     *
     * @returns The revoked row, or `undefined` when nothing was updated
     */
    async revokeIfActive(
      id: string,
      reason: string,
      tx?: DbClient
    ): Promise<RefreshToken | undefined> {
      const invoker = tx ?? defaultDb;

      await lockUserTokens(
        invoker,
        'rotate',
        sql`select ${refreshTokens.userId} from ${refreshTokens} where ${refreshTokens.id} = ${id}`
      );
      // And the client's (#631), after the user's: a revocation of every token
      // of the client waits for this rotation, child included.
      await lockClientTokens(
        invoker,
        'issue',
        sql`select ${refreshTokens.oauthClientId} from ${refreshTokens} where ${refreshTokens.id} = ${id}`
      );

      const [token] = await invoker
        .update(refreshTokens)
        .set({
          revoked: true,
          revokedAt: Date.now(),
          revokedReason: reason,
        })
        .where(and(eq(refreshTokens.id, id), eq(refreshTokens.revoked, false)))
        .returning();

      return token;
    },

    async lockRotation(
      token: RefreshToken,
      tx: DbClient
    ): Promise<RefreshRotation | undefined> {
      if (token.treeId === null) return undefined;
      await lockUserTokens(tx, 'rotate', token.userId);
      await lockClientTokens(tx, 'issue', token.oauthClientId);

      const [rotated] = await tx
        .select({
          at: refreshTokens.revokedAt,
          reason: refreshTokens.revokedReason,
        })
        .from(refreshTokens)
        .where(
          and(eq(refreshTokens.id, token.id), eq(refreshTokens.revoked, true))
        )
        .for('update');
      if (rotated?.at == null || rotated.reason !== 'rotated') return undefined;

      // A statement of its own, whose snapshot is from after the lock above: the
      // request that held it may have stored the successor a moment ago.
      const [successor] = await tx
        .select()
        .from(refreshTokens)
        .where(
          and(
            eq(refreshTokens.treeId, token.treeId),
            eq(refreshTokens.familyId, token.familyId),
            eq(refreshTokens.previousTokenHash, token.tokenHash),
            eq(refreshTokens.revoked, false)
          )
        )
        .for('update');
      return successor && { rotatedAt: rotated.at, successor };
    },

    async lockForRevocation(userId: string, tx: DbClient): Promise<void> {
      await allowLongStatement(tx);
      await lockUserTokens(tx, 'revoke', userId);
    },

    async lockForIssue(userId: string, tx: DbClient): Promise<void> {
      await lockUserTokens(tx, 'rotate', userId);
    },

    async lockClientsForRevocation(
      userId: string,
      tx: DbClient
    ): Promise<void> {
      await lockClientsOf(eq(refreshTokens.userId, userId), tx);
    },

    async lockClientsOfAgentForRevocation(
      userId: string,
      agentId: string,
      tx: DbClient
    ): Promise<void> {
      await lockClientsOf(
        and(
          eq(refreshTokens.userId, userId),
          eq(refreshTokens.agentId, agentId)
        ),
        tx
      );
    },

    /**
     * Revoke every token in a refresh-token family in a single statement.
     *
     * When a revoked refresh token is replayed, OAuth 2.1 §4.3.1 /
     * RFC 9700 §2.2.2 require the whole family to be revoked — the
     * replay indicates either the legitimate client or an attacker is
     * using a stolen token. Only rows that are currently NOT revoked
     * are touched so the earliest `revokedReason` is preserved for audit.
     *
     * @param familyId - Family identifier shared by every rotation
     * @param reason - Optional reason string ('replay_detected' etc.)
     * @param tx - Optional transaction client
     * @returns Count of rows whose state was changed.
     */
    async revokeFamily(
      familyId: string,
      reason?: string,
      tx?: DbClient
    ): Promise<number> {
      const now = Date.now();

      // The revocation lock must be held across the UPDATE, so a caller
      // that supplies no `tx` gets a transaction opened here.
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(
          invoker,
          'revoke',
          sql`select ${refreshTokens.userId} from ${refreshTokens} where ${refreshTokens.familyId} = ${familyId} limit 1`
        );

        const updated = await invoker
          .update(refreshTokens)
          .set({
            revoked: true,
            revokedAt: now,
            revokedReason: reason ?? null,
          })
          .where(
            and(
              eq(refreshTokens.familyId, familyId),
              eq(refreshTokens.revoked, false)
            )
          )
          .returning({ id: refreshTokens.id });

        return updated.length;
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke the family an authorization code's redemption started.
     *
     * A second redemption of a code (OAuth 2.1 §4.1.3, ADR-017 Decision 10)
     * revokes every token the first one led to. The family is found through
     * its first token, the one that carries `authorization_code_id`; every
     * rotation shares its `family_id`. Takes the same revocation lock as
     * `revokeFamily`, so a rotation in flight either commits first and its
     * child is revoked here, or starts after and loses its compare-and-set.
     * Already-revoked rows keep their original reason.
     *
     * @param authorizationCodeId - The code row's id
     * @param reason - Recorded as `revokedReason`
     * @param tx - Optional transaction client
     * @returns The family the code started, `null` when it started none (no
     *   stored consent, a previous release redeemed it), and the count of rows
     *   revoked by this call: 0 also when the family is already revoked.
     */
    async revokeFamilyByAuthorizationCode(
      authorizationCodeId: string,
      reason: string,
      tx?: DbClient
    ): Promise<RefreshFamilyRevocation> {
      const now = Date.now();

      const run = async (
        invoker: DbClient
      ): Promise<RefreshFamilyRevocation> => {
        await lockUserTokens(
          invoker,
          'revoke',
          sql`select ${refreshTokens.userId} from ${refreshTokens} where ${refreshTokens.authorizationCodeId} = ${authorizationCodeId}`
        );

        // Read under the lock, so a second replay still names the family it
        // finds already revoked.
        const [first] = await invoker
          .select({ familyId: refreshTokens.familyId })
          .from(refreshTokens)
          .where(eq(refreshTokens.authorizationCodeId, authorizationCodeId))
          .limit(1);

        const updated = await invoker
          .update(refreshTokens)
          .set({
            revoked: true,
            revokedAt: now,
            revokedReason: reason,
          })
          .where(
            and(
              inArray(
                refreshTokens.familyId,
                invoker
                  .select({ familyId: refreshTokens.familyId })
                  .from(refreshTokens)
                  .where(
                    eq(refreshTokens.authorizationCodeId, authorizationCodeId)
                  )
              ),
              eq(refreshTokens.revoked, false)
            )
          )
          .returning({ id: refreshTokens.id });

        return {
          familyId: first?.familyId ?? null,
          revokedCount: updated.length,
        };
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke all active tokens for a user
     * Useful for "logout all sessions" functionality
     *
     * @param userId - User ID whose tokens should be revoked
     * @param reason - Recorded as `revokedReason`
     * @param rule - Whether the user's Authority Trees end too ({@link TreeRule})
     * @param tx - Optional transaction client
     */
    async revokeAllForUser(
      userId: string,
      reason: string,
      rule: TreeRule,
      tx?: DbClient
    ): Promise<number> {
      const now = Date.now();

      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);

        const revoked = await invoker
          .update(refreshTokens)
          .set({
            revoked: true,
            revokedAt: now,
            revokedReason: reason,
          })
          // An expired token too: a refresh that read it just before it expired
          // must still lose its compare-and-set.
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.revoked, false),
              reachedUnder(invoker, rule)
            )
          )
          .returning({ id: refreshTokens.id });
        return revoked.length;
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke the refresh families the codes of one session started (#1144):
     * every unrevoked token of the user, expired ones too, of each family
     * `session_refresh_families` links to the session (written at the code
     * exchange, for a logout-only session, and for a family the
     * administrative consent started from any session, #958). A logout-only
     * session's codes carry no `auth_time`, so {@link revokeFamiliesOfSignIns}
     * cannot find its families; this does. The user's id bounds it to that
     * account's tokens.
     * Already-revoked rows keep their original reason. `rule` says whether the
     * families of Authority Trees end too ({@link TreeRule}).
     *
     * @returns Count of rows revoked by this call
     */
    async revokeFamiliesOfSession(
      userId: string,
      sessionId: string,
      reason: string,
      rule: TreeRule,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.revoked, false),
              inArray(
                refreshTokens.familyId,
                invoker
                  .select({ familyId: sessionRefreshFamilies.familyId })
                  .from(sessionRefreshFamilies)
                  .where(eq(sessionRefreshFamilies.sessionId, sessionId))
              ),
              reachedUnder(invoker, rule)
            )
          )
          .returning({ id: refreshTokens.id });
        return revoked.length;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke the refresh families the given sign-ins of a user opened
     * (#1064): every unrevoked token, expired ones too, of each family of the
     * user one of whose tokens carries one of `authTimes` as its `auth_time`.
     * A family carries its sign-in's `auth_time`, copied from the browser
     * session through the code and kept by every rotation (#662), so it still
     * names its session once the code row is purged. A token a previous
     * release rotated carries none, but its family is found through the
     * tokens before it, which stay until the whole family has expired; a
     * family from before #662 carries none at all and is not found.
     * Already-revoked rows keep their original reason. `rule` says whether the
     * families of Authority Trees end too ({@link TreeRule}).
     *
     * @returns Count of rows revoked by this call
     */
    async revokeFamiliesOfSignIns(
      userId: string,
      authTimes: readonly number[],
      reason: string,
      rule: TreeRule,
      tx?: DbClient
    ): Promise<number> {
      if (authTimes.length === 0) return 0;
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.revoked, false),
              inArray(
                refreshTokens.familyId,
                invoker
                  .select({ familyId: refreshTokens.familyId })
                  .from(refreshTokens)
                  .where(
                    and(
                      eq(refreshTokens.userId, userId),
                      // One array, not a parameter for each: the protocol
                      // takes 65,535.
                      sql`${refreshTokens.authTime} = any(${sql.param([...authTimes])}::bigint[])`
                    )
                  )
              ),
              reachedUnder(invoker, rule)
            )
          )
          .returning({ id: refreshTokens.id });
        return revoked.length;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke every active refresh token a user holds for one client
     * (consent revocation). Already-revoked rows keep their original reason.
     */
    async revokeAllForUserAndClient(
      userId: string,
      oauthClientId: string,
      reason: string,
      tx?: DbClient
    ): Promise<ClientGrantRevocation> {
      const run = async (invoker: DbClient): Promise<ClientGrantRevocation> => {
        await lockUserTokens(invoker, 'revoke', userId);

        const updated = await invoker
          .update(refreshTokens)
          .set({
            revoked: true,
            revokedAt: Date.now(),
            revokedReason: reason,
          })
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.oauthClientId, oauthClientId),
              eq(refreshTokens.revoked, false)
            )
          )
          .returning({ treeId: refreshTokens.treeId });

        return {
          revokedCount: updated.length,
          treeIds: [...new Set(updated.flatMap(({ treeId }) => treeId ?? []))],
        };
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    async revokeAgentFamiliesOutsideTrees(
      userId: string,
      reason: string,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);
        const now = Date.now();
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: now, revokedReason: reason })
          // An expired token too, as in `revokeAllForUser`.
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.revoked, false),
              isNull(refreshTokens.treeId),
              inArray(
                refreshTokens.oauthClientId,
                invoker
                  .select({ id: oauthClients.id })
                  .from(oauthClients)
                  .where(eq(oauthClients.isAgent, true))
              )
            )
          )
          .returning({
            familyId: refreshTokens.familyId,
            expiresAt: refreshTokens.expiresAt,
          });
        return new Set(
          revoked.flatMap(({ familyId, expiresAt }) =>
            expiresAt > now ? [familyId] : []
          )
        ).size;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke every unrevoked refresh token of a user whose sign-in went
     * through one upstream provider: a family records its sign-in's provider
     * and every rotation keeps it (#1176). Expired rows are revoked too, as
     * `revokeAllForClient` does. Already-revoked rows keep their reason.
     *
     * @returns Count of rows revoked by this call
     */
    async revokeAllForUserAndUpstream(
      userId: string,
      upstream: string,
      reason: string,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.upstream, upstream),
              eq(refreshTokens.revoked, false)
            )
          )
          .returning({ id: refreshTokens.id });
        return revoked.length;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke every refresh token of one client not already revoked, for every
     * user: each family the client holds ends (#631, removing a client's
     * first-party profile, ADR-017 Decision 2). Already-revoked rows keep their
     * reason. Expired rows are revoked too: a refresh that read a token just
     * before it expired must still lose its compare-and-set, which checks only
     * `revoked`.
     *
     * Takes the client's exclusive lock (`lockClientTokens`) before the
     * UPDATE, one lock however many users hold tokens: every rotation and
     * every new token of the client in flight commits first and is revoked
     * here, and one that starts afterwards waits for this transaction. A
     * caller that also locks the client row must use `FOR NO KEY UPDATE`,
     * which the foreign-key check of a token insert does not wait on.
     *
     * @param oauthClientId - The client row's id (`oauth_clients.id`)
     * @param reason - Recorded as `revokedReason`
     * @param tx - Optional transaction client
     * @returns Count of rows revoked by this call
     */
    async revokeAllForClient(
      oauthClientId: string,
      reason: string,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        await allowLongStatement(invoker);
        await lockClientTokens(invoker, 'revoke', oauthClientId);
        const updated = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              eq(refreshTokens.oauthClientId, oauthClientId),
              eq(refreshTokens.revoked, false)
            )
          )
          .returning({ id: refreshTokens.id });
        return updated.length;
      };

      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * One page of a client's live families (#625), newest family first. One
     * row per family: of its tokens that are neither revoked nor expired, the
     * newest, which rotation leaves as the only one. A token a rotation
     * issued carries the hash of the one before it, so its issue time is the
     * family's last use; the family's first token has none, and a family
     * still on it has not been used. The join on the client pins the realm,
     * as {@link selectRealmTokens} does.
     */
    async pageLiveFamiliesOfClient(
      realmId: string,
      oauthClientId: string,
      page: KeysetPage,
      tx?: DbClient
    ): Promise<ClientRefreshFamily[]> {
      const invoker = tx ?? defaultDb;
      const after =
        page.after === undefined
          ? undefined
          : or(
              lt(refreshTokens.familyCreatedAt, page.after.at),
              and(
                eq(refreshTokens.familyCreatedAt, page.after.at),
                lt(refreshTokens.familyId, page.after.id)
              )
            );
      const rows = await invoker
        .selectDistinctOn(
          [refreshTokens.familyCreatedAt, refreshTokens.familyId],
          {
            familyId: refreshTokens.familyId,
            userId: refreshTokens.userId,
            scopes: refreshTokens.scopes,
            createdAt: refreshTokens.familyCreatedAt,
            issuedAt: refreshTokens.createdAt,
            rotated: sql<boolean>`(${refreshTokens.previousTokenHash} IS NOT NULL)`,
            expiresAt: refreshTokens.expiresAt,
          }
        )
        .from(refreshTokens)
        .innerJoin(
          oauthClients,
          eq(refreshTokens.oauthClientId, oauthClients.id)
        )
        .where(
          and(
            eq(oauthClients.realmId, realmId),
            eq(refreshTokens.oauthClientId, oauthClientId),
            eq(refreshTokens.revoked, false),
            gt(refreshTokens.expiresAt, Date.now()),
            after
          )
        )
        .orderBy(
          desc(refreshTokens.familyCreatedAt),
          desc(refreshTokens.familyId),
          desc(refreshTokens.createdAt),
          desc(refreshTokens.id)
        )
        .limit(page.limit);
      return rows.map((row) => ({
        familyId: row.familyId,
        userId: row.userId,
        scopes: row.scopes,
        createdAt: row.createdAt,
        lastUsedAt: row.rotated ? row.issuedAt : null,
        expiresAt: row.expiresAt,
      }));
    },

    /**
     * Revoke one family of a client in the realm (#625), under the revocation
     * lock of the family's user, as {@link revokeFamily} takes it: a rotation
     * in flight commits first and its new token is revoked here, and one that
     * starts afterwards loses its compare-and-set. Already-revoked rows keep
     * their reason.
     */
    async revokeFamilyOfClient(
      realmId: string,
      oauthClientId: string,
      familyId: string,
      reason: string,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        const ofClient = and(
          eq(refreshTokens.familyId, familyId),
          eq(refreshTokens.oauthClientId, oauthClientId),
          inArray(
            refreshTokens.oauthClientId,
            invoker
              .select({ id: oauthClients.id })
              .from(oauthClients)
              .where(
                and(
                  eq(oauthClients.id, oauthClientId),
                  eq(oauthClients.realmId, realmId)
                )
              )
          )
        );
        await lockUserTokens(
          invoker,
          'revoke',
          sql`select ${refreshTokens.userId} from ${refreshTokens} where ${ofClient} limit 1`
        );
        const updated = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          // Live tokens only, as the list shows them: an expired family is
          // over already and answers as one the client does not hold.
          .where(
            and(
              ofClient,
              eq(refreshTokens.revoked, false),
              gt(refreshTokens.expiresAt, Date.now())
            )
          )
          .returning({ id: refreshTokens.id });
        return updated.length;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    /**
     * Revoke the families one client holds from one sign-in (#625): those
     * {@link revokeFamiliesOfSignIns} and {@link revokeFamiliesOfSession}
     * find, narrowed to the client. Under the user's revocation lock, as
     * they are. Already-revoked rows keep their reason.
     */
    async revokeClientFamiliesOfSignIn(
      userId: string,
      oauthClientId: string,
      signIn: { readonly sessionId: string; readonly authTime: number | null },
      reason: string,
      tx?: DbClient
    ): Promise<number> {
      const run = async (invoker: DbClient): Promise<number> => {
        await lockUserTokens(invoker, 'revoke', userId);
        const linked = inArray(
          refreshTokens.familyId,
          invoker
            .select({ familyId: sessionRefreshFamilies.familyId })
            .from(sessionRefreshFamilies)
            .where(eq(sessionRefreshFamilies.sessionId, signIn.sessionId))
        );
        const opened =
          signIn.authTime === null
            ? undefined
            : inArray(
                refreshTokens.familyId,
                invoker
                  .select({ familyId: refreshTokens.familyId })
                  .from(refreshTokens)
                  .where(
                    and(
                      eq(refreshTokens.userId, userId),
                      eq(refreshTokens.oauthClientId, oauthClientId),
                      eq(refreshTokens.authTime, signIn.authTime)
                    )
                  )
              );
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              eq(refreshTokens.userId, userId),
              eq(refreshTokens.oauthClientId, oauthClientId),
              eq(refreshTokens.revoked, false),
              opened === undefined ? linked : or(opened, linked)
            )
          )
          .returning({ id: refreshTokens.id });
        return revoked.length;
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    async revokeFamiliesOfRealmActiveSince(
      realmId: string,
      since: number | null,
      reason: string,
      tx?: DbClient
    ): Promise<RealmFamiliesRevocation> {
      const run = async (
        invoker: DbClient
      ): Promise<RealmFamiliesRevocation> => {
        await allowLongStatement(invoker);
        // The realm's token lock, exclusive: every issue and rotation of the
        // realm's clients holds it shared, so the UPDATE below takes its
        // snapshot only once each one in flight has committed, and no child a
        // rotation inserts escapes it.
        await lockRealmTokens(invoker, realmId);
        const realmClients = invoker
          .select({ id: oauthClients.id })
          .from(oauthClients)
          .where(eq(oauthClients.realmId, realmId));
        const touched = invoker
          .select({ familyId: refreshTokens.familyId })
          .from(refreshTokens)
          .where(
            and(
              inArray(refreshTokens.oauthClientId, realmClients),
              since === null
                ? undefined
                : or(
                    gte(refreshTokens.createdAt, since),
                    gte(refreshTokens.lastUsedAt, since)
                  )
            )
          );
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              inArray(refreshTokens.oauthClientId, realmClients),
              eq(refreshTokens.revoked, false),
              inArray(refreshTokens.familyId, touched)
            )
          )
          .returning({ familyId: refreshTokens.familyId });
        return {
          families: new Set(revoked.map((row) => row.familyId)).size,
          tokens: revoked.length,
        };
      };
      return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
    },

    async countFamiliesOfRealmActiveSince(
      realmId: string,
      since: number | null,
      now: number,
      tx?: DbClient
    ): Promise<number> {
      const touched = alias(refreshTokens, 'touched');
      const [row] = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .select({ value: countDistinct(refreshTokens.familyId) })
          .from(refreshTokens)
          .innerJoin(
            oauthClients,
            eq(oauthClients.id, refreshTokens.oauthClientId)
          )
          .where(
            and(
              eq(oauthClients.realmId, realmId),
              eq(refreshTokens.revoked, false),
              gt(refreshTokens.expiresAt, now),
              since === null
                ? undefined
                : exists(
                    invoker
                      .select({ one: sql`1` })
                      .from(touched)
                      .where(
                        and(
                          eq(touched.familyId, refreshTokens.familyId),
                          or(
                            gte(touched.createdAt, since),
                            gte(touched.lastUsedAt, since)
                          )
                        )
                      )
                  )
            )
          )
      );
      return row?.value ?? 0;
    },

    async revokeFamiliesOpenedDuringSignOut(
      realmId: string,
      run: { readonly startedSince: number; readonly signedInThrough: number },
      reason: string,
      tx?: DbClient
    ): Promise<RealmFamiliesRevocation> {
      const revoke = async (
        invoker: DbClient
      ): Promise<RealmFamiliesRevocation> => {
        await allowLongStatement(invoker);
        // As `revokeFamiliesOfRealmActiveSince`: each issue and rotation in
        // flight commits first, and its token is revoked with its family.
        await lockRealmTokens(invoker, realmId);
        const revoked = await invoker
          .update(refreshTokens)
          .set({ revoked: true, revokedAt: Date.now(), revokedReason: reason })
          .where(
            and(
              inArray(
                refreshTokens.oauthClientId,
                invoker
                  .select({ id: oauthClients.id })
                  .from(oauthClients)
                  .where(eq(oauthClients.realmId, realmId))
              ),
              eq(refreshTokens.revoked, false),
              gte(refreshTokens.familyCreatedAt, run.startedSince),
              or(
                lte(refreshTokens.authTime, run.signedInThrough),
                // A sign-up's or a reset's family names no sign-in time; it
                // is linked to its logout-only session (#1144).
                and(
                  isNull(refreshTokens.authTime),
                  exists(
                    invoker
                      .select({ one: sql`1` })
                      .from(sessionRefreshFamilies)
                      .innerJoin(
                        sessions,
                        eq(sessions.id, sessionRefreshFamilies.sessionId)
                      )
                      .where(
                        and(
                          eq(
                            sessionRefreshFamilies.familyId,
                            refreshTokens.familyId
                          ),
                          eq(sessions.realmId, realmId),
                          isNotNull(sessions.revokedAt),
                          lte(sessions.createdAt, run.signedInThrough)
                        )
                      )
                  )
                )
              )
            )
          )
          .returning({ familyId: refreshTokens.familyId });
        return {
          families: new Set(revoked.map((row) => row.familyId)).size,
          tokens: revoked.length,
        };
      };
      return tx
        ? revoke(tx)
        : defaultDb.transaction((innerTx) => revoke(innerTx));
    },

    /**
     * Delete the families whose every token has expired.
     *
     * A family is deleted whole, and only once its newest token has expired.
     * A rotated token stays in place while any token of its family is live,
     * so a replay of it is still found revoked and still revokes the family
     * (RFC 9700 §4.14.2): deleting it at its own expiry would turn that
     * replay into an unknown token and leave the family alive. Revoked
     * families follow the same rule.
     *
     * @param tx - Optional transaction client
     * @returns Count of deleted tokens
     */
    async deleteExpired(tx?: DbClient): Promise<number> {
      const now = Date.now();
      const live = alias(refreshTokens, 'live');

      const deleted = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .delete(refreshTokens)
          .where(
            and(
              lt(refreshTokens.expiresAt, now),
              notExists(
                invoker
                  .select({ one: sql`1` })
                  .from(live)
                  .where(
                    and(
                      eq(live.familyId, refreshTokens.familyId),
                      gte(live.expiresAt, now)
                    )
                  )
              )
            )
          )
          .returning({ id: refreshTokens.id })
      );

      return deleted.length;
    },
  };
}
