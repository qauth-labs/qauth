import { isUniqueConstraintError } from '@qauth-labs/shared-errors';
import { and, desc, eq, isNull, lt, or } from 'drizzle-orm';

import type {
  ClientSecretRetirement,
  DbTransaction,
  KeysetPage,
  NewOAuthClientSecret,
  OAuthClientSecret,
  OAuthClientSecretsRepository,
} from '../../types';
import type { DbClient } from '../db';
import { oauthClients, oauthClientSecrets } from '../schema/core';

/** A client holds at most this many secrets: slots 1 and 2. */
const SLOTS = [1, 2] as const;

/** How long a secret's recorded last use stands before a use writes it again. */
const LAST_USED_RESOLUTION_MS = 60_000;

/** The secrets of the client row `clientId` names in `realmId`. */
function secretsOf(realmId: string, clientId: string) {
  return and(
    eq(oauthClientSecrets.realmId, realmId),
    eq(oauthClientSecrets.clientId, clientId)
  );
}

/**
 * Make the client's `client_secret_hash` the hash of one of its secrets, for
 * the nodes of the previous release, which read only the column (#606). The
 * trigger `oauth_clients_secret_sync` finds the hash among the client's
 * secrets and leaves them as they are. `updated_at` is not touched: a secret
 * is no setting of the client, and its version stays.
 */
async function pointColumnAt(
  tx: DbTransaction,
  realmId: string,
  clientId: string,
  secretHash: string
): Promise<void> {
  await tx
    .update(oauthClients)
    .set({ clientSecretHash: secretHash })
    .where(
      and(eq(oauthClients.realmId, realmId), eq(oauthClients.id, clientId))
    );
}

/**
 * Factory for the client secrets repository (#606, ADR-020 §3).
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository implementing {@link OAuthClientSecretsRepository}
 */
export function createOAuthClientSecretsRepository(
  defaultDb: DbClient
): OAuthClientSecretsRepository {
  async function listByClient(
    realmId: string,
    clientId: string,
    tx?: DbClient
  ): Promise<OAuthClientSecret[]> {
    const invoker = tx ?? defaultDb;
    return invoker
      .select()
      .from(oauthClientSecrets)
      .where(secretsOf(realmId, clientId))
      .orderBy(desc(oauthClientSecrets.createdAt), desc(oauthClientSecrets.id));
  }

  return {
    listByClient,

    async pageByClient(
      realmId: string,
      clientId: string,
      page: KeysetPage,
      tx?: DbClient
    ): Promise<OAuthClientSecret[]> {
      const invoker = tx ?? defaultDb;
      const after = page.after;
      return invoker
        .select()
        .from(oauthClientSecrets)
        .where(
          and(
            secretsOf(realmId, clientId),
            after === undefined
              ? undefined
              : or(
                  lt(oauthClientSecrets.createdAt, after.at),
                  and(
                    eq(oauthClientSecrets.createdAt, after.at),
                    lt(oauthClientSecrets.id, after.id)
                  )
                )
          )
        )
        .orderBy(
          desc(oauthClientSecrets.createdAt),
          desc(oauthClientSecrets.id)
        )
        .limit(page.limit);
    },

    async add(data: NewOAuthClientSecret, tx: DbTransaction) {
      const held = await listByClient(data.realmId, data.clientId, tx);
      const slot = SLOTS.find(
        (candidate) => !held.some((secret) => secret.slot === candidate)
      );
      if (slot === undefined) return undefined;
      let secret: OAuthClientSecret | undefined;
      try {
        // A savepoint, so a concurrent add that took the slot first leaves
        // the caller's transaction usable.
        [secret] = await tx.transaction((savepoint) =>
          savepoint
            .insert(oauthClientSecrets)
            .values({
              realmId: data.realmId,
              clientId: data.clientId,
              slot,
              secretHash: data.secretHash,
              label: data.label,
            })
            .returning()
        );
      } catch (error) {
        if (isUniqueConstraintError(error)) return undefined;
        throw error;
      }
      // The column keeps the secret the client already held: it is the one the
      // app still uses while it moves to the new one, and a node of the
      // previous release accepts only the column's. A client that held none
      // gets the new one there.
      if (held.length === 0) {
        await pointColumnAt(tx, data.realmId, data.clientId, data.secretHash);
      }
      return secret;
    },

    async retire(
      realmId: string,
      clientId: string,
      secretId: string,
      tx: DbTransaction
    ): Promise<ClientSecretRetirement> {
      const held = await listByClient(realmId, clientId, tx);
      if (!held.some((secret) => secret.id === secretId))
        return { outcome: 'not_found' };
      const kept = held.find((secret) => secret.id !== secretId);
      if (kept === undefined) return { outcome: 'last' };
      // Point the column at a secret that stays, first: the trigger then finds
      // it among the client's secrets, and the retired hash is in no row and
      // in no column, for a node of either release.
      await pointColumnAt(tx, realmId, clientId, kept.secretHash);
      const [retired] = await tx
        .delete(oauthClientSecrets)
        .where(
          and(secretsOf(realmId, clientId), eq(oauthClientSecrets.id, secretId))
        )
        .returning();
      if (retired === undefined) return { outcome: 'not_found' };
      return { outcome: 'retired', secret: retired };
    },

    async touchLastUsed(id: string, now: number, tx?: DbClient): Promise<void> {
      const invoker = tx ?? defaultDb;
      await invoker
        .update(oauthClientSecrets)
        .set({ lastUsedAt: now })
        .where(
          and(
            eq(oauthClientSecrets.id, id),
            or(
              isNull(oauthClientSecrets.lastUsedAt),
              lt(
                oauthClientSecrets.lastUsedAt,
                now - LAST_USED_RESOLUTION_MS + 1
              )
            )
          )
        );
    },
  };
}
