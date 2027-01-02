import { inArray, type InferInsertModel, sql } from 'drizzle-orm';

import type { DbClient } from '../../types';
import { credentialVends } from '../schema/credential-vends';
import { withLongStatement } from './long-statement';

/** A new row of the record of the credential service. */
export type NewCredentialVend = Omit<
  InferInsertModel<typeof credentialVends>,
  'id'
>;

/**
 * The record of the credential service (ADR-014 §9, #1716): `credential_vends`. A row
 * is written once and never changed.
 */
export interface CredentialVendsRepository {
  /** Record a request and what became of it. */
  insert(row: NewCredentialVend): Promise<void>;
  /**
   * Delete a batch of the rows whose credential expired, or whose request was refused,
   * before `expiredBefore` (epoch ms); returns how many it deleted.
   */
  deleteOld(purge: {
    readonly expiredBefore: number;
    readonly limit: number;
  }): Promise<number>;
}

export function createCredentialVendsRepository(
  defaultDb: DbClient
): CredentialVendsRepository {
  return {
    async insert(row) {
      await defaultDb.insert(credentialVends).values(row);
    },

    async deleteOld({ expiredBefore, limit }) {
      return withLongStatement(defaultDb, undefined, async (tx) => {
        // The expression of its index.
        const endedAt = sql`(coalesce(${credentialVends.expiresAt}, ${credentialVends.issuedAt}))`;
        const old = tx
          .select({ id: credentialVends.id })
          .from(credentialVends)
          .where(sql`${endedAt} < ${expiredBefore}`)
          .orderBy(endedAt)
          .limit(limit);
        const { rowCount } = await tx
          .delete(credentialVends)
          .where(inArray(credentialVends.id, old));
        return rowCount ?? 0;
      });
    },
  };
}
