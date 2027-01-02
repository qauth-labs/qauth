import { randomBytes, randomUUID } from 'node:crypto';

import type { AccountApproval } from '@qauth-labs/fastify-plugin-db';
import type { FastifyInstance } from 'fastify';

type AccountApprovalsRepository =
  FastifyInstance['repositories']['accountApprovals'];

/**
 * The repository of the approvals of account operations, in memory, for the
 * tests (#1665): each move names the state it moves from, as the statements of
 * `account-approvals.repository.ts` and the functions of migration 0160 do. What
 * only the database can prove, such as two calls that use one approval at once,
 * is in `account-approvals.integration.test.ts`.
 */
export interface MemoryAccountApprovals extends AccountApprovalsRepository {
  readonly rows: Map<string, AccountApproval>;
  /** The credential ids of passkeys that were removed or disabled: what they approved counts no more. */
  readonly passkeysGone: Set<string>;
}

const isOpen = (row: AccountApproval, now: number) =>
  (row.status === 'pending' || row.status === 'approved') &&
  row.expiresAt > now;

export function memoryAccountApprovals(): MemoryAccountApprovals {
  const rows = new Map<string, AccountApproval>();
  const passkeysGone = new Set<string>();
  const owned = ({
    realmId,
    userId,
    id,
  }: {
    realmId: string;
    userId: string;
    id: string;
  }) => {
    const row = rows.get(id);
    return row?.realmId === realmId && row.userId === userId ? row : undefined;
  };
  const moved = (
    row: AccountApproval,
    change: Partial<AccountApproval>
  ): AccountApproval => {
    const next = { ...row, ...change };
    rows.set(row.id, next);
    return next;
  };
  const closed = () => ({ nonce: randomBytes(32) });
  return {
    rows,
    passkeysGone,
    create: async (approval) => {
      const row = {
        ...approval,
        id: randomUUID(),
        status: 'pending',
        credentialId: null,
        approvedAt: null,
        usedAt: null,
      } as unknown as AccountApproval;
      rows.set(row.id, row);
      return row;
    },
    findOwned: async (key) => owned(key),
    findForPage: async (key) => owned(key),
    withdraw: async (key, now) => {
      const row = owned(key);
      return row !== undefined && isOpen(row, now)
        ? moved(row, { status: 'withdrawn', ...closed() })
        : undefined;
    },
    use: async (key, { opHash, now }) => {
      const row = owned(key);
      return row?.status === 'approved' &&
        isOpen(row, now) &&
        row.opHash.equals(opHash) &&
        !passkeysGone.has(String(row.credentialId))
        ? moved(row, { status: 'used', usedAt: now, ...closed() })
        : undefined;
    },
    approve: async (key, { credentialId, now }) => {
      const row = owned(key);
      return row?.status === 'pending' && isOpen(row, now)
        ? moved(row, { status: 'approved', credentialId, approvedAt: now })
        : undefined;
    },
    decline: async (key, now) => {
      const row = owned(key);
      return row?.status === 'pending' && isOpen(row, now)
        ? moved(row, { status: 'declined', ...closed() })
        : undefined;
    },
    expireLapsed: async (now, limit) => {
      const lapsed = [...rows.values()]
        .filter(
          (row) =>
            (row.status === 'pending' || row.status === 'approved') &&
            row.expiresAt <= now
        )
        .slice(0, limit);
      for (const row of lapsed) moved(row, { status: 'expired', ...closed() });
      return lapsed.length;
    },
    deleteClosed: async (expiredBefore, limit) => {
      const doomed = [...rows.values()]
        .filter(
          (row) =>
            row.status !== 'pending' &&
            row.status !== 'approved' &&
            row.expiresAt < expiredBefore
        )
        .slice(0, limit);
      for (const row of doomed) rows.delete(row.id);
      return doomed.length;
    },
  };
}
