import type {
  AccountApproval,
  AccountApprovalStatus,
} from '@qauth-labs/fastify-plugin-db';

/** How long an approval counts after it is filed, used or not. A constant, not a setting (ADR-019 Decision 7). */
export const ACCOUNT_APPROVAL_LIFETIME_MS = 5 * 60 * 1000;

/**
 * Where `approval` stands at `now`: an open one past its expiry is `expired`,
 * also before the sweep stores it.
 */
export function shownAccountStatus(
  approval: Pick<AccountApproval, 'status' | 'expiresAt'>,
  now: number
): AccountApprovalStatus {
  const open = approval.status === 'pending' || approval.status === 'approved';
  return open && now >= approval.expiresAt ? 'expired' : approval.status;
}
