/**
 * The header a repeated call names its approval in (ADR-019 Decision 7): a
 * security operation of the admin API (#512), and an account operation that asks
 * for a passkey approval (#1665).
 */
export const APPROVAL_HEADER = 'qauth-approval';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The approval id `QAuth-Approval` names, or `null` when it is not exactly one UUID. */
export function approvalIdOf(
  header: string | string[] | undefined
): string | null {
  if (typeof header !== 'string') return null;
  const value = header.trim();
  return UUID.test(value) ? value.toLowerCase() : null;
}
