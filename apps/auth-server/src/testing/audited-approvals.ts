import type { FastifyInstance } from 'fastify';

/**
 * TEST SUPPORT — the approvals of an admin call as its audit row holds them,
 * for suites that run against a real Postgres (#1890).
 *
 * An admin event names the same approvals in the form of the event contract
 * (`adminApprovalSchema`): who made the approver an admin as an actor, and the
 * time as RFC 3339. A suite reads them here in that form and compares the two.
 */

/** One approval, as `admin_audit_log.approvals` stores it. */
interface AuditedApproval {
  readonly approverId: string;
  readonly credentialId: string;
  readonly approverCreatedBy: string | null;
  readonly approvedAt: number;
}

/** One approval, as an admin event names it. */
export interface NamedApproval {
  readonly approverId: string;
  readonly credentialId: string;
  readonly approverCreatedBy:
    | { readonly type: 'user'; readonly id: string }
    | { readonly type: 'system' };
  readonly approvedAt: string;
}

/**
 * The approvals of the newest `succeeded` audit row of `operation` in the
 * realm, as an event names them.
 *
 * @throws Error when no such call succeeded
 */
export async function auditedApprovals(
  pool: FastifyInstance['dbPool'],
  realmId: string,
  operation: string
): Promise<NamedApproval[]> {
  const { rows } = await pool.query<{ approvals: AuditedApproval[] }>(
    `SELECT approvals FROM admin_audit_log
      WHERE realm_id = $1 AND operation_id = $2 AND outcome = 'succeeded'
      ORDER BY seq DESC LIMIT 1`,
    [realmId, operation]
  );
  const [row] = rows;
  if (row === undefined)
    throw new Error(`no call of ${operation} succeeded in the realm`);
  return row.approvals.map((given) => ({
    approverId: given.approverId,
    credentialId: given.credentialId,
    approverCreatedBy:
      given.approverCreatedBy === null
        ? { type: 'system' }
        : { type: 'user', id: given.approverCreatedBy },
    approvedAt: new Date(given.approvedAt).toISOString(),
  }));
}
