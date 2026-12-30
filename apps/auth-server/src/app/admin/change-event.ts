import { eventRequest, type JsonObject } from '@qauth-labs/shared-events';
import type { FastifyRequest } from 'fastify';

import {
  adminEventActor,
  adminTransaction,
  requestAdminCaller,
} from './pipeline';

/**
 * THE `admin.change_applied` EVENT OF AN ADMIN CHANGE (ADR-020 §3, #459): the
 * event an admin route writes beside its audit row, in the call's
 * transaction, after the rows it changed. The realm lifecycle routes (#517)
 * and the token mapper routes (#704) write one.
 */

/**
 * The approvals a change ran on, as its `admin.change_applied` event shows
 * them. Who made the approver an admin is the account that created its
 * grant; `null` there, the operator CLI or QAuth itself, or an account
 * deleted since, reads as `system`: the record does not tell them apart.
 */
export function adminEventApprovals(request: FastifyRequest) {
  const consumed = request.adminPipeline?.consumedApproval;
  if (consumed === undefined) return [];
  return consumed.approvals.map((given) => ({
    approverId: given.approverId,
    credentialId: given.credentialId,
    approverCreatedBy:
      typeof given.approverCreatedBy === 'string'
        ? { type: 'user' as const, id: given.approverCreatedBy }
        : { type: 'system' as const },
    approvedAt: new Date(given.approvedAt).toISOString(),
  }));
}

/** What an `admin.change_applied` event records. */
export interface AdminChangeEvent {
  /** The realm whose chain the event joins; the realm the path names when left out. */
  readonly realm?: string;
  /** The operation's id, such as `mappers.create`. */
  readonly operation: string;
  /** What the operation changed: a `snake_case` kind and its identifier. */
  readonly target: { readonly type: string; readonly id: string };
  /** The thing before and after the change; `null` for one created or removed. */
  readonly before: object | null;
  readonly after: object | null;
}

/**
 * Write the call's `admin.change_applied` event in its transaction: its
 * actor, its request (trace id, address, user agent) and the approvals it ran
 * on.
 */
export async function emitAdminChangeEvent(
  request: FastifyRequest,
  change: AdminChangeEvent
): Promise<void> {
  const caller = requestAdminCaller(request);
  const userAgent = request.headers['user-agent'];
  const requestMember = eventRequest({
    traceId: request.id,
    ip: request.ip,
    userAgent: typeof userAgent === 'string' ? userAgent : undefined,
  });
  await request.server.repositories.events.emitAdminEvent(
    adminTransaction(request),
    {
      realm: change.realm ?? caller.targetRealm.id,
      actor: adminEventActor(caller),
      operation: change.operation,
      target: { type: change.target.type, id: change.target.id },
      before: change.before as JsonObject | null,
      after: change.after as JsonObject | null,
      approvals: adminEventApprovals(request),
      ...(requestMember === undefined ? {} : { request: requestMember }),
    }
  );
}
