import type { AccountApproval } from '@qauth-labs/fastify-plugin-db';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { APPROVAL_HEADER, approvalIdOf } from '../approvals/approval-header';
import {
  CanonicalRequestError,
  type CanonicalValue,
  opHashOf,
  sameDigest,
} from '../approvals/op-hash';
import { ApprovalRequiredError } from '../helpers/approval-required';
import { requestRealm } from '../helpers/request-realm';
import { inactiveSubjectError } from '../helpers/token-subject';
import { emitUserEvent, type EventTransaction } from '../helpers/user-events';
import {
  accountCanonicalRequest,
  type AccountRequestParts,
} from './canonical-request';
import type { ApprovableOperation } from './operations';
import { shownAccountStatus } from './status';

/**
 * THE GATE OF AN ACCOUNT OPERATION THAT ASKS FOR AN APPROVAL (ADR-019 Decision
 * 7, #1665). It runs after the operation's guard and the validation of the
 * request, and before the handler:
 *
 * 1. a call that names no approval in `QAuth-Approval` gets `approval_required`,
 *    and nothing else is read;
 * 2. a call that names one gets it too, unless the person filed that approval for
 *    exactly this call, approved it, and it is open and unexpired;
 * 3. the handler does its work in {@link runApproved}, which reads the row again
 *    under its lock and uses the approval, once, in the same transaction. A
 *    change that is rolled back leaves the approval approved.
 *
 * It is the account API's own. The admin API's gate (`admin/approvals/gate.ts`)
 * counts approvals of several admins and knows no person.
 */

/**
 * Why an approval does not approve a call. Logged, never sent: each refusal is
 * the same `approval_required`.
 */
export type AccountApprovalRefusal =
  /** `QAuth-Approval` is not one UUID. */
  | 'malformed-header'
  /** The call has no canonical form. */
  | 'uncanonical-request'
  /** The person filed no approval with that id. */
  | 'not-found'
  /** It was filed for another operation, parameter, query or body, or the row changed since. */
  | 'request-mismatch'
  /** It waits for the person's passkey. */
  | 'pending'
  | 'declined'
  | 'withdrawn'
  | 'used'
  | 'expired'
  /** It counted when the gate read it, and no longer in the operation's transaction. */
  | 'used-meanwhile';

/**
 * Why `approval` does not approve the call whose canonical request is `request`
 * at `now`, or `null` when it does.
 */
export function accountApprovalRefusal(
  approval:
    | Pick<AccountApproval, 'opHash' | 'nonce' | 'status' | 'expiresAt'>
    | undefined,
  request: CanonicalValue,
  now: number
): AccountApprovalRefusal | null {
  if (approval === undefined) return 'not-found';
  // A closed approval's nonce is not the one its hash was made with, so its
  // status is the reason.
  const status = shownAccountStatus(approval, now);
  if (status !== 'pending' && status !== 'approved') return status;
  if (!sameDigest(opHashOf(request, approval.nonce), approval.opHash))
    return 'request-mismatch';
  return status === 'approved' ? null : status;
}

/** The person the accepted token names, in the request's realm. */
export function approvalPersonOf(request: FastifyRequest): {
  readonly realmId: string;
  readonly userId: string;
} {
  const userId = request.jwtPayload?.sub;
  if (typeof userId !== 'string' || userId === '')
    throw new Error('an approval is read once the token is accepted');
  return { realmId: requestRealm(request).id, userId };
}

/** The approval the gate let a call through on. */
interface GatedCall {
  readonly operation: ApprovableOperation;
  readonly parts: AccountRequestParts;
  readonly approvalId: string;
  readonly nonce: Buffer;
  /** Whether the transaction that used it committed. */
  used: boolean;
}

const gatedCalls = new WeakMap<FastifyRequest, GatedCall>();

/** The refusal of the approval a call names, logged with its reason. */
function refused(
  request: FastifyRequest,
  operation: ApprovableOperation,
  reason: AccountApprovalRefusal
): ApprovalRequiredError {
  request.log.info(
    { operation: operation.operationId, reason },
    'an account operation was refused: the approval it names does not approve the call'
  );
  return new ApprovalRequiredError(
    'The approval named in QAuth-Approval does not approve this call.'
  );
}

/** The canonical request of a call, with the row at `version`. */
const canonicalOf = (
  request: FastifyRequest,
  operation: ApprovableOperation,
  parts: AccountRequestParts,
  version: string
) =>
  accountCanonicalRequest({
    operationId: operation.operationId,
    method: operation.method,
    ...parts,
    ...approvalPersonOf(request),
    version,
  });

/** The `preHandler` of an operation that asks for an approval: steps 1 and 2 of the module. */
export function accountApprovalGate(operation: ApprovableOperation) {
  return async function gateAccountOperation(
    request: FastifyRequest,
    _reply: FastifyReply
  ): Promise<void> {
    const header = request.headers[APPROVAL_HEADER];
    if (header === undefined)
      throw new ApprovalRequiredError(
        'The operation runs only with a passkey approval of this call.'
      );
    const approvalId = approvalIdOf(header);
    if (approvalId === null)
      throw refused(request, operation, 'malformed-header');
    const parts: AccountRequestParts = {
      params: request.params,
      query: request.query,
      body: request.body,
    };
    const { version } = await operation.definition.loadRow(request, parts);
    let canonical: CanonicalValue;
    try {
      canonical = canonicalOf(request, operation, parts, version);
    } catch (error) {
      if (!(error instanceof CanonicalRequestError)) throw error;
      throw refused(request, operation, 'uncanonical-request');
    }
    const approval =
      await request.server.repositories.accountApprovals.findOwned({
        ...approvalPersonOf(request),
        id: approvalId,
      });
    const refusal = accountApprovalRefusal(approval, canonical, Date.now());
    if (approval === undefined || refusal !== null)
      throw refused(request, operation, refusal ?? 'not-found');
    gatedCalls.set(request, {
      operation,
      parts,
      approvalId,
      nonce: approval.nonce,
      used: false,
    });
  };
}

/** Whether the call used its approval: a handler that answers without it did not run `runApproved`. */
export const usedItsApproval = (request: FastifyRequest): boolean =>
  gatedCalls.get(request)?.used === true;

/**
 * Do the work of an approved account operation: step 3 of the module. In one
 * transaction it takes the person's account lock, reads the row again under its
 * own lock, uses the approval and records `user.approval_used`, and then runs
 * `work`. When anything of it throws, nothing is written and the approval counts
 * until it expires.
 *
 * @throws {ApprovalRequiredError} when the approval was used or withdrawn, or the
 *   row changed, since the gate read them
 * @throws outside the handler of a route that asks for an approval
 */
export async function runApproved<T>(
  request: FastifyRequest,
  work: (tx: EventTransaction) => Promise<T>
): Promise<T> {
  const call = gatedCalls.get(request);
  if (call === undefined)
    throw new Error(
      'runApproved runs in the handler of an operation that asks for an approval'
    );
  const { operation, parts, approvalId, nonce } = call;
  const person = approvalPersonOf(request);
  const { db, repositories } = request.server;
  const answer = await db.transaction(async (tx) => {
    // First, as every change that locks an account does: its deletion, which
    // takes the approvals along, holds this lock.
    if (
      !(await repositories.userCredentials.lockUser(
        person.realmId,
        person.userId,
        tx
      ))
    )
      throw inactiveSubjectError();
    const { version } = await operation.definition.loadRow(request, parts, tx);
    const used = await repositories.accountApprovals.use(
      { ...person, id: approvalId },
      {
        opHash: opHashOf(
          canonicalOf(request, operation, parts, version),
          nonce
        ),
        now: Date.now(),
      },
      tx
    );
    if (used === undefined) throw refused(request, operation, 'used-meanwhile');
    await emitUserEvent(
      request,
      'urn:qauth:event:user.approval_used:v1-rc.0',
      { approvalId, operation: operation.operationId },
      {
        tx,
        ...person,
        clientId: request.jwtPayload?.clientId ?? null,
        actor: 'user',
      }
    );
    return work(tx);
  });
  call.used = true;
  return answer;
}
