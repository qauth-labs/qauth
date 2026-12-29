import { timingSafeEqual } from 'node:crypto';

import {
  type ApprovedOperation,
  KEY_RETIRE_OPERATION,
  KEY_ROTATE_OPERATION,
  type KeyPurpose,
  keyRetirementOperation,
  type KeyRetireOperation,
  type KeyRotateOperation,
  keyRotationOperation,
  newOperationNonce,
  OperationApprovalError,
  operationDigest,
  type SecurityOperationActor,
  type SecurityOperationRecord,
} from '@qauth-labs/fastify-plugin-signer';

import { callerAccount } from '../approvals/standing';
import {
  type AuthorizedOperation,
  type AuthorizedOperationContext,
  spendAuthorizedOperation,
} from '../authorized-operation';

/**
 * THE APPROVAL A KEY CHANGE OF THE ADMIN API RUNS UNDER (ADR-019 Decisions 7
 * and 9, issue #1510).
 *
 * The key library rotates and retires a key only under an
 * `ApprovedOperation`: it builds the canonical record of what it is about to
 * do, and the approval's `consume` accepts that record or refuses it, inside
 * the transaction that changes the keys. Here is the one the admin API gives
 * it.
 *
 * It is made only from an {@link AuthorizedOperation}, which the admin
 * pipeline issues to the handler of an approved security operation, after it
 * consumed the approval in the same transaction: the approver's passkey, a
 * second admin where the realm asks for one, and the single use are settled
 * there. Making it spends the capability, so one approval changes keys once.
 * What it approves is read from the approved request, never from the route:
 * for a retirement, the `kid` the approved path names; for a rotation, the
 * purpose of the key the approved path names, as the caller read it from the
 * realm's keys. `consume` rebuilds the library's record from that, compares
 * the two digests in constant time, and refuses any other and any second use.
 *
 * `unmoved` runs first, under the realm's key lock: it refuses with 412 when
 * the keys are no longer the ones the approval was filed against.
 */

/** The transaction the key store runs the change in. */
type KeyTransaction = unknown;

/** Refuses the change when the keys moved since they were approved. */
export type UnmovedCheck = () => Promise<void>;

/** Who asked, as the key library's record and the audit name them. */
function requesterOf(
  context: AuthorizedOperationContext
): SecurityOperationActor {
  const { kind, realmId, accountId } = callerAccount(context.caller);
  return { kind, realmId, accountId };
}

/**
 * Spend the capability of the approved `operationId`.
 *
 * @throws {OperationApprovalError} for the capability of another operation
 */
function spend(
  operation: AuthorizedOperation,
  operationId: string
): AuthorizedOperationContext {
  if (operation.operationId !== operationId) {
    throw new OperationApprovalError(
      'other_operation',
      `The approved operation is not '${operationId}'`
    );
  }
  return spendAuthorizedOperation(operation, 'key-custody');
}

/** The approval of `record`, for the key library to consume once. */
function approvalOf<Op extends string>(
  context: AuthorizedOperationContext,
  operation: Op,
  recordOf: (
    requester: SecurityOperationActor,
    nonce: string
  ) => SecurityOperationRecord,
  unmoved: UnmovedCheck
): ApprovedOperation<Op, KeyTransaction> {
  const requester = requesterOf(context);
  const nonce = newOperationNonce();
  const approved = operationDigest(recordOf(requester, nonce));
  let used = false;
  return Object.freeze({
    id: context.approvalId,
    operation,
    requester,
    nonce,
    async consume(digest: Buffer): Promise<void> {
      if (
        used ||
        digest.length !== approved.length ||
        !timingSafeEqual(digest, approved)
      ) {
        throw new OperationApprovalError(
          'refused',
          'The approval is for another change'
        );
      }
      used = true;
      await unmoved();
    },
  });
}

/** The `kid` the approved request's path names. */
function approvedKid(context: AuthorizedOperationContext): string {
  const { kid } = context.params;
  if (typeof kid !== 'string')
    throw new Error('An approved key operation names its key');
  return kid;
}

/**
 * The approval of a rotation of the approved key's purpose.
 *
 * @param purposeOf - the purpose of the realm's key `kid`, as the realm holds it
 * @throws {AuthorizedOperationRefusedError} for a capability the pipeline did
 *   not issue, or one spent already
 */
export function approvedKeyRotation(
  operation: AuthorizedOperation,
  purposeOf: (kid: string) => KeyPurpose,
  unmoved: UnmovedCheck
): ApprovedOperation<KeyRotateOperation, KeyTransaction> {
  const context = spend(operation, KEY_ROTATE_OPERATION);
  const purpose = purposeOf(approvedKid(context));
  return approvalOf(
    context,
    KEY_ROTATE_OPERATION,
    (requester, nonce) =>
      keyRotationOperation({
        realmId: context.caller.targetRealm.id,
        purpose,
        requester,
        nonce,
      }),
    unmoved
  );
}

/**
 * The approval of the retirement of exactly the approved key.
 *
 * @throws {AuthorizedOperationRefusedError} as {@link approvedKeyRotation}
 */
export function approvedKeyRetirement(
  operation: AuthorizedOperation,
  unmoved: UnmovedCheck
): ApprovedOperation<KeyRetireOperation, KeyTransaction> {
  const context = spend(operation, KEY_RETIRE_OPERATION);
  const kid = approvedKid(context);
  return approvalOf(
    context,
    KEY_RETIRE_OPERATION,
    (requester, nonce) =>
      keyRetirementOperation({
        realmId: context.caller.targetRealm.id,
        kid,
        requester,
        nonce,
      }),
    unmoved
  );
}
