import type { AccountApprovalForPage } from '@qauth-labs/fastify-plugin-db';
import type { FastifyRequest } from 'fastify';

import {
  type ApprovalChallenge,
  type ApprovalFactor,
  ApprovalFactorError,
  type ApprovalForFactor,
} from '../approvals/factor';
import { AccountNotVerifiedError } from '../helpers/account-operation-errors';
import { emitUserEvent } from '../helpers/user-events';
import { assertVerifiedAccount } from '../helpers/verified-owner';
import { shownAccountStatus } from './status';

/**
 * THE PERSON'S ANSWER TO THEIR OWN APPROVAL (ADR-014 Decision 15, ADR-019
 * Decision 7, #1665): what the approval page asks of an account approval, which
 * only the person who filed it finds.
 *
 * - Only a verified owner answers (ADR-015 Decision 8), as only one files.
 * - It is approved with a passkey of the account that is not new, and with
 *   nothing else: no password, no one-time code and no recovery code.
 * - The page reads and writes as the web role's database user, through the
 *   functions of migration 0160 alone.
 */

/** Why an approval cannot be answered. The page tells the first two apart, which say something of the account alone. */
export type AccountAnswerRefusal =
  | 'account_not_verified'
  | 'passkey_required'
  | 'not_found'
  | 'not_pending';

/** An approval that cannot be answered: the interaction ends, or never starts. */
export class AccountAnswerRefusedError extends Error {
  override readonly name = 'AccountAnswerRefusedError';
  readonly reason: AccountAnswerRefusal;

  constructor(reason: AccountAnswerRefusal) {
    super(`the account approval cannot be answered: ${reason}`);
    this.reason = reason;
  }
}

/** The factor did not verify the answer: nothing was approved, and the page asks again. */
export class AccountAnswerNotVerifiedError extends Error {
  override readonly name = 'AccountAnswerNotVerifiedError';
}

/** The approval a page is for, and the person whose browser session opened it. */
export interface AccountAnswer {
  readonly realmId: string;
  readonly userId: string;
  readonly approvalId: string;
}

const approverOf = ({ realmId, userId }: AccountAnswer) => ({
  realmId,
  accountId: userId,
});

/** What a factor sees of `approval`. */
const forFactor = (approval: AccountApprovalForPage): ApprovalForFactor => ({
  id: approval.id,
  realmId: approval.realmId,
  opHash: approval.opHash,
  expiresAt: approval.expiresAt,
});

/** Refuse an account that is no verified owner, which is recorded. */
async function requireVerified(
  request: FastifyRequest,
  { realmId, userId }: AccountAnswer
): Promise<void> {
  try {
    await assertVerifiedAccount(request, { realmId, userId });
  } catch (error) {
    if (error instanceof AccountNotVerifiedError)
      throw new AccountAnswerRefusedError('account_not_verified');
    throw error;
  }
}

/** The person's approval while it waits for an answer. */
export async function pendingAccountApproval(
  request: FastifyRequest,
  { realmId, userId, approvalId }: AccountAnswer
): Promise<AccountApprovalForPage> {
  const approval =
    await request.server.repositories.accountApprovals.findForPage({
      realmId,
      userId,
      id: approvalId,
    });
  if (approval === undefined) throw new AccountAnswerRefusedError('not_found');
  if (shownAccountStatus(approval, Date.now()) !== 'pending')
    throw new AccountAnswerRefusedError('not_pending');
  return approval;
}

/**
 * The challenge the person's passkey signs for the approval. What it refuses for
 * the account's sake is refused before the approval is looked up, so that answer
 * says nothing of the id.
 *
 * @throws {AccountAnswerRefusedError} when the approval cannot be answered
 */
export async function startAccountAnswer(
  request: FastifyRequest,
  factor: ApprovalFactor,
  answer: AccountAnswer
): Promise<{
  readonly challenge: ApprovalChallenge;
  readonly expiresAt: number;
}> {
  await requireVerified(request, answer);
  if ((await factor.credentialsOf(approverOf(answer))).length === 0)
    throw new AccountAnswerRefusedError('passkey_required');
  const approval = await pendingAccountApproval(request, answer);
  try {
    return {
      challenge: await factor.createChallenge(
        forFactor(approval),
        approverOf(answer)
      ),
      expiresAt: approval.expiresAt,
    };
  } catch (error) {
    // The last passkey went between the two reads.
    if (error instanceof ApprovalFactorError)
      throw new AccountAnswerRefusedError('passkey_required');
    throw error;
  }
}

/** Record the person's decision in the transaction that stores it. */
async function decide(
  request: FastifyRequest,
  { realmId, userId, approvalId }: AccountAnswer,
  type:
    | 'urn:qauth:event:user.approval_approved:v1-rc.0'
    | 'urn:qauth:event:user.approval_declined:v1-rc.0',
  write: (
    tx: Parameters<
      FastifyRequest['server']['repositories']['accountApprovals']['use']
    >[2]
  ) => Promise<AccountApprovalForPage | undefined>
): Promise<void> {
  await request.server.db.transaction(async (tx) => {
    const decided = await write(tx);
    if (decided === undefined)
      throw new AccountAnswerRefusedError('not_pending');
    await emitUserEvent(
      request,
      type,
      { approvalId, operation: decided.operationId },
      { tx, realmId, userId, actor: 'user' }
    );
  });
}

/**
 * Approve: verify the passkey's assertion, once, and store the approval.
 *
 * @throws {AccountAnswerNotVerifiedError} when the factor refused the assertion
 * @throws {AccountAnswerRefusedError} when the approval can no longer be answered
 */
export async function approveAccountApproval(
  request: FastifyRequest,
  factor: ApprovalFactor,
  answer: AccountAnswer,
  response: unknown
): Promise<void> {
  await requireVerified(request, answer);
  const approval = await pendingAccountApproval(request, answer);
  let credentialId: string;
  try {
    credentialId = await factor.verify({
      approval: forFactor(approval),
      approver: approverOf(answer),
      response,
    });
  } catch (error) {
    if (!(error instanceof ApprovalFactorError)) throw error;
    request.log.warn(
      { err: error, approvalId: approval.id, factor: factor.name },
      'an account approval was not given: the factor refused the answer'
    );
    throw new AccountAnswerNotVerifiedError();
  }
  const { realmId, userId } = answer;
  await decide(
    request,
    answer,
    'urn:qauth:event:user.approval_approved:v1-rc.0',
    (tx) =>
      request.server.repositories.accountApprovals.approve(
        { realmId, userId, id: approval.id },
        { credentialId, now: Date.now() },
        tx
      )
  );
}

/**
 * Decline for good. It asks for no passkey: it only keeps the operation from
 * running.
 *
 * @throws {AccountAnswerRefusedError} when the approval can no longer be answered
 */
export async function declineAccountApproval(
  request: FastifyRequest,
  answer: AccountAnswer
): Promise<void> {
  await requireVerified(request, answer);
  const { realmId, userId, approvalId } = answer;
  await decide(
    request,
    answer,
    'urn:qauth:event:user.approval_declined:v1-rc.0',
    (tx) =>
      request.server.repositories.accountApprovals.decline(
        { realmId, userId, id: approvalId },
        Date.now(),
        tx
      )
  );
}
