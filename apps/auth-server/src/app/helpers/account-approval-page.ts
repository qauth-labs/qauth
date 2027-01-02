import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import {
  type AccountAnswer,
  AccountAnswerNotVerifiedError,
  type AccountAnswerRefusal,
  AccountAnswerRefusedError,
  approveAccountApproval,
  declineAccountApproval,
  pendingAccountApproval,
  startAccountAnswer,
} from '../account-approvals/answer';
import { storedAccountDisplay } from '../account-approvals/display';
import { interactionDisplayText } from '../approvals/display-text';
import type { ApprovalFactor } from '../approvals/factor';
import {
  ACCOUNT_APPROVAL_REASONS,
  type AccountApprovalEnding,
  type AccountApprovalReason,
  type ApprovalAnswer,
  type ApprovalPageStart,
  approvalSessionOf,
  approvalStep,
  parseAssertion,
} from './approval-step';
import {
  type InteractionDecision,
  startApprovalInteraction,
} from './interaction';
import { InteractionExpiredError } from './interaction-expired';
import type {
  ApprovalRequest,
  InteractionPersonalData,
} from './interaction-record';
import { requestRealm } from './request-realm';

/**
 * THE APPROVAL PAGE OF A PERSON'S OWN ACCOUNT OPERATION (#1665; ADR-014 Decisions
 * 15 and 17, ADR-019 Decision 7). The account API files the approval and answers
 * with its `approvalUrl`, `/approvals/account/{approvalId}` on the realm. This is
 * what `approval-page.ts` is for an admin's, over the same step of the Interaction
 * API, with the rules of `account-approvals/answer.ts`:
 *
 * 1. The start: the browser holds a session of the realm, and its account is the
 *    person. Another person's approval is refused as one that does not exist, and
 *    so is one that is decided or expired: one answer for all of them. An account
 *    that is not verified, or holds no passkey that approves, is told so, whatever
 *    the id is.
 * 2. The personal data: the operation as its renderer wrote it when it was filed.
 * 3. The answer, while the browser's active session is still the one that started
 *    it: a passkey's assertion, or a refusal. A refused assertion asks again.
 */

/** Why the page refused, for the log. */
type Refusal =
  | AccountAnswerRefusal
  | 'no_session'
  | 'session_changed'
  | 'malformed';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** `refusal` as the page may tell it: a reason only for what it says of the account. */
function refusedEnding(refusal: Refusal): AccountApprovalEnding {
  const told = (ACCOUNT_APPROVAL_REASONS as readonly string[]).includes(
    refusal
  );
  return {
    operationOf: 'account',
    result: 'refused',
    ...(told ? { reason: refusal as AccountApprovalReason } : {}),
  };
}

function logRefusal(
  request: FastifyRequest,
  refusal: Refusal,
  at: 'start' | 'answer'
): void {
  request.log.info(
    { accountApprovalRefused: refusal, at },
    'an account approval page request was refused'
  );
}

/** The approval an interaction is for, and its person. */
const answerOf = (held: ApprovalRequest): AccountAnswer => ({
  realmId: held.realmId,
  userId: held.approverId,
  approvalId: held.approvalId,
});

/** Start the page for the person's approval `approvalId` (step 1 of the module). */
export async function startAccountApprovalPage(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  approvalId: unknown
): Promise<ApprovalPageStart> {
  const { session } = await approvalSessionOf(fastify, request, reply);
  const refused = (refusal: Refusal): ApprovalPageStart => {
    logRefusal(request, refusal, 'start');
    return {
      kind: 'refused',
      signedIn: session !== null,
      account: refusedEnding(refusal),
    };
  };
  if (session === null) return refused('no_session');
  if (typeof approvalId !== 'string' || !UUID.test(approvalId))
    return refused('malformed');
  const held: ApprovalRequest = {
    realmId: session.realmId,
    approvalId: approvalId.toLowerCase(),
    approverRealmId: session.realmId,
    approverId: session.userId,
    sid: session.sid,
    sessionIssuedAtMs: session.createdAt,
    operationOf: 'account',
  };
  // With passkeys off no account can approve anything.
  const factor: ApprovalFactor | null = fastify.accountApprovalFactor;
  if (factor === null) return refused('passkey_required');
  let started: Awaited<ReturnType<typeof startAccountAnswer>>;
  try {
    started = await startAccountAnswer(request, factor, answerOf(held));
  } catch (error) {
    if (!(error instanceof AccountAnswerRefusedError)) throw error;
    return refused(error.reason);
  }
  const interaction = await startApprovalInteraction(request, reply, {
    request: held,
    step: approvalStep(
      requestRealm(request),
      started.challenge,
      started.expiresAt,
      { operationOf: 'account' }
    ),
    expiresAt: started.expiresAt,
  });
  return { kind: 'started', id: interaction.id };
}

/**
 * The operation, as the stored approval shows it (step 2 of the module): only
 * while the browser's active session is still the one that started the
 * interaction, and the approval waits for an answer.
 *
 * @throws {InteractionExpiredError} otherwise: nothing is left to decide here
 */
export async function accountApprovalPersonalData(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held: ApprovalRequest
): Promise<InteractionPersonalData> {
  const { holds } = await approvalSessionOf(fastify, request, reply, held);
  if (!holds) throw new InteractionExpiredError();
  let approval: Awaited<ReturnType<typeof pendingAccountApproval>>;
  try {
    approval = await pendingAccountApproval(request, answerOf(held));
  } catch (error) {
    if (error instanceof AccountAnswerRefusedError)
      throw new InteractionExpiredError();
    throw error;
  }
  const display = storedAccountDisplay(approval.display);
  return {
    operation: {
      id: approval.operationId,
      headline: interactionDisplayText(display.title),
      fields: display.fields.map(({ label, value, before }) => ({
        label: interactionDisplayText(label),
        value: interactionDisplayText(value),
        ...(before === undefined
          ? {}
          : { before: interactionDisplayText(before) }),
      })),
    },
    ownRequest: true,
    approvalsRequired: 1,
    approvalsGiven: 0,
  };
}

/** Decide the person's answer (step 3 of the module). `answered` learns how it ended. */
export async function decideAccountApproval(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held: ApprovalRequest,
  given: ApprovalAnswer,
  answered: (ending: AccountApprovalEnding) => void
): Promise<InteractionDecision> {
  const end = (ending: AccountApprovalEnding): InteractionDecision => {
    answered(ending);
    return { kind: 'finished' };
  };
  const refuse = (refusal: Refusal): InteractionDecision => {
    logRefusal(request, refusal, 'answer');
    return end(refusedEnding(refusal));
  };
  const { holds } = await approvalSessionOf(fastify, request, reply, held);
  if (!holds) return refuse('session_changed');
  const answer = answerOf(held);
  const factor: ApprovalFactor | null = fastify.accountApprovalFactor;
  try {
    if (given.decision === 'deny') {
      await declineAccountApproval(request, answer);
      return end({ operationOf: 'account', result: 'denied' });
    }
    if (factor === null) return refuse('passkey_required');
    try {
      await approveAccountApproval(
        request,
        factor,
        answer,
        parseAssertion(given.webauthn_response)
      );
      return end({ operationOf: 'account', result: 'approved' });
    } catch (error) {
      if (!(error instanceof AccountAnswerNotVerifiedError)) throw error;
      // The step again, with a challenge of its own: the last one is spent.
      const again = await startAccountAnswer(request, factor, answer);
      return {
        kind: 'step',
        step: approvalStep(
          requestRealm(request),
          again.challenge,
          again.expiresAt,
          { error: 'invalid_credentials', operationOf: 'account' }
        ),
        personal: {},
      };
    }
  } catch (error) {
    if (error instanceof AccountAnswerRefusedError) return refuse(error.reason);
    throw error;
  }
}
