import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { resolveRpId } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { ApprovalChallenge } from '../approvals/factor';
import { resolveBrowserSession } from './browser-session';
import type { ApprovalRequest, InteractionStep } from './interaction-record';
import type { RealmRow } from './request-realm';

/**
 * THE `approval` STEP, as both kinds of approval use it: an admin's of a security
 * operation (#617, `approval-page.ts`) and a person's of an operation on their own
 * account (#1665, `account-approval-page.ts`). Each has its own engine. What they
 * share is here: the step, how it ends, and the browser session that answers it.
 */

/** The step's URN. */
export const APPROVAL_STEP = stepUrn('approval');

/** How an approval's interaction ended, as its end page tells it. */
export const APPROVAL_RESULTS = [
  'approved',
  'denied',
  'cancelled',
  'refused',
] as const;

export type ApprovalResult = (typeof APPROVAL_RESULTS)[number];

/**
 * Why the approval of an account operation was refused, where the page says it:
 * both speak of the person's own account, and of no approval.
 */
export const ACCOUNT_APPROVAL_REASONS = [
  'account_not_verified',
  'passkey_required',
] as const;

export type AccountApprovalReason = (typeof ACCOUNT_APPROVAL_REASONS)[number];

/** How the approval of an account operation ended. */
export interface AccountApprovalEnding {
  readonly operationOf: 'account';
  readonly result: ApprovalResult;
  readonly reason?: AccountApprovalReason;
}

/** How an approval ended: an admin's by its result alone. */
export type ApprovalEnding = ApprovalResult | AccountApprovalEnding;

/** What opening an approval's URL did. */
export type ApprovalPageStart =
  | { readonly kind: 'started'; readonly id: string }
  | {
      readonly kind: 'refused';
      readonly signedIn: boolean;
      /** For a person's own account operation, how it is told. */
      readonly account?: AccountApprovalEnding;
    };

/** An answer to the `approval` step, as the step grammar read it. */
export interface ApprovalAnswer {
  readonly decision: 'approve' | 'deny';
  readonly webauthn_response?: string;
}

/** The longest ceremony the step offers: the approval's own lifetime, five minutes. */
const MAX_CEREMONY_MS = 300_000;

/** The shortest the contract allows. */
const MIN_CEREMONY_MS = 1000;

/**
 * The `approval` step for `challenge`: the WebAuthn request options, with no
 * `allowCredentials`, under the realm's RP ID, for as long as the approval
 * lasts (at most five minutes).
 */
export function approvalStep(
  realm: RealmRow,
  challenge: ApprovalChallenge,
  expiresAt: number,
  options: {
    readonly error?: 'invalid_credentials';
    /** Whose operation it is, when it is the person's own: the page's words follow it. */
    readonly operationOf?: 'account';
  } = {}
): InteractionStep {
  const left = Math.trunc(expiresAt - Date.now());
  const { error, operationOf } = options;
  return {
    name: APPROVAL_STEP,
    params: {
      challenge: challenge.challenge,
      rpId: resolveRpId(realm),
      timeout: Math.min(Math.max(left, MIN_CEREMONY_MS), MAX_CEREMONY_MS),
      userVerification: 'required',
      ...(operationOf === undefined ? {} : { operationOf }),
    },
    alternatives: [],
    ...(error === undefined ? {} : { error }),
  };
}

/**
 * The browser's session as the approval page reads it: any session of the
 * realm, and whether it is still the one `held` was started with.
 */
export async function approvalSessionOf(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  held?: ApprovalRequest
) {
  const session = await resolveBrowserSession(fastify, request, reply);
  const holds =
    session !== null &&
    held !== undefined &&
    session.sid === held.sid &&
    session.realmId === held.approverRealmId &&
    session.userId === held.approverId;
  return { session, holds };
}

/** A browser's JSON assertion, or `undefined` when it is not JSON. */
export function parseAssertion(text: string | undefined): unknown {
  if (text === undefined) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}
