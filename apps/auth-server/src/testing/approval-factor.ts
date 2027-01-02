import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

import { ADMIN_APPROVAL_PURPOSE } from '../app/admin/approvals/canonical-request';
import {
  type ApprovalAssertion,
  type ApprovalChallenge,
  approvalChallengeOf,
  type ApprovalFactor,
  ApprovalFactorError,
  type ApprovalForFactor,
  type Approver,
} from '../app/approvals/factor';

/**
 * TEST SUPPORT — the test-only approval factor (#512).
 *
 * It stands in for the passkey factor (#623, `webauthn-factor.ts`) in tests,
 * and never reaches a production server (`production-reach.test.ts`): one credential per
 * account, whose "signature" is an HMAC under a key only this factor and its
 * authenticator hold. It keeps the passkey factor's rules: a challenge is
 * derived from the approval's `op_hash` (`approvalChallengeOf`) and made for
 * one approval and one approver, it is answered once, and an answer verifies
 * only for the approval and approver it was made for, and only while the
 * approval's `op_hash` is the one the challenge was derived from: the
 * challenge is derived again at verify time, as a passkey factor checks the
 * challenge the authenticator signed against the one it expects.
 *
 * Its answer comes in two shapes: the bare {@link TestApprovalResponse} the
 * admin API's tests hand to the engine, and the `PublicKeyCredential.toJSON()`
 * shape of a WebAuthn assertion the approval page (#617) receives, which
 * carries the same three values: the challenge in its client data, the
 * credential id as its `id`, and the signature.
 *
 * Built only in a test run, where Vitest sets `VITEST` or `NODE_ENV` is
 * `test`, and never under `NODE_ENV=production`: a process that is not a
 * test, a production one or one whose `NODE_ENV` is unset, can never approve
 * with it.
 */

/** What the test authenticator answers a challenge with. */
export interface TestApprovalResponse {
  readonly challenge: string;
  readonly credentialId: string;
  readonly signature: string;
}

/** The test factor and the authenticator that answers its challenges. */
export interface TestApprovalFactor {
  readonly factor: ApprovalFactor;
  /**
   * Answer `challenge` with `approver`'s credential, as its authenticator
   * would: its own, or `credentialId`, one {@link register} gave it too.
   */
  answer(
    challenge: ApprovalChallenge,
    approver: Approver,
    credentialId?: string
  ): TestApprovalResponse;
  /**
   * The same answer as a WebAuthn assertion, `PublicKeyCredential.toJSON()`
   * as a JSON string: what a browser posts to the approval step (#617).
   */
  assertion(
    challenge: ApprovalChallenge,
    approver: Approver,
    credentialId?: string
  ): string;
  /** The credential id the authenticator holds for `approver`. */
  credentialOf(approver: Approver): string;
  /**
   * Register `credentialId` to `account` too, as one passkey can be
   * registered to two accounts (#521): `account` may answer with it, and the
   * factor says it is registered to both.
   */
  register(account: Approver, credentialId: string): void;
}

/** A member of `value` read as an object, or `undefined`. */
function member(value: unknown, name: string): unknown {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)[name]
    : undefined;
}

/**
 * The three values of an answer in either shape, or `null` when it is
 * neither: a WebAuthn assertion carries the challenge in its client data,
 * the credential id, base64url-encoded, as its `id`, and the signature.
 */
function responseOf(response: unknown): Partial<TestApprovalResponse> | null {
  if (member(response, 'type') !== 'public-key') {
    return typeof response === 'object' && response !== null
      ? (response as Partial<TestApprovalResponse>)
      : null;
  }
  const id = member(response, 'id');
  const clientData = member(member(response, 'response'), 'clientDataJSON');
  const signature = member(member(response, 'response'), 'signature');
  if (typeof id !== 'string' || typeof clientData !== 'string') return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(clientData, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (member(parsed, 'type') !== 'webauthn.get') return null;
  const challenge = member(parsed, 'challenge');
  return {
    ...(typeof challenge === 'string' ? { challenge } : {}),
    credentialId: Buffer.from(id, 'base64url').toString('utf8'),
    ...(typeof signature === 'string' ? { signature } : {}),
  };
}

/** Build a test factor of the admin API's approvals, with a key of its own. */
export function createTestApprovalFactor(): TestApprovalFactor {
  const testRun =
    process.env['VITEST'] !== undefined || process.env['NODE_ENV'] === 'test';
  if (process.env['NODE_ENV'] === 'production' || !testRun) {
    throw new Error(
      'The test approval factor is built only in a test run, and never built in production'
    );
  }
  const key = randomBytes(32);
  const challenges = new Map<
    string,
    { readonly challenge: string; readonly nonce: Buffer; used: boolean }
  >();
  const slot = (approval: ApprovalForFactor, approver: Approver) =>
    JSON.stringify([approval.id, approver.realmId, approver.accountId]);
  const credentialOf = (approver: Approver) =>
    `test-credential:${approver.accountId}`;
  const accountKey = (account: Approver) =>
    JSON.stringify([account.realmId, account.accountId]);
  const registered = new Map<string, Set<string>>();
  const holds = (account: Approver, credentialId: string) =>
    credentialId === credentialOf(account) ||
    (registered.get(accountKey(account))?.has(credentialId) ?? false);
  const sign = (challenge: string, credentialId: string) =>
    createHmac('sha256', key)
      .update(`${challenge}.${credentialId}`)
      .digest('base64url');

  const factor: ApprovalFactor = {
    name: 'test',
    async createChallenge(approval, approver) {
      const nonce = randomBytes(32);
      const challenge = approvalChallengeOf(
        ADMIN_APPROVAL_PURPOSE,
        approval,
        approver,
        nonce
      ).toString('base64url');
      challenges.set(slot(approval, approver), {
        challenge,
        nonce,
        used: false,
      });
      return { challenge };
    },
    async verify(assertion: ApprovalAssertion) {
      const response = responseOf(assertion.response);
      const stored = challenges.get(
        slot(assertion.approval, assertion.approver)
      );
      if (
        stored === undefined ||
        stored.used ||
        // Derived again from the approval as it is now: a changed op_hash
        // makes another challenge.
        approvalChallengeOf(
          ADMIN_APPROVAL_PURPOSE,
          assertion.approval,
          assertion.approver,
          stored.nonce
        ).toString('base64url') !== stored.challenge ||
        typeof response?.challenge !== 'string' ||
        response.challenge !== stored.challenge ||
        typeof response.credentialId !== 'string' ||
        !holds(assertion.approver, response.credentialId) ||
        typeof response.signature !== 'string'
      ) {
        throw new ApprovalFactorError(
          'the answer is not for a challenge of this approval'
        );
      }
      const expected = Buffer.from(
        sign(response.challenge, response.credentialId)
      );
      const given = Buffer.from(response.signature);
      if (
        expected.length !== given.length ||
        !timingSafeEqual(expected, given)
      ) {
        throw new ApprovalFactorError('the signature does not verify');
      }
      stored.used = true;
      return response.credentialId;
    },
    async isRegisteredTo(credentialId, account) {
      return holds(account, credentialId);
    },
    async credentialsOf(account) {
      return [
        credentialOf(account),
        ...(registered.get(accountKey(account)) ?? []),
      ];
    },
  };

  return {
    factor,
    credentialOf,
    register(account, credentialId) {
      const key = accountKey(account);
      registered.set(
        key,
        new Set([...(registered.get(key) ?? []), credentialId])
      );
    },
    answer(challenge, approver, credentialId = credentialOf(approver)) {
      return {
        challenge: challenge.challenge,
        credentialId,
        signature: sign(challenge.challenge, credentialId),
      };
    },
    assertion(challenge, approver, credentialId = credentialOf(approver)) {
      const id = Buffer.from(credentialId, 'utf8').toString('base64url');
      const clientData = JSON.stringify({
        type: 'webauthn.get',
        challenge: challenge.challenge,
        origin: 'https://test.invalid',
      });
      return JSON.stringify({
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: Buffer.from(clientData, 'utf8').toString('base64url'),
          authenticatorData: Buffer.alloc(37).toString('base64url'),
          signature: sign(challenge.challenge, credentialId),
        },
        clientExtensionResults: {},
      });
    },
  };
}
