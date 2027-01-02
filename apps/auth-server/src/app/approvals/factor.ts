import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import type { FastifyInstance } from 'fastify';

/**
 * THE FACTOR THAT APPROVES (ADR-019 Decision 7, ADR-014 §14, issues #512 and
 * #1655).
 *
 * An approval engine does not know which factor approves. A factor makes a
 * challenge for one approver and one approval, and verifies the approver's
 * answer to it, returning the id of the credential that gave it. The engine
 * stores that id with the approval and in its audit row.
 *
 * Each kind of approval keeps its own table, request and page (the admin API's
 * are in `admin/approvals/`), and has a factor built for its own
 * {@link ApprovalPurpose}.
 *
 * The passkey factor (WebAuthn, #623, `webauthn-factor.ts`) is the only one
 * a deployment uses: a server with passkeys on (`WEBAUTHN_ENABLED`) builds
 * it, and one with passkeys off has no factor and approves nothing. The test
 * factor (`apps/auth-server/src/testing/approval-factor.ts`) is built only in
 * a test run, never under `NODE_ENV=production`, and is not part of the
 * production image or build.
 *
 * Binding: a factor's challenge is derived from the approval's `op_hash`
 * ({@link approvalChallengeOf}), with the factor's purpose, the approval id,
 * the approver and a nonce of the factor's, so an answer given for one
 * approval, for one kind of approval, or by one approver, approves nothing
 * else. A factor makes each challenge single use.
 */

/**
 * What a factor's challenges are made for: the name of one kind of approval,
 * which no other kind has. Each digest of a factor names what it is for with
 * it, in a versioned QAuth identifier (ADR-018 §5): the challenge as
 * `<purpose>-challenge/1-rc.0` ({@link approvalChallengeOf}), and the place the
 * passkey factor keeps a waiting challenge in as `<purpose>-ceremony/1-rc.0`.
 * So an answer given for one kind of approval never serves another kind.
 */
export type ApprovalPurpose = `qauth-${string}`;

/** The account that approves, of the realm it lives in. */
export interface Approver {
  /** The realm the approver's account lives in. */
  readonly realmId: string;
  readonly accountId: string;
}

/** What a factor sees of the approval it makes a challenge for. */
export interface ApprovalForFactor {
  readonly id: string;
  /** The realm the operation acts on. */
  readonly realmId: string;
  /** SHA-256 of the approved request with the server's nonce (`opHashOf`). */
  readonly opHash: Buffer;
  /**
   * When the approval expires, epoch milliseconds: a factor takes no answer
   * after it.
   */
  readonly expiresAt: number;
}

/**
 * The transaction a factor's reads run in: inside an admin handler, the
 * handler's, which every repository call there must pass (#517).
 */
export type ApprovalFactorTransaction = Parameters<
  FastifyInstance['repositories']['userCredentials']['findAllByUserIdAndType']
>[2];

/** How a factor reads what an account holds. */
export interface ApprovalFactorReadOptions {
  readonly tx?: ApprovalFactorTransaction;
}

/** A challenge for the approver's credential to sign. */
export interface ApprovalChallenge {
  /** The challenge bytes, base64url, as the page hands them to the authenticator. */
  readonly challenge: string;
}

/** An approver's answer to a challenge, with what it was meant for. */
export interface ApprovalAssertion {
  readonly approval: ApprovalForFactor;
  readonly approver: Approver;
  /** The factor's own answer, such as a WebAuthn assertion. Untrusted. */
  readonly response: unknown;
}

/** A factor of the approval engine. */
export interface ApprovalFactor {
  /** Its name, stored with each approval it verified: `webauthn`, `test`. */
  readonly name: string;
  /** A fresh challenge for `approver` to answer for `approval`. */
  createChallenge(
    approval: ApprovalForFactor,
    approver: Approver
  ): Promise<ApprovalChallenge>;
  /**
   * Verify an answer to a challenge this factor made for the same approval
   * and approver, once: the challenge cannot be answered again.
   *
   * @returns the id of the credential that answered
   * @throws {ApprovalFactorError} when the answer does not verify
   */
  verify(assertion: ApprovalAssertion): Promise<string>;
  /**
   * Whether the credential `credentialId`, as {@link verify} names one, is
   * registered to `account` (#521): the two-admin rule refuses a second
   * approval given with a credential the requester's account holds too, such
   * as one passkey registered to two accounts.
   */
  isRegisteredTo(
    credentialId: string,
    account: Approver,
    read?: ApprovalFactorReadOptions
  ): Promise<boolean>;
  /**
   * The ids of the credentials `account` could answer this factor's
   * challenges with, as {@link verify} names them: the approval list
   * (`approvals.list`, #1321) judges rule 4 of the two-admin rule with them
   * before the account approves, and says so when each one is registered to
   * the requester's account, or gave the request an approval already.
   */
  credentialsOf(
    account: Approver,
    read?: ApprovalFactorReadOptions
  ): Promise<readonly string[]>;
}

/** An answer a factor refused. Its message is logged, never sent. */
export class ApprovalFactorError extends Error {
  override readonly name = 'ApprovalFactorError';
}

/**
 * The challenge a factor has an approver sign: SHA-256 over the RFC 8785 form
 * of the purpose, the approval id, its realm, its `op_hash`, the approver and
 * the factor's own nonce. A factor that cannot sign arbitrary bytes derives
 * its own challenge from this.
 */
export function approvalChallengeOf(
  purpose: ApprovalPurpose,
  approval: ApprovalForFactor,
  approver: Approver,
  nonce: Buffer
): Buffer {
  return createHash('sha256')
    .update(
      canonicalizeJson({
        purpose: `${purpose}-challenge/1-rc.0`,
        approvalId: approval.id,
        realmId: approval.realmId,
        opHash: approval.opHash.toString('base64url'),
        approver: { realmId: approver.realmId, accountId: approver.accountId },
        nonce: nonce.toString('base64url'),
      }),
      'utf8'
    )
    .digest();
}
