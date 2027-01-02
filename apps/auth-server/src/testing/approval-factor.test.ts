import { randomBytes } from 'node:crypto';

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  approvalChallengeOf,
  ApprovalFactorError,
} from '../app/approvals/factor';
import { createTestApprovalFactor } from './approval-factor';

/**
 * The test-only approval factor (#512) keeps the passkey factor's rules: an
 * answer approves only the approval and the approver its challenge was made
 * for, once, and the factor is never built in production.
 */

const PURPOSE = 'qauth-test-approval';
const expiresAt = Date.now() + 600_000;
const approvalA = {
  id: 'approval-a',
  realmId: 'realm',
  opHash: randomBytes(32),
  expiresAt,
};
const approvalB = {
  id: 'approval-b',
  realmId: 'realm',
  opHash: randomBytes(32),
  expiresAt,
};
const alice = { realmId: 'realm', accountId: 'alice' };
const bob = { realmId: 'realm', accountId: 'bob' };

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('the test approval factor (#512)', () => {
  it("verifies an answer once, and names the approver's credential", async () => {
    const { factor, answer, credentialOf } = createTestApprovalFactor();
    const challenge = await factor.createChallenge(approvalA, alice);
    const response = answer(challenge, alice);
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response })
    ).resolves.toBe(credentialOf(alice));
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
  });

  it('verifies the same answer as a WebAuthn assertion, once, as the approval page receives it (#617)', async () => {
    const { factor, assertion, credentialOf } = createTestApprovalFactor();
    const challenge = await factor.createChallenge(approvalA, alice);
    const response = JSON.parse(assertion(challenge, alice)) as {
      type: string;
      response: { signature: string };
    };
    expect(response.type).toBe('public-key');
    const forged = {
      ...response,
      response: { ...response.response, signature: 'forged' },
    };
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response: forged })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response })
    ).resolves.toBe(credentialOf(alice));
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
  });

  // #617: a changed operation changes op_hash, and the old assertion fails.
  it('derives the challenge from op_hash, and refuses the answer once the approval holds another', async () => {
    const changed = { ...approvalA, opHash: randomBytes(32) };
    const nonce = randomBytes(32);
    expect(approvalChallengeOf(PURPOSE, changed, alice, nonce)).not.toEqual(
      approvalChallengeOf(PURPOSE, approvalA, alice, nonce)
    );
    expect(
      approvalChallengeOf(PURPOSE, { ...approvalA }, alice, nonce)
    ).toEqual(approvalChallengeOf(PURPOSE, approvalA, alice, nonce));

    const { factor, answer } = createTestApprovalFactor();
    const challenge = await factor.createChallenge(approvalA, alice);
    const response = answer(challenge, alice);
    await expect(
      factor.verify({ approval: changed, approver: alice, response })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
  });

  it('refuses an answer for another approval, or by another approver', async () => {
    const { factor, answer } = createTestApprovalFactor();
    const challenge = await factor.createChallenge(approvalA, alice);
    await factor.createChallenge(approvalB, alice);
    await factor.createChallenge(approvalA, bob);
    const response = answer(challenge, alice);
    await expect(
      factor.verify({ approval: approvalB, approver: alice, response })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
    await expect(
      factor.verify({ approval: approvalA, approver: bob, response })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
  });

  // #521: one passkey can be registered to two accounts, and the two-admin
  // rule refuses an approval given with one the requester holds.
  it('answers with a credential registered to the approver too, and says whose it is', async () => {
    const { factor, answer, credentialOf, register } =
      createTestApprovalFactor();
    const shared = credentialOf(alice);
    const challenge = await factor.createChallenge(approvalA, bob);
    // Not bob's until it is registered to bob.
    await expect(
      factor.verify({
        approval: approvalA,
        approver: bob,
        response: answer(challenge, bob, shared),
      })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
    register(bob, shared);
    const again = await factor.createChallenge(approvalA, bob);
    await expect(
      factor.verify({
        approval: approvalA,
        approver: bob,
        response: answer(again, bob, shared),
      })
    ).resolves.toBe(shared);
    expect(await factor.isRegisteredTo(shared, alice)).toBe(true);
    expect(await factor.isRegisteredTo(shared, bob)).toBe(true);
    expect(await factor.isRegisteredTo(credentialOf(bob), alice)).toBe(false);
    // What each could answer with (#1321): its own, and one registered to it too.
    expect(await factor.credentialsOf(alice)).toEqual([credentialOf(alice)]);
    expect(await factor.credentialsOf(bob)).toEqual([
      credentialOf(bob),
      shared,
    ]);
  });

  it('derives each challenge afresh, and refuses a forged signature', async () => {
    const { factor, answer } = createTestApprovalFactor();
    const first = await factor.createChallenge(approvalA, alice);
    const second = await factor.createChallenge(approvalA, alice);
    expect(first.challenge).not.toBe(second.challenge);
    // The first challenge was replaced by the second.
    await expect(
      factor.verify({
        approval: approvalA,
        approver: alice,
        response: answer(first, alice),
      })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
    const forged = { ...answer(second, alice), signature: 'forged' };
    await expect(
      factor.verify({ approval: approvalA, approver: alice, response: forged })
    ).rejects.toBeInstanceOf(ApprovalFactorError);
  });

  it('is never built in production', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(() => createTestApprovalFactor()).toThrow(
      /never built in production/
    );
  });

  it('is built only in a test run', () => {
    vi.stubEnv('VITEST', undefined);
    for (const mode of ['development', '', undefined]) {
      vi.stubEnv('NODE_ENV', mode);
      expect(() => createTestApprovalFactor()).toThrow(
        /built only in a test run/
      );
    }
    vi.stubEnv('NODE_ENV', 'test');
    expect(() => createTestApprovalFactor()).not.toThrow();
  });
});
