import { randomBytes } from 'node:crypto';

import type {
  WebAuthnCeremonyState,
  WebAuthnChallengeStore,
} from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { type SoftPasskey, softPasskey } from '../../testing/soft-passkey';
import {
  ApprovalFactorError,
  type ApprovalForFactor,
  type ApprovalPurpose,
  type Approver,
} from './factor';
import {
  approvalTransactionOf,
  createWebAuthnApprovalFactor,
  WEBAUTHN_APPROVAL_FACTOR,
} from './webauthn-factor';

/**
 * The passkey factor of an approval (#623) over QAuth's own WebAuthn
 * provider and a software passkey: the rules the issue names, one by one.
 * The approval page and the engine around it are proved in
 * `approval-passkey.integration.test.ts`.
 */

const PURPOSE = 'qauth-test-approval';
const OTHER_PURPOSE = 'qauth-other-approval';
const RP_ID = 'auth.example.com';
const REALM = 'realm-1';
const OTHER_REALM = 'realm-2';
const alice: Approver = { realmId: REALM, accountId: 'alice' };
const bob: Approver = { realmId: REALM, accountId: 'bob' };

const realms: Record<
  string,
  { id: string; issuer: string; webauthnRpId: string | null }
> = {
  [REALM]: { id: REALM, issuer: `https://${RP_ID}`, webauthnRpId: null },
  [OTHER_REALM]: {
    id: OTHER_REALM,
    issuer: 'https://other.example.com',
    webauthnRpId: null,
  },
};

interface Row {
  id: string;
  realmId: string;
  userId: string;
  providerType: string;
  externalSub: string;
  credentialData: Record<string, unknown>;
  disabledAt: Date | null;
  /** Until when the passkey is new: bound after a sign-in with the password alone (#1064). */
  newUntil?: number | null;
}

function approval(
  overrides: Partial<ApprovalForFactor> = {}
): ApprovalForFactor {
  return {
    id: 'approval-a',
    realmId: REALM,
    opHash: randomBytes(32),
    expiresAt: Date.now() + 600_000,
    ...overrides,
  };
}

/** A challenge store in memory, whose `take` reads and deletes in one step. */
function memoryChallenges(): WebAuthnChallengeStore & { pending(): string[] } {
  const entries = new Map<string, WebAuthnCeremonyState>();
  return {
    async begin(transactionId, state) {
      entries.set(transactionId, structuredClone(state));
    },
    async take(transactionId) {
      const state = entries.get(transactionId);
      entries.delete(transactionId);
      return state;
    },
    pending: () => [...entries.keys()],
  };
}

/** A factor over `rows`, with the passkeys of `holders` registered as rows of their accounts. */
function setup(
  holders: readonly (Approver & { realmRpId?: string })[] = [alice, bob]
) {
  const rows: Row[] = [];
  const passkeys = new Map<string, SoftPasskey>();
  const register = (account: Approver, rpId = RP_ID) => {
    const passkey = softPasskey(rpId);
    rows.push({
      id: `row-${rows.length + 1}`,
      realmId: account.realmId,
      userId: account.accountId,
      providerType: 'webauthn',
      externalSub: passkey.credentialId,
      credentialData: { ...passkey.credentialData },
      disabledAt: null,
    });
    return passkey;
  };
  for (const holder of holders) {
    passkeys.set(
      `${holder.realmId}/${holder.accountId}`,
      register(holder, holder.realmRpId)
    );
  }
  const transactions: unknown[] = [];
  const repositories = {
    realms: {
      findById: vi.fn(async (id: string, tx?: unknown) => {
        transactions.push(tx);
        return realms[id];
      }),
    },
    userCredentials: {
      findAllByUserIdAndType: vi.fn(
        async (userId: string, type: string, tx?: unknown) => {
          transactions.push(tx);
          return rows.filter(
            (row) => row.userId === userId && row.providerType === type
          );
        }
      ),
      findByRealmProviderSub: vi.fn(
        async (realmId: string, type: string, sub: string, tx?: unknown) => {
          transactions.push(tx);
          return rows.find(
            (row) =>
              row.realmId === realmId &&
              row.providerType === type &&
              row.externalSub === sub
          );
        }
      ),
      // The admin role's read: an identifier and a disabled time, never the data.
      listIdentifiersByUserIdAndType: vi.fn(
        async (realmId: string, userId: string, type: string, tx?: unknown) => {
          transactions.push(tx);
          return rows
            .filter(
              (row) =>
                row.realmId === realmId &&
                row.userId === userId &&
                row.providerType === type
            )
            .map((row) => ({
              externalSub: row.externalSub,
              disabledAt: row.disabledAt,
            }));
        }
      ),
      updateCredentialData: vi.fn(
        async (id: string, data: Record<string, unknown>) => {
          const row = rows.find((candidate) => candidate.id === id);
          if (row !== undefined) row.credentialData = data;
        }
      ),
    },
  };
  const log = { warn: vi.fn(), info: vi.fn() };
  const challenges = memoryChallenges();
  const factorFor = (purpose: ApprovalPurpose, settledOnly = false) =>
    createWebAuthnApprovalFactor(
      { repositories, log } as unknown as Pick<
        FastifyInstance,
        'repositories' | 'log'
      >,
      { challenges, purpose, settledOnly }
    );
  const factor = factorFor(PURPOSE);
  const passkeyOf = (account: Approver): SoftPasskey => {
    const passkey = passkeys.get(`${account.realmId}/${account.accountId}`);
    if (passkey === undefined) throw new Error('no passkey');
    return passkey;
  };
  /** The browser's answer to `challenge` with `passkey`, as the page parses it. */
  const answer = (
    challenge: { challenge: string },
    passkey: SoftPasskey,
    options: { userVerified?: boolean } = {}
  ): unknown =>
    JSON.parse(
      passkey.assert({ challenge: challenge.challenge, rpId: RP_ID }, options)
    );
  return {
    factor,
    factorFor,
    rows,
    repositories,
    log,
    challenges,
    transactions,
    register,
    passkeyOf,
    answer,
  };
}

async function refusalOf(promise: Promise<unknown>): Promise<string> {
  const error = await promise.then(
    () => undefined,
    (caught: unknown) => caught
  );
  expect(error).toBeInstanceOf(ApprovalFactorError);
  return (error as Error).message;
}

afterEach(() => {
  vi.useRealTimers();
});

describe('the passkey factor of an approval (#623)', () => {
  it("approves with the approver's passkey, names its credential id, and moves its counter", async () => {
    const { factor, answer, passkeyOf, rows, repositories } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);
    expect(Buffer.from(challenge.challenge, 'base64url')).toHaveLength(32);

    const credentialId = await factor.verify({
      approval: a,
      approver: alice,
      response: answer(challenge, passkeyOf(alice)),
    });

    expect(factor.name).toBe(WEBAUTHN_APPROVAL_FACTOR);
    expect(credentialId).toBe(passkeyOf(alice).credentialId);
    expect(rows[0]?.credentialData).toMatchObject({ sign_count: 1 });
    expect(
      repositories.userCredentials.updateCredentialData
    ).toHaveBeenCalledOnce();
  });

  it('derives a new challenge each time, from a fresh nonce', async () => {
    const { factor } = setup();
    const a = approval();
    const first = await factor.createChallenge(a, alice);
    const second = await factor.createChallenge(a, alice);
    expect(first.challenge).not.toBe(second.challenge);
  });

  it('refuses an assertion without user verification', async () => {
    const { factor, answer, passkeyOf, repositories } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);

    expect(
      await refusalOf(
        factor.verify({
          approval: a,
          approver: alice,
          response: answer(challenge, passkeyOf(alice), {
            userVerified: false,
          }),
        })
      )
    ).toMatch(/user-not-verified/);
    expect(
      repositories.userCredentials.updateCredentialData
    ).not.toHaveBeenCalled();
  });

  it('refuses an assertion made for approval A as an approval of B', async () => {
    const { factor, answer, passkeyOf } = setup();
    const a = approval({ id: 'approval-a' });
    const b = approval({ id: 'approval-b' });
    const forA = await factor.createChallenge(a, alice);
    await factor.createChallenge(b, alice);
    const response = answer(forA, passkeyOf(alice));

    expect(
      await refusalOf(factor.verify({ approval: b, approver: alice, response }))
    ).toMatch(/challenge-mismatch/);
    // B's challenge is spent by the refused answer; A's still waits.
    await expect(
      factor.verify({ approval: a, approver: alice, response })
    ).resolves.toBe(passkeyOf(alice).credentialId);
  });

  it('refuses an approval whose op_hash is not the one the challenge was made from', async () => {
    const { factor, answer, passkeyOf } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);
    expect(
      await refusalOf(
        factor.verify({
          approval: { ...a, opHash: randomBytes(32) },
          approver: alice,
          response: answer(challenge, passkeyOf(alice)),
        })
      )
    ).toMatch(/challenge-unavailable/);
  });

  // #1655: the factors of two kinds of approval, over one challenge store, and
  // an approval of each that agrees in its id, realm, op_hash and approver.
  it('refuses an answer given for one purpose as an approval for another', async () => {
    const { factor, factorFor, answer, passkeyOf } = setup();
    const other = factorFor(OTHER_PURPOSE);
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);
    const given = {
      approval: a,
      approver: alice,
      response: answer(challenge, passkeyOf(alice)),
    };

    // The challenge that waits is not one of the other purpose.
    expect(await refusalOf(other.verify(given))).toMatch(
      /challenge-unavailable/
    );
    // Nor does the answer fit the one the other purpose makes.
    const otherChallenge = await other.createChallenge(a, alice);
    expect(otherChallenge.challenge).not.toBe(challenge.challenge);
    expect(await refusalOf(other.verify(given))).toMatch(/challenge-mismatch/);
    // Neither refusal spent the challenge it was given for.
    await expect(factor.verify(given)).resolves.toBe(
      passkeyOf(alice).credentialId
    );
  });

  it('refuses a reused assertion', async () => {
    const { factor, answer, passkeyOf } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);
    const response = answer(challenge, passkeyOf(alice));

    await expect(
      factor.verify({ approval: a, approver: alice, response })
    ).resolves.toBeDefined();
    expect(
      await refusalOf(factor.verify({ approval: a, approver: alice, response }))
    ).toMatch(/challenge-unavailable/);
  });

  it("refuses another account's passkey, and spends the challenge", async () => {
    const { factor, answer, passkeyOf, challenges } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);

    expect(
      await refusalOf(
        factor.verify({
          approval: a,
          approver: alice,
          response: answer(challenge, passkeyOf(bob)),
        })
      )
    ).toMatch(/another-account/);
    expect(challenges.pending()).toEqual([]);
    // The approver's own answer to the spent challenge is refused too.
    expect(
      await refusalOf(
        factor.verify({
          approval: a,
          approver: alice,
          response: answer(challenge, passkeyOf(alice)),
        })
      )
    ).toMatch(/challenge-unavailable/);
  });

  it("refuses a passkey registered in another realm, even the approver's own account's", async () => {
    // The same account id in another realm, whose passkey answers for its RP ID.
    const elsewhere: Approver = { realmId: OTHER_REALM, accountId: 'alice' };
    const { factor, answer, passkeyOf } = setup([alice, elsewhere]);
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);

    expect(
      await refusalOf(
        factor.verify({
          approval: a,
          approver: alice,
          response: answer(challenge, passkeyOf(elsewhere)),
        })
      )
    ).toMatch(/unknown-credential/);
  });

  it('refuses a disabled passkey, and offers none to an account with no live one', async () => {
    const { factor, answer, passkeyOf, rows } = setup();
    const a = approval();
    const challenge = await factor.createChallenge(a, alice);
    for (const row of rows) row.disabledAt = new Date();

    expect(
      await refusalOf(
        factor.verify({
          approval: a,
          approver: alice,
          response: answer(challenge, passkeyOf(alice)),
        })
      )
    ).toMatch(/disabled-credential/);
    expect(await refusalOf(factor.createChallenge(a, alice))).toMatch(
      /holds no passkey/
    );
    expect(await factor.credentialsOf(alice)).toEqual([]);
  });

  it('takes no passkey that is new where only a settled one counts, and takes it once its window is over (#1665)', async () => {
    const { factor, factorFor, rows, passkeyOf, answer } = setup([alice]);
    const settled = factorFor(PURPOSE, true);
    const target = approval();
    const [row] = rows;
    if (row === undefined) throw new Error('no passkey');
    row.newUntil = Date.now() + 60_000;
    expect(await settled.credentialsOf(alice)).toEqual([]);
    expect(await refusalOf(settled.createChallenge(target, alice))).toContain(
      'holds no passkey'
    );
    // The admin's factor leaves that to the two-admin rule.
    expect(await factor.credentialsOf(alice)).toEqual([row.externalSub]);

    // A passkey that turns new between the challenge and its answer.
    row.newUntil = null;
    const challenge = await settled.createChallenge(target, alice);
    row.newUntil = Date.now() + 60_000;
    expect(
      await refusalOf(
        settled.verify({
          approval: target,
          approver: alice,
          response: answer(challenge, passkeyOf(alice)),
        })
      )
    ).toContain('new-credential');

    row.newUntil = Date.now() - 1;
    expect(await settled.credentialsOf(alice)).toEqual([row.externalSub]);
    const again = await settled.createChallenge(target, alice);
    await expect(
      settled.verify({
        approval: target,
        approver: alice,
        response: answer(again, passkeyOf(alice)),
      })
    ).resolves.toBe(row.externalSub);
  });

  it('makes no challenge for an account with no passkey of its realm', async () => {
    const { factor } = setup([bob]);
    expect(await refusalOf(factor.createChallenge(approval(), alice))).toMatch(
      /holds no passkey/
    );
  });

  it("makes no challenge for a passkey created under another RP ID than the realm's", async () => {
    const { factor, passkeyOf } = setup([
      { ...alice, realmRpId: 'old.example.com' },
    ]);
    expect(await refusalOf(factor.createChallenge(approval(), alice))).toMatch(
      /holds no passkey/
    );
    // The eligibility reads cannot see the RP ID (the admin role reads no
    // credential data): they name the passkey, which then gets no challenge.
    expect(await factor.credentialsOf(alice)).toEqual([
      passkeyOf(alice).credentialId,
    ]);
  });

  it('takes no answer once the approval has expired', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const { factor, answer, passkeyOf } = setup();
    const a = approval({ expiresAt: Date.now() + 10_000 });
    const challenge = await factor.createChallenge(a, alice);
    const response = answer(challenge, passkeyOf(alice));
    vi.setSystemTime(a.expiresAt);

    expect(
      await refusalOf(factor.verify({ approval: a, approver: alice, response }))
    ).toMatch(/challenge-unavailable/);
  });

  it('refuses an answer that names no credential, and spends the challenge', async () => {
    const { factor, challenges } = setup();
    const a = approval();
    await factor.createChallenge(a, alice);
    expect(challenges.pending()).toEqual([
      approvalTransactionOf(PURPOSE, a, alice),
    ]);

    for (const response of [
      undefined,
      null,
      'text',
      [],
      { id: '' },
      { id: 7 },
    ]) {
      expect(
        await refusalOf(
          factor.verify({ approval: a, approver: alice, response })
        )
      ).toMatch(/malformed-response/);
    }
    expect(challenges.pending()).toEqual([]);
  });

  it('keeps the ceremony of each approval, purpose and approver apart', () => {
    const a = approval();
    expect(approvalTransactionOf(PURPOSE, a, alice)).toMatch(
      new RegExp(`^${REALM}:approval:`)
    );
    expect(approvalTransactionOf(PURPOSE, a, alice)).not.toBe(
      approvalTransactionOf(PURPOSE, a, bob)
    );
    expect(approvalTransactionOf(PURPOSE, a, alice)).not.toBe(
      approvalTransactionOf(PURPOSE, { ...a, id: 'approval-b' }, alice)
    );
    expect(approvalTransactionOf(PURPOSE, a, alice)).not.toBe(
      approvalTransactionOf(OTHER_PURPOSE, a, alice)
    );
    expect(approvalTransactionOf(PURPOSE, a, alice)).not.toBe(
      approvalTransactionOf(PURPOSE, { ...a, opHash: randomBytes(32) }, alice)
    );
  });

  it("names an account's passkeys, and whether one is registered to it, in the caller's transaction", async () => {
    const { factor, passkeyOf, transactions, repositories } = setup();
    const tx = { transaction: 'admin-handler' } as never;

    expect(await factor.credentialsOf(alice, { tx })).toEqual([
      passkeyOf(alice).credentialId,
    ]);
    expect(
      await factor.isRegisteredTo(passkeyOf(alice).credentialId, alice, { tx })
    ).toBe(true);
    expect(
      await factor.isRegisteredTo(passkeyOf(bob).credentialId, alice, { tx })
    ).toBe(false);
    expect(
      await factor.isRegisteredTo(passkeyOf(alice).credentialId, {
        ...alice,
        realmId: OTHER_REALM,
      })
    ).toBe(false);
    expect(transactions.slice(0, 3)).toEqual([tx, tx, tx]);
    // Only through the columns the admin role may read: the admin API's
    // approval list runs these reads on it.
    expect(
      repositories.userCredentials.findAllByUserIdAndType
    ).not.toHaveBeenCalled();
    expect(
      repositories.userCredentials.findByRealmProviderSub
    ).not.toHaveBeenCalled();
    expect(repositories.realms.findById).not.toHaveBeenCalled();
  });
});
