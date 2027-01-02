import { describe, expect, it } from 'vitest';

import { approvalChallengeOf } from './factor';

/**
 * The challenge an approver signs (#1655): each thing it binds changes it. The
 * values of an admin approval are recorded in
 * `admin/approvals/canonical-request.test.ts`.
 */

const PURPOSE = 'qauth-test-approval';
const NONCE = Buffer.alloc(32, 9);
const alice = { realmId: 'realm-1', accountId: 'alice' };
const approval = {
  id: 'approval-a',
  realmId: 'realm-1',
  opHash: Buffer.alloc(32, 1),
  expiresAt: 1_800_000_300_000,
};

type Bound = Parameters<typeof approvalChallengeOf>;

describe('the challenge of an approval (#1655)', () => {
  it('is the same for the same purpose, approval, approver and nonce', () => {
    expect(
      approvalChallengeOf(PURPOSE, { ...approval }, { ...alice }, NONCE)
    ).toEqual(approvalChallengeOf(PURPOSE, approval, alice, NONCE));
  });

  it.for<[string, Bound]>([
    ['purpose', ['qauth-other-approval', approval, alice, NONCE]],
    ['approval id', [PURPOSE, { ...approval, id: 'approval-b' }, alice, NONCE]],
    ['realm', [PURPOSE, { ...approval, realmId: 'realm-2' }, alice, NONCE]],
    [
      'op_hash',
      [PURPOSE, { ...approval, opHash: Buffer.alloc(32, 2) }, alice, NONCE],
    ],
    ['approver', [PURPOSE, approval, { ...alice, accountId: 'bob' }, NONCE]],
    [
      "approver's realm",
      [PURPOSE, approval, { ...alice, realmId: 'realm-2' }, NONCE],
    ],
    ['nonce', [PURPOSE, approval, alice, Buffer.alloc(32, 8)]],
  ])('is another one for another %s', ([, bound]) => {
    expect(approvalChallengeOf(...bound)).not.toEqual(
      approvalChallengeOf(PURPOSE, approval, alice, NONCE)
    );
  });
});
