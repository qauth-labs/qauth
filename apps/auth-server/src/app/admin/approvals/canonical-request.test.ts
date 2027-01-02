import { describe, expect, it } from 'vitest';

import { approvalChallengeOf } from '../../approvals/factor';
import { opHashOf } from '../../approvals/op-hash';
import { approvalTransactionOf } from '../../approvals/webauthn-factor';
import {
  ADMIN_APPROVAL_PURPOSE,
  canonicalRequest,
  type CanonicalRequestInput,
} from './canonical-request';
import { approvalForFactor } from './engine';

/**
 * WHAT AN ADMIN APPROVAL IS BOUND TO, AS RECORDED VALUES (#1655).
 *
 * An approval filed by one version of the server is used on another during a
 * rollout, and the passkey prompt it opened is answered there. So these values
 * were recorded before the hash and the challenge moved to `app/approvals/`,
 * and a change of one is a change of the format: it raises the `rc` of the
 * identifier inside it (ADR-018 §5), and is never an update of this test alone.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const NONCE = Buffer.alloc(32, 7);
const REQUEST: CanonicalRequestInput = {
  operationId: 'keys.rotate',
  method: 'post',
  params: { realmId: REALM.toUpperCase(), keyId: 'signing-1' },
  query: { dryRun: 'false' },
  body: { algorithm: 'EdDSA', retireAfterDays: 7, note: 'Zürich 🔑' },
  realmId: REALM,
  requester: {
    kind: 'human',
    realmId: REALM,
    accountId: '0190a1b2-0000-7000-8000-000000000001',
  },
};
const APPROVER = {
  realmId: REALM,
  accountId: '0190a1b2-0000-7000-8000-000000000002',
};

describe('the recorded values of an admin approval (#1655)', () => {
  it('hashes the request to the recorded op_hash', () => {
    expect(
      opHashOf(canonicalRequest(REQUEST), NONCE).toString('base64url')
    ).toBe('XRsH0IhFvb4fWO5qKbCN22I78hvfpv0P-ymLdcV5eDU');
    expect(
      opHashOf(
        canonicalRequest({ ...REQUEST, stateVersion: '7' }),
        NONCE
      ).toString('base64url')
    ).toBe('IW6glv_KL8E4XZ5hqt6re4lqOdXOLL4Uxu_VjdnUsFQ');
  });

  it('derives the recorded challenge, and keeps it under the recorded transaction', () => {
    const approval = approvalForFactor({
      id: '7d0f3b6e-2c1a-4e5f-9a8b-0c1d2e3f4a5b',
      realmId: REALM,
      opHash: opHashOf(canonicalRequest(REQUEST), NONCE),
      expiresAt: 1_800_000_300_000,
    });
    expect(
      approvalChallengeOf(
        ADMIN_APPROVAL_PURPOSE,
        approval,
        APPROVER,
        Buffer.alloc(32, 9)
      ).toString('base64url')
    ).toBe('iI2ZsZcIOP1euEsGIGs_ssDnDoFI7waU7c4cvegSFEc');
    expect(
      approvalTransactionOf(ADMIN_APPROVAL_PURPOSE, approval, APPROVER)
    ).toBe(`${REALM}:approval:0GB8N-FOYAOr9Ht4frmpuRa31aX9MS-P0t9obVqGVao`);
  });
});
