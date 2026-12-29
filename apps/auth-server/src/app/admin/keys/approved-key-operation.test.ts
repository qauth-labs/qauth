import {
  keyRetirementOperation,
  keyRotationOperation,
  OperationApprovalError,
  operationDigest,
} from '@qauth-labs/fastify-plugin-signer';
import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  type AuthorizedOperationGrant,
  AuthorizedOperationRefusedError,
  issueAuthorizedOperation,
  retireAuthorizedOperation,
} from '../authorized-operation';
import type { AdminCaller, AdminTransaction } from '../pipeline';
import {
  approvedKeyRetirement,
  approvedKeyRotation,
} from './approved-key-operation';

/**
 * The approval a key change of the admin API runs under (#1510): only the
 * pipeline's capability makes one, it covers exactly the approved change, and
 * it works once.
 */

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const OTHER_REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
const ADMIN_REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e00';
const ADMIN = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6eaa';
const APPROVAL = '0192a000-0000-7000-8000-000000000001';
const KID = 'kid-1';

const caller = {
  userId: ADMIN,
  kind: 'human',
  issuerRealm: { id: ADMIN_REALM },
  targetRealm: { id: REALM },
} as unknown as AdminCaller;

const capability = (
  operationId: string,
  overrides: Partial<AuthorizedOperationGrant> = {}
) =>
  issueAuthorizedOperation({
    request: {} as FastifyRequest,
    transaction: {} as AdminTransaction,
    caller,
    operationId,
    effects: ['key-custody'],
    permissions: ['keys.security'],
    approvalId: APPROVAL,
    adminToken: {
      issuer: 'https://auth.example.test',
      clientId: 'console',
      jkt: 'thumbprint',
    },
    params: { realmId: REALM, kid: KID },
    body: null,
    ...overrides,
  });

const unmoved = () => vi.fn(async () => undefined);

describe('the approval of a key change of the admin API (#1510)', () => {
  it('accepts exactly the retirement of the approved key, and once', async () => {
    const check = unmoved();
    const approval = approvedKeyRetirement(capability('keys.retire'), check);
    expect(approval).toMatchObject({
      id: APPROVAL,
      operation: 'keys.retire',
      requester: { kind: 'human', realmId: ADMIN_REALM, accountId: ADMIN },
    });
    const digest = operationDigest(
      keyRetirementOperation({
        realmId: REALM,
        kid: KID,
        requester: approval.requester,
        nonce: approval.nonce,
      })
    );

    await expect(approval.consume(digest, {})).resolves.toBeUndefined();
    expect(check).toHaveBeenCalledOnce();
    await expect(approval.consume(digest, {})).rejects.toThrow(
      OperationApprovalError
    );
  });

  it.each([
    ['another key', { realmId: REALM, kid: 'kid-2' }],
    ['another realm', { realmId: OTHER_REALM, kid: KID }],
  ])(
    'refuses the retirement of %s, before it checks anything',
    async (_what, change) => {
      const check = unmoved();
      const approval = approvedKeyRetirement(capability('keys.retire'), check);
      const digest = operationDigest(
        keyRetirementOperation({
          ...change,
          requester: approval.requester,
          nonce: approval.nonce,
        })
      );

      await expect(approval.consume(digest, {})).rejects.toThrow(
        OperationApprovalError
      );
      await expect(approval.consume(Buffer.alloc(0), {})).rejects.toThrow(
        OperationApprovalError
      );
      expect(check).not.toHaveBeenCalled();
    }
  );

  it('accepts exactly the rotation of the approved key’s purpose', async () => {
    const purposeOf = vi.fn(() => 'token_signing' as const);
    const approval = approvedKeyRotation(
      capability('keys.rotate'),
      purposeOf,
      unmoved()
    );
    expect(purposeOf).toHaveBeenCalledExactlyOnceWith(KID);
    const digestOf = (purpose: 'token_signing' | 'event_signing') =>
      operationDigest(
        keyRotationOperation({
          realmId: REALM,
          purpose,
          requester: approval.requester,
          nonce: approval.nonce,
        })
      );

    await expect(
      approval.consume(digestOf('event_signing'), {})
    ).rejects.toThrow(OperationApprovalError);
    await expect(
      approval.consume(digestOf('token_signing'), {})
    ).resolves.toBeUndefined();
  });

  it('passes the refusal of a key that moved on, and stays used', async () => {
    const approval = approvedKeyRetirement(
      capability('keys.retire'),
      async () => {
        throw new PreconditionFailedError({ operation: 'keys.retire' });
      }
    );
    const digest = operationDigest(
      keyRetirementOperation({
        realmId: REALM,
        kid: KID,
        requester: approval.requester,
        nonce: approval.nonce,
      })
    );

    await expect(approval.consume(digest, {})).rejects.toThrow(
      PreconditionFailedError
    );
    await expect(approval.consume(digest, {})).rejects.toThrow(
      OperationApprovalError
    );
  });

  it('is made from no capability of the other operation, of another effect, forged, retired or spent', () => {
    expect(() =>
      approvedKeyRetirement(capability('keys.rotate'), unmoved())
    ).toThrow(OperationApprovalError);
    expect(() =>
      approvedKeyRotation(
        capability('keys.retire'),
        () => 'token_signing',
        unmoved()
      )
    ).toThrow(OperationApprovalError);

    const forged = { ...capability('keys.retire') } as ReturnType<
      typeof capability
    >;
    const otherEffect = capability('keys.retire', {
      effects: ['bulk-revocation'],
    });
    const retired = capability('keys.retire');
    retireAuthorizedOperation(retired);
    const spent = capability('keys.retire');
    approvedKeyRetirement(spent, unmoved());
    for (const operation of [forged, otherEffect, retired, spent]) {
      expect(() => approvedKeyRetirement(operation, unmoved())).toThrow(
        AuthorizedOperationRefusedError
      );
    }
  });
});
