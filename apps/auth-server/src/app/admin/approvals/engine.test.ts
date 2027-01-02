import { ForbiddenError, NotFoundError } from '@qauth-labs/shared-errors';
import { APPROVAL_PAGE_PATH_PREFIX as CONTRACT_APPROVAL_PAGE_PATH_PREFIX } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, type Mock, vi } from 'vitest';

import {
  type ApprovalFactor,
  ApprovalFactorError,
} from '../../approvals/factor';
import {
  APPROVAL_PAGE_PATH_PREFIX,
  approvalTheApproverMayRead,
  completeApproval,
  denyApproval,
  startApproval,
} from './engine';

/**
 * A SERVICE ACCOUNT CANNOT APPROVE (#522, ADR-019 Decision 7), at the
 * approval engine, over fake repositories: whatever its grants give, a
 * service account signed in on the approval page (it has no credential to
 * sign in with) is answered as if the approval did not exist, gives no
 * approval and declines none. The factor is never asked for a challenge.
 */

const OPERATOR = '01900000-0000-7000-8000-00000000000a';
const ISSUER = 'https://auth.example.com';
const ROBOT = '01900000-0000-7000-8000-000000000003';
const PERSON = '01900000-0000-7000-8000-000000000001';
const APPROVAL_ID = '01900000-0000-7000-8000-0000000000e1';
const NOW = 1_800_000_000_000;

const operatorRealm = {
  id: OPERATOR,
  name: 'master',
  enabled: true,
  isOperator: true,
  issuer: ISSUER,
};

/** A pending approval of a person's request, which needs a second admin. */
function pendingApproval() {
  return {
    id: APPROVAL_ID,
    realmId: OPERATOR,
    requesterKind: 'human' as const,
    requesterRealmId: OPERATOR,
    requesterId: PERSON,
    operationId: 'keys.rotate',
    method: 'POST',
    params: { realmId: OPERATOR },
    query: {},
    display: {
      operation: 'keys.rotate',
      title: 'Rotate the keys',
      fields: [],
      reason: null,
    },
    opHash: Buffer.alloc(32, 1),
    nonce: Buffer.alloc(32, 2),
    reason: null,
    classification: {
      class: 'security',
      effects: ['key-operation'],
      permissions: [],
    },
    approvalsRequired: 2,
    approvals: [
      {
        approverRealmId: OPERATOR,
        approverId: PERSON,
        credentialId: 'passkey-1',
        factor: 'test',
        approvedAt: NOW - 1000,
      },
    ],
    status: 'pending' as const,
    createdAt: NOW - 60_000,
    expiresAt: NOW + 240_000,
    usedAt: null,
  };
}

/** The account's grant: security-admin on every realm, made long before the request. */
const GRANT = {
  id: 'grant-1',
  userId: ROBOT,
  builtInRole: 'security-admin',
  roleId: null,
  targetRealmId: null,
  createdBy: null,
  createdAt: 0,
  revokedAt: null,
  lastSecurityChangeAt: 0,
};

/**
 * A server whose operator realm holds the account {@link ROBOT} with a
 * security-admin grant on every realm: a service account's, or, for the
 * control case, a person's.
 */
function server(
  options: { serviceAccount: boolean } = { serviceAccount: true }
) {
  const addApproval = vi.fn();
  const deny = vi.fn();
  const fastify = {
    log: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    db: {
      transaction: vi.fn(async (work: (tx: unknown) => unknown) => work({})),
    },
    repositories: {
      // The approval page's reads and writes (#617), through migration 0093's functions.
      adminApprovals: {
        findForApprover: vi.fn(async (realmId: string, id: string) =>
          realmId === OPERATOR && id === APPROVAL_ID
            ? pendingApproval()
            : undefined
        ),
        addApprovalAsApprover: addApproval,
        denyAsApprover: deny,
      },
      adminAuditLog: { appendApprovalDecision: vi.fn() },
      realms: {
        findById: vi.fn(async (id: string) =>
          id === OPERATOR ? operatorRealm : undefined
        ),
        findByIssuer: vi.fn(async (issuer: string) =>
          issuer === ISSUER ? operatorRealm : undefined
        ),
      },
      users: {
        findById: vi.fn(async (realmId: string, id: string) =>
          realmId === OPERATOR && id === ROBOT
            ? {
                id: ROBOT,
                realmId: OPERATOR,
                enabled: true,
                notValidBefore: null,
                createdAt: 0,
                isServiceAccount: options.serviceAccount,
              }
            : undefined
        ),
      },
      serviceAccounts: {
        findByUser: vi.fn(async (realmId: string, userId: string) =>
          options.serviceAccount && realmId === OPERATOR && userId === ROBOT
            ? {
                id: 'sa-1',
                realmId: OPERATOR,
                name: 'ci',
                userId: ROBOT,
                clientId: 'client-row-1',
                enabled: true,
              }
            : undefined
        ),
      },
      oauthClients: {
        findById: vi.fn(async () => ({
          id: 'client-row-1',
          clientId: 'ci',
          enabled: true,
          suspended: false,
          tokenEndpointAuthMethod: 'private_key_jwt',
        })),
      },
      adminGrants: {
        listLive: vi.fn(async () => [{ grant: GRANT, role: null }]),
        listByUser: vi.fn(async () => [GRANT]),
      },
    },
  };
  return { fastify: fastify as unknown as FastifyInstance, addApproval, deny };
}

function factor(): ApprovalFactor & {
  createChallenge: ReturnType<typeof vi.fn>;
} {
  return {
    name: 'test',
    createChallenge: vi.fn(async () => ({ challenge: 'challenge' })),
    verify: vi.fn(async () => 'passkey-robot'),
    isRegisteredTo: vi.fn(async () => false),
    credentialsOf: vi.fn(async () => ['passkey-robot']),
  };
}

const decision = {
  realmId: OPERATOR,
  approvalId: APPROVAL_ID,
  approver: { realmId: OPERATOR, accountId: ROBOT },
  sessionIssuedAtMs: NOW,
};

describe('a service account at the approval engine (#522)', () => {
  // The control: the same account and grant, were they a person's, would be
  // asked for the factor's challenge, so the refusals below are the service
  // account's alone.
  it("asks a person's account with the same grant for a challenge", async () => {
    const { fastify } = server({ serviceAccount: false });
    const test = factor();
    await expect(
      startApproval(fastify, test, decision, { now: () => NOW })
    ).resolves.toMatchObject({ challenge: { challenge: 'challenge' } });
    expect(test.createChallenge).toHaveBeenCalledOnce();
  });

  it('cannot begin an approval: the factor is never asked for a challenge', async () => {
    const { fastify } = server();
    const test = factor();
    await expect(
      startApproval(fastify, test, decision, { now: () => NOW })
    ).rejects.toThrow(NotFoundError);
    expect(test.createChallenge).not.toHaveBeenCalled();
  });

  it('cannot give an approval, nor decline one', async () => {
    const { fastify, addApproval, deny } = server();
    const test = factor();
    await expect(
      completeApproval(
        fastify,
        test,
        { ...decision, response: {} },
        { now: () => NOW }
      )
    ).rejects.toThrow(NotFoundError);
    await expect(
      denyApproval(fastify, decision, { now: () => NOW })
    ).rejects.toThrow(NotFoundError);
    expect(test.verify).not.toHaveBeenCalled();
    expect(addApproval).not.toHaveBeenCalled();
    expect(deny).not.toHaveBeenCalled();
  });
});

describe('a factor that holds no credential of the approver (#623)', () => {
  it('refuses the start as one the approver may not give, and nothing else', async () => {
    const { fastify } = server({ serviceAccount: false });
    const test = factor();
    test.createChallenge.mockRejectedValueOnce(
      new ApprovalFactorError('no passkey')
    );
    await expect(
      startApproval(fastify, test, decision, { now: () => NOW })
    ).rejects.toThrow(ForbiddenError);
    // Any other failure of the factor is the server's, and is thrown as it came.
    const fault = new Error('redis is down');
    test.createChallenge.mockRejectedValueOnce(fault);
    await expect(
      startApproval(fastify, test, decision, { now: () => NOW })
    ).rejects.toBe(fault);
  });

  it('asks the factor with the approval it may take answers until', async () => {
    const { fastify } = server({ serviceAccount: false });
    const test = factor();
    await startApproval(fastify, test, decision, { now: () => NOW });
    expect(test.createChallenge).toHaveBeenCalledWith(
      expect.objectContaining({
        id: APPROVAL_ID,
        expiresAt: expect.any(Number),
      }),
      decision.approver
    );
  });
});

describe('the approval page path (#617)', () => {
  it("is the Interaction API contract's", () => {
    expect(APPROVAL_PAGE_PATH_PREFIX).toBe(CONTRACT_APPROVAL_PAGE_PATH_PREFIX);
  });
});

describe('the approval page reads an approval as the admin API would (#617)', () => {
  const OTHER = '01900000-0000-7000-8000-000000000002';
  const entryOf = (approverId: string) => ({
    approverRealmId: OPERATOR,
    approverId,
    credentialId: `passkey-${approverId}`,
    factor: 'test',
    approvedAt: NOW - 500,
  });
  const storedAs = (
    fastify: FastifyInstance,
    overrides: Record<string, unknown>
  ) =>
    (
      fastify.repositories.adminApprovals.findForApprover as Mock
    ).mockResolvedValueOnce({
      ...pendingApproval(),
      ...overrides,
    });

  it('reads an approval its account may give an approval, or gave one', async () => {
    const pending = server({ serviceAccount: false });
    await expect(
      approvalTheApproverMayRead(pending.fastify, decision)
    ).resolves.toMatchObject({
      id: APPROVAL_ID,
    });

    const given = server({ serviceAccount: false });
    storedAs(given.fastify, {
      approvals: [entryOf(PERSON), entryOf(ROBOT)],
      status: 'approved',
    });
    await expect(
      approvalTheApproverMayRead(given.fastify, decision)
    ).resolves.toMatchObject({
      id: APPROVAL_ID,
    });
  });

  it('reads nothing once the other approvals filled its part, or its admin grant is gone', async () => {
    // The requester's step-up is still out, and another admin gave the second
    // approval: this account has no part left in it.
    const filled = server({ serviceAccount: false });
    storedAs(filled.fastify, { approvals: [entryOf(OTHER)] });
    await expect(
      approvalTheApproverMayRead(filled.fastify, decision)
    ).resolves.toBeUndefined();

    const revoked = server({ serviceAccount: false });
    (
      revoked.fastify.repositories.adminGrants.listLive as Mock
    ).mockResolvedValue([]);
    await expect(
      approvalTheApproverMayRead(revoked.fastify, decision)
    ).resolves.toBeUndefined();
  });

  it('reads nothing of an unknown approval, nor for a service account', async () => {
    const { fastify } = server({ serviceAccount: false });
    await expect(
      approvalTheApproverMayRead(fastify, { ...decision, approvalId: PERSON })
    ).resolves.toBeUndefined();
    await expect(
      approvalTheApproverMayRead(server().fastify, decision)
    ).resolves.toBeUndefined();
  });
});
