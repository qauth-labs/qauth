import {
  buildPasswordCredentialData,
  decideVerifiedOwner,
} from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { getEventType } from '@qauth-labs/shared-events';
import { OPERATOR_VERIFICATION_METHODS } from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

// The routes name clients by the display rules (#699), whose badge window is a setting.
vi.mock('../../../config/env', () => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    NODE_ENV: 'test',
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { AccountDeletionConflictError } from '../../helpers/account-deletion-errors';
import { AccountVerificationConflictError } from '../../helpers/account-verification-errors';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import type { AdminRateLimitCheck } from '../pipeline';
import { accountEntityTag, readAccount } from './accounts';
import { maskIdentifier } from './credential-states';
import {
  type AccountDeletionState,
  accountDeletionStateVersion,
  type AccountVerificationState,
  accountVerificationStateVersion,
  USER_OPERATION_IDS,
} from './operations';
import {
  accountVerificationOf,
  accountVerificationSchema,
  deletedAccountAudit,
} from './routes';

/**
 * The account operations of the admin API (#1052, #681), without a listener:
 * the entries of `users.verify` and `users.delete` in the registry, the
 * account each `loadState` reads and the version the approval binds, what an
 * approver is shown, and the routes in the admin document. The routes behind
 * the pipeline, their approvals and their writes are exercised against real
 * containers in `admin-users-verify.integration.test.ts` and
 * `admin-users-delete.integration.test.ts`; the order of a deletion's steps
 * in `deletion.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const ADMIN = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';

const operation = () => {
  const found = OPERATION_REGISTRY.get(USER_OPERATION_IDS.verify);
  if (found === undefined) throw new Error('users.verify is not registered');
  return found;
};

interface UserRow {
  id: string;
  enabled: boolean;
  createdAt: number;
  operatorVerifiedAt: number | null;
  operatorVerifiedBy: string | null;
}

const userRow = (overrides: Partial<UserRow> = {}): UserRow => ({
  id: USER,
  enabled: true,
  createdAt: Date.UTC(2026, 10, 1),
  operatorVerifiedAt: null,
  operatorVerifiedBy: null,
  ...overrides,
});

/** A credential as `user_credential_proofs` returns it (migration 0070): nothing secret. */
const credential = (overrides: Record<string, unknown>) => ({
  isPrimary: false,
  disabledAt: null,
  identifier: null,
  proofData: {},
  ...overrides,
});

const PASSWORD = credential({
  id: 'c2',
  providerType: 'password',
  isPrimary: true,
  identifier: 'ada@example.com',
  proofData: { email_verified: false },
});
const TOTP = credential({ id: 'c1', providerType: 'totp' });

/** A request behind the pipeline, for `users.verify`'s `loadState`. */
function requestFor(
  user: UserRow | undefined,
  rows: unknown[],
  transaction?: unknown
) {
  return {
    adminPipeline: { authority: { targetRealm: { id: REALM } }, transaction },
    server: {
      repositories: {
        users: { findById: vi.fn(async () => user) },
        userCredentials: { findProofsByUserId: vi.fn(async () => rows) },
      },
    },
  } as unknown as FastifyRequest & {
    server: {
      repositories: {
        users: { findById: ReturnType<typeof vi.fn> };
        userCredentials: { findProofsByUserId: ReturnType<typeof vi.fn> };
      };
    };
  };
}

const verifyRequest = {
  method: 'POST',
  params: { realmId: REALM, userId: USER },
  query: {},
};

async function load(
  request: FastifyRequest
): Promise<AccountVerificationState> {
  const loadState = operation().loadState;
  if (loadState === undefined) throw new Error('users.verify reads no state');
  return (await loadState(request, {
    ...verifyRequest,
    body: {},
  })) as AccountVerificationState;
}

describe('users.verify in the registry (#1052)', () => {
  it('is a security operation with the effect credential-path, needing users.security', () => {
    const verify = operation();
    expect([
      verify.id,
      verify.class,
      verify.effects,
      verify.permissions,
    ]).toEqual([
      'users.verify',
      'security',
      ['credential-path'],
      ['users.security'],
    ]);
    expect(OPERATION_REGISTRY.permissions.get('users.security')?.class).toBe(
      'security'
    );
    // Every request needs the declaration: nothing classifies it lower.
    expect(verify.classify).toBeUndefined();
    expect(verify.secretMembers).toBeUndefined();
  });

  it('takes the reserved entry, which no later change may file under qauth:admin:write', () => {
    const reserved = RESERVED_OPERATIONS.find(
      (entry) => entry.id === 'users.verify'
    );
    expect(reserved).toMatchObject({ effects: ['credential-path'] });
    expect(reserved?.requestDependent).toBeUndefined();
  });

  it('records the methods the user.verified event names, and the event takes each', () => {
    const type = getEventType('urn:qauth:event:user.verified:v1-rc.0');
    expect(type).toMatchObject({ category: 'admin', security: true });
    for (const method of OPERATOR_VERIFICATION_METHODS) {
      expect(type?.data.safeParse({ method }).success).toBe(true);
    }
    expect(
      type?.data.safeParse({ method: 'operator', email: 'ada@example.com' })
        .success
    ).toBe(false);
  });
});

describe('the account users.verify meets (#1052)', () => {
  it("reads the account and its credentials in the realm, by id, with each one's proof", async () => {
    const request = requestFor(userRow(), [PASSWORD, TOTP]);
    const state = await load(request);
    // The function keys the credentials by the realm and the account.
    expect(
      request.server.repositories.userCredentials.findProofsByUserId
    ).toHaveBeenCalledWith(REALM, USER, undefined);
    expect(state).toEqual({
      userId: USER,
      createdAt: Date.UTC(2026, 10, 1),
      credentials: [
        {
          id: 'c1',
          type: 'totp',
          primary: false,
          disabled: false,
          proof: 'none',
          identifier: null,
        },
        {
          id: 'c2',
          type: 'password',
          primary: true,
          disabled: false,
          proof: 'not_proved',
          identifier: 'ada@example.com',
        },
      ],
    });
  });

  it("shows each credential's proof by its kind's row of Decision 8's table", async () => {
    const rows = [
      credential({
        id: 'c3',
        providerType: 'oidc_corp',
        proofData: { kind: 'upstream', verified: true },
      }),
      credential({
        id: 'c4',
        providerType: 'password',
        identifier: 'ada@example.com',
        proofData: { email_verified: true },
      }),
      credential({
        id: 'c5',
        providerType: 'webauthn',
        proofData: { user_verified: false },
      }),
      credential({
        id: 'c6',
        providerType: 'webauthn',
        proofData: { user_verified: true },
      }),
      credential({ id: 'c7', providerType: 'wallet' }),
      credential({ id: 'c8', providerType: 'oidc_corp' }),
      // A password row whose flag is not a boolean `true` is not confirmed.
      credential({
        id: 'c9',
        providerType: 'password',
        proofData: { email_verified: 'true' },
      }),
      // An upstream identity the account is not verified by yet, or whose
      // flag is missing, is not proved.
      credential({
        id: 'd1',
        providerType: 'oidc_corp',
        proofData: { kind: 'upstream', verified: false },
      }),
      credential({
        id: 'd2',
        providerType: 'oidc_corp',
        proofData: { kind: 'upstream' },
      }),
    ];
    const state = await load(requestFor(userRow(), rows));
    expect(state.credentials.map((entry) => [entry.id, entry.proof])).toEqual([
      ['c3', 'provider'],
      ['c4', 'proved'],
      ['c5', 'not_proved'],
      ['c6', 'proved'],
      ['c7', 'proved'],
      ['c8', 'none'],
      ['c9', 'not_proved'],
      ['d1', 'not_proved'],
      ['d2', 'not_proved'],
    ]);
  });

  it("shows the same proof as the verified-owner rule for a primary identity's full data", async () => {
    // The admin role reads only the keys of `user_credential_proofs`; for
    // well-formed data its proof agrees with `decideVerifiedOwner`.
    for (const confirmed of [true, false]) {
      const full = buildPasswordCredentialData('$argon2id$h', confirmed, 'nfc');
      const shown = await load(
        requestFor(userRow(), [
          credential({
            id: 'c1',
            providerType: 'password',
            proofData: { email_verified: full.email_verified },
          }),
        ])
      );
      const decided = decideVerifiedOwner({
        providerType: 'password',
        credentialData: full,
      });
      expect(shown.credentials[0]?.proof === 'proved').toBe(decided.verified);
    }
  });

  it('refuses an account the realm does not hold with 404', async () => {
    await expect(load(requestFor(undefined, []))).rejects.toBeInstanceOf(
      NotFoundError
    );
  });

  it('refuses a disabled account, and one an operator already verified, with 409', async () => {
    const disabled = await load(
      requestFor(userRow({ enabled: false }), [])
    ).catch((error: unknown) => error);
    expect(disabled).toBeInstanceOf(AccountVerificationConflictError);
    expect(disabled).toMatchObject({ statusCode: 409, refusal: 'disabled' });
    const verified = await load(
      requestFor(
        userRow({ operatorVerifiedAt: 1, operatorVerifiedBy: 'operator_cli' }),
        []
      )
    ).catch((error: unknown) => error);
    expect(verified).toMatchObject({
      statusCode: 409,
      refusal: 'already_verified',
    });
  });

  // As realms.policies.update's (#887): inside a handler, as when
  // approvals.create files the verification, the read holds no second
  // connection beside the handler's transaction.
  it("reads in the handler's transaction when it runs inside one", async () => {
    const tx = { id: 'handler-tx' };
    const outside = requestFor(userRow(), []);
    await load(outside);
    expect(outside.server.repositories.users.findById).toHaveBeenCalledWith(
      REALM,
      USER,
      undefined
    );
    const inside = requestFor(userRow(), [], tx);
    await load(inside);
    expect(inside.server.repositories.users.findById).toHaveBeenCalledWith(
      REALM,
      USER,
      tx
    );
    expect(
      inside.server.repositories.userCredentials.findProofsByUserId
    ).toHaveBeenCalledWith(REALM, USER, tx);
  });

  it('versions the state as an entity-tag value that changes with any credential', async () => {
    const before = await load(requestFor(userRow(), [PASSWORD]));
    const again = await load(requestFor(userRow(), [PASSWORD]));
    const added = await load(requestFor(userRow(), [PASSWORD, TOTP]));
    const version = operation().stateVersion?.(before);
    expect(version).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(accountVerificationStateVersion(again)).toBe(version);
    expect(accountVerificationStateVersion(added)).not.toBe(version);

    // An upstream identity verified after the filing changes it too.
    const upstream = (verified: boolean) =>
      credential({
        id: 'c3',
        providerType: 'oidc_corp',
        proofData: { kind: 'upstream', verified },
      });
    const unverified = await load(requestFor(userRow(), [upstream(false)]));
    const verified = await load(requestFor(userRow(), [upstream(true)]));
    expect(accountVerificationStateVersion(verified)).not.toBe(
      accountVerificationStateVersion(unverified)
    );
  });
});

describe('what an approver is shown of a verification (#1052)', () => {
  const render = (state?: AccountVerificationState) => {
    const { render: renderer } = operation();
    if (renderer === undefined) throw new Error('users.verify has no renderer');
    return renderer({
      operationId: USER_OPERATION_IDS.verify,
      ...verifyRequest,
      body: {},
      state,
    });
  };

  it('shows the account, that it is unclaimed and claimed by this, and each credential with its proof', async () => {
    const state = await load(requestFor(userRow(), [PASSWORD, TOTP]));
    const rendered = render(state);
    expect(rendered.title).toBe('Verify an account as the operator');
    const fields = Object.fromEntries(
      (rendered.fields ?? []).map((field) => [field.label, field.value])
    );
    expect(fields['account']).toBe(USER);
    expect(fields['created']).toBe('2026-11-01T00:00:00.000Z');
    expect(fields['now']).toContain('unclaimed and this claims it');
    expect(fields['effect']).toContain('email_verified is not changed');
    expect(fields['effect']).toContain('claims the account if it is unclaimed');
    expect(fields['credential password (primary)']).toBe(
      'address ada@example.com not confirmed'
    );
    expect(fields['credential totp']).toBe('proves no identity');
  });

  it('says an account with no credential has none, and caps a long list under the display limit', async () => {
    const none = render(await load(requestFor(userRow(), [])));
    expect(none.fields).toContainEqual({ label: 'credentials', value: 'none' });
    const many = Array.from({ length: 45 }, (_, index) =>
      credential({
        id: `k${String(index).padStart(2, '0')}`,
        providerType: 'webauthn',
      })
    );
    const capped = render(await load(requestFor(userRow(), many)));
    expect(capped.fields?.length).toBeLessThanOrEqual(50);
    expect(capped.fields?.at(-1)).toEqual({
      label: 'and more',
      value: '5 more credentials, not shown',
    });
  });

  it('refuses to render without the account the approval was filed against', () => {
    expect(() => render(undefined)).toThrow(/filed against/);
  });
});

const deletion = () => {
  const found = OPERATION_REGISTRY.get(USER_OPERATION_IDS.delete);
  if (found === undefined) throw new Error('users.delete is not registered');
  return found;
};

/** A request behind the pipeline, for `users.delete`'s `loadState`. */
function deletionRequestFor(
  user: (UserRow & { isServiceAccount?: boolean }) | undefined,
  rows: unknown[],
  options: {
    serviceAccount?: unknown;
    grants?: unknown[];
    /** How many agents it owns. */
    agents?: number;
    transaction?: unknown;
  } = {}
) {
  return {
    adminPipeline: {
      authority: { targetRealm: { id: REALM } },
      transaction: options.transaction,
    },
    server: {
      repositories: {
        users: { findById: vi.fn(async () => user) },
        userCredentials: { findProofsByUserId: vi.fn(async () => rows) },
        serviceAccounts: {
          findByUser: vi.fn(async () => options.serviceAccount),
        },
        adminGrants: { listByUser: vi.fn(async () => options.grants ?? []) },
        agents: { countByOwner: vi.fn(async () => options.agents ?? 0) },
      },
    },
  } as unknown as FastifyRequest & {
    server: {
      repositories: {
        users: { findById: ReturnType<typeof vi.fn> };
        serviceAccounts: { findByUser: ReturnType<typeof vi.fn> };
        adminGrants: { listByUser: ReturnType<typeof vi.fn> };
        agents: { countByOwner: ReturnType<typeof vi.fn> };
      };
    };
  };
}

const deleteRequest = {
  method: 'DELETE',
  params: { realmId: REALM, userId: USER },
  query: {},
};

async function loadDeletion(
  request: FastifyRequest,
  userId: string = USER
): Promise<AccountDeletionState> {
  const loadState = deletion().loadState;
  if (loadState === undefined) throw new Error('users.delete reads no state');
  return (await loadState(request, {
    ...deleteRequest,
    params: { realmId: REALM, userId },
    body: undefined,
  })) as AccountDeletionState;
}

describe('users.delete in the registry (#681)', () => {
  it('is a security operation with the effect credential-path, needing users.delete alone', () => {
    const remove = deletion();
    expect([
      remove.id,
      remove.class,
      remove.effects,
      remove.permissions,
    ]).toEqual([
      'users.delete',
      'security',
      ['credential-path'],
      ['users.delete'],
    ]);
    expect(OPERATION_REGISTRY.permissions.get('users.delete')?.class).toBe(
      'security'
    );
    // Every request needs the declaration: an absent account as well, so its
    // answer and its approval read as a deletion's.
    expect(remove.classify).toBeUndefined();
    expect(remove.secretMembers).toBeUndefined();
    expect(remove.selfProtecting).toBeUndefined();
    expect(remove.description).toContain('Idempotent by id');
  });

  it('takes the reserved entry, which no later change may file under qauth:admin:write', () => {
    const reserved = RESERVED_OPERATIONS.find(
      (entry) => entry.id === 'users.delete'
    );
    expect(reserved).toMatchObject({ effects: ['credential-path'] });
    expect(reserved?.requestDependent).toBeUndefined();
  });

  it('records user.deleted as an admin security event sent as RISC account-purged, and each ended session as user.session_revoked', () => {
    const deleted = getEventType('urn:qauth:event:user.deleted:v1-rc.0');
    expect(deleted).toMatchObject({
      category: 'admin',
      security: true,
      subject: 'user',
      ssf: {
        event:
          'https://schemas.openid.net/secevent/risc/event-type/account-purged',
      },
    });
    expect(deleted?.data.safeParse({}).success).toBe(true);
    expect(deleted?.data.safeParse({ email: 'ada@example.com' }).success).toBe(
      false
    );
    const revoked = getEventType(
      'urn:qauth:event:user.session_revoked:v1-rc.0'
    );
    expect(
      revoked?.data.safeParse({
        sid: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e80',
        reason: 'account_deleted',
      }).success
    ).toBe(true);
  });
});

describe('the account users.delete meets (#681)', () => {
  it('reads the account, whether it is enabled and its credentials with their proofs, in the realm', async () => {
    const request = deletionRequestFor(userRow({ enabled: false }), [
      PASSWORD,
      TOTP,
    ]);
    const state = await loadDeletion(request);
    expect(request.server.repositories.users.findById).toHaveBeenCalledWith(
      REALM,
      USER,
      undefined
    );
    expect(state).toEqual({
      userId: USER,
      account: {
        createdAt: Date.UTC(2026, 10, 1),
        enabled: false,
        credentials: [
          {
            id: 'c1',
            type: 'totp',
            primary: false,
            disabled: false,
            proof: 'none',
            maskedIdentifier: null,
          },
          {
            id: 'c2',
            type: 'password',
            primary: true,
            disabled: false,
            proof: 'not_proved',
            maskedIdentifier: 'a***m',
          },
        ],
        agents: 0,
      },
    });
  });

  it('holds no whole identifier, so neither the approval nor its digest keeps one', async () => {
    const state = await loadDeletion(
      deletionRequestFor(userRow(), [PASSWORD, TOTP])
    );
    expect(JSON.stringify(state)).not.toContain('ada@example.com');
    // Another identifier under the same mask is the same state: the approver
    // was shown the mask, and the approval binds what was shown.
    const renamed = await loadDeletion(
      deletionRequestFor(userRow(), [
        { ...PASSWORD, identifier: 'alice@example.com' },
        TOTP,
      ])
    );
    expect(accountDeletionStateVersion(renamed)).toBe(
      accountDeletionStateVersion(state)
    );
  });

  it('reads an id the realm does not hold as one absent state, whatever the case of the id', async () => {
    const unknown = await loadDeletion(deletionRequestFor(undefined, []));
    expect(unknown).toEqual({ userId: USER, account: null });
    const upper = await loadDeletion(
      deletionRequestFor(undefined, []),
      USER.toUpperCase()
    );
    expect(accountDeletionStateVersion(upper)).toBe(
      accountDeletionStateVersion(unknown)
    );
    // An absent account is no present one's version.
    const present = await loadDeletion(deletionRequestFor(userRow(), []));
    expect(accountDeletionStateVersion(present)).not.toBe(
      accountDeletionStateVersion(unknown)
    );
  });

  it("refuses a service account's account, marked or bound, with 409", async () => {
    const marked = await loadDeletion(
      deletionRequestFor({ ...userRow(), isServiceAccount: true }, [])
    ).catch((error: unknown) => error);
    expect(marked).toBeInstanceOf(AccountDeletionConflictError);
    expect(marked).toMatchObject({
      statusCode: 409,
      refusal: 'service_account',
    });
    const bound = await loadDeletion(
      deletionRequestFor(userRow(), [], { serviceAccount: { id: 'sa-1' } })
    ).catch((error: unknown) => error);
    expect(bound).toMatchObject({
      statusCode: 409,
      refusal: 'service_account',
    });
  });

  it('refuses an account that holds an admin grant not revoked, and deletes one whose grants are revoked', async () => {
    const admin = await loadDeletion(
      deletionRequestFor(userRow(), [], {
        grants: [{ id: 'g1', revokedAt: null }],
      })
    ).catch((error: unknown) => error);
    expect(admin).toMatchObject({ statusCode: 409, refusal: 'administrator' });
    const former = await loadDeletion(
      deletionRequestFor(userRow(), [], {
        grants: [{ id: 'g1', revokedAt: 1 }],
      })
    );
    expect(former.account).not.toBeNull();
  });

  it('says how many agents go with the account, which the approval binds (#1715)', async () => {
    const owner = (agents: number) =>
      loadDeletion(deletionRequestFor(userRow(), [], { agents }));
    const two = await owner(2);
    expect(two.account).toMatchObject({ agents: 2 });
    // One more since the approval was filed is another state.
    expect(accountDeletionStateVersion(await owner(3))).not.toBe(
      accountDeletionStateVersion(two)
    );
  });

  it("reads in the handler's transaction when it runs inside one", async () => {
    const tx = { id: 'handler-tx' };
    const request = deletionRequestFor(userRow(), [], { transaction: tx });
    await loadDeletion(request);
    expect(request.server.repositories.users.findById).toHaveBeenCalledWith(
      REALM,
      USER,
      tx
    );
    expect(
      request.server.repositories.serviceAccounts.findByUser
    ).toHaveBeenCalledWith(REALM, USER, tx);
    expect(
      request.server.repositories.adminGrants.listByUser
    ).toHaveBeenCalledWith(REALM, USER, tx);
    expect(
      request.server.repositories.agents.countByOwner
    ).toHaveBeenCalledWith(REALM, USER, tx);
  });
});

describe('the version of the whole account If-Match may name (#1835)', () => {
  /** A request behind the pipeline, for an account `users.get` reads whole. */
  function wholeRequestFor(
    user: Record<string, unknown> | undefined,
    {
      transaction,
      permissions = ['users.read', 'users.security', 'users.delete'],
    }: { transaction?: unknown; permissions?: string[] } = {}
  ) {
    return {
      adminPipeline: {
        authority: {
          targetRealm: { id: REALM },
          permissions: new Set(permissions),
        },
        transaction,
      },
      server: {
        repositories: {
          users: {
            findById: vi.fn(async () => user),
            findInvitations: async () => [],
          },
          userCredentials: {
            findProofsByUserId: async () => [PASSWORD],
            listSummariesByUserIds: async () => [
              {
                id: 'c2',
                userId: USER,
                providerType: 'password',
                isPrimary: true,
                disabledAt: null,
                createdAt: Date.UTC(2026, 10, 1),
                identifier: 'ada@example.com',
              },
            ],
            findImportedHashFormats: async () => new Map(),
          },
          serviceAccounts: { findByUser: async () => undefined },
          adminGrants: { listByUser: async () => [] },
          agents: { countByOwner: async () => 0 },
          userRecoveryCodes: { currentSet: async () => undefined },
          userAttributes: { listForAccount: async () => [] },
        },
      },
    } as unknown as FastifyRequest & {
      server: {
        repositories: { users: { findById: ReturnType<typeof vi.fn> } };
      };
    };
  }
  const ada = (overrides: Record<string, unknown> = {}) => ({
    ...userRow(),
    firstName: 'Ada',
    lastName: 'Lovelace',
    isServiceAccount: false,
    notValidBefore: null,
    updatedAt: Date.UTC(2026, 10, 1),
    lastLoginAt: null,
    ...overrides,
  });

  describe.each([
    { id: 'users.verify', found: operation, call: verifyRequest },
    { id: 'users.delete', found: deletion, call: deleteRequest },
  ])('$id', ({ found, call }) => {
    const entityVersion = (request: FastifyRequest) => {
      const { loadEntityVersion } = found();
      if (loadEntityVersion === undefined)
        throw new Error('the operation gives no second version');
      return loadEntityVersion(request, { ...call, body: {} });
    };

    it('is the ETag users.get answers', async () => {
      const request = wholeRequestFor(ada());
      const { state } = await readAccount(request.server, REALM, USER);
      expect(`"${await entityVersion(request)}"`).toBe(accountEntityTag(state));
    });

    it('moves with a name, which the version its approval binds does not', async () => {
      const { loadState, stateVersion } = found();
      const bound = async (request: FastifyRequest) =>
        stateVersion?.(await loadState?.(request, { ...call, body: {} }));
      const before = wholeRequestFor(ada());
      const after = wholeRequestFor(ada({ firstName: 'Augusta' }));
      expect(await entityVersion(after)).not.toBe(await entityVersion(before));
      expect(await bound(before)).toBeTypeOf('string');
      expect(await bound(after)).toBe(await bound(before));
    });

    it('is none for an id the realm does not hold', async () => {
      await expect(
        entityVersion(wholeRequestFor(undefined))
      ).resolves.toBeNull();
    });

    it('is none, and nothing is read, for a caller that may not read the account', async () => {
      const request = wholeRequestFor(ada(), {
        permissions: ['users.security', 'users.delete'],
      });
      await expect(entityVersion(request)).resolves.toBeNull();
      expect(request.server.repositories.users.findById).not.toHaveBeenCalled();
    });

    it('fails, and says no account is absent, when the read fails', async () => {
      const request = wholeRequestFor(ada());
      request.server.repositories.users.findById.mockRejectedValue(
        new Error('the database is away')
      );
      await expect(entityVersion(request)).rejects.toThrow(/is away/);
    });

    it("reads in the realm, and in the handler's transaction when it runs inside one", async () => {
      const tx = { id: 'handler-tx' };
      const request = wholeRequestFor(ada(), { transaction: tx });
      await entityVersion(request);
      expect(request.server.repositories.users.findById).toHaveBeenCalledWith(
        REALM,
        USER,
        tx
      );
    });
  });
});

describe('what an approver is shown of a deletion (#681)', () => {
  const render = (state?: AccountDeletionState) => {
    const { render: renderer } = deletion();
    if (renderer === undefined) throw new Error('users.delete has no renderer');
    return renderer({
      operationId: USER_OPERATION_IDS.delete,
      ...deleteRequest,
      body: null,
      state,
    });
  };
  const fieldsOf = (rendered: ReturnType<typeof render>) =>
    Object.fromEntries(
      (rendered.fields ?? []).map((field) => [field.label, field.value])
    );

  it('shows the account, whether it is enabled, what the deletion ends, and each credential', async () => {
    const state = await loadDeletion(
      deletionRequestFor(userRow(), [PASSWORD, TOTP])
    );
    const rendered = render(state);
    expect(rendered.title).toBe('Delete an account');
    const fields = fieldsOf(rendered);
    expect(fields['account']).toBe(USER);
    expect(fields['created']).toBe('2026-11-01T00:00:00.000Z');
    expect(fields['now']).toBe('enabled');
    expect(fields['effect']).toContain(
      'back-channel logout URI is sent a logout token'
    );
    expect(fields['effect']).toContain('cannot be undone');
    expect(fields['credential password (primary)']).toBe(
      'identifier a***m, not proved'
    );
    expect(fields['credential totp']).toBe('proves no identity');
    expect(fields['agents']).toBe('none');
    expect(JSON.stringify(rendered)).not.toContain('ada@example.com');
  });

  it('says how many agents go with the account (#1715)', async () => {
    const fields = fieldsOf(
      render(
        await loadDeletion(deletionRequestFor(userRow(), [], { agents: 3 }))
      )
    );
    expect(fields['agents']).toMatch(/^3, deleted with the account/);
  });

  it('shows an account with no identifier by its id, its creation time and its credentials', async () => {
    const passkey = credential({
      id: 'c3',
      providerType: 'webauthn',
      isPrimary: true,
      proofData: { user_verified: true },
    });
    const fields = fieldsOf(
      render(await loadDeletion(deletionRequestFor(userRow(), [passkey])))
    );
    expect(fields['account']).toBe(USER);
    expect(fields['created']).toBe('2026-11-01T00:00:00.000Z');
    expect(fields['credential webauthn (primary)']).toBe('proved');
  });

  it('shows an absent account as nothing to delete, without saying why it is absent', () => {
    const rendered = render({ userId: USER, account: null });
    const fields = fieldsOf(rendered);
    expect(fields['account']).toBe(USER);
    expect(fields['now']).toBe(
      'The realm holds no account with this id: it is unknown, deleted already, or of another realm.'
    );
    expect(fields['effect']).toContain('Nothing is deleted');
  });

  it('caps a long list of credentials under the display limit', async () => {
    const many = Array.from({ length: 45 }, (_, index) =>
      credential({
        id: `k${String(index).padStart(2, '0')}`,
        providerType: 'webauthn',
      })
    );
    const capped = render(
      await loadDeletion(deletionRequestFor(userRow(), many))
    );
    expect(capped.fields?.length).toBeLessThanOrEqual(50);
    expect(capped.fields?.at(-1)).toEqual({
      label: 'and more',
      value: '5 more credentials, not shown',
    });
  });

  it('refuses to render without the account the approval was filed against', () => {
    expect(() => render(undefined)).toThrow(/filed against/);
  });
});

describe('an identifier, masked for a deletion (#681)', () => {
  it('keeps the first and last code point of every kind of identifier, and hides its length', () => {
    expect(maskIdentifier('ada@example.com')).toBe('a***m');
    expect(maskIdentifier('ada.lovelace')).toBe('a***e');
    expect(maskIdentifier('+905551234567')).toBe('+***7');
    expect(maskIdentifier('ada@example.com')).toBe(
      maskIdentifier('alice@example.com')
    );
  });

  it('keeps only the first code point of a short identifier, and nothing of an empty one', () => {
    expect(maskIdentifier('abcd')).toBe('a***');
    expect(maskIdentifier('a')).toBe('a***');
    expect(maskIdentifier('')).toBe('***');
  });

  it('cuts by code point, never inside a surrogate pair', () => {
    expect(maskIdentifier('😀bcd😀')).toBe('😀***😀');
  });
});

describe('what the audit row keeps of a deleted account (#681)', () => {
  it('keeps ids, types, the creation time and the sessions ended, never an address', async () => {
    const state = await loadDeletion(
      deletionRequestFor(userRow(), [PASSWORD, TOTP])
    );
    if (state.account === null) throw new Error('no account');
    const audited = deletedAccountAudit(state.userId, state.account, 3);
    expect(audited).toEqual({
      userId: USER,
      createdAt: '2026-11-01T00:00:00.000Z',
      enabled: true,
      credentials: [
        { id: 'c1', type: 'totp', primary: false },
        { id: 'c2', type: 'password', primary: true },
      ],
      agents: 0,
      endedSessions: 3,
    });
    expect(JSON.stringify(audited)).not.toContain('ada@example.com');
  });
});

describe('the verification the route answers (#1052)', () => {
  it("names the admin for users.verify and the host's user for the command", () => {
    const at = Date.UTC(2026, 10, 8, 12);
    expect(
      accountVerificationOf({
        id: USER,
        operatorVerifiedAt: at,
        operatorVerifiedBy: `operator:${ADMIN}`,
      })
    ).toEqual({
      userId: USER,
      verifiedAt: '2026-11-08T12:00:00.000Z',
      method: 'operator',
      verifiedBy: ADMIN,
    });
    const cli = accountVerificationOf({
      id: USER,
      operatorVerifiedAt: at,
      operatorVerifiedBy: 'operator_cli',
    });
    expect(cli).toMatchObject({ method: 'operator_cli', verifiedBy: null });
    expect(accountVerificationSchema.safeParse(cli).success).toBe(true);
  });

  it('refuses an account with no verification of a known form', () => {
    expect(() =>
      accountVerificationOf({
        id: USER,
        operatorVerifiedAt: null,
        operatorVerifiedBy: null,
      })
    ).toThrow();
    expect(() =>
      accountVerificationOf({
        id: USER,
        operatorVerifiedAt: 1,
        operatorVerifiedBy: 'someone',
      })
    ).toThrow();
  });
});

describe('the account routes in the admin OpenAPI document (#1052)', () => {
  it("pass the API conventions against the server's own registry", async () => {
    const [
      { default: Fastify },
      { default: swagger },
      zod,
      { adminOpenapiOptions },
      pipeline,
    ] = await Promise.all([
      import('fastify'),
      import('@fastify/swagger'),
      import('fastify-type-provider-zod'),
      import('../openapi-options'),
      import('../pipeline'),
    ]);
    const { checkApiConventions } =
      await import('../../api-conventions/openapi-conventions');
    const { userRoutes } = await import('./routes');

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      await app.register(swagger, adminOpenapiOptions);
      const uncounted: AdminRateLimitCheck = async () => ({
        isAllowed: true,
        key: 'uncounted',
      });
      await app.register(pipeline.adminPipeline, {
        registry: OPERATION_REGISTRY,
        refusalsByAddress: uncounted,
        tokenRefusalsByAddress: uncounted,
        callsBySubject: uncounted,
        routes: async (scope) => {
          await scope.register(userRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      expect(Object.keys(document.paths)).toEqual([
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/verification',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}',
        // The account operations (#1322).
        '/admin/v1-rc.0/realms/{realmId}/users',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/disable',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/enable',
        // The operations on a user's credentials (#1323).
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/send',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/copy',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/identifiers',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/passkeys/{credentialId}',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/totp',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts/{credentialId}',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/recovery-codes',
        // An account's enterprise ID-JAG subjects (#432).
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects/{credentialId}',
        '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports',
        '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports/apply',
        // An account's sessions, consents and linked accounts, and its export (#699).
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/{sessionId}',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/revoke-all',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/consents',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/consents/{consentId}',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/export',
        // An account's required actions, and a group's bulk jobs (#700).
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions',
        '/admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions/{action}',
        '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs',
        '/admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs/{jobId}',
      ]);
      expect(
        Object.fromEntries(
          [
            ['/users/{userId}/required-actions', 'get'],
            ['/users/{userId}/required-actions', 'post'],
            ['/users/{userId}/required-actions/{action}', 'delete'],
            ['/groups/{groupId}/required-action-jobs', 'post'],
            ['/groups/{groupId}/required-action-jobs/{jobId}', 'get'],
          ].map(([path, method]) => {
            const operation =
              document.paths[`/admin/v1-rc.0/realms/{realmId}${path}`]?.[
                defined(method)
              ];
            return [
              `${method} ${path}`,
              [
                operation?.['operationId'],
                operation?.['x-qauth-class'],
                operation?.['x-qauth-effects'],
              ],
            ];
          })
        ),
        // No effect: a required action adds a duty and takes no protection away (#700).
        'the operations on required actions'
      ).toEqual({
        'get /users/{userId}/required-actions': [
          'users.requiredActions.list',
          'read',
          undefined,
        ],
        'post /users/{userId}/required-actions': [
          'users.requiredActions.add',
          'write',
          undefined,
        ],
        'delete /users/{userId}/required-actions/{action}': [
          'users.requiredActions.delete',
          'write',
          undefined,
        ],
        'post /groups/{groupId}/required-action-jobs': [
          'groups.requiredActionJobs.create',
          'write',
          undefined,
        ],
        'get /groups/{groupId}/required-action-jobs/{jobId}': [
          'groups.requiredActionJobs.get',
          'read',
          undefined,
        ],
      });
      for (const [path, method, operationId] of [
        [
          '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects',
          'post',
          'users.idJagSubjects.create',
        ],
        [
          '/admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects/{credentialId}',
          'delete',
          'users.idJagSubjects.delete',
        ],
        [
          '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports/apply',
          'post',
          'idJagSubjects.imports.apply',
        ],
      ] as const) {
        // A security operation by effect: qauth:admin:write reaches none (#432).
        expect(document.paths[path]?.[method], operationId).toMatchObject({
          operationId,
          'x-qauth-class': 'security',
          'x-qauth-effects': ['credential-path'],
        });
      }
      expect(
        document.paths[
          '/admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports'
        ]?.['post']
      ).toMatchObject({
        operationId: 'idJagSubjects.imports.plan',
        'x-qauth-class': 'read',
      });
      const verify = defined(
        document.paths[
          '/admin/v1-rc.0/realms/{realmId}/users/{userId}/verification'
        ]?.['post']
      );
      expect(verify).toMatchObject({
        operationId: 'users.verify',
        'x-qauth-class': 'security',
        'x-qauth-permission': 'users.security',
        'x-qauth-effects': ['credential-path'],
      });
      expect(JSON.stringify(verify['requestBody'])).toContain(
        'AdminAccountVerificationRequest'
      );
      expect(JSON.stringify(verify['responses'])).toContain(
        'AdminAccountVerification'
      );
      const remove = defined(
        document.paths['/admin/v1-rc.0/realms/{realmId}/users/{userId}']?.[
          'delete'
        ]
      );
      expect(remove).toMatchObject({
        operationId: 'users.delete',
        'x-qauth-class': 'security',
        'x-qauth-permission': 'users.delete',
        'x-qauth-effects': ['credential-path'],
        'x-qauth-stability': 'experimental',
      });
      expect(
        Object.keys(remove['responses'] as Record<string, unknown>)
      ).toContain('204');
      expect(String(remove['description'])).toContain('Idempotent by id');
      const paths = document.paths;
      const operationsOf = (path: string) =>
        Object.fromEntries(
          Object.entries(
            defined(paths[`/admin/v1-rc.0/realms/{realmId}/users${path}`])
          ).map(([method, operation]) => [method, operation['operationId']])
        );
      expect(operationsOf('')).toEqual({
        get: 'users.list',
        post: 'users.create',
      });
      expect(operationsOf('/{userId}')).toEqual({
        delete: 'users.delete',
        get: 'users.get',
        patch: 'users.update',
      });
      expect(operationsOf('/{userId}/disable')).toEqual({
        post: 'users.disable',
      });
      expect(operationsOf('/{userId}/enable')).toEqual({
        post: 'users.enable',
      });
      expect(
        paths['/admin/v1-rc.0/realms/{realmId}/users/{userId}/enable']?.['post']
      ).toMatchObject({
        'x-qauth-class': 'security',
        'x-qauth-permission': 'users.security',
        'x-qauth-effects': ['credential-path'],
      });
      expect(
        paths['/admin/v1-rc.0/realms/{realmId}/users/{userId}/disable']?.[
          'post'
        ]
      ).toMatchObject({
        'x-qauth-class': 'write',
        'x-qauth-permission': 'users.write',
      });
      // The operations on a user's credentials (#1323): the send a write,
      // every other one a security operation, none of them a link's creation.
      expect(operationsOf('/{userId}/links/send')).toEqual({
        post: 'users.links.send',
      });
      expect(operationsOf('/{userId}/links/copy')).toEqual({
        post: 'users.links.copy',
      });
      expect(operationsOf('/{userId}/identifiers')).toEqual({
        put: 'users.identifiers.update',
      });
      expect(operationsOf('/{userId}/passkeys/{credentialId}')).toEqual({
        delete: 'users.passkeys.delete',
      });
      expect(operationsOf('/{userId}/totp')).toEqual({
        delete: 'users.totp.delete',
      });
      expect(operationsOf('/{userId}/recovery-codes')).toEqual({
        delete: 'users.recoveryCodes.delete',
      });
      expect(operationsOf('/{userId}/linked-accounts/{credentialId}')).toEqual({
        delete: 'users.linkedAccounts.delete',
      });
      expect(
        paths['/admin/v1-rc.0/realms/{realmId}/users/{userId}/links/send']?.[
          'post'
        ]
      ).toMatchObject({
        'x-qauth-class': 'write',
        'x-qauth-permission': 'users.write',
      });
      for (const path of [
        '/links/copy',
        '/identifiers',
        '/passkeys/{credentialId}',
        '/totp',
        '/recovery-codes',
        '/linked-accounts/{credentialId}',
      ]) {
        for (const operation of Object.values(
          defined(
            paths[`/admin/v1-rc.0/realms/{realmId}/users/{userId}${path}`]
          )
        )) {
          expect(operation, path).toMatchObject({
            'x-qauth-class': 'security',
            'x-qauth-permission': 'users.security',
            'x-qauth-effects': ['credential-path'],
          });
        }
      }
      // An account's sessions, consents, linked accounts and export (#699):
      // the lists and the export reads, one session's end and one consent's
      // revocation writes, and the sign-out everywhere a bulk revocation.
      expect(operationsOf('/{userId}/sessions')).toEqual({
        get: 'users.sessions.list',
      });
      expect(operationsOf('/{userId}/sessions/{sessionId}')).toEqual({
        delete: 'users.sessions.delete',
      });
      expect(operationsOf('/{userId}/sessions/revoke-all')).toEqual({
        post: 'users.sessions.revokeAll',
      });
      expect(operationsOf('/{userId}/consents')).toEqual({
        get: 'users.consents.list',
      });
      expect(operationsOf('/{userId}/consents/{consentId}')).toEqual({
        delete: 'users.consents.delete',
      });
      expect(operationsOf('/{userId}/linked-accounts')).toEqual({
        get: 'users.linkedAccounts.list',
      });
      expect(operationsOf('/{userId}/export')).toEqual({ get: 'users.export' });
      for (const path of [
        '/sessions',
        '/consents',
        '/linked-accounts',
        '/export',
      ]) {
        expect(
          paths[`/admin/v1-rc.0/realms/{realmId}/users/{userId}${path}`]?.[
            'get'
          ],
          path
        ).toMatchObject({
          'x-qauth-class': 'read',
          'x-qauth-permission': 'users.read',
        });
      }
      for (const path of ['/sessions/{sessionId}', '/consents/{consentId}']) {
        expect(
          paths[`/admin/v1-rc.0/realms/{realmId}/users/{userId}${path}`]?.[
            'delete'
          ],
          path
        ).toMatchObject({
          'x-qauth-class': 'write',
          'x-qauth-permission': 'users.write',
        });
      }
      expect(
        paths[
          '/admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/revoke-all'
        ]?.['post']
      ).toMatchObject({
        'x-qauth-class': 'security',
        'x-qauth-permission': 'users.security',
        'x-qauth-effects': ['bulk-revocation'],
      });
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(31);
    } finally {
      await app.close();
    }
  });
});
