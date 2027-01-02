import { createHash } from 'node:crypto';

import {
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import {
  DISABLED_ACCOUNT_REVOKE_REASON,
  editAccount,
  INVITATION_LIFETIME_MS,
  inviteAccount,
  switchAccount,
} from './account-changes';
import { ACCOUNT_OPERATION_DEFINITIONS } from './account-operations';
import {
  accountEntityTag,
  type AccountState,
  accountStateVersion,
  auditedAccount,
  profileChangedBetween,
  readAccount,
  refuseUnchangeableAccount,
} from './accounts';

/**
 * The steps of an admin's changes to an account (#1322), against fakes of the
 * repositories, in the order `./account-changes.ts` takes them: the lock, the
 * account under it, the version check, the write, what a disablement ends and
 * the events. Every call passes the handler's transaction and the realm. The
 * real rows, grants and functions are exercised in
 * `admin-users.integration.test.ts` and `user-admin.integration.test.ts`.
 */

const steps = vi.hoisted(() => [] as string[]);
const TX = vi.hoisted(() => ({ name: 'handler-tx' }));

vi.mock('../../helpers/user-events', () => ({
  emitUserEvent: vi.fn(
    async (
      _request: unknown,
      type: string,
      data: Record<string, unknown>,
      options: {
        tx: unknown;
        realmId: string;
        userId: string;
        actor: { type: string; id: string };
      }
    ) => {
      steps.push(
        `event ${type.replace('urn:qauth:event:', '')} ${JSON.stringify(data)} ${options.userId} ${options.actor.type}:${options.actor.id} ${options.tx === TX ? 'tx' : 'no-tx'}`
      );
      return 'event-id';
    }
  ),
}));

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const ADMIN = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';
const CREDENTIAL = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e73';
const SID_A = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81';
const SID_B = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e82';
const CREATED = Date.UTC(2026, 10, 1);

interface Fakes {
  locked?: boolean;
  enabled?: boolean;
  isServiceAccount?: boolean;
  boundServiceAccount?: boolean;
  grants?: readonly { revokedAt: number | null }[];
  written?: boolean;
  ended?: string[];
  firstName?: string | null;
  notValidBefore?: number | null;
  /** The account's attribute rows, every source's. */
  attributes?: { key: string; source: string; value: string }[];
  /** The realm's user profile schema. */
  profileFields?: unknown[];
}

/** A request whose repositories log each call, with whether it passed the transaction and realm. */
function requestWith(fakes: Fakes = {}) {
  const row = {
    id: USER,
    realmId: REALM,
    enabled: fakes.enabled ?? true,
    firstName: 'firstName' in fakes ? fakes.firstName : 'Ada',
    lastName: 'Lovelace',
    isServiceAccount: fakes.isServiceAccount ?? false,
    operatorVerifiedAt: null,
    notValidBefore: fakes.notValidBefore ?? (null as number | null),
    createdAt: CREATED,
    updatedAt: CREATED,
    lastLoginAt: null,
  };
  const scope = (args: unknown[]) =>
    `${args[0] === REALM ? 'realm' : 'other'} ${args.includes(TX) ? 'tx' : 'no-tx'}`;
  const log =
    (name: string, answer: (args: unknown[]) => unknown) =>
    async (...args: unknown[]) => {
      steps.push(`${name} ${scope(args)}`);
      return answer(args);
    };
  const quiet = (answer: () => unknown) => async () => answer();
  const attributes = (fakes.attributes ?? []).map((row) => ({
    ...row,
    verified: false,
    expiresAt: null,
  }));
  const invite = vi.fn(async (...args: unknown[]) => {
    steps.push(`invite ${scope(args)}`);
    return { id: USER, createdAt: CREATED };
  });
  const request = {
    server: {
      repositories: {
        users: {
          lockForChange: log('lock', () => fakes.locked ?? true),
          findById: quiet(() => (fakes.locked === false ? undefined : row)),
          findInvitations: quiet(() => []),
          invite,
          updateProfile: log('rename', (args) => {
            const names = args[2] as {
              firstName: string | null;
              lastName: string | null;
            };
            row.firstName = names.firstName;
            row.lastName = names.lastName as string;
            return fakes.written ?? true;
          }),
          setEnabled: log('switch', (args) => {
            row.enabled = args[2] as boolean;
            // The 0044 trigger records the disablement's time.
            if (!row.enabled)
              row.notValidBefore = (row.notValidBefore ?? CREATED) + 1;
            return fakes.written ?? true;
          }),
        },
        userCredentials: {
          listSummariesByUserIds: quiet(() => [
            {
              id: CREDENTIAL,
              userId: USER,
              providerType: 'password',
              isPrimary: true,
              disabledAt: null,
              createdAt: CREATED,
              identifier: 'ada@example.com',
            },
          ]),
          findImportedHashFormats: quiet(() => new Map()),
        },
        serviceAccounts: {
          findByUser: quiet(() =>
            fakes.boundServiceAccount ? { id: 'bound' } : undefined
          ),
        },
        adminGrants: { listByUser: quiet(() => fakes.grants ?? []) },
        userRecoveryCodes: { currentSet: quiet(() => undefined) },
        userAttributes: {
          listForAccount: quiet(() => attributes.map((row) => ({ ...row }))),
          setProfileValue: async (...args: unknown[]) => {
            const [, , key, source, value, tx] = args as [
              string,
              string,
              string,
              string,
              string | null,
              unknown,
            ];
            steps.push(
              `profile ${key}=${value ?? 'null'} ${source} ${scope(args)} ${tx === TX ? 'tx' : 'no-tx'}`
            );
            for (let index = attributes.length - 1; index >= 0; index -= 1) {
              const row = attributes[index];
              if (
                row?.key === key &&
                ['self_reported', 'admin_reported', 'imported'].includes(
                  row.source
                )
              ) {
                attributes.splice(index, 1);
              }
            }
            if (value !== null)
              attributes.push({
                key,
                source,
                value,
                verified: false,
                expiresAt: null,
              });
            return fakes.written ?? true;
          },
        },
        authorizationCodes: {
          invalidateForUser: async (userId: string, tx: unknown) => {
            steps.push(`spend codes ${userId} ${tx === TX ? 'tx' : 'no-tx'}`);
            return 1;
          },
        },
        refreshTokens: {
          revokeAllForUser: async (
            userId: string,
            reason: string,
            { trees }: { trees: string },
            tx: unknown
          ) => {
            steps.push(
              `revoke refresh ${userId} ${reason} trees:${trees} ${tx === TX ? 'tx' : 'no-tx'}`
            );
          },
        },
        sessions: {
          revokeForUser: async (
            realmId: string,
            userId: string,
            reason: string,
            filter: unknown,
            tx: unknown
          ) => {
            steps.push(
              `end sessions ${realmId === REALM ? 'realm' : 'other'} ${userId} ${reason} ${JSON.stringify(filter)} ${tx === TX ? 'tx' : 'no-tx'}`
            );
            return (fakes.ended ?? [SID_A, SID_B]).map((id) => ({
              session: { id },
              clients: [],
            }));
          },
        },
      },
      policyStore: {
        get: async (realmId: string, tx: unknown) => {
          steps.push(
            `policies ${realmId === REALM ? 'realm' : 'other'} ${tx === TX ? 'tx' : 'no-tx'}`
          );
          return {
            policies: { userProfile: { fields: fakes.profileFields ?? [] } },
          };
        },
      },
    },
  } as unknown as FastifyRequest;
  return { request, invite };
}

/** The version of the account as `requestWith(fakes)` holds it now. */
async function versionOf(fakes: Fakes = {}): Promise<string> {
  const { request } = requestWith(fakes);
  const { state } = await readAccount(request.server, REALM, USER, TX as never);
  return accountStateVersion(state);
}

const ACTOR = { type: 'user' as const, id: ADMIN };

function context(operation: string, stateVersion: string | null) {
  return {
    realmId: REALM,
    userId: USER,
    operation,
    stateVersion,
    tx: TX as never,
  };
}

beforeEach(() => {
  steps.length = 0;
});

describe("an admin's disablement of an account, step by step (#1322)", () => {
  it('locks, switches, spends codes, revokes refresh tokens, ends sessions, then records the events, all in the transaction', async () => {
    const { request } = requestWith();
    const change = await switchAccount(request, {
      ...context('users.disable', await versionOf()),
      enabled: false,
      actor: ACTOR,
    });
    expect(steps).toEqual([
      'lock realm tx',
      'switch realm tx',
      `spend codes ${USER} tx`,
      `revoke refresh ${USER} ${DISABLED_ACCOUNT_REVOKE_REASON} trees:end tx`,
      `end sessions realm ${USER} account_disabled {} tx`,
      `event user.disabled:v1-rc.0 {} ${USER} user:${ADMIN} tx`,
      `event user.session_revoked:v1-rc.0 {"sid":"${SID_A}","reason":"account_disabled"} ${USER} user:${ADMIN} tx`,
      `event user.session_revoked:v1-rc.0 {"sid":"${SID_B}","reason":"account_disabled"} ${USER} user:${ADMIN} tx`,
    ]);
    expect(change.before.state.enabled).toBe(true);
    expect(change.after.state.enabled).toBe(false);
    expect(change.after.user.enabled).toBe(false);
  });

  it('answers an account already disabled as it is: no write, nothing ended, no event', async () => {
    const { request } = requestWith({ enabled: false });
    const change = await switchAccount(request, {
      ...context('users.disable', await versionOf({ enabled: false })),
      enabled: false,
      actor: ACTOR,
    });
    expect(steps).toEqual(['lock realm tx']);
    expect(change.after).toBe(change.before);
  });

  it('answers 404 for an account the realm does not hold, before anything else', async () => {
    const { request } = requestWith({ locked: false });
    await expect(
      switchAccount(request, {
        ...context('users.disable', 'any'),
        enabled: false,
        actor: ACTOR,
      })
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(steps).toEqual(['lock realm tx']);
  });

  it('answers 412 when the account moved since the call was classified', async () => {
    const { request } = requestWith();
    await expect(
      switchAccount(request, {
        ...context('users.disable', await versionOf({ firstName: 'Augusta' })),
        enabled: false,
        actor: ACTOR,
      })
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps).toEqual(['lock realm tx']);
  });

  it.each([
    ['a marked service account', { isServiceAccount: true }, 'service_account'],
    [
      'a bound service account',
      { boundServiceAccount: true },
      'service_account',
    ],
    ['an admin', { grants: [{ revokedAt: null }] }, 'administrator'],
  ] as const)(
    'refuses %s under the lock, before any write (409)',
    async (_, fakes, refusal) => {
      const { request } = requestWith(fakes);
      const refused = switchAccount(request, {
        ...context('users.disable', await versionOf(fakes)),
        enabled: false,
        actor: ACTOR,
      });
      await expect(refused).rejects.toBeInstanceOf(
        AccountAdministrationConflictError
      );
      await expect(refused).rejects.toMatchObject({ refusal, statusCode: 409 });
      expect(steps).toEqual(['lock realm tx']);
    }
  );

  it('switches an account whose admin grants are all revoked', async () => {
    const fakes = { grants: [{ revokedAt: CREATED }] };
    const { request } = requestWith(fakes);
    await switchAccount(request, {
      ...context('users.disable', await versionOf(fakes)),
      enabled: false,
      actor: ACTOR,
    });
    expect(steps).toContain('switch realm tx');
  });

  it('answers 412 when the switch writes nothing under the lock', async () => {
    const { request } = requestWith({ written: false });
    await expect(
      switchAccount(request, {
        ...context('users.disable', await versionOf()),
        enabled: false,
        actor: ACTOR,
      })
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps).toEqual(['lock realm tx', 'switch realm tx']);
  });
});

describe("an admin's enablement of an account (#1322)", () => {
  it('does not match an approval filed before the account was enabled and disabled again', async () => {
    // Filed against the disabled account; then enabled and disabled again.
    const filed = await versionOf({ enabled: false, notValidBefore: CREATED });
    const { request } = requestWith({
      enabled: false,
      notValidBefore: CREATED,
    });
    const enabled = await switchAccount(request, {
      ...context('users.enable', filed),
      enabled: true,
      actor: ACTOR,
    });
    const disabledAgain = await switchAccount(request, {
      ...context('users.disable', accountStateVersion(enabled.after.state)),
      enabled: false,
      actor: ACTOR,
    });
    expect(disabledAgain.after.state.enabled).toBe(false);
    expect(accountStateVersion(disabledAgain.after.state)).not.toBe(filed);
    await expect(
      switchAccount(request, {
        ...context('users.enable', filed),
        enabled: true,
        actor: ACTOR,
      })
    ).rejects.toBeInstanceOf(PreconditionFailedError);
  });

  it('locks, switches and records user.enabled, ending nothing', async () => {
    const { request } = requestWith({ enabled: false });
    const change = await switchAccount(request, {
      ...context('users.enable', await versionOf({ enabled: false })),
      enabled: true,
      actor: { type: 'client', id: 'service-client' },
    });
    expect(steps).toEqual([
      'lock realm tx',
      'switch realm tx',
      `event user.enabled:v1-rc.0 {} ${USER} client:service-client tx`,
    ]);
    expect(change.after.state.enabled).toBe(true);
  });

  it('refuses an admin and a service account, as a disablement does', async () => {
    const fakes = { enabled: false, grants: [{ revokedAt: null }] };
    const { request } = requestWith(fakes);
    await expect(
      switchAccount(request, {
        ...context('users.enable', await versionOf(fakes)),
        enabled: true,
        actor: ACTOR,
      })
    ).rejects.toMatchObject({ refusal: 'administrator' });
  });
});

describe("an admin's edit of an account's names (#1322)", () => {
  it('sets a member, clears a null one and keeps an absent one', async () => {
    const { request } = requestWith();
    const change = await editAccount(request, {
      ...context('users.update', await versionOf()),
      patch: { firstName: null },
    });
    expect(steps).toEqual(['lock realm tx', 'rename realm tx']);
    expect(change.after.user.firstName).toBeNull();
    expect(change.after.user.lastName).toBe('Lovelace');
  });

  it('writes nothing when the patch changes nothing', async () => {
    const { request } = requestWith();
    const change = await editAccount(request, {
      ...context('users.update', await versionOf()),
      patch: { firstName: 'Ada' },
    });
    expect(steps).toEqual(['lock realm tx']);
    expect(change.after).toBe(change.before);
  });

  it("refuses a service account's account, and not an admin's", async () => {
    const service = { boundServiceAccount: true };
    await expect(
      editAccount(requestWith(service).request, {
        ...context('users.update', await versionOf(service)),
        patch: { firstName: 'Bot' },
      })
    ).rejects.toMatchObject({ refusal: 'service_account' });
    const admin = { grants: [{ revokedAt: null }] };
    await editAccount(requestWith(admin).request, {
      ...context('users.update', await versionOf(admin)),
      patch: { firstName: 'Augusta' },
    });
    expect(steps.at(-1)).toBe('rename realm tx');
  });
});

describe("an admin's edit of an account's profile values (#697)", () => {
  const FIELDS = [
    {
      name: 'department',
      label: 'Department',
      help: null,
      type: 'choice',
      required: false,
      editor: 'admin',
      validators: [
        {
          kind: 'options',
          options: [
            { value: 'eng', label: 'Engineering' },
            { value: 'ops', label: 'Operations' },
          ],
        },
      ],
    },
    {
      name: 'nickname',
      label: 'Nickname',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [],
    },
  ];

  it('writes an admin field under admin_reported in the transaction, after the check, and moves the version', async () => {
    const fakes: Fakes = { profileFields: FIELDS };
    const { request } = requestWith(fakes);
    const change = await editAccount(request, {
      ...context('users.update', await versionOf(fakes)),
      patch: { profile: { department: 'eng' } },
    });
    expect(steps).toEqual([
      'lock realm tx',
      'policies realm tx',
      'profile department=eng admin_reported realm tx tx',
    ]);
    expect(change.after.state.profile).toEqual([
      { key: 'department', source: 'admin_reported', value: 'eng' },
    ]);
    expect(accountStateVersion(change.after.state)).not.toBe(
      accountStateVersion(change.before.state)
    );
    // The audit row names the field it moved, and keeps no part of its value.
    const audited = auditedAccount(
      change.after.state,
      profileChangedBetween(change.before.state, change.after.state)
    );
    expect(audited).toMatchObject({
      profile: [{ key: 'department', source: 'admin_reported' }],
      profileChanged: ['department'],
    });
    expect(JSON.stringify(audited)).not.toContain('eng');
  });

  it('refuses a field the person edits, and one the schema does not hold, writing nothing', async () => {
    const fakes: Fakes = { profileFields: FIELDS };
    const refused: Record<string, string>[] = [
      { nickname: 'Ada' },
      { shoeSize: '42' },
      { department: 'sales' },
    ];
    for (const profile of refused) {
      steps.length = 0;
      const { request } = requestWith(fakes);
      await expect(
        editAccount(request, {
          ...context('users.update', await versionOf(fakes)),
          patch: { firstName: 'Augusta', profile },
        })
      ).rejects.toMatchObject({ statusCode: 422 });
      expect(
        steps.filter(
          (step) => step.startsWith('profile') || step.startsWith('rename')
        )
      ).toEqual([]);
    }
  });

  it('writes nothing for a value the field already holds, and empties one with null', async () => {
    const fakes: Fakes = {
      profileFields: FIELDS,
      attributes: [
        { key: 'department', source: 'admin_reported', value: 'eng' },
        { key: 'email', source: 'self_reported', value: 'ada@example.com' },
      ],
    };
    const same = requestWith(fakes);
    const unchanged = await editAccount(same.request, {
      ...context('users.update', await versionOf(fakes)),
      patch: { profile: { department: 'eng' } },
    });
    expect(unchanged.after).toBe(unchanged.before);
    steps.length = 0;
    const emptied = await editAccount(requestWith(fakes).request, {
      ...context('users.update', await versionOf(fakes)),
      patch: { profile: { department: null } },
    });
    expect(steps.at(-1)).toBe(
      'profile department=null admin_reported realm tx tx'
    );
    // The registered address is never a profile value.
    expect(emptied.before.state.profile).toEqual([
      { key: 'department', source: 'admin_reported', value: 'eng' },
    ]);
    expect(emptied.after.state.profile).toBeUndefined();
  });
});

describe("an admin's invitation of an account (#1322)", () => {
  it('stores the SHA-256 of a fresh 32-byte token and hands the token back alone', async () => {
    const { request, invite } = requestWith();
    const now = Date.UTC(2026, 11, 13);
    const invited = await inviteAccount(request, {
      realmId: REALM,
      firstName: 'Ada',
      lastName: null,
      address: 'ada@example.com',
      now,
      tx: TX as never,
    });
    expect(steps).toEqual(['invite realm tx']);
    const token = invited.setupToken;
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const [, data] = invite.mock.calls[0] as [
      string,
      { invitation: { address: string; tokenHash: Buffer; expiresAt: number } },
    ];
    expect(data.invitation.address).toBe('ada@example.com');
    expect(
      data.invitation.tokenHash.equals(
        createHash('sha256')
          .update(Buffer.from(token as string, 'base64url'))
          .digest()
      )
    ).toBe(true);
    expect(data.invitation.expiresAt).toBe(now + INVITATION_LIFETIME_MS);
    expect(INVITATION_LIFETIME_MS).toBeLessThanOrEqual(7 * 24 * 60 * 60 * 1000);
    expect(JSON.stringify(invited.account)).not.toContain(token);
  });

  it('draws a new token for every invitation', async () => {
    const tokens = new Set<string | null>();
    for (let i = 0; i < 3; i += 1) {
      const invited = await inviteAccount(requestWith().request, {
        realmId: REALM,
        firstName: null,
        lastName: null,
        address: 'ada@example.com',
        now: CREATED,
        tx: TX as never,
      });
      tokens.add(invited.setupToken);
    }
    expect(tokens.size).toBe(3);
  });

  it('creates an account with no address without an invitation or a token', async () => {
    const { request, invite } = requestWith();
    const invited = await inviteAccount(request, {
      realmId: REALM,
      firstName: null,
      lastName: null,
      address: null,
      now: CREATED,
      tx: TX as never,
    });
    expect(invited.setupToken).toBeNull();
    expect(
      (invite.mock.calls[0] as [string, { invitation: unknown }])[1].invitation
    ).toBeNull();
  });
});

describe("an account's state, version and audit (#1322)", () => {
  const state: AccountState = {
    userId: USER,
    createdAt: CREATED,
    enabled: true,
    firstName: 'Ada',
    lastName: 'Lovelace',
    serviceAccount: false,
    administrator: false,
    operatorVerifiedAt: null,
    notValidBefore: null,
    credentials: [
      {
        id: CREDENTIAL,
        type: 'password',
        primary: true,
        disabled: false,
        identifier: 'a@x.io',
      },
    ],
    invitation: {
      address: 'ada@example.com',
      delivery: 'mail',
      expiresAt: CREATED + 1,
      usedAt: null,
    },
    recoveryCodes: null,
  };

  it('versions what a change acts on, and the ETag quotes the version', () => {
    expect(accountStateVersion(state)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(accountEntityTag(state)).toBe(`"${accountStateVersion(state)}"`);
    for (const moved of [
      { ...state, enabled: false },
      { ...state, firstName: 'Augusta' },
      { ...state, administrator: true },
      { ...state, credentials: [] },
      { ...state, invitation: null },
      { ...state, notValidBefore: CREATED },
      {
        ...state,
        profile: [
          { key: 'department', source: 'admin_reported', value: 'eng' },
        ],
      },
    ]) {
      expect(accountStateVersion(moved)).not.toBe(accountStateVersion(state));
    }
  });

  it('keeps no name or address whole in an audit row, and no part of a profile value', () => {
    const audited = JSON.stringify(
      auditedAccount({
        ...state,
        profile: [
          { key: 'nickname', source: 'self_reported', value: 'Countess' },
          { key: 'pronouns', source: 'admin_reported', value: 'x' },
        ],
      })
    );
    expect(audited).not.toContain('Countess');
    expect(audited).not.toContain('C*');
    expect(audited).not.toContain('"x');
    expect(audited).toContain('nickname');
    expect(audited).not.toContain('Ada');
    expect(audited).not.toContain('Lovelace');
    expect(audited).not.toContain('ada@example.com');
    expect(audited).not.toContain('a@x.io');
    expect(auditedAccount(state)).toMatchObject({
      userId: USER,
      enabled: true,
    });
  });

  it('refuses a service account for any change and an admin for a switch only', () => {
    expect(() =>
      refuseUnchangeableAccount({ ...state, serviceAccount: true }, 'profile')
    ).toThrow(AccountAdministrationConflictError);
    expect(() =>
      refuseUnchangeableAccount({ ...state, administrator: true }, 'switch')
    ).toThrow(AccountAdministrationConflictError);
    expect(() =>
      refuseUnchangeableAccount({ ...state, administrator: true }, 'profile')
    ).not.toThrow();
  });

  it('shows an approver of an enable the account and its credentials masked, never a name or an address whole', () => {
    const enable = ACCOUNT_OPERATION_DEFINITIONS.find(
      (op) => op.id === 'users.enable'
    );
    const rendered = enable?.render?.({
      operationId: 'users.enable',
      method: 'POST',
      params: { realmId: REALM, userId: USER },
      query: {},
      body: null,
      state: { ...state, enabled: false },
    });
    const shown = JSON.stringify(rendered);
    expect(rendered?.title).toBe('Enable an account');
    expect(shown).toContain(USER);
    expect(shown).toContain('disabled: it cannot sign in');
    expect(shown).not.toContain('a@x.io');
    expect(shown).not.toContain('Ada');
  });
});

describe('the account operations (#1322)', () => {
  it('classes enable alone as a security operation, with credential-path', () => {
    expect(
      ACCOUNT_OPERATION_DEFINITIONS.map((op) => [
        op.id,
        op.class,
        op.effects,
        op.permissions,
      ])
    ).toEqual([
      ['users.list', 'read', [], ['users.read']],
      ['users.get', 'read', [], ['users.read']],
      ['users.create', 'write', [], ['users.write']],
      ['users.update', 'write', [], ['users.write']],
      ['users.disable', 'write', [], ['users.write']],
      ['users.enable', 'security', ['credential-path'], ['users.security']],
    ]);
  });

  it('reads the account of every change, so each takes If-Match', () => {
    for (const op of ACCOUNT_OPERATION_DEFINITIONS.filter(
      (op) => op.class !== 'read'
    )) {
      if (op.id === 'users.create') continue;
      expect(op.loadState, op.id).toBeTypeOf('function');
      expect(op.stateVersion, op.id).toBeTypeOf('function');
    }
  });
});
