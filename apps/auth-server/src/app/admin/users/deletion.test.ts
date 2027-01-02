import { PreconditionFailedError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { AccountDeletionConflictError } from '../../helpers/account-deletion-errors';
import { deleteAccountOfRealm } from './deletion';
import { accountDeletionStateVersion } from './operations';

/**
 * The steps of an admin's deletion of an account (#681), against fakes of the
 * repositories, in the order `./deletion.ts` takes them: the lock, the account
 * under it, the session ending that queues the back-channel logout notices,
 * the deletion, and the admin events last. Every call passes the handler's
 * transaction. The real rows, the cascade and the notices are exercised in
 * `admin-users-delete.integration.test.ts`.
 */

const steps = vi.hoisted(() => [] as string[]);

vi.mock('../../helpers/user-events', () => ({
  emitUserEvent: vi.fn(
    async (
      _request: unknown,
      type: string,
      data: Record<string, unknown>,
      options: {
        tx: unknown;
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

// The one end of what an agent may do, which `agent-authority-end.test.ts` tests.
vi.mock('../../helpers/agent-authority-end', () => ({
  endAgentAuthority: vi.fn(
    async (
      _request: unknown,
      agent: { handle: string },
      reason: string,
      who: { endedBy: string; actor: { type: string; id: string } },
      tx: unknown
    ) => {
      steps.push(
        `end agent ${agent.handle} ${reason} ${who.endedBy} ${who.actor.type}:${who.actor.id} ${tx === TX ? 'tx' : 'no-tx'}`
      );
      return { trees: 1, nodes: 1, codes: 0, lastExpiresAt: null };
    }
  ),
}));

// The whole account: its ETag's version, and its contact address by the one
// rule `accounts.test.ts` tests.
vi.mock('./accounts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./accounts')>()),
  readAccount: vi.fn(
    async (
      _server: unknown,
      _realmId: string,
      _userId: string,
      tx: unknown
    ) => {
      steps.push(`read whole account ${tx === TX ? 'tx' : 'no-tx'}`);
      return { state: {} };
    }
  ),
  accountStateVersion: () => ETAG,
  contactAddressOf: () => 'gone@example.com',
}));

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const ADMIN = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e72';
const SID_A = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e81';
const SID_B = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e82';
const TX = vi.hoisted(() => ({ name: 'handler-tx' }));
/** The version of the whole account under the lock, as `users.get` answers it. */
const ETAG = vi.hoisted(() => 'etag-under-the-lock');
const CREATED = Date.UTC(2026, 10, 1);

interface Fakes {
  locked?: boolean;
  user?: {
    id: string;
    enabled: boolean;
    createdAt: number;
    isServiceAccount?: boolean;
  };
  grants?: { revokedAt: number | null }[];
  /** The agents the account owns under the lock. */
  agents?: readonly { id: string; handle: string; active: boolean }[];
  deleted?: boolean;
  ended?: string[];
}

/** A request whose repositories log each call, with whether it passed the transaction. */
function requestWith(fakes: Fakes = {}): FastifyRequest {
  const log =
    (name: string, answer: unknown) =>
    async (...args: unknown[]) => {
      steps.push(`${name} ${args.includes(TX) ? 'tx' : 'no-tx'}`);
      return answer;
    };
  const user =
    'user' in fakes
      ? fakes.user
      : {
          id: USER,
          enabled: true,
          createdAt: CREATED,
          isServiceAccount: false,
        };
  return {
    server: {
      repositories: {
        users: {
          lockForDeletion: log('lock', fakes.locked ?? true),
          findById: log('read account', user),
          deleteAccount: log('delete account', fakes.deleted ?? true),
        },
        serviceAccounts: { findByUser: log('read service account', undefined) },
        adminGrants: {
          listByUser: log('read admin grants', fakes.grants ?? []),
        },
        agents: {
          countByOwner: log('count agents', (fakes.agents ?? []).length),
          listByOwner: log('read agents', fakes.agents ?? []),
        },
        userCredentials: { findProofsByUserId: log('read credentials', []) },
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
    },
  } as unknown as FastifyRequest;
}

function versionOf(
  account: { enabled: boolean; agents?: number } | null
): string {
  return accountDeletionStateVersion({
    userId: USER,
    account:
      account === null
        ? null
        : {
            createdAt: CREATED,
            enabled: account.enabled,
            credentials: [],
            agents: account.agents ?? 0,
          },
  });
}

async function run(
  request: FastifyRequest,
  stateVersion: string | null,
  entityVersion: string | null = null
) {
  return deleteAccountOfRealm(request, {
    realmId: REALM,
    userId: USER,
    stateVersion,
    entityVersion,
    tx: TX as never,
    actor: { type: 'user', id: ADMIN },
    endedBy: `admin:${ADMIN}`,
  });
}

describe("an admin's deletion of an account, step by step (#681)", () => {
  beforeEach(() => {
    steps.length = 0;
  });

  it('locks, reads, ends every session, deletes, then records the admin events, all in the transaction', async () => {
    const outcome = await run(requestWith(), versionOf({ enabled: true }));
    expect(outcome).toEqual({
      kind: 'deleted',
      userId: USER,
      account: {
        createdAt: CREATED,
        enabled: true,
        credentials: [],
        agents: 0,
      },
      endedSessions: [SID_A, SID_B],
      contactAddress: 'gone@example.com',
    });
    expect(steps).toEqual([
      'lock tx',
      'read account tx',
      'read service account tx',
      'read admin grants tx',
      'read credentials tx',
      'count agents tx',
      'read whole account tx',
      'read agents tx',
      `end sessions realm ${USER} admin {} tx`,
      'delete account tx',
      `event user.session_revoked:v1-rc.0 {"sid":"${SID_A}","reason":"account_deleted"} ${USER} user:${ADMIN} tx`,
      `event user.session_revoked:v1-rc.0 {"sid":"${SID_B}","reason":"account_deleted"} ${USER} user:${ADMIN} tx`,
      `event user.deleted:v1-rc.0 {} ${USER} user:${ADMIN} tx`,
    ]);
  });

  it('records only user.deleted for an account that held no session', async () => {
    await run(requestWith({ ended: [] }), versionOf({ enabled: true }));
    expect(steps.filter((step) => step.startsWith('event'))).toEqual([
      `event user.deleted:v1-rc.0 {} ${USER} user:${ADMIN} tx`,
    ]);
  });

  it('changes nothing and records nothing for an id the realm does not hold', async () => {
    // Whatever version the call was classified against: absent at the
    // lock, it may have been deleted by another call meanwhile.
    for (const version of [versionOf(null), versionOf({ enabled: true })]) {
      steps.length = 0;
      await expect(
        run(requestWith({ locked: false }), version)
      ).resolves.toEqual({
        kind: 'absent',
      });
      expect(steps).toEqual(['lock tx']);
    }
  });

  it('answers 412 when the account moved since the call was classified, before anything ends', async () => {
    await expect(
      run(requestWith(), versionOf({ enabled: false }))
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps.some((step) => step.startsWith('end sessions'))).toBe(false);
    expect(steps).not.toContain('delete account tx');
  });

  // #1835: a call that named the ETag `users.get` answered.
  it('deletes the account a call named by its ETag while it is still at it', async () => {
    await expect(
      run(requestWith(), versionOf({ enabled: true }), ETAG)
    ).resolves.toMatchObject({ kind: 'deleted', userId: USER });
  });

  it('answers 412 when the ETag moved since the call was classified, though what the approval binds did not', async () => {
    await expect(
      run(requestWith(), versionOf({ enabled: true }), 'etag-as-read')
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    // Seen under the lock, before anything ends.
    expect(steps[0]).toBe('lock tx');
    expect(steps.at(-1)).toBe('read whole account tx');
  });

  it('answers 412 when what the approval binds moved, whatever the ETag says', async () => {
    await expect(
      run(requestWith(), versionOf({ enabled: false }), ETAG)
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps.some((step) => step.startsWith('end sessions'))).toBe(false);
  });

  it('answers 412, not a deletion, when the account a call named by its ETag is gone', async () => {
    const version = versionOf({ enabled: true });
    for (const gone of [{ locked: false }, { user: undefined }]) {
      steps.length = 0;
      await expect(
        run(requestWith(gone), version, ETAG)
      ).rejects.toBeInstanceOf(PreconditionFailedError);
      expect(steps.some((step) => step.startsWith('event'))).toBe(false);
    }
  });

  it('refuses again under the lock an account that became an admin, before anything ends', async () => {
    await expect(
      run(
        requestWith({ grants: [{ revokedAt: null }] }),
        versionOf({ enabled: true })
      )
    ).rejects.toBeInstanceOf(AccountDeletionConflictError);
    expect(steps.some((step) => step.startsWith('end sessions'))).toBe(false);
  });

  it('ends what each active agent may do before the sessions, and records every agent once the account is gone (#1715)', async () => {
    const agents = [
      { id: SID_A, handle: 'busy-bot', active: true },
      { id: SID_B, handle: 'idle-bot', active: false },
    ];
    await expect(
      run(
        requestWith({ agents, ended: [] }),
        versionOf({ enabled: true, agents: 2 })
      )
    ).resolves.toMatchObject({ kind: 'deleted', account: { agents: 2 } });
    expect(steps.slice(steps.indexOf('read agents tx') + 1)).toEqual([
      `end agent busy-bot account_deleted admin:${ADMIN} user:${ADMIN} tx`,
      `end sessions realm ${USER} admin {} tx`,
      'delete account tx',
      `event user.agent_deleted:v1-rc.0 {"agentId":"${SID_A}","handle":"busy-bot"} ${USER} user:${ADMIN} tx`,
      `event user.agent_deleted:v1-rc.0 {"agentId":"${SID_B}","handle":"idle-bot"} ${USER} user:${ADMIN} tx`,
      `event user.deleted:v1-rc.0 {} ${USER} user:${ADMIN} tx`,
    ]);
  });

  it('answers 412 when the person created an agent since the approval, before anything ends (#1715)', async () => {
    const agents = [{ id: SID_A, handle: 'new-bot', active: true }];
    await expect(
      run(requestWith({ agents }), versionOf({ enabled: true }))
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps.some((step) => step.startsWith('end '))).toBe(false);
  });

  it("fails, so nothing commits, when the deletion's own guard refuses", async () => {
    await expect(
      run(requestWith({ deleted: false }), versionOf({ enabled: true }))
    ).rejects.toBeInstanceOf(PreconditionFailedError);
    expect(steps.some((step) => step.startsWith('event'))).toBe(false);
  });
});
