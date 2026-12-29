import { NotFoundError } from '@qauth-labs/shared-errors';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    NODE_ENV: 'test',
  },
}));

import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import type { BackgroundTasks } from '../../helpers/background-tasks';
import {
  REQUIRED_ACTION_OPERATION_DEFINITIONS,
  REQUIRED_ACTION_OPERATION_IDS,
} from './required-action-operations';
import { jobLocation, runRequiredActionJob } from './required-action-routes';
import {
  adminRequiredActionJobOf,
  adminRequiredActionJobSchema,
  adminRequiredActionOf,
  adminUserRequiredActionListSchema,
  listAccountRequiredActions,
  requireActionableAccount,
  requireAskableAction,
  type RequiredActionServer,
  type RequiredActionTransaction,
  USER_REQUIRED_ACTIONS,
} from './required-actions';

/**
 * Required actions in the admin API (#700): what each operation is, which
 * account an admin asks an action of, what the list and a job show, and how
 * a job's batches run after the call.
 */

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';
const USER = '0190f0a0-0000-7000-8000-000000000001';
const GROUP = '0190f0a0-0000-7000-8000-0000000000b1';
const JOB = '0190f0a0-0000-7000-8000-0000000000c1';
const TX = { the: 'admin transaction' } as unknown as RequiredActionTransaction;

describe('the operations on required actions (#700)', () => {
  it('makes the list and the job read reads, and every change a write', () => {
    expect(
      REQUIRED_ACTION_OPERATION_DEFINITIONS.map((operation) => operation.id)
    ).toEqual(Object.values(REQUIRED_ACTION_OPERATION_IDS));
    const classes = Object.fromEntries(
      REQUIRED_ACTION_OPERATION_DEFINITIONS.map((operation) => [
        operation.id,
        [operation.class, operation.effects, operation.permissions],
      ])
    );
    expect(classes).toEqual({
      'users.requiredActions.list': ['read', [], ['users.read']],
      'users.requiredActions.add': ['write', [], ['users.write']],
      'users.requiredActions.delete': ['write', [], ['users.write']],
      'groups.requiredActionJobs.create': [
        'write',
        [],
        ['users.write', 'groups.read'],
      ],
      'groups.requiredActionJobs.get': [
        'read',
        [],
        ['users.read', 'groups.read'],
      ],
    });
    for (const id of Object.values(REQUIRED_ACTION_OPERATION_IDS)) {
      // No reserved id: a required action adds a duty and takes no protection away.
      expect(
        RESERVED_OPERATIONS.find((entry) => entry.id === id),
        id
      ).toBeUndefined();
      expect(OPERATION_REGISTRY.get(id), id).toBeDefined();
    }
  });

  it('asks for every action, and for profile completion only where the schema has a field the person edits (#1506)', async () => {
    expect(USER_REQUIRED_ACTIONS).toEqual([
      'update_password',
      'setup_mfa',
      'setup_passkey',
      'complete_profile',
    ]);
    const yes = async () => true;
    for (const action of USER_REQUIRED_ACTIONS) {
      await expect(
        requireAskableAction(action, { passkeys: yes, profileFields: yes })
      ).resolves.toBeUndefined();
    }
    const profileFields = vi.fn(async () => false);
    await expect(
      requireAskableAction('complete_profile', { passkeys: yes, profileFields })
    ).rejects.toThrow(
      expect.objectContaining({
        statusCode: 409,
        refusal: 'profile_schema_missing',
      })
    );
    // The other actions read no schema.
    await requireAskableAction('setup_mfa', { passkeys: yes, profileFields });
    expect(profileFields).toHaveBeenCalledOnce();
  });

  it('asks for no passkey while the realm signs in with none (#1504)', async () => {
    const passkeys = vi.fn(async () => false);
    const profileFields = async () => true;
    await expect(
      requireAskableAction('setup_passkey', { passkeys, profileFields })
    ).rejects.toThrow(
      expect.objectContaining({
        statusCode: 409,
        refusal: 'passkey_sign_in_off',
      })
    );
    expect(passkeys).toHaveBeenCalledOnce();
    // The other actions need no passkey, and read no policy.
    await expect(
      requireAskableAction('update_password', { passkeys, profileFields })
    ).resolves.toBeUndefined();
    await expect(
      requireAskableAction('setup_mfa', { passkeys, profileFields })
    ).resolves.toBeUndefined();
    expect(passkeys).toHaveBeenCalledOnce();
  });

  it('names a job by its group', () => {
    expect(jobLocation(REALM, GROUP, JOB)).toBe(
      `/admin/v1-rc.0/realms/${REALM}/groups/${GROUP}/required-action-jobs/${JOB}`
    );
  });
});

function serverWith(options: {
  readonly user?: boolean;
  readonly locked?: boolean;
  readonly serviceAccount?: 'marked' | 'bound';
  readonly adminGrants?: { readonly revokedAt: number | null }[];
  readonly pending?: unknown[];
}) {
  const calls: { readonly method: string; readonly args: unknown[] }[] = [];
  const record =
    <T>(method: string, answer: () => T) =>
    (...args: unknown[]) => {
      calls.push({ method, args });
      return Promise.resolve(answer());
    };
  const server = {
    repositories: {
      users: {
        lockForChange: record(
          'users.lockForChange',
          () => options.locked ?? true
        ),
        findById: record('users.findById', () =>
          options.user === false
            ? undefined
            : {
                id: USER,
                isServiceAccount: options.serviceAccount === 'marked',
              }
        ),
      },
      serviceAccounts: {
        findByUser: record('serviceAccounts.findByUser', () =>
          options.serviceAccount === 'bound' ? { id: 'sa' } : undefined
        ),
      },
      adminGrants: {
        listByUser: record(
          'adminGrants.listByUser',
          () => options.adminGrants ?? []
        ),
      },
      userRequiredActions: {
        listForUser: record(
          'userRequiredActions.listForUser',
          () => options.pending ?? []
        ),
      },
    },
  } as unknown as RequiredActionServer;
  return { server, calls };
}

function expectEveryCallInTransaction(
  calls: readonly { method: string; args: unknown[] }[]
) {
  expect(calls.length).toBeGreaterThan(0);
  for (const call of calls) expect(call.args, call.method).toContain(TX);
}

describe('the account an admin asks an action of (#700)', () => {
  it('is a person’s account of the realm, locked, that holds no live admin grant', async () => {
    const plain = serverWith({});
    await expect(
      requireActionableAccount(plain.server, REALM, USER, TX)
    ).resolves.toBeUndefined();
    expectEveryCallInTransaction(plain.calls);
    expect(plain.calls[0]?.method).toBe('users.lockForChange');

    for (const missing of [
      serverWith({ locked: false }),
      serverWith({ user: false }),
    ]) {
      await expect(
        requireActionableAccount(missing.server, REALM, USER, TX)
      ).rejects.toBeInstanceOf(NotFoundError);
    }
    for (const kind of ['marked', 'bound'] as const) {
      await expect(
        requireActionableAccount(
          serverWith({ serviceAccount: kind }).server,
          REALM,
          USER,
          TX
        )
      ).rejects.toMatchObject({ statusCode: 409, refusal: 'service_account' });
    }
    await expect(
      requireActionableAccount(
        serverWith({ adminGrants: [{ revokedAt: null }] }).server,
        REALM,
        USER,
        TX
      )
    ).rejects.toMatchObject({
      statusCode: 409,
      refusal: 'administrator_required_actions',
    });
    // A revoked grant leaves an account an admin no longer.
    await expect(
      requireActionableAccount(
        serverWith({ adminGrants: [{ revokedAt: 1 }] }).server,
        REALM,
        USER,
        TX
      )
    ).resolves.toBeUndefined();
  });
});

describe('an account’s required actions in the admin API (#700)', () => {
  const ADMIN = {
    type: 'user',
    id: '0190f0a0-0000-7000-8000-0000000000dd',
  } as const;

  const PAGE = {
    list: `admin.users.${USER}.requiredActions`,
    limit: 50,
    cursor: undefined,
  };
  const ROW_A = '0190f0a0-0000-7000-8000-0000000000e1';
  const ROW_B = '0190f0a0-0000-7000-8000-0000000000e2';

  it('lists each action once, with who asked and when, in the call’s transaction', async () => {
    const { server, calls } = serverWith({
      pending: [
        {
          id: ROW_A,
          action: 'setup_mfa',
          source: 'admin',
          requestedBy: ADMIN,
          createdAt: Date.UTC(2026, 0, 2),
        },
        {
          id: ROW_B,
          action: 'update_password',
          source: 'user_report',
          requestedBy: null,
          createdAt: Date.UTC(2026, 0, 3),
        },
      ],
    });

    const page = await listAccountRequiredActions(
      server,
      { realmId: REALM, userId: USER },
      PAGE,
      TX
    );

    expect(page).toEqual({
      items: [
        {
          action: 'setup_mfa',
          source: 'admin',
          requestedBy: { type: 'user', userId: ADMIN.id },
          requestedAt: '2026-01-02T00:00:00.000Z',
        },
        {
          action: 'update_password',
          source: 'user_report',
          requestedBy: null,
          requestedAt: '2026-01-03T00:00:00.000Z',
        },
      ],
      nextCursor: null,
    });
    expect(adminUserRequiredActionListSchema.safeParse(page).success).toBe(
      true
    );
    expectEveryCallInTransaction(calls);
  });

  it('pages by the time each was asked for, then by row', async () => {
    const at = Date.UTC(2026, 0, 2);
    const { server } = serverWith({
      pending: [
        {
          id: ROW_A,
          action: 'setup_mfa',
          source: 'admin',
          requestedBy: ADMIN,
          createdAt: at,
        },
        {
          id: ROW_B,
          action: 'setup_passkey',
          source: 'admin',
          requestedBy: ADMIN,
          createdAt: at,
        },
      ],
    });
    const account = { realmId: REALM, userId: USER };

    const first = await listAccountRequiredActions(
      server,
      account,
      { ...PAGE, limit: 1 },
      TX
    );
    expect(first.items.map((item) => item.action)).toEqual(['setup_mfa']);
    expect(first.nextCursor).toEqual(expect.any(String));

    const second = await listAccountRequiredActions(
      server,
      account,
      { ...PAGE, limit: 1, cursor: first.nextCursor ?? undefined },
      TX
    );
    expect(second).toEqual({
      items: [expect.objectContaining({ action: 'setup_passkey' })],
      nextCursor: null,
    });
  });

  it('answers 404 for an account the realm does not hold', async () => {
    await expect(
      listAccountRequiredActions(
        serverWith({ user: false }).server,
        { realmId: REALM, userId: USER },
        PAGE,
        TX
      )
    ).rejects.toBeInstanceOf(NotFoundError);
  });

  it('names a service account by its client_id, and a person by the account', () => {
    const row = {
      id: ROW_A,
      action: 'setup_passkey',
      source: 'admin',
      requestedBy: { type: 'client', id: 'ops-robot' },
      createdAt: 0,
    } as const;
    expect(adminRequiredActionOf(row)).toEqual({
      action: 'setup_passkey',
      source: 'admin',
      requestedBy: { type: 'client', client_id: 'ops-robot' },
      requestedAt: '1970-01-01T00:00:00.000Z',
    });
  });
});

const JOB_ROW = {
  id: JOB,
  realmId: REALM,
  groupId: GROUP,
  action: 'setup_mfa',
  requestedBy: { type: 'user', id: USER },
  state: 'running',
  total: 1000,
  processed: 500,
  added: 498,
  alreadyPending: 1,
  skipped: 1,
  createdAt: Date.UTC(2026, 0, 2),
  updatedAt: Date.UTC(2026, 0, 2, 0, 0, 1),
  finishedAt: null,
} as const;

describe('a bulk job in the admin API (#700)', () => {
  it('shows its progress and its counts, and never the realm', () => {
    const shown = adminRequiredActionJobOf(JOB_ROW);
    expect(shown).toEqual({
      id: JOB,
      groupId: GROUP,
      action: 'setup_mfa',
      state: 'running',
      requestedBy: { type: 'user', userId: USER },
      total: 1000,
      processed: 500,
      added: 498,
      alreadyPending: 1,
      skipped: 1,
      createdAt: '2026-01-02T00:00:00.000Z',
      updatedAt: '2026-01-02T00:00:01.000Z',
      finishedAt: null,
    });
    expect(adminRequiredActionJobSchema.safeParse(shown).success).toBe(true);
  });

  /** Background tasks that run at once and keep what each settled to. */
  function inlineTasks() {
    const settled: Promise<unknown>[] = [];
    const failures: string[] = [];
    const tasks: BackgroundTasks = {
      run(task, failureMessage) {
        settled.push(
          task().catch(() => {
            failures.push(failureMessage);
          })
        );
      },
    };
    return { tasks, settled, failures };
  }

  function jobServer(
    states: readonly ('running' | 'completed' | 'gone' | 'throw')[]
  ) {
    const batches: unknown[][] = [];
    const failed: unknown[][] = [];
    let next = 0;
    const server = {
      repositories: {
        userRequiredActions: {
          runJobBatch: (...args: unknown[]) => {
            batches.push(args);
            const state = states[next++] ?? 'completed';
            if (state === 'throw')
              return Promise.reject(new Error('the batch failed'));
            return Promise.resolve(
              state === 'gone' ? undefined : { ...JOB_ROW, state }
            );
          },
          failJob: (...args: unknown[]) => {
            failed.push(args);
            return Promise.resolve();
          },
        },
      },
    } as unknown as RequiredActionServer;
    return { server, batches, failed };
  }

  it('runs batches until the job no longer runs', async () => {
    const { server, batches, failed } = jobServer([
      'running',
      'running',
      'completed',
    ]);
    const { tasks, settled, failures } = inlineTasks();

    runRequiredActionJob(server, tasks, () => false, REALM, JOB, 500);
    await Promise.all(settled);

    expect(batches).toEqual([
      [REALM, JOB, 500],
      [REALM, JOB, 500],
      [REALM, JOB, 500],
    ]);
    expect(failed).toEqual([]);
    expect(failures).toEqual([]);
  });

  it('stops when the job is gone with its group', async () => {
    const { server, batches } = jobServer(['running', 'gone']);
    const { tasks, settled } = inlineTasks();

    runRequiredActionJob(server, tasks, () => false, REALM, JOB);
    await Promise.all(settled);

    expect(batches).toHaveLength(2);
  });

  it('marks the job failed when a batch fails, and logs it', async () => {
    const { server, failed } = jobServer(['running', 'throw']);
    const { tasks, settled, failures } = inlineTasks();

    runRequiredActionJob(server, tasks, () => false, REALM, JOB);
    await Promise.all(settled);

    expect(failed).toEqual([[REALM, JOB]]);
    expect(failures).toHaveLength(1);
  });

  it('stops between two batches once the server begins to shut down, and leaves the job to a later request', async () => {
    const { server, batches, failed } = jobServer([
      'running',
      'running',
      'running',
    ]);
    const { tasks, settled } = inlineTasks();
    let closing = false;

    runRequiredActionJob(
      server,
      tasks,
      () => {
        const now = closing;
        closing = true;
        return now;
      },
      REALM,
      JOB
    );
    await Promise.all(settled);

    expect(batches).toHaveLength(1);
    expect(failed).toEqual([]);
  });
});
