import type { FastifyInstance } from 'fastify';
import { describe, expect, it } from 'vitest';

import {
  adminHandlerRepositories,
  runInAdminHandler,
} from '../admin/handler-scope';
import {
  type AdminAccountRepositories,
  createAdminAccount,
} from './admin-administration';

/**
 * The admin creation `admins.create` and the host's `enrol-admin` share
 * (#1320). An admin handler's repositories refuse every call that does not
 * take its transaction (#517), so the API's creation is run here as its
 * handler runs it: an id asked of the repository without one failed the call.
 */
const REALM = '0199fa20-5e1a-7000-8000-0000000000a1';
const ACCOUNT = '0199fa20-5e1a-7000-8000-0000000000a2';
const GRANT = '0199fa20-5e1a-7000-8000-0000000000a3';

function fakeRepositories(calls: unknown[]): AdminAccountRepositories {
  return {
    adminEnrolments: {
      issue: async (enrolment: object, tx?: unknown) => {
        calls.push({ issue: enrolment, tx });
        return {
          account: { id: ACCOUNT, realmId: REALM, createdAt: 1_000 },
          enrolment: {},
          token: 'the-token',
        };
      },
    },
    adminGrants: {
      create: async (grant: object, tx?: unknown) => {
        calls.push({ create: grant, tx });
        return { id: GRANT, createdAt: 2_000 };
      },
    },
  } as unknown as AdminAccountRepositories;
}

const input = {
  realm: { id: REALM, issuer: 'https://alpha.example.com' },
  role: { kind: 'built-in' as const, name: 'viewer' },
  targetRealmId: REALM,
  createdBy: null,
  createdAt: 1_000,
  expiresAt: 61_000,
};

describe('createAdminAccount (#1320)', () => {
  it('runs inside an admin handler: every repository call takes its transaction', async () => {
    const calls: unknown[] = [];
    const tx = {};
    const guarded = adminHandlerRepositories(
      fakeRepositories(calls) as unknown as FastifyInstance['repositories']
    ) as unknown as AdminAccountRepositories;

    const created = await runInAdminHandler(tx, () =>
      createAdminAccount(guarded, input, tx as never)
    );

    expect(created).toMatchObject({
      accountId: ACCOUNT,
      url: 'https://alpha.example.com/ui/admin-enrolment#token=the-token',
    });
    // No id asked first: the enrolment makes it.
    expect(calls).toEqual([
      {
        issue: { realmId: REALM, createdAt: 1_000, expiresAt: 61_000 },
        tx,
      },
      {
        create: {
          userId: ACCOUNT,
          role: input.role,
          targetRealmId: REALM,
          createdBy: null,
        },
        tx,
      },
    ]);
  });

  it("passes on an id the caller made first, as the host's command does", async () => {
    const calls: unknown[] = [];
    await createAdminAccount(
      fakeRepositories(calls),
      { ...input, accountId: ACCOUNT },
      {} as never
    );
    expect(calls[0]).toMatchObject({ issue: { accountId: ACCOUNT } });
  });
});
