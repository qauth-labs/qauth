import type { FastifyInstance, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: { NODE_ENV: 'test', SESSION_COOKIE_TTL: 86_400 },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import {
  type AccountDeletionOwner,
  deleteOwnAccount,
  DELETION_PREVIEW_MAXIMA,
  previewAccountDeletion,
} from './account-deletion';
import { REMOVED_ACCOUNT_SESSION_REASON } from './account-removal';

/**
 * A person's deletion of their own account and its preview (#692), against
 * repositories that record their calls: what is refused, the order of the
 * steps, what is recorded and what follows the commit. The container-backed
 * suite (`account-deletion.integration.test.ts`) runs it through the account
 * API against a real Postgres.
 */

const REALM = '0190a000-0000-7000-8000-000000000001';
const USER = '0190a000-0000-7000-8000-0000000000e1';
const SESSION = '0190a000-0000-7000-8000-0000000000a1';
const OTHER_USER = '0190a000-0000-7000-8000-0000000000e2';
const OWNED = '0190a000-0000-7000-8000-0000000000c1';
const ADDRESS = 'alice@example.com';
const TX = { tx: true };
const INACTIVE_AGENT = {
  id: '0190a000-0000-7000-8000-0000000000f1',
  handle: 'release-bot',
  active: false,
};
const ACTIVE_AGENT = {
  id: '0190a000-0000-7000-8000-0000000000f2',
  handle: 'triage-bot',
  active: true,
};

function harness(
  options: {
    policy?: boolean;
    locks?: boolean;
    allowed?: boolean;
    /** The agents the account owns. */
    agents?: readonly { id: string; handle: string; active: boolean }[];
    deletes?: boolean;
    address?: string | null;
    credentials?: ReadonlyArray<Record<string, unknown>>;
    sessions?: readonly string[];
    counts?: number;
    /** The session the token names; `null` for a refreshed token, which names none. */
    sessionId?: string | null;
    /** What the stored session the token names holds, over a live one; `null` for none stored. */
    session?: Record<string, unknown> | null;
  } = {}
) {
  const counts = options.counts ?? 2;
  const agents = options.agents ?? [];
  const credentials = options.credentials ?? [
    {
      id: 'c1',
      realmId: REALM,
      providerType: 'password',
      externalSub: ADDRESS,
      credentialData: {},
    },
  ];
  const repositories = {
    users: {
      lockForDeletion: vi.fn(async () => options.locks ?? true),
      selfDeletionAllowed: vi.fn(async () => options.allowed ?? true),
      ownContactAddress: vi.fn(async () =>
        options.address === undefined ? ADDRESS : options.address
      ),
      deleteOwnAccount: vi.fn(async () => options.deletes ?? true),
    },
    agents: {
      listByOwner: vi.fn(async () => agents),
      countByOwner: vi.fn(async () => agents.length),
      countActiveByOwner: vi.fn(
        async () => agents.filter(({ active }) => active).length
      ),
    },
    userCredentials: { findAllByUserId: vi.fn(async () => credentials) },
    userRecoveryCodes: {
      status: vi.fn(async () => ({ issued: true, confirmed: true, unused: 9 })),
    },
    sessions: {
      revokeForUser: vi.fn(async () =>
        (options.sessions ?? [SESSION]).map((id) => ({ session: { id } }))
      ),
      countLiveForUser: vi.fn(async () => counts),
      findById: vi.fn(async (_realmId: string, id: string) =>
        options.session === null
          ? undefined
          : {
              id,
              userId: USER,
              revokedAt: null,
              expiresAt: Date.now() + 60_000,
              ...options.session,
            }
      ),
    },
    oauthConsents: { countActiveForUser: vi.fn(async () => counts) },
    oauthClients: {
      listByDeveloper: vi.fn(async () => [
        { id: OWNED, realmId: REALM, clientId: 'my-app' },
      ]),
      countByDeveloper: vi.fn(async () => counts),
    },
    apiKeys: { countActiveByDeveloper: vi.fn(async () => counts) },
    events: {
      emit: vi.fn(async () => 'event-id'),
      emitInOwnTransaction: vi.fn(),
    },
  };
  const redis = {
    del: vi.fn(async () => 1),
    zrangebyscore: vi.fn(async () => []),
    zremrangebyscore: vi.fn(async () => 0),
  };
  const log = { error: vi.fn(), warn: vi.fn() };
  const realm = testRealm({ id: REALM });
  const securityNotices = { inc: vi.fn() };
  const fastify = {
    repositories,
    redis,
    log,
    metrics: { securityNotices },
    db: {
      transaction: vi.fn(async (work: (tx: unknown) => Promise<unknown>) =>
        work(TX)
      ),
    },
    policyStore: testPolicyStore(
      {},
      { accounts: { allowSelfDeletion: options.policy ?? true } }
    ),
  } as unknown as FastifyInstance;
  const request = {
    server: fastify,
    headers: { 'user-agent': 'agent' },
    id: 'trace-1',
    ip: '192.0.2.9',
    realm,
  } as unknown as FastifyRequest;
  const owner: AccountDeletionOwner = {
    realm,
    userId: USER,
    clientId: 'account-console',
    sessionId: options.sessionId === undefined ? SESSION : options.sessionId,
  };
  const mailer = { sendUncounted: vi.fn() };
  const clearPasswordFailures = vi.fn(async () => undefined);
  return {
    fastify,
    request,
    owner,
    realm,
    repositories,
    redis,
    log,
    mailer,
    securityNotices,
    clearPasswordFailures,
    delete: () =>
      deleteOwnAccount(
        fastify,
        request,
        { mailer, clearPasswordFailures },
        owner
      ),
  };
}

/** The events written, by type, each with what the store took. */
function emitted(
  repositories: ReturnType<typeof harness>['repositories']
): Array<Record<string, unknown>> {
  return repositories.events.emit.mock.calls.map((call) => {
    const [tx, event] = call as unknown as [unknown, Record<string, unknown>];
    return { tx, ...event };
  });
}

describe('deleteOwnAccount (#692)', () => {
  it('locks the account, reads the token’s session, its rule and address, ends its sessions, then deletes it, in one transaction', async () => {
    const h = harness();

    expect(await h.delete()).toEqual({ kind: 'deleted' });

    const { users, sessions, oauthClients, userCredentials } = h.repositories;
    expect(h.fastify.db.transaction).toHaveBeenCalledTimes(1);
    expect(users.lockForDeletion).toHaveBeenCalledWith(REALM, USER, TX);
    expect(sessions.findById).toHaveBeenCalledWith(REALM, SESSION, TX);
    expect(users.selfDeletionAllowed).toHaveBeenCalledWith(REALM, USER, TX);
    expect(users.ownContactAddress).toHaveBeenCalledWith(REALM, USER, TX);
    expect(userCredentials.findAllByUserId).toHaveBeenCalledWith(USER, TX);
    expect(sessions.revokeForUser).toHaveBeenCalledWith(
      REALM,
      USER,
      REMOVED_ACCOUNT_SESSION_REASON,
      {},
      TX
    );
    expect(oauthClients.listByDeveloper).toHaveBeenCalledWith(REALM, USER, TX);
    expect(users.deleteOwnAccount).toHaveBeenCalledWith(REALM, USER, TX);
    const order = [
      users.lockForDeletion,
      sessions.findById,
      users.selfDeletionAllowed,
      h.repositories.agents.listByOwner,
      users.ownContactAddress,
      sessions.revokeForUser,
      users.deleteOwnAccount,
      h.repositories.events.emit,
    ].map((step) => step.mock.invocationCallOrder[0]);
    expect(order).toEqual([...order].sort((a, b) => defined(a) - defined(b)));
  });

  it('records the sign-out everywhere, each deleted client and the deletion, the person their actor', async () => {
    const h = harness();
    await h.delete();

    const events = emitted(h.repositories);
    expect(events.map((event) => event['type'])).toEqual([
      'urn:qauth:event:user.signed_out:v1-rc.0',
      'urn:qauth:event:client.deleted:v1-rc.0',
      'urn:qauth:event:user.deleted:v1-rc.0',
    ]);
    for (const event of events) {
      expect(event).toMatchObject({
        tx: TX,
        realm: REALM,
        actor: { type: 'user', id: USER },
      });
    }
    expect(events[0]).toMatchObject({
      subject: { type: 'user', id: USER },
      data: {},
    });
    expect(events[1]).toMatchObject({
      subject: { type: 'client', id: 'my-app' },
    });
    expect(events[2]).toMatchObject({
      subject: { type: 'user', id: USER },
      client: { id: 'account-console' },
      data: {},
    });
  });

  it('takes its inactive agents with it, and records each before the deletion, by id and handle (#1715)', async () => {
    const other = { ...INACTIVE_AGENT, id: OTHER_USER, handle: 'second-bot' };
    const h = harness({ agents: [INACTIVE_AGENT, other] });
    expect(await h.delete()).toEqual({ kind: 'deleted' });
    expect(h.repositories.agents.listByOwner).toHaveBeenCalledWith(
      REALM,
      USER,
      TX
    );

    const events = emitted(h.repositories);
    expect(events.map((event) => event['type'])).toEqual([
      'urn:qauth:event:user.signed_out:v1-rc.0',
      'urn:qauth:event:client.deleted:v1-rc.0',
      'urn:qauth:event:user.agent_deleted:v1-rc.0',
      'urn:qauth:event:user.agent_deleted:v1-rc.0',
      'urn:qauth:event:user.deleted:v1-rc.0',
    ]);
    expect(events[2]).toMatchObject({
      tx: TX,
      realm: REALM,
      actor: { type: 'user', id: USER },
      subject: { type: 'user', id: USER },
      client: { id: 'account-console' },
      data: { agentId: INACTIVE_AGENT.id, handle: 'release-bot' },
    });
    expect(events[3]).toMatchObject({
      data: { agentId: OTHER_USER, handle: 'second-bot' },
    });
  });

  it('records no sign-out of an account with no session', async () => {
    const h = harness({ sessions: [] });
    await h.delete();
    expect(emitted(h.repositories).map((event) => event['type'])).toEqual([
      'urn:qauth:event:client.deleted:v1-rc.0',
      'urn:qauth:event:user.deleted:v1-rc.0',
    ]);
  });

  it('after the commit drops what the account held in Redis, clears its address’s failures and mails its address', async () => {
    const h = harness();
    await h.delete();

    expect(h.redis.del).toHaveBeenCalledTimes(1);
    expect(h.redis.zrangebyscore).toHaveBeenCalled();
    expect(h.clearPasswordFailures).toHaveBeenCalledWith(REALM, ADDRESS);
    expect(h.mailer.sendUncounted).toHaveBeenCalledTimes(1);
    expect(h.mailer.sendUncounted).toHaveBeenCalledWith(h.realm, ADDRESS, {
      template: 'account_deleted',
    });
    expect(h.log.error).not.toHaveBeenCalled();
  });

  it('mails nobody when the account had no address, and clears no failures when it had no password', async () => {
    const h = harness({ address: null, credentials: [] });
    expect(await h.delete()).toEqual({ kind: 'deleted' });
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
    expect(h.securityNotices.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'account_deleted',
      result: 'no_address',
    });
    expect(h.clearPasswordFailures).not.toHaveBeenCalled();
  });

  it('keeps the deletion, and still sends the mail, when a step after the commit fails', async () => {
    const h = harness();
    h.redis.del.mockRejectedValueOnce(new Error('redis down'));
    h.clearPasswordFailures.mockRejectedValueOnce(new Error('redis down'));
    expect(await h.delete()).toEqual({ kind: 'deleted' });
    expect(h.log.error).toHaveBeenCalledTimes(2);
    expect(h.mailer.sendUncounted).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['the realm keeps deletions for an admin', { policy: false }, 'blocked'],
    ['only an admin deletes the account', { allowed: false }, 'conflict'],
    [
      'one of its agents is active (#1715)',
      { agents: [INACTIVE_AGENT, ACTIVE_AGENT] },
      'active_agents',
    ],
    [
      'only an admin deletes the account, though an agent of it is active',
      { allowed: false, agents: [ACTIVE_AGENT] },
      'conflict',
    ],
    ['the account is gone already', { locks: false }, 'absent'],
    [
      'the token names no session, as a refreshed one',
      { sessionId: null },
      'signed_out',
    ],
    [
      'the session behind the token is not stored',
      { session: null },
      'signed_out',
    ],
    [
      'the session behind the token was ended',
      { session: { revokedAt: 1 } },
      'signed_out',
    ],
    [
      'the session behind the token ran out',
      { session: { expiresAt: 1 } },
      'signed_out',
    ],
    [
      'the token names another person’s session',
      { session: { userId: OTHER_USER } },
      'signed_out',
    ],
  ] as const)('changes and sends nothing when %s', async (_, options, kind) => {
    const h = harness(options);
    expect(await h.delete()).toEqual({ kind });
    expect(h.repositories.sessions.revokeForUser).not.toHaveBeenCalled();
    expect(h.repositories.users.deleteOwnAccount).not.toHaveBeenCalled();
    expect(h.repositories.events.emit).not.toHaveBeenCalled();
    expect(h.redis.del).not.toHaveBeenCalled();
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('fails, so the ended sessions roll back, should the database delete nothing after all', async () => {
    const h = harness({ deletes: false });
    await expect(h.delete()).rejects.toThrow('deleted no account');
    expect(h.repositories.events.emit).not.toHaveBeenCalled();
    expect(h.mailer.sendUncounted).not.toHaveBeenCalled();
  });
});

describe('previewAccountDeletion (#692)', () => {
  const passkey = {
    providerType: 'webauthn',
    realmId: REALM,
    credentialData: {
      public_key: 'pQECAyYgASFYIK_voW-Xypst',
      algorithm: -7,
      sign_count: 0,
      transports: ['internal'],
      backup_eligible: true,
      backed_up: true,
      aaguid: '00000000-0000-0000-0000-000000000000',
      rp_id: 'auth.example.com',
      user_handle: 'dXNlci1oYW5kbGU',
      nickname: null,
      created_at: 1,
      last_used_at: null,
      sign_counter_regressed_at: null,
    },
  };

  it('counts what goes: the recovery codes as one sign-in method, each passkey on its own', async () => {
    const h = harness({
      credentials: [
        {
          id: 'c1',
          realmId: REALM,
          providerType: 'password',
          externalSub: ADDRESS,
          credentialData: {},
        },
        { id: 'c2', externalSub: 'a', ...passkey },
        { id: 'c3', externalSub: 'b', ...passkey },
      ],
    });
    expect(
      await previewAccountDeletion(h.fastify, h.realm, USER, 1_000)
    ).toEqual({
      allowed: true,
      sessions: 2,
      consents: 2,
      // The password, two passkeys and the recovery codes.
      credentials: 4,
      clients: 2,
      apiKeys: 2,
      agents: 0,
      activeAgents: 0,
    });
    expect(h.repositories.sessions.countLiveForUser).toHaveBeenCalledWith(
      REALM,
      USER,
      {
        now: 1_000,
        defaultMaxLifespanMs: 86_400_000,
      }
    );
  });

  it.each([
    ['the realm keeps deletions for an admin', { policy: false }],
    ['only an admin deletes the account', { allowed: false }],
    ['an agent of the account is active (#1715)', { agents: [ACTIVE_AGENT] }],
  ])(
    'says the person may not when %s, and still counts',
    async (_, options) => {
      const h = harness(options);
      expect(
        await previewAccountDeletion(h.fastify, h.realm, USER)
      ).toMatchObject({
        allowed: false,
        sessions: 2,
      });
    }
  );

  it('says the person may not when the account signs in only through a provider or a wallet: no fresh sign-in proves a factor', async () => {
    const upstream = {
      id: 'c1',
      realmId: REALM,
      providerType: 'oidc_acme',
      externalSub: 'at-acme',
      credentialData: {
        kind: 'upstream',
        iss: 'https://idp.acme.example',
        verified: true,
      },
    };
    const only = harness({ credentials: [upstream] });
    expect(
      await previewAccountDeletion(only.fastify, only.realm, USER)
    ).toMatchObject({
      allowed: false,
    });

    // With a passkey of its own beside it, a sign-in proves that.
    const withPasskey = harness({
      credentials: [upstream, { id: 'c2', externalSub: 'a', ...passkey }],
    });
    expect(
      await previewAccountDeletion(withPasskey.fastify, withPasskey.realm, USER)
    ).toMatchObject({ allowed: true });
  });

  it('counts the agents that go, and the active ones that hold the deletion off (#1715)', async () => {
    const inactive = harness({ agents: [INACTIVE_AGENT] });
    expect(
      await previewAccountDeletion(inactive.fastify, inactive.realm, USER)
    ).toMatchObject({ allowed: true, agents: 1, activeAgents: 0 });
    const both = harness({ agents: [INACTIVE_AGENT, ACTIVE_AGENT] });
    expect(
      await previewAccountDeletion(both.fastify, both.realm, USER)
    ).toMatchObject({ allowed: false, agents: 2, activeAgents: 1 });
  });

  it('answers no more than the contract’s bounds', async () => {
    const h = harness({ counts: 20_000 });
    expect(
      await previewAccountDeletion(h.fastify, h.realm, USER)
    ).toMatchObject({
      sessions: DELETION_PREVIEW_MAXIMA.sessions,
      consents: DELETION_PREVIEW_MAXIMA.consents,
      clients: DELETION_PREVIEW_MAXIMA.clients,
      apiKeys: DELETION_PREVIEW_MAXIMA.apiKeys,
    });
  });
});
