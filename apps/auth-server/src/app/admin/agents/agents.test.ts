import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: {
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
    NODE_ENV: 'test',
  },
}));

import type { AgentRecord } from '../../helpers/account-agents';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import type { DataServer, DataTransaction } from '../users/account-data';
import {
  adminAgentSchema,
  adminAgentSessionSchema,
  adminUserAgentSchema,
  pageAgentSessionsForAdmin,
  pageAgentsForAdmin,
  readAgentAvatarForAdmin,
  readAgentForAdmin,
} from './agents';
import {
  AGENT_OPERATION_IDS,
  AGENT_REVOCATION_EFFECT,
  agentRevocationVersion,
  loadAgentToRevoke,
} from './operations';

/**
 * The agents of a user in the admin API (#1704, #1730): what each operation is, what the
 * reads show, what an approver is shown, and what an approval binds. The routes run
 * against real containers in `agent-revocation.integration.test.ts`.
 */

const REALM = {
  id: '0190f0a0-0000-7000-8000-0000000000aa',
  ssoMaxLifespan: 3600,
};
const OWNER = '0190f0a0-0000-7000-8000-000000000001';
const AGENT_ID = '0190f0a0-0000-7000-8000-0000000000c1';
const NOW = Date.UTC(2027, 0, 2);
const TX = { the: 'admin transaction' } as unknown as DataTransaction;

const AGENT: AgentRecord = {
  id: AGENT_ID,
  realmId: REALM.id,
  handle: 'release-bot',
  handleFixed: false,
  displayName: 'Release bot',
  description: null,
  active: true,
  profileVisibility: 'private',
  rootCeiling: { scopes: ['openid'], rights: {} },
  ownerUserId: OWNER,
  version: 3,
  createdAt: NOW,
  updatedAt: NOW,
};

const PNG = Buffer.from('the picture');
const AVATAR = {
  width: 64,
  height: 32,
  size: PNG.length,
  sha256: 'a'.repeat(64),
  updatedAt: NOW,
};
const SHOWN_AVATAR = { width: 64, height: 32, sha256: AVATAR.sha256 };

/** An agent type an admin registered, whose refresh token may slide. */
const LEAD = {
  id: '0190f0a0-0000-7000-8000-0000000000d1',
  clientId: 'release-lead',
  name: 'Release lead',
  metadata: null,
  dynamicRegisteredAt: null,
  createdAt: NOW,
  provisionedByOperator: true,
  verifiedDomain: 'lead.example.com',
  tokenEndpointAuthMethod: 'private_key_jwt',
  redirectUris: ['https://lead.example.com/cb'],
};

/** A live tree of the agent, as the ledger has it for an admin. */
const tree = (n: number, clientId = LEAD.clientId) => ({
  treeId: `0190f0a0-0000-7000-8000-00000000f00${n}`,
  clientId,
  startedAt: NOW - n * 1000,
  liveNodes: n,
  refreshFamily: null as null | {
    createdAt: number;
    sessionExpiresAt: number | null;
    tokenExpiresAt: number;
  },
});

/** A server whose realm has {@link AGENT}, with two live sessions, and the calls made of it. */
function setup(
  users: readonly string[] = [OWNER],
  trees: readonly ReturnType<typeof tree>[] = []
) {
  const count = vi.fn(
    async (_of: unknown, ids: readonly string[], _tx: unknown) =>
      new Map(ids.map((id) => [id, 2]))
  );
  const findById = vi.fn(async (_realmId: string, id: string, _tx: unknown) =>
    id === AGENT_ID ? AGENT : undefined
  );
  const totals = vi.fn(async (_of: unknown, _tx: unknown) => ({
    trees: 2,
    nodes: 3,
  }));
  const pageTrees = vi.fn(
    async (_of: unknown, { limit }: { limit: number }, _tx: unknown) =>
      trees.slice(0, limit)
  );
  const findByClientId = vi.fn(
    async (_realmId: string, clientId: string, _tx: unknown) =>
      clientId === LEAD.clientId ? LEAD : undefined
  );
  const ofAgent = <T>(value: T) =>
    vi.fn(async (_realmId: string, id: string, _tx: unknown) =>
      id === AGENT_ID ? value : undefined
    );
  const server = {
    repositories: {
      users: {
        findById: async (_realmId: string, id: string) =>
          users.includes(id) ? { id } : undefined,
      },
      agents: { findById, pageByOwner: async () => [AGENT] },
      agentTokenLedger: {
        countLiveTreesOfAgents: count,
        countLiveOfAgent: totals,
        pageLiveTreesOfAgent: pageTrees,
      },
      agentAvatars: {
        findForAgents: async () => new Map([[AGENT_ID, AVATAR]]),
        find: ofAgent(AVATAR),
        findImage: ofAgent({ image: PNG, sha256: AVATAR.sha256 }),
      },
      agentBindings: {
        listPublicNames: async () => [
          { platform: 'github', name: 'release-bot[bot]' },
        ],
      },
      oauthClients: { findByClientId },
    },
  } as unknown as DataServer;
  return { server, count, totals, pageTrees, findById, findByClientId };
}

const revoke = OPERATION_REGISTRY.get(AGENT_OPERATION_IDS.revoke);
if (revoke === undefined) throw new Error('agents.revoke is not registered');

describe('the operations on agents', () => {
  it('are four reads and a security operation, with permissions of their own', () => {
    for (const id of ['list', 'get', 'listSessions', 'getAvatar'] as const)
      expect(OPERATION_REGISTRY.get(AGENT_OPERATION_IDS[id]), id).toMatchObject(
        { class: 'read', permissions: ['agents.read'] }
      );
    expect(revoke).toMatchObject({
      class: 'security',
      changes: 'agent',
      permissions: ['agents.security'],
    });
    expect(PERMISSION_REGISTRY.get('agents.read')?.class).toBe('read');
    expect(PERMISSION_REGISTRY.get('agents.security')?.class).toBe('security');
    const reserved = RESERVED_OPERATIONS.find(
      ({ id }) => id === AGENT_OPERATION_IDS.revoke
    );
    expect(revoke.effects).toEqual(reserved?.effects);
  });

  it('binds an approval to the agent and its owner, and to nothing its owner can change', () => {
    const version = agentRevocationVersion(AGENT);
    const changed = {
      ...AGENT,
      handle: 'other',
      displayName: 'Other',
      active: false,
      version: 9,
    };
    expect(agentRevocationVersion(changed)).toBe(version);
    for (const other of [{ id: OWNER }, { ownerUserId: AGENT_ID }])
      expect(agentRevocationVersion({ ...AGENT, ...other })).not.toBe(version);
  });
});

describe('the agent a revocation names', () => {
  const load = (
    server: DataServer,
    params: unknown,
    transaction: DataTransaction | undefined = TX
  ) =>
    loadAgentToRevoke(
      {
        server,
        adminPipeline: { authority: { targetRealm: REALM }, transaction },
      } as unknown as FastifyRequest,
      { method: 'POST', params, query: {}, body: undefined } as never
    );

  it('is read in the realm of the call and its transaction, and shown to the approver', async () => {
    const { server, totals, findById } = setup();

    const state = await load(server, { agentId: AGENT_ID });

    expect(findById).toHaveBeenCalledWith(REALM.id, AGENT_ID, TX);
    expect(totals).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM.id,
        agentId: AGENT_ID,
        ssoMaxLifespan: 3600,
      }),
      TX
    );
    expect(revoke.stateVersion?.(state)).toBe(agentRevocationVersion(AGENT));
    const shown = revoke.render?.({
      method: 'POST',
      params: { realmId: REALM.id, agentId: AGENT_ID },
      query: {},
      body: undefined,
      state,
    } as never);
    expect(shown).toEqual({
      title: 'End every session of an agent',
      fields: [
        { label: 'agent', value: AGENT_ID },
        { label: 'handle', value: 'release-bot' },
        { label: 'owner', value: OWNER },
        {
          label: 'now',
          value: 'active: a new session may start once its owner approves one',
        },
        { label: 'live sessions when this was filed', value: '2' },
        { label: 'live nodes when this was filed', value: '3' },
        { label: 'effect', value: AGENT_REVOCATION_EFFECT },
      ],
    });
  });

  it.each([{ agentId: OWNER }, {}, undefined])(
    'is 404 for what the realm has no agent by: %o',
    async (params) => {
      await expect(load(setup().server, params)).rejects.toMatchObject({
        statusCode: 404,
      });
    }
  );
});

describe('the list of a user’s agents', () => {
  const page = { limit: 20, cursor: undefined };

  it('shows each with the number of its live sessions, a private one too', async () => {
    const { server, count } = setup();

    const listed = await pageAgentsForAdmin(server, REALM, OWNER, page, TX);

    expect(listed).toEqual({
      items: [
        {
          id: AGENT_ID,
          handle: 'release-bot',
          displayName: 'Release bot',
          description: null,
          avatar: SHOWN_AVATAR,
          profileVisibility: 'private',
          active: true,
          rootCeiling: AGENT.rootCeiling,
          liveSessions: 2,
          createdAt: '2027-01-02T00:00:00.000Z',
          updatedAt: '2027-01-02T00:00:00.000Z',
        },
      ],
      nextCursor: null,
    });
    expect(adminUserAgentSchema.parse(listed.items[0])).toEqual(
      listed.items[0]
    );
    expect(count.mock.calls[0]?.[2]).toBe(TX);
  });

  it('is 404 for an account the realm does not hold', async () => {
    await expect(
      pageAgentsForAdmin(setup([]).server, REALM, OWNER, page, TX)
    ).rejects.toMatchObject({ statusCode: 404 });
  });
});

describe('the read of one agent', () => {
  const caller = (...permissions: string[]) => ({
    targetRealm: REALM,
    permissions: new Set(permissions),
  });

  it('shows a private one too, with its owner, its public names and its live nodes', async () => {
    const { server, findById } = setup();

    const read = await readAgentForAdmin(
      server,
      caller('agents.read'),
      AGENT_ID,
      TX
    );

    expect(read).toMatchObject({
      id: AGENT_ID,
      profileVisibility: 'private',
      avatar: SHOWN_AVATAR,
      ownerUserId: OWNER,
      platformNames: [{ platform: 'github', name: 'release-bot[bot]' }],
      liveSessions: 2,
      liveNodes: 3,
      caller: { mayRevoke: false },
    });
    expect(adminAgentSchema.parse(read)).toEqual(read);
    expect(findById).toHaveBeenCalledWith(REALM.id, AGENT_ID, TX);
  });

  it('says that who holds agents.security may end its sessions', async () => {
    expect(
      await readAgentForAdmin(
        setup().server,
        caller('agents.read', 'agents.security'),
        AGENT_ID,
        TX
      )
    ).toMatchObject({ caller: { mayRevoke: true } });
  });

  it('answers the picture as base64', async () => {
    expect(
      await readAgentAvatarForAdmin(setup().server, REALM.id, AGENT_ID, TX)
    ).toEqual({
      mediaType: 'image/png',
      ...SHOWN_AVATAR,
      image: PNG.toString('base64'),
    });
  });

  it('is 404 for an agent the realm does not have, and so are its sessions and its picture', async () => {
    const { server } = setup();
    const missing = expect.objectContaining({ statusCode: 404 });
    const page = { limit: 20, cursor: undefined };

    await expect(
      readAgentForAdmin(server, caller('agents.read'), OWNER, TX)
    ).rejects.toEqual(missing);
    await expect(
      pageAgentSessionsForAdmin(server, REALM, OWNER, page, TX)
    ).rejects.toEqual(missing);
    await expect(
      readAgentAvatarForAdmin(server, REALM.id, OWNER, TX)
    ).rejects.toEqual(missing);
  });
});

describe('the live sessions of an agent', () => {
  it('name each agent type by what the server verified, and say when its approval ends', async () => {
    const family = {
      createdAt: NOW,
      sessionExpiresAt: null,
      tokenExpiresAt: NOW + 1000,
    };
    const { server, findByClientId } = setup(
      [OWNER],
      [{ ...tree(1), refreshFamily: family }, tree(2), tree(3, 'gone-lead')]
    );

    const listed = await pageAgentSessionsForAdmin(
      server,
      REALM,
      AGENT_ID,
      { limit: 20, cursor: undefined },
      TX
    );

    expect(listed.nextCursor).toBeNull();
    expect(listed.items).toEqual([
      {
        treeId: tree(1).treeId,
        agentType: {
          id: LEAD.id,
          client_id: LEAD.clientId,
          kind: 'admin_registered',
          verifiedDomain: expect.objectContaining({
            host: 'lead.example.com',
          }),
          declaredName: 'Release lead',
          newClient: false,
        },
        startedAt: '2027-01-01T23:59:59.000Z',
        liveNodes: 1,
        // The realm's hour from the start of the family.
        refreshFamily: { endsAt: '2027-01-02T01:00:00.000Z' },
      },
      expect.objectContaining({ liveNodes: 2, refreshFamily: null }),
      expect.objectContaining({
        agentType: {
          id: null,
          client_id: 'gone-lead',
          kind: 'unverified',
          newClient: false,
        },
      }),
    ]);
    for (const item of listed.items)
      expect(adminAgentSessionSchema.parse(item)).toEqual(item);
    // One read for each agent type, in the call's transaction.
    expect(findByClientId.mock.calls.map(([, id, tx]) => [id, tx])).toEqual([
      [LEAD.clientId, TX],
      ['gone-lead', TX],
    ]);
  });

  it('come a page at a time, by a cursor of this agent’s list alone', async () => {
    const { server, pageTrees } = setup([OWNER], [tree(1), tree(2)]);
    const read = (cursor?: string, agentId = AGENT_ID) =>
      pageAgentSessionsForAdmin(
        server,
        REALM,
        agentId,
        { limit: 1, cursor },
        TX
      );

    const { items, nextCursor } = await read();

    expect(items.map(({ treeId }) => treeId)).toEqual([tree(1).treeId]);
    await read(nextCursor ?? undefined);
    expect(pageTrees.mock.calls[1]?.[1]).toMatchObject({
      limit: 2,
      after: { at: tree(1).startedAt, id: tree(1).treeId },
    });
    await expect(read('bm90IGEgY3Vyc29y')).rejects.toMatchObject({
      statusCode: 400,
    });
  });
});
