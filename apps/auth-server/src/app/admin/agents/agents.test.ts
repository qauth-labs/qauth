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
import { adminUserAgentSchema, pageAgentsForAdmin } from './agents';
import {
  AGENT_OPERATION_IDS,
  AGENT_REVOCATION_EFFECT,
  agentRevocationVersion,
  loadAgentToRevoke,
} from './operations';

/**
 * The agents of a user in the admin API (#1704): what each operation is, what the list
 * shows, what an approver is shown, and what an approval binds. The routes run against
 * real containers in `agent-revocation.integration.test.ts`.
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

/** A server whose realm has {@link AGENT}, with two live sessions, and the calls made of it. */
function setup(users: readonly string[] = [OWNER]) {
  const count = vi.fn(
    async (_of: unknown, ids: readonly string[], _tx: unknown) =>
      new Map(ids.map((id) => [id, 2]))
  );
  const findById = vi.fn(async (_realmId: string, id: string, _tx: unknown) =>
    id === AGENT_ID ? AGENT : undefined
  );
  const server = {
    repositories: {
      users: {
        findById: async (_realmId: string, id: string) =>
          users.includes(id) ? { id } : undefined,
      },
      agents: { findById, pageByOwner: async () => [AGENT] },
      agentTokenLedger: { countLiveTreesOfAgents: count },
    },
  } as unknown as DataServer;
  return { server, count, findById };
}

const revoke = OPERATION_REGISTRY.get(AGENT_OPERATION_IDS.revoke);
if (revoke === undefined) throw new Error('agents.revoke is not registered');

describe('the operations on agents', () => {
  it('are a read and a security operation, with permissions of their own', () => {
    expect(OPERATION_REGISTRY.get(AGENT_OPERATION_IDS.list)).toMatchObject({
      class: 'read',
      permissions: ['agents.read'],
    });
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
    const { server, count, findById } = setup();

    const state = await load(server, { agentId: AGENT_ID });

    expect(findById).toHaveBeenCalledWith(REALM.id, AGENT_ID, TX);
    expect(count).toHaveBeenCalledWith(
      expect.objectContaining({ realmId: REALM.id, ssoMaxLifespan: 3600 }),
      [AGENT_ID],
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
