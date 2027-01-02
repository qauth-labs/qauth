import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { agentRevocationOf, endAgentAuthority } from './agent-authority-end';
import type { EventTransaction } from './user-events';

/**
 * The one end of what an agent may do (#1704): the order of its locks, and what it
 * records. What the walk ends is SQL, in the repository's own suite; what the account
 * API and the admin API make of it is in `routes/account/agents.test.ts` and
 * `admin/agents/agents.test.ts`.
 */

const NOW = 1_800_000_000_000;
const AGENT = {
  id: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0001',
  realmId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
  ownerUserId: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f0002',
  handle: 'release-bot',
};
const ADMIN = {
  endedBy: 'admin:admin-1',
  actor: { type: 'user', id: 'admin-1' },
} as const;

/** The calls an end makes, in order, when it spends `codes` codes and ends `trees` trees. */
async function calls(codes: number, trees: number) {
  const made: unknown[][] = [];
  const tx = { the: 'transaction' } as unknown as EventTransaction;
  const called =
    <T>(what: string, answer: T) =>
    async (...args: unknown[]) => {
      made.push([what, ...args]);
      return answer;
    };
  const ended = {
    trees,
    nodes: trees * 2,
    lastExpiresAt: trees === 0 ? null : NOW + 1000,
  };
  const request = {
    id: 'req-1',
    ip: '192.0.2.1',
    headers: {},
    server: {
      repositories: {
        authorizationCodes: {
          invalidateForUserAndAgent: called('codes', codes),
        },
        refreshTokens: {
          lockForRevocation: called('lock person', undefined),
          lockClientsOfAgentForRevocation: called('lock clients', undefined),
        },
        agentTokenLedger: { endTreesOfAgent: called('end', ended) },
        events: {
          emit: async (of: unknown, event: unknown) => {
            made.push(['event', event, of]);
            return 'event-id';
          },
        },
      },
    },
  } as unknown as FastifyRequest;
  vi.spyOn(Date, 'now').mockReturnValue(NOW);
  const answer = await endAgentAuthority(
    request,
    AGENT,
    'admin_revocation',
    ADMIN,
    tx
  );
  vi.restoreAllMocks();
  expect(answer).toEqual({ ...ended, codes });
  for (const call of made) expect(call.at(-1), String(call[0])).toBe(tx);
  return made.map((call) => call.slice(0, -1));
}

describe('endAgentAuthority', () => {
  it('spends the codes, then takes the locks of the owner and the clients, and then ends the trees, all in the caller’s transaction', async () => {
    const [codes, person, clients, end, event, ...rest] = await calls(1, 3);
    expect([codes, person, clients, end]).toEqual([
      ['codes', AGENT.ownerUserId, AGENT.id],
      ['lock person', AGENT.ownerUserId],
      ['lock clients', AGENT.ownerUserId, AGENT.id],
      [
        'end',
        {
          realmId: AGENT.realmId,
          agentId: AGENT.id,
          endedBy: 'admin:admin-1',
          reason: 'admin_revocation',
          at: NOW,
        },
      ],
    ]);
    expect(event).toEqual([
      'event',
      expect.objectContaining({
        type: 'urn:qauth:event:user.agent_authority_ended:v1-rc.0',
        realm: AGENT.realmId,
        actor: ADMIN.actor,
        subject: { type: 'user', id: AGENT.ownerUserId },
        data: {
          agentId: AGENT.id,
          handle: 'release-bot',
          endedSessions: 3,
          endedNodes: 6,
          reason: 'admin_revocation',
        },
      }),
    ]);
    expect(rest).toEqual([]);
  });

  it.each([
    [1, 0, true],
    [0, 1, true],
    [0, 0, false],
  ])(
    'records %i spent codes and %i ended trees: %s',
    async (codes, trees, recorded) => {
      const made = await calls(codes, trees);
      expect(made.filter(([what]) => what === 'event')).toHaveLength(
        recorded ? 1 : 0
      );
    }
  );
});

describe('agentRevocationOf', () => {
  it('gives no time once the last token has expired', () => {
    vi.spyOn(Date, 'now').mockReturnValue(NOW);
    const answers = [NOW + 1000, NOW, null].map(
      (lastExpiresAt) =>
        agentRevocationOf({ trees: 1, nodes: 2, codes: 0, lastExpiresAt })
          .lastTokenExpiresAt
    );
    vi.restoreAllMocks();
    expect(answers).toEqual(['2027-01-15T08:00:01.000Z', null, null]);
  });
});
