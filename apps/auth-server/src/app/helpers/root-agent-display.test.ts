import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({ env: {} }));

import type { AgentRecord } from './account-agents';
import { agentAvatarPath, shownRootAgent } from './root-agent-display';

/** How the consent step names the agent a tree roots in (ADR-014 §11, #1696). */

const ID = '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e';
const DIGEST = 'ab'.repeat(32);

/** What the step shows of an agent named `displayName`, with the stored `avatar`. */
function shown(displayName: string, avatar?: object) {
  const find = vi.fn(async () => avatar);
  const fastify = {
    repositories: { agentAvatars: { find } },
  } as unknown as FastifyInstance;
  return shownRootAgent(fastify, {
    id: ID,
    realmId: 'realm-1',
    handle: 'release-bot',
    displayName,
  } as AgentRecord);
}

describe('shownRootAgent', () => {
  it('has its id, its handle and its name, and no picture where there is none', async () => {
    expect(await shown('Release bot')).toEqual({
      id: ID,
      handle: 'release-bot',
      name: 'Release bot',
    });
  });

  it('names its picture by a path of the realm origin, with its size', async () => {
    const stored = { width: 256, height: 128, size: 9, sha256: DIGEST };
    expect(await shown('Release bot', stored)).toMatchObject({
      avatar: {
        url: `/interaction/v1-rc.0/agent/${ID}/avatar/${DIGEST}`,
        width: 256,
        height: 128,
      },
    });
    expect(agentAvatarPath(ID, DIGEST).length).toBeLessThanOrEqual(255);
  });

  it.each([
    ['markup', '<b>Release</b> bot', 'bRelease/b bot'],
    [
      'bidirectional characters',
      'Release \u202Etob\u202C\u2066',
      'Release tob',
    ],
    ['characters nobody sees', 'Re\u200Blease\u0000 bot\n', 'Release bot'],
    ['nothing else', '\u202E<>\u200B', 'release-bot'],
  ])('shows a name with %s as plain text', async (_what, name, text) => {
    expect((await shown(name)).name).toBe(text);
  });
});
