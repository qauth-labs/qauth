import { describe, expect, it } from 'vitest';

import {
  agentActionClaimsSchema,
  agentActionSchema,
  QAUTH_AGENT_ACTION,
} from './agent-action';

/**
 * What the schema is for, and what its vectors cannot hold. A shared library
 * imports no workspace library, the vector loader included, so the auth server
 * runs `agent/action-event` on it (`agent-action-vectors.test.ts`).
 */

const call = {
  action: 'tool.call',
  resource: 'https://mcp.example.com/',
  decision: 'allow',
};
const push = { ...call, action: 'git-push' };
const hashes = (count: number) =>
  Array.from({ length: count }, (_, index) => `${index}`.padStart(40, '0'));

/** Where the schema finds something wrong: the members, or what it calls them. */
const problemsOf = (event: unknown) =>
  agentActionSchema
    .safeParse(event)
    .error?.issues.map((issue) =>
      issue.code === 'unrecognized_keys' ? issue.keys : issue.path
    );

describe('the event of an agent’s action (#1658)', () => {
  it('is named by the address ADR-014 §7 gives it, as a release candidate', () => {
    expect(QAUTH_AGENT_ACTION).toBe(
      'https://schemas.qauth.dev/secevent/agent-action/v1-rc.0'
    );
  });

  it('takes an event with every member a push has, unchanged', () => {
    const event = {
      ...push,
      outcome: 'ok',
      tool: 'git',
      arguments_digest: `sha-256:${'A'.repeat(43)}`,
      commits: hashes(256),
      model: 'example/model-1.0',
      reason: 'Open the release PR',
    };
    expect(agentActionSchema.parse(event)).toEqual(event);
  });

  it.each([
    ['commits with another action', { ...call, commits: hashes(1) }, 'commits'],
    ['257 commits', { ...push, commits: hashes(257) }, 'commits'],
    ['an outcome of what was denied', denied({ outcome: 'ok' }), 'outcome'],
    ['a member nobody defined', { ...call, severity: 'high' }, 'severity'],
    ['an agent of its own', { ...call, agent: 'release-bot' }, 'agent'],
    [
      'a bidi control character in the reason',
      { ...call, reason: 'Release \u202Ewon' },
      'reason',
    ],
    // JSON.parse makes it a member like any other, and an assignment would not.
    ['a __proto__', JSON.parse('{"__proto__":{}}'), '__proto__'],
  ])('refuses %s, and says where', (_what, event, member) => {
    expect(problemsOf({ ...call, ...event })).toContainEqual([member]);
  });

  // No vector has one: some JSON parsers refuse the whole file for it.
  it.each(['resource', 'tool', 'reason'])(
    'refuses half a character in %s',
    (member) => {
      expect(problemsOf({ ...call, [member]: 'Release \uD83D' })).toEqual([
        [member],
      ]);
    }
  );

  it('reads the token and the event out of the claims, and leaves the rest', () => {
    const claims = {
      sub_id: {
        format: 'jwt_id',
        iss: 'https://auth.example.com',
        jti: '0198c7a2-5b1e-7c3d-9f4a-2b6d8e0f1a3c',
      },
      events: { [QAUTH_AGENT_ACTION]: call },
    };
    expect(
      agentActionClaimsSchema.parse({
        ...claims,
        iss: 'https://mcp.example.com/',
        toe: 1798876800,
        txn: 'one-call',
      })
    ).toEqual(claims);
  });
});

function denied(members: object) {
  return { ...call, decision: 'deny', ...members };
}
