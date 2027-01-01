import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';
import { describe, expect, it } from 'vitest';

import { agentActor, isAgentActor, withActor } from './agent-actor';

/** What an agent's token says of the agents it came through (ADR-014 §3 and §4, #1700). */

const ISSUER = 'https://auth.example.com';
const LEAD = agentActor(ISSUER, 'lead');
const REVIEWER = agentActor(ISSUER, 'reviewer');

describe('withActor', () => {
  it('names the worked example of ADR-014 §3, as JSON text', () => {
    expect(JSON.stringify(withActor(undefined, LEAD))).toBe(
      '{"iss":"https://auth.example.com","sub":"lead","sub_profile":"ai_agent"}'
    );
    expect(JSON.stringify(withActor(LEAD, REVIEWER))).toBe(
      '{"iss":"https://auth.example.com","sub":"reviewer","sub_profile":"ai_agent",' +
        '"act":{"iss":"https://auth.example.com","sub":"lead","sub_profile":"ai_agent"}}'
    );
  });

  it.each<[string, ActClaim]>([
    ['the actor as QAuth adds it', LEAD],
    ['one with an actor before it', { ...LEAD, act: REVIEWER }],
    ['one from before the switch, which has no iss', { sub: 'lead' }],
    [
      'one with members it does not know, in their own order',
      { later: true, sub: 'lead', act: { sub: 'x', more: [1] }, iss: ISSUER },
    ],
  ])('adds none when the newest is the client already: %s', (_what, chain) => {
    const before = JSON.stringify(chain);
    expect(JSON.stringify(withActor(chain, LEAD))).toBe(before);
  });

  it.each<[string, ActClaim]>([
    ['another client', REVIEWER],
    ['a client of that name at another issuer', { ...LEAD, iss: 'https://x' }],
    ['the client, but not as the newest', { ...REVIEWER, act: LEAD }],
    [
      'an old actor with members it does not know',
      { sub: 'agent', later: { deep: [] }, act: { extra: 1, sub: 'older' } },
    ],
  ])('puts the client before %s, which stays as it is', (_what, chain) => {
    const before = JSON.stringify(chain);
    const extended = withActor(chain, LEAD);
    expect(extended).toEqual({ ...LEAD, act: chain });
    expect(JSON.stringify(extended.act)).toBe(before);
  });
});

describe('isAgentActor', () => {
  it.each([
    ['ai_agent', true],
    ['service ai_agent', true],
    ['ai_agent_supervisor', false],
    ['not-ai_agent', false],
    ['AI_AGENT', false],
    ['', false],
    [undefined, false],
    [['ai_agent'], false],
  ])('reads %j by its values: %s', (profile, agent) => {
    expect(isAgentActor({ sub_profile: profile })).toBe(agent);
  });
});
