import { describe, expect, it } from 'vitest';

import {
  AGENT_HANDLE_PATTERN,
  AGENT_HANDLE_UUID_PATTERN,
  AGENT_ROOT_CEILING_LIMITS,
  agentRootCeilingSchema,
} from './agent-principal';
import {
  agentRightsSchema,
  CREDENTIAL_ADAPTER_NAME_PATTERN,
  fitsAgentRights,
} from './agent-rights';
import { AGENT_TASK_TYPE, agentTaskDetailsSchema } from './agent-task';

describe('an agent’s handle (#1654)', () => {
  it.each(['release-bot', '42', 'a1', '0-', 'x'.repeat(63)])(
    'takes %s',
    (handle) => {
      expect(AGENT_HANDLE_PATTERN.test(handle)).toBe(true);
      expect(AGENT_HANDLE_UUID_PATTERN.test(handle)).toBe(false);
    }
  );

  it.each([
    'Release_Bot',
    'a.b',
    'a+b',
    'a',
    '',
    '-bot',
    'x'.repeat(64),
    'a\n',
  ])('refuses %j', (handle) => {
    expect(AGENT_HANDLE_PATTERN.test(handle)).toBe(false);
  });

  it.each([
    '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b',
    '0190f5a87c3e7d108a4b3c2d1e0f9a8b',
    '0190-f5a8-7c3e-7d10-8a4b-3c2d-1e0f-9a8b',
  ])('knows %s, which the pattern takes, as a UUID', (handle) => {
    expect(AGENT_HANDLE_PATTERN.test(handle)).toBe(true);
    expect(AGENT_HANDLE_UUID_PATTERN.test(handle)).toBe(true);
  });
});

describe('the name of a credential adapter (#1654, #1701)', () => {
  it.each(['vault', 'a', '1vault', 'acme-vault', 'x'.repeat(32)])(
    'takes %s',
    (name) => {
      expect(CREDENTIAL_ADAPTER_NAME_PATTERN.test(name)).toBe(true);
    }
  );

  it.each(['Vault', 'acme_vault', '-vault', '', 'x'.repeat(33), 'a\n'])(
    'refuses %j',
    (name) => {
      expect(CREDENTIAL_ADAPTER_NAME_PATTERN.test(name)).toBe(false);
    }
  );
});

describe('agentRootCeilingSchema (#1654)', () => {
  const ceiling = {
    scopes: ['openid', 'repo:read'],
    rights: {
      github: {
        locations: ['https://git.example.com/acme/widgets'],
        actions: ['contents:read', 'pull_requests:write'],
      },
    },
  };

  it('takes a ceiling as it is, and the empty one', () => {
    expect(agentRootCeilingSchema.parse(ceiling)).toEqual(ceiling);
    const empty = { scopes: [], rights: {} };
    expect(agentRootCeilingSchema.parse(empty)).toEqual(empty);
  });

  const withRights = (rights: unknown) => ({ scopes: [], rights });
  const withLocations = (...locations: unknown[]) =>
    withRights({ github: { locations, actions: [] } });
  const withActions = (...actions: unknown[]) =>
    withRights({ vault: { locations: [], actions } });

  it.each<[string, unknown]>([
    ['no scopes', { rights: {} }],
    ['no rights', { scopes: [] }],
    ['a member it does not know', { ...ceiling, everything: true }],
    ['a scope twice', { scopes: ['read', 'read'], rights: {} }],
    ['two scopes in one', { scopes: ['read write'], rights: {} }],
    ['a scope that is no string', { scopes: [1], rights: {} }],
    ['an adapter without actions', withRights({ github: { locations: [] } })],
    [
      'an adapter with a member it does not know',
      withRights({ github: { locations: [], actions: [], all: true } }),
    ],
    [
      'an adapter name in another form',
      withRights({ GitHub: { locations: [], actions: [] } }),
    ],
    ['an empty location', withLocations('')],
    ['a location twice', withLocations('a', 'a')],
    ['an action twice', withActions('a', 'a')],
  ])('refuses %s', (_name, value) => {
    expect(agentRootCeilingSchema.safeParse(value).success).toBe(false);
  });

  it.each([
    'https://git.example.com/acme/widgets',
    'contents:read',
    'a b',
    ' a',
    'a\nb',
    'Şirket',
    'a\u200Bb',
    'a\u202Eb',
    'x'.repeat(128),
    'x'.repeat(129),
    'x'.repeat(512),
    'x'.repeat(513),
  ])(
    'holds %j as a right where a request may ask for it, and only there',
    (right) => {
      const isAsked = (locations: string[], actions: string[]) =>
        agentTaskDetailsSchema.safeParse([
          { type: AGENT_TASK_TYPE, locations, actions },
        ]).success;
      const isHeld = (value: unknown) =>
        agentRootCeilingSchema.safeParse(value).success;

      expect(isHeld(withLocations(right))).toBe(isAsked([right], ['read']));
      expect(isHeld(withActions(right))).toBe(isAsked(['place'], [right]));
    }
  );

  it('gives rights as registered rights do, and always says where (#1701)', () => {
    const { rights } = agentRootCeilingSchema.parse(ceiling);
    expect(agentRightsSchema.parse(rights)).toEqual(rights);

    const locations = ['https://git.example.com/acme/widgets'];
    const actions = ['contents:read'];
    expect(fitsAgentRights({ locations, actions }, rights)).toBe(true);
    expect(fitsAgentRights({ locations: ['other'], actions }, rights)).toBe(
      false
    );

    // Registered rights may leave the places open. An agent's ceiling may not.
    const anywhere = { vault: { actions } };
    expect(agentRightsSchema.safeParse(anywhere).success).toBe(true);
    expect(agentRootCeilingSchema.safeParse(withRights(anywhere)).success).toBe(
      false
    );
  });

  it('counts its lists and its adapters', () => {
    const many = (count: number) =>
      Array.from({ length: count }, (_, index) => `v${index}`);
    const { scopes, adapters, locations, actions } = AGENT_ROOT_CEILING_LIMITS;
    const adaptersOf = (count: number) =>
      withRights(
        Object.fromEntries(
          many(count).map((name) => [name, { locations: [], actions: [] }])
        )
      );
    const accepts = (value: unknown) =>
      agentRootCeilingSchema.safeParse(value).success;

    expect(accepts({ scopes: many(scopes), rights: {} })).toBe(true);
    expect(accepts({ scopes: many(scopes + 1), rights: {} })).toBe(false);
    expect(accepts(adaptersOf(adapters))).toBe(true);
    expect(accepts(adaptersOf(adapters + 1))).toBe(false);
    expect(accepts(withLocations(...many(locations)))).toBe(true);
    expect(accepts(withLocations(...many(locations + 1)))).toBe(false);
    expect(accepts(withActions(...many(actions)))).toBe(true);
    expect(accepts(withActions(...many(actions + 1)))).toBe(false);
  });
});
