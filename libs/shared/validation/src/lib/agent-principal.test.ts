import { describe, expect, it } from 'vitest';

import {
  AGENT_HANDLE_PATTERN,
  AGENT_HANDLE_UUID_PATTERN,
  AGENT_ROOT_CEILING_LIMITS,
  agentRootCeilingSchema,
  isWithinRootCeiling,
} from './agent-principal';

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
    const words = {
      scopes: [],
      rights: { files: { locations: ['Şirket/Q1 raporu', 'a'], actions: [] } },
    };
    expect(agentRootCeilingSchema.parse(words)).toEqual(words);
    const empty = { scopes: [], rights: {} };
    expect(agentRootCeilingSchema.parse(empty)).toEqual(empty);
  });

  const withRights = (rights: unknown) => ({ scopes: [], rights });
  const withLocations = (...locations: unknown[]) =>
    withRights({ github: { locations, actions: [] } });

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
    ['a location of two lines', withLocations('a\nb')],
    ['a location that turns the text', withLocations('a\u202Eb')],
    ['a location with a hidden character', withLocations('a\u200Bb')],
    ['a location that is a blank letter', withLocations('\u3164')],
    ['a location with a space at its end', withLocations('a ')],
    ['a location with a space before it', withLocations(' a')],
    ['a location with a line separator', withLocations('a\u2028b')],
    ['half a character', withLocations('a\uD800')],
  ])('refuses %s', (_name, value) => {
    expect(agentRootCeilingSchema.safeParse(value).success).toBe(false);
  });

  it('counts its lists and its adapters', () => {
    const many = (count: number) =>
      Array.from({ length: count }, (_, index) => `v${index}`);
    const { scopes, adapters, locations } = AGENT_ROOT_CEILING_LIMITS;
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
  });

  it('counts the bytes of the whole', () => {
    const { bytes, locationMaxLength } = AGENT_ROOT_CEILING_LIMITS;
    // Seven locations of two bytes a letter, and what is left filled to the byte.
    const long = Array.from({ length: 7 }, (_, index) =>
      `${index}`.padEnd(1000, 'ş')
    );
    const sizeOf = (value: unknown) =>
      new TextEncoder().encode(JSON.stringify(value)).length;
    const left = bytes - sizeOf(withLocations(...long, ''));
    const filled = (size: number) => {
      const last = 'a'.repeat(Math.min(size, locationMaxLength));
      const rest = size - last.length;
      return rest === 0
        ? withLocations(...long, last)
        : withLocations(...long, last, 'b'.repeat(rest - 3));
    };
    expect(sizeOf(filled(left))).toBe(bytes);
    expect(agentRootCeilingSchema.safeParse(filled(left)).success).toBe(true);
    expect(agentRootCeilingSchema.safeParse(filled(left + 1)).success).toBe(
      false
    );
  });
});

describe('isWithinRootCeiling (#1664)', () => {
  const bound = {
    scopes: ['repo:read', 'repo:write'],
    rights: {
      github: { locations: ['acme/a', 'acme/b'], actions: ['read', 'write'] },
    },
  };
  const github = (locations: string[], actions: string[]) => ({
    scopes: [],
    rights: { github: { locations, actions } },
  });

  it.each([
    ['the same ceiling', bound],
    [
      'the same sets in another order',
      { ...bound, scopes: ['repo:write', 'repo:read'] },
    ],
    ['fewer scopes', { ...bound, scopes: ['repo:read'] }],
    ['fewer locations and actions', github(['acme/b'], ['read'])],
    ['nothing', { scopes: [], rights: {} }],
  ])('takes %s', (_what, ceiling) => {
    expect(isWithinRootCeiling(ceiling, bound)).toBe(true);
  });

  it.each([
    ['a scope', { ...bound, scopes: ['repo:read', 'repo:admin'] }],
    ['a scope in another case', { ...bound, scopes: ['Repo:read'] }],
    ['a location', github(['acme/a', 'acme/c'], ['read'])],
    ['an action', github(['acme/a'], ['admin'])],
    [
      'an adapter',
      {
        scopes: [],
        rights: { gitlab: { locations: ['acme/a'], actions: ['read'] } },
      },
    ],
    [
      'an adapter with nothing in it',
      { scopes: [], rights: { gitlab: { locations: [], actions: [] } } },
    ],
    [
      'an adapter named as a member every object has',
      { scopes: [], rights: { constructor: { locations: [], actions: [] } } },
    ],
  ])('refuses one that adds %s', (_what, ceiling) => {
    expect(isWithinRootCeiling(ceiling, bound)).toBe(false);
  });
});
