import { describe, expect, it } from 'vitest';

import {
  adaptersHolding,
  type AgentRights,
  agentRightsSchema,
  fitsAgentRights,
} from './agent-rights';

/** The most an agent type may ever hold (ADR-014 §5, #1701). */

const numbered = (count: number, of: string) =>
  Array.from({ length: count }, (_, i) => `${of}-${i}`);

describe('agentRightsSchema', () => {
  it('takes what an operator writes for each adapter, its places left out or an empty list too', () => {
    const rights = {
      github: { actions: ['contents:read'], locations: ['https://g.test/a'] },
      // A name every object inherits a member of is an adapter as any other.
      constructor: { actions: [] },
      '9-lives': { actions: ['a'], locations: [] },
      [`a${'-'.repeat(31)}`]: { actions: numbered(64, 'action') },
    };
    expect(agentRightsSchema.parse(rights)).toEqual(rights);
    expect(agentRightsSchema.parse({})).toEqual({});
    expect(
      agentRightsSchema.safeParse(
        Object.fromEntries(numbered(16, 'a').map((a) => [a, { actions: [] }]))
      ).success
    ).toBe(true);
  });

  it.each<[string, unknown, PropertyKey[]]>([
    ['a list', [], []],
    ['null', null, []],
    ['an adapter named in capitals', { GitHub: { actions: [] } }, ['GitHub']],
    ['an adapter with no name', { '': { actions: [] } }, ['']],
    ['a name that starts with a hyphen', { '-a': { actions: [] } }, ['-a']],
    [
      'a name of 33 characters',
      { ['a'.repeat(33)]: { actions: [] } },
      ['a'.repeat(33)],
    ],
    [
      'a 17th adapter',
      Object.fromEntries(numbered(17, 'a').map((a) => [a, { actions: [] }])),
      [],
    ],
    ['an entry without actions', { a: { locations: [] } }, ['a', 'actions']],
    ['another member', { a: { actions: [], scopes: [] } }, ['a']],
    [
      'places that are null',
      { a: { actions: [], locations: null } },
      ['a', 'locations'],
    ],
    ['a 65th action', { a: { actions: numbered(65, 'x') } }, ['a', 'actions']],
    [
      'a 65th place',
      { a: { actions: [], locations: numbered(65, 'x') } },
      ['a', 'locations'],
    ],
    [
      'an action twice',
      { a: { actions: ['x', 'y', 'x'] } },
      ['a', 'actions', 2],
    ],
    ['an empty action', { a: { actions: [''] } }, ['a', 'actions', 0]],
    [
      'an action with a space',
      { a: { actions: ['x y'] } },
      ['a', 'actions', 0],
    ],
    [
      'an action of 129 characters',
      { a: { actions: ['x'.repeat(129)] } },
      ['a', 'actions', 0],
    ],
    [
      'a place of 513 characters',
      { a: { actions: [], locations: ['x'.repeat(513)] } },
      ['a', 'locations', 0],
    ],
  ])('refuses %s, and says where', (_what, rights, path) => {
    const result = agentRightsSchema.safeParse(rights);
    expect(result.error?.issues.map((issue) => issue.path)).toEqual([path]);
  });
});

describe('fitsAgentRights', () => {
  const WIDGETS = 'https://git.example.com/acme/widgets';
  const GEARS = 'https://git.example.com/acme/gears';
  const RIGHTS: AgentRights = {
    github: {
      actions: ['contents:read', 'contents:write'],
      locations: [WIDGETS, GEARS],
    },
    linear: { actions: ['issues:read', 'contents:read'] },
    nowhere: { actions: ['deploy'], locations: [] },
  };
  const fits = (
    actions: string[] | undefined,
    locations: string[] | undefined,
    rights = RIGHTS
  ) => fitsAgentRights({ actions, locations }, rights);

  it('takes a part of one entry, and all of it', () => {
    expect(fits(['contents:read'], [GEARS])).toBe(true);
    expect(fits(['contents:write', 'contents:read'], [GEARS, WIDGETS])).toBe(
      true
    );
  });

  it('refuses one action, or one place, that no entry holds', () => {
    expect(fits(['contents:read', 'contents:delete'], [WIDGETS])).toBe(false);
    expect(
      fits(['contents:write'], [WIDGETS, 'https://git.example.com/acme/x'])
    ).toBe(false);
  });

  it('compares whole strings: no prefix, no wildcard and no other case', () => {
    for (const [action, place] of [
      ['contents', WIDGETS],
      ['contents:write', `${WIDGETS}/`],
      ['contents:write', `${WIDGETS}/tree`],
      ['contents:write', 'https://git.example.com/acme/*'],
      ['Contents:write', WIDGETS],
    ] as const)
      expect(fits([action], [place]), `${action} ${place}`).toBe(false);
    const wild: AgentRights = { any: { actions: ['*'], locations: ['*'] } };
    expect(fits(['contents:read'], [WIDGETS], wild)).toBe(false);
  });

  it('takes any place for an entry without places, and none for one with an empty list', () => {
    expect(fits(['issues:read'], ['anywhere', WIDGETS])).toBe(true);
    expect(fits(['deploy'], [WIDGETS])).toBe(false);
  });

  it('never puts the entries of two adapters together for one object', () => {
    const apart: AgentRights = {
      a: { actions: ['read'], locations: ['here'] },
      b: { actions: ['write'], locations: ['there'] },
    };
    expect(fits(['read'], ['here'], apart)).toBe(true);
    expect(fits(['write'], ['there'], apart)).toBe(true);
    for (const [actions, places] of [
      [['read'], ['there']],
      [['write'], ['here']],
      [
        ['read', 'write'],
        ['here', 'there'],
      ],
      [['read'], ['here', 'there']],
      [['read', 'write'], ['here']],
    ])
      expect(fits(actions, places, apart)).toBe(false);
  });

  it('names every adapter that holds the whole object, in the order of the rights', () => {
    const named = (actions?: string[], locations?: string[]) =>
      adaptersHolding({ actions, locations }, RIGHTS);
    expect(named(['contents:read'], [WIDGETS])).toEqual(['github', 'linear']);
    expect(named(['contents:read', 'contents:write'], [WIDGETS])).toEqual([
      'github',
    ]);
    expect(named(['contents:read'], ['https://elsewhere.example'])).toEqual([
      'linear',
    ]);
    expect(named(['deploy'], [WIDGETS])).toEqual([]);
    expect(named()).toEqual([]);
  });

  describe('held to two bounds at once (#1705)', () => {
    const named = (
      second: AgentRights,
      actions = ['contents:read'],
      locations = [WIDGETS]
    ) => {
      const adapters = adaptersHolding({ actions, locations }, RIGHTS, second);
      expect(fitsAgentRights({ actions, locations }, RIGHTS, second)).toBe(
        adapters.length > 0
      );
      return adapters;
    };
    const READ = { actions: ['contents:read'], locations: [WIDGETS] };

    it('names the adapters that hold the whole object in both, in the order of the first', () => {
      expect(named({ linear: READ, github: READ })).toEqual([
        'github',
        'linear',
      ]);
      expect(named({ linear: READ })).toEqual(['linear']);
    });

    it('lets neither bound widen the other', () => {
      // The second holds more than the first, and then less.
      const wide = { actions: ['contents:read', 'contents:delete'] };
      expect(named({ github: wide }, ['contents:delete'])).toEqual([]);
      expect(named({ github: READ }, ['contents:write'])).toEqual([]);
      expect(named({ github: READ }, undefined, [GEARS])).toEqual([]);
      expect(named({})).toEqual([]);
      expect(named({ github: { actions: [], locations: [] } })).toEqual([]);
    });

    it('takes no object that each bound holds for another adapter', () => {
      const elsewhere: AgentRights = { mirror: READ };
      expect(fitsAgentRights(READ, RIGHTS)).toBe(true);
      expect(fitsAgentRights(READ, elsewhere)).toBe(true);
      expect(named(elsewhere)).toEqual([]);
      // Nor one named as a member that every object inherits.
      expect(adaptersHolding(READ, { constructor: READ }, {})).toEqual([]);
    });

    it('takes an object without actions whatever they hold', () => {
      expect(fitsAgentRights({}, {}, {})).toBe(true);
    });
  });

  it('takes an object without actions whatever the rights, and nothing else without rights', () => {
    expect(fits(undefined, undefined)).toBe(true);
    expect(fits(undefined, undefined, {})).toBe(true);
    expect(fits(['contents:read'], [WIDGETS], {})).toBe(false);
  });

  it('takes no actions without places as actions anywhere, where the places are bounded', () => {
    expect(fits(['contents:write'], undefined)).toBe(false);
    expect(fits(['issues:read'], undefined)).toBe(true);
  });
});
