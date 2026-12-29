import { describe, expect, it } from 'vitest';

import {
  addMappedClaims,
  applyTokenMappers,
  type MapperSubject,
  readsAccess,
  type StoredTokenMapper,
} from './apply';

const RESOURCE = 'https://api.example.com/orders';
const CONTEXT = { registeredResources: new Set([RESOURCE]) };

/** An account in the sales department, with two realm roles, a client role and two groups. */
const SUBJECT: MapperSubject = {
  attribute: (name) => ({ department: 'Sales', costCentre: ' 4711 ' })[name],
  realmRoles: () => ['viewer', 'admin', 'viewer'],
  clientRoles: (clientId) =>
    clientId === 'orders-app' ? ['order-editor'] : [],
  groups: () => ['staff', 'berlin'],
};

/** The same account with nothing to map. */
const EMPTY: MapperSubject = {
  attribute: () => undefined,
  realmRoles: () => [],
  clientRoles: () => [],
  groups: () => [],
};

function stored(...definitions: unknown[]): StoredTokenMapper[] {
  return definitions.map((definition, index) => ({
    id: `m${index}`,
    definition,
  }));
}

describe('applyTokenMappers (#703)', () => {
  it('maps an attribute to a claim', () => {
    const output = applyTokenMappers(
      stored({
        type: 'attribute',
        claim: ['department'],
        tokens: ['access_token'],
        attribute: 'department',
      }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({ department: 'Sales' });
  });

  it('applies the transform of an attribute mapper', () => {
    const output = applyTokenMappers(
      stored({
        type: 'attribute',
        claim: ['cost_centre'],
        tokens: ['id_token'],
        attribute: 'costCentre',
        transform: 'trim',
      }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.id_token).toEqual({ cost_centre: '4711' });
  });

  it('maps the realm roles to a claim, each once and sorted', () => {
    const output = applyTokenMappers(
      stored({ type: 'role', claim: ['roles'], tokens: ['access_token'] }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({ roles: ['admin', 'viewer'] });
  });

  it("maps one client's roles to a claim", () => {
    const output = applyTokenMappers(
      stored({
        type: 'role',
        claim: ['resource_access', 'orders-app', 'roles'],
        tokens: ['access_token'],
        client: 'orders-app',
      }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({
      resource_access: { 'orders-app': { roles: ['order-editor'] } },
    });
  });

  it('maps the groups to a claim', () => {
    const output = applyTokenMappers(
      stored({ type: 'group', claim: ['groups'], tokens: ['userinfo'] }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.userinfo).toEqual({ groups: ['berlin', 'staff'] });
  });

  it('maps a constant value to a claim', () => {
    const output = applyTokenMappers(
      stored({
        type: 'constant',
        claim: ['tier'],
        tokens: ['access_token', 'id_token'],
        value: { level: 'gold' },
      }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({ tier: { level: 'gold' } });
    expect(output.claims.id_token).toEqual({ tier: { level: 'gold' } });
    // Each target gets its own copy.
    expect(output.claims.access_token['tier']).not.toBe(
      output.claims.id_token['tier']
    );
  });

  it('adds a registered resource to the audiences, each once', () => {
    const output = applyTokenMappers(
      stored(
        { type: 'audience', resource: RESOURCE },
        { type: 'audience', resource: RESOURCE }
      ),
      SUBJECT,
      CONTEXT
    );
    expect(output.audiences).toEqual([RESOURCE]);
    expect(output.claims).toEqual({
      access_token: {},
      id_token: {},
      userinfo: {},
    });
  });

  it('writes only to the tokens a mapper names', () => {
    const output = applyTokenMappers(
      stored({
        type: 'group',
        claim: ['groups'],
        tokens: ['id_token', 'userinfo'],
      }),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({});
    expect(output.claims.id_token).toEqual({ groups: ['berlin', 'staff'] });
    expect(output.claims.userinfo).toEqual({ groups: ['berlin', 'staff'] });
  });

  it('writes no claim for an account with nothing to map', () => {
    const output = applyTokenMappers(
      stored(
        {
          type: 'attribute',
          claim: ['department'],
          tokens: ['access_token'],
          attribute: 'department',
        },
        { type: 'role', claim: ['roles'], tokens: ['access_token'] },
        { type: 'group', claim: ['groups'], tokens: ['access_token'] }
      ),
      EMPTY,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({});
    expect(output.skipped).toEqual([]);
  });

  it('only adds: an earlier mapper keeps its claim, and two lists are joined', () => {
    const output = applyTokenMappers(
      stored(
        {
          type: 'constant',
          claim: ['tier'],
          tokens: ['access_token'],
          value: 'gold',
        },
        {
          type: 'constant',
          claim: ['tier'],
          tokens: ['access_token'],
          value: 'silver',
        },
        { type: 'role', claim: ['access'], tokens: ['access_token'] },
        { type: 'group', claim: ['access'], tokens: ['access_token'] },
        {
          type: 'constant',
          claim: ['tier', 'level'],
          tokens: ['access_token'],
          value: 1,
        }
      ),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({
      tier: 'gold',
      access: ['admin', 'viewer', 'berlin', 'staff'],
    });
    expect(output.skipped).toEqual([
      { id: 'm1', reason: 'claim_taken' },
      { id: 'm4', reason: 'claim_taken' },
    ]);
  });

  it('skips a stored mapper that is no longer valid, and applies the rest', () => {
    const output = applyTokenMappers(
      stored(
        { type: 'script', source: 'return 1' },
        {
          type: 'constant',
          claim: ['tier'],
          tokens: ['access_token'],
          value: 'gold',
        }
      ),
      SUBJECT,
      CONTEXT
    );
    expect(output.claims.access_token).toEqual({ tier: 'gold' });
    expect(output.skipped).toEqual([{ id: 'm0', reason: 'invalid' }]);
  });

  it('tells which mappers read roles or groups', () => {
    expect(
      readsAccess(stored({ type: 'constant' }, { type: 'audience' }))
    ).toBe(false);
    expect(readsAccess(stored({ type: 'group' }))).toBe(true);
    expect(readsAccess(stored({ type: 'role' }))).toBe(true);
  });
});

describe('addMappedClaims (#703)', () => {
  it('adds a mapped claim only where the server set nothing, and never a reserved one', () => {
    const claims: Record<string, unknown> = {
      sub: 'user-1',
      name: 'Ada Lovelace',
    };
    const skipped = addMappedClaims(claims, {
      name: 'Someone else',
      sub: 'other',
      department: 'Sales',
      undefinedValue: undefined,
    });
    expect(claims).toEqual({
      sub: 'user-1',
      name: 'Ada Lovelace',
      department: 'Sales',
    });
    expect(skipped).toEqual(['name', 'sub', 'undefinedValue']);
  });

  it('refuses a reserved claim even where the server set none', () => {
    const claims: Record<string, unknown> = { sub: 'user-1' };
    expect(
      addMappedClaims(claims, {
        email: 'a@example.com',
        iss: 'https://evil.example',
      })
    ).toEqual(['email', 'iss']);
    expect(claims).toEqual({ sub: 'user-1' });
  });

  it('does nothing without mapped claims', () => {
    const claims = { sub: 'user-1' };
    expect(addMappedClaims(claims, undefined)).toEqual([]);
    expect(claims).toEqual({ sub: 'user-1' });
  });
});
