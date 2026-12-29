import { describe, expect, it } from 'vitest';

import {
  catalogScopeClientsSchema,
  catalogScopeNameProblem,
  catalogScopeNameSchema,
  catalogScopeTextSchema,
  isSystemScope,
  keepsSystemMeaning,
  SYSTEM_SCOPES,
  systemScope,
} from './scope-catalog';

describe('the system scopes (#702)', () => {
  it('are the OpenID Connect scopes, offline_access and the agent modes, in that order', () => {
    expect(SYSTEM_SCOPES.map(({ scope }) => scope)).toEqual([
      'openid',
      'profile',
      'email',
      'offline_access',
      'agent:readonly',
      'agent:admin',
      'agent:exec',
    ]);
  });

  it('start with the texts QAuth showed before the catalog, each in English', () => {
    expect(systemScope('openid')?.text).toEqual({ en: 'Verify your identity' });
    expect(systemScope('offline_access')?.text).toEqual({
      en: 'Keep you signed in when you are not using the app',
    });
    for (const entry of SYSTEM_SCOPES) {
      expect(catalogScopeTextSchema.safeParse(entry.text).success).toBe(true);
    }
  });

  it('are frozen', () => {
    expect(Object.isFrozen(SYSTEM_SCOPES)).toBe(true);
    expect(Object.isFrozen(SYSTEM_SCOPES[0])).toBe(true);
    expect(SYSTEM_SCOPES[0]).toBeDefined();
    expect(Object.isFrozen(SYSTEM_SCOPES[0]?.text)).toBe(true);
  });

  it('are matched exactly, as scopes are case-sensitive', () => {
    expect(isSystemScope('openid')).toBe(true);
    expect(isSystemScope('agent:exec')).toBe(true);
    expect(isSystemScope('OpenID')).toBe(false);
    expect(isSystemScope('agent:other')).toBe(false);
    expect(isSystemScope('constructor')).toBe(false);
  });

  it('keep their meaning only when not sensitive and open to every client', () => {
    expect(keepsSystemMeaning({})).toBe(true);
    expect(
      keepsSystemMeaning({ sensitive: false, clients: 'any_client' })
    ).toBe(true);
    expect(keepsSystemMeaning({ sensitive: true })).toBe(false);
    expect(keepsSystemMeaning({ clients: ['app'] })).toBe(false);
  });
});

describe('the name of a scope an operator adds (#702)', () => {
  it.each(['photos:read', 'read:notes', 'urn:example:scope', 'a'])(
    'takes %s',
    (scope) => {
      expect(catalogScopeNameProblem(scope)).toBeUndefined();
      expect(catalogScopeNameSchema.safeParse(scope).success).toBe(true);
    }
  );

  it.each([
    ['openid', 'QAuth’s own'],
    ['OpenID', 'QAuth’s own'],
    ['offline_access', 'QAuth’s own'],
    ['agent:readonly', 'QAuth’s own'],
    ['agent:custom', 'QAuth’s own'],
    ['qauth:admin:read', 'QAuth’s own'],
    ['QAuth:anything', 'QAuth’s own'],
    ['photos:*', 'no parameterized scopes'],
    ['photos:{id}', 'no parameterized scopes'],
    ['two words', 'RFC 6749'],
    ['<b>', 'RFC 6749'],
    ['', 'empty'],
    ['x'.repeat(129), 'longer than 128'],
  ])('refuses %j', (scope, reason) => {
    expect(catalogScopeNameProblem(scope)).toContain(reason);
    expect(catalogScopeNameSchema.safeParse(scope).success).toBe(false);
  });
});

describe('who a scope is open to (#702)', () => {
  it('is every client, or a list of client_ids', () => {
    expect(catalogScopeClientsSchema.safeParse('any_client').success).toBe(
      true
    );
    expect(catalogScopeClientsSchema.safeParse(['app']).success).toBe(true);
    expect(catalogScopeClientsSchema.safeParse([]).success).toBe(false);
    expect(catalogScopeClientsSchema.safeParse(['app', 'app']).success).toBe(
      false
    );
  });
});
