import { describe, expect, it } from 'vitest';

import type { OAuthClientLike } from './client-auth';
import {
  introspectionBudgetOf,
  introspectionCallerOf,
  introspectionClientRateLimitKey,
  introspectionRefusalRateLimitKey,
  rememberIntrospectionCaller,
} from './introspection-budget';

function client(overrides: Partial<OAuthClientLike> = {}): OAuthClientLike {
  return {
    id: 'row-1',
    clientId: 'notes-rs',
    clientSecretHash: 'hashed',
    enabled: true,
    ...overrides,
  } as OAuthClientLike;
}

function authenticated(overrides: Partial<OAuthClientLike> = {}): object {
  const request = {};
  rememberIntrospectionCaller(request, {
    realmId: 'realm-1',
    client: client(overrides),
    startedAt: 0,
  });
  return request;
}

describe('the introspection budgets (#750)', () => {
  it("keys a client's budget by its realm and row id, not by its address", () => {
    const request = authenticated();
    expect(introspectionClientRateLimitKey(request)).toBe('introspect:client:realm-1:row-1');
    expect(introspectionCallerOf(request).client.clientId).toBe('notes-rs');
  });

  it('keys the refused authentications by realm and client address, under a prefix of their own', () => {
    const request = { ip: '203.0.113.7', realm: { id: 'realm-1' } };
    expect(introspectionRefusalRateLimitKey(request as never)).toBe(
      'introspect:refusals:realm-1:203.0.113.7'
    );
  });

  it('never counts a request against a budget before its client authenticated', () => {
    expect(() => introspectionClientRateLimitKey({})).toThrow(/after client authentication/);
    expect(() => introspectionBudgetOf({}, 600)).toThrow(/after client authentication/);
  });

  it("takes the client's own budget, or the deployment's when it has none", () => {
    expect(introspectionBudgetOf(authenticated({ introspectionRateLimit: 5 }), 600)).toBe(5);
    expect(introspectionBudgetOf(authenticated({ introspectionRateLimit: null }), 600)).toBe(600);
    expect(introspectionBudgetOf(authenticated(), 600)).toBe(600);
  });

  it("falls back to the deployment's budget for a value no row may hold", () => {
    expect(introspectionBudgetOf(authenticated({ introspectionRateLimit: 0 }), 600)).toBe(600);
    expect(introspectionBudgetOf(authenticated({ introspectionRateLimit: -1 }), 600)).toBe(600);
    expect(introspectionBudgetOf(authenticated({ introspectionRateLimit: 1.5 }), 600)).toBe(600);
  });
});
