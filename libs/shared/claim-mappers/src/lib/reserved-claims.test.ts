import { describe, expect, it } from 'vitest';

import {
  foldClaimName,
  isReservedClaim,
  RESERVED_CLAIMS,
} from './reserved-claims';

describe('reserved claims (#703)', () => {
  it("holds every claim the issue names and the token builders' own", () => {
    for (const name of [
      'iss',
      'sub',
      'exp',
      'iat',
      'nbf',
      'jti',
      'sid',
      'act',
      'cnf',
      'client_id',
      'scope',
      'amr',
      'acr',
      'auth_time',
      'nonce',
      'azp',
      'at_hash',
      'c_hash',
      'email',
      'email_verified',
      'qauth_upstream',
      'tree_id',
      'aud',
      'client_name',
      'token_use',
    ]) {
      expect(RESERVED_CLAIMS, name).toContain(name);
    }
  });

  it('refuses every listed name, in any spelling', () => {
    for (const name of RESERVED_CLAIMS) {
      expect(isReservedClaim(name), name).toBe(true);
      expect(isReservedClaim(name.toUpperCase()), name).toBe(true);
      expect(isReservedClaim(name.replaceAll('_', '-')), name).toBe(true);
    }
    expect(isReservedClaim('authTime')).toBe(true);
    expect(isReservedClaim('Email')).toBe(true);
    expect(isReservedClaim('client-id')).toBe(true);
  });

  it("reserves QAuth's own namespace whole", () => {
    for (const name of [
      'qauth_tenant',
      'QAUTH',
      'q-auth-x',
      'urn:qauth:anything',
    ]) {
      expect(isReservedClaim(name), name).toBe(true);
    }
  });

  it('leaves a claim the server does not set', () => {
    for (const name of [
      'department',
      'roles',
      'groups',
      'given_name',
      'https://example.com/roles',
    ]) {
      expect(isReservedClaim(name), name).toBe(false);
    }
  });

  it('folds case, underscores and hyphens away', () => {
    expect(foldClaimName('Auth_Time')).toBe('authtime');
    expect(foldClaimName('client-id')).toBe('clientid');
  });
});
