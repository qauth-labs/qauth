import { isReservedClaim } from '@qauth-labs/shared-claim-mappers';
import { describe, expect, it } from 'vitest';

import { accessTokenClaimsSchema } from './access-token-claims';
import { buildAccessTokenClaims, buildIdTokenClaims } from './jwt-service';

/**
 * THE CLAIMS OF THE TOKEN MAPPERS IN THE CLAIM BUILDERS (issue #703): added
 * last, only where the builder set nothing, and never a claim the server sets
 * itself, so a mapper never replaces, forges or removes one of the server's.
 */
describe('mapped claims in the token builders (#703)', () => {
  it('adds them to an access token beside the server’s claims', () => {
    const { claims, audience } = buildAccessTokenClaims({
      sub: 'user-1',
      clientId: 'orders-app',
      scope: 'openid orders',
      aud: ['orders-app', 'https://api.example.com/orders'],
      additionalClaims: { roles: ['admin'], department: 'Sales' },
    });
    expect(claims).toMatchObject({
      sub: 'user-1',
      client_id: 'orders-app',
      token_use: 'access',
      scope: 'openid orders',
      roles: ['admin'],
      department: 'Sales',
    });
    expect(audience).toEqual(['orders-app', 'https://api.example.com/orders']);
  });

  it('adds them to an ID token beside the server’s claims', () => {
    const { claims } = buildIdTokenClaims({
      sub: 'user-1',
      audience: 'orders-app',
      name: 'Ada Lovelace',
      additionalClaims: { groups: ['staff'], name: 'Someone else' },
    });
    expect(claims).toMatchObject({
      sub: 'user-1',
      token_use: 'id',
      name: 'Ada Lovelace',
      groups: ['staff'],
    });
  });

  it('never writes a reserved claim, whether the builder set it or not', () => {
    const forged = {
      sub: 'attacker',
      email: 'forged@example.com',
      email_verified: true,
      sid: 'forged-session',
      tree_id: 'forged-tree',
      act: { sub: 'agent' },
      client_id: 'other-app',
      scope: 'admin',
      token_use: 'id',
      jti: 'fixed',
      iss: 'https://evil.example',
      aud: 'https://evil.example',
      exp: 9_999_999_999,
      cnf: { jkt: 'x' },
      qauth_upstream: 'oidc',
      nonce: 'n',
    };
    const accessOf = (additionalClaims?: Record<string, unknown>) =>
      buildAccessTokenClaims({
        sub: 'user-1',
        clientId: 'orders-app',
        additionalClaims,
      }).claims;
    const idOf = (additionalClaims?: Record<string, unknown>) =>
      buildIdTokenClaims({
        sub: 'user-1',
        audience: 'orders-app',
        additionalClaims,
      }).claims;
    for (const [mapped, plain] of [
      [accessOf(forged), accessOf()],
      [idOf(forged), idOf()],
    ] as const) {
      // Every reserved name holds what the builder alone puts there, or nothing.
      const { jti, ...rest } = mapped;
      const { jti: plainJti, ...plainRest } = plain;
      expect(rest).toEqual(plainRest);
      expect(jti).not.toBe('fixed');
      expect(typeof jti).toBe(typeof plainJti);
    }
  });

  it('reserves every claim QAuth reads back from an access token it verifies', () => {
    for (const claim of Object.keys(accessTokenClaimsSchema.shape)) {
      expect(isReservedClaim(claim), claim).toBe(true);
    }
  });

  it('reserves every claim QAuth reads from an id_token_hint', () => {
    // `idTokenHintClaimsSchema` of `id-token-hint.ts`.
    for (const claim of ['sub', 'aud', 'sid', 'iat', 'exp']) {
      expect(isReservedClaim(claim), claim).toBe(true);
    }
  });
});
