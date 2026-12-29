import { describe, expect, it } from 'vitest';

import {
  declaredUpstreamAssertionClient,
  upstreamAssertionClientOf,
} from './assertion-client';

describe('upstreamAssertionClientOf (#1073)', () => {
  it('names the client id, the algorithm and the assertion issuer of a signed client secret', () => {
    expect(
      upstreamAssertionClientOf({
        clientId: 'com.example.services',
        clientAuthentication: {
          method: 'signed_client_secret',
          signingAlgorithm: 'ES256',
          assertionIssuer: 'TEAM123456',
        },
      })
    ).toEqual({
      clientId: 'com.example.services',
      assertionIssuer: 'TEAM123456',
      algorithm: 'ES256',
    });
  });

  it('has no assertion issuer when the preset sets none, nor for private_key_jwt', () => {
    expect(
      upstreamAssertionClientOf({
        clientId: 'client',
        clientAuthentication: {
          method: 'signed_client_secret',
          signingAlgorithm: 'ES256',
        },
      })
    ).toEqual({ clientId: 'client', algorithm: 'ES256' });
    expect(
      upstreamAssertionClientOf({
        clientId: 'client',
        clientAuthentication: {
          method: 'private_key_jwt',
          signingAlgorithm: 'RS256',
        },
      })
    ).toEqual({ clientId: 'client', algorithm: 'RS256' });
  });

  it('is undefined for a client secret: the signer signs nothing for it', () => {
    expect(
      upstreamAssertionClientOf({
        clientId: 'client',
        clientAuthentication: { method: 'client_secret_basic' },
      })
    ).toBeUndefined();
  });
});

describe('declaredUpstreamAssertionClient (#950, #1073)', () => {
  const assertions = [
    {
      when: { clientSecret: null },
      clientIdMember: 'servicesId',
      assertionIssuerMember: 'teamId',
      algorithm: 'ES256',
    },
  ] as const;

  it('reads the client id and the assertion issuer from the members the preset names', () => {
    expect(
      declaredUpstreamAssertionClient(assertions, {
        servicesId: 'com.example.services',
        teamId: 'TEAM123456',
      })
    ).toEqual({
      clientId: 'com.example.services',
      assertionIssuer: 'TEAM123456',
      algorithm: 'ES256',
    });
    expect(
      declaredUpstreamAssertionClient(assertions, { servicesId: 'client' })
    ).toEqual({
      clientId: 'client',
      algorithm: 'ES256',
    });
  });

  it('is undefined for a config no entry is for: the signer signs nothing for it', () => {
    expect(
      declaredUpstreamAssertionClient(assertions, {
        servicesId: 'client',
        clientSecret: 's',
      })
    ).toBeUndefined();
    expect(
      declaredUpstreamAssertionClient([], { servicesId: 'client' })
    ).toBeUndefined();
  });

  it('refuses a client the signer could not sign for, never naming its value', () => {
    const problem = (config: unknown) => {
      try {
        declaredUpstreamAssertionClient(assertions, config);
      } catch (error) {
        expect(error).toBeInstanceOf(TypeError);
        return (error as TypeError).message;
      }
      return undefined;
    };
    expect(problem({})).toBe('the client id is not set');
    expect(problem({ servicesId: '' })).toBe('the client id is empty');
    expect(problem({ servicesId: 'x'.repeat(256) })).toBe(
      'the client id is longer than 255 characters'
    );
    expect(problem({ servicesId: 'client', teamId: 'TEAM\n1' })).toBe(
      'the assertion issuer holds a control character'
    );
    expect(problem({ servicesId: 'client', teamId: '' })).toBe(
      'the assertion issuer is empty'
    );
  });
});
