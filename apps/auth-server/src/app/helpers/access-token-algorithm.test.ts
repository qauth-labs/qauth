import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it } from 'vitest';

import {
  accessTokenAlgorithmOf,
  needsRegisteredResources,
  realmHoldsActiveTokenKey,
} from './access-token-algorithm';
import type { RegisteredResource, RegisteredResources } from './protected-resources';

/**
 * Which algorithm signs an access token for an audience set (#1177): the
 * realm's own, unless every audience is a registered resource that asked for
 * RS256; a set that mixes the two is a conflict.
 */

const RSA_RESOURCE = 'https://legacy.example/api';
const OTHER_RSA_RESOURCE = 'https://billing.example/api';
const OWN_RESOURCE = 'https://files.example/mcp';
const ADMIN_AUDIENCE = 'urn:qauth:aud:admin:v1-rc.0';

function resource(
  indicator: string,
  accessTokenSigningAlg: RegisteredResource['accessTokenSigningAlg']
): RegisteredResource {
  return { resource: indicator, scopes: [], anyClient: true, clientIds: [], accessTokenSigningAlg };
}

const REGISTERED: RegisteredResources = [
  resource(RSA_RESOURCE, 'RS256'),
  resource(OTHER_RSA_RESOURCE, 'RS256'),
  resource(OWN_RESOURCE, null),
];

describe('accessTokenAlgorithmOf', () => {
  it('gives RS256 to a token whose every audience is a resource that asked for it', () => {
    expect(accessTokenAlgorithmOf(RSA_RESOURCE, REGISTERED)).toEqual({
      kind: 'algorithm',
      algorithm: 'RS256',
    });
    expect(accessTokenAlgorithmOf([RSA_RESOURCE, OTHER_RSA_RESOURCE], REGISTERED)).toEqual({
      kind: 'algorithm',
      algorithm: 'RS256',
    });
  });

  it("gives the realm's own to a resource that asked for none, one not registered, and a client_id", () => {
    for (const aud of [
      OWN_RESOURCE,
      'https://unregistered.example/api',
      'my-client',
      [OWN_RESOURCE, 'my-client'],
      [],
    ]) {
      expect(accessTokenAlgorithmOf(aud, REGISTERED)).toEqual({ kind: 'realm' });
    }
    // A row with no column read (a release before #1177): the realm's own.
    expect(
      accessTokenAlgorithmOf(OWN_RESOURCE, [
        { resource: OWN_RESOURCE, scopes: [], anyClient: true, clientIds: [] },
      ])
    ).toEqual({ kind: 'realm' });
  });

  it('refuses one token for audiences of different algorithms', () => {
    expect(accessTokenAlgorithmOf([RSA_RESOURCE, OWN_RESOURCE], REGISTERED)).toEqual({
      kind: 'conflict',
    });
    expect(accessTokenAlgorithmOf([RSA_RESOURCE, 'my-client'], REGISTERED)).toEqual({
      kind: 'conflict',
    });
    expect(accessTokenAlgorithmOf([ADMIN_AUDIENCE, RSA_RESOURCE], REGISTERED)).toEqual({
      kind: 'conflict',
    });
  });

  it("gives a QAuth API audience the realm's own, even when a row registers it as RS256", () => {
    const forged = [resource(ADMIN_AUDIENCE, 'RS256')];
    expect(accessTokenAlgorithmOf(ADMIN_AUDIENCE, forged)).toEqual({ kind: 'realm' });
  });

  it('reads no value but RS256 as an algorithm', () => {
    for (const value of ['rs256', 'EdDSA', 'ES384', 'none', '']) {
      expect(accessTokenAlgorithmOf(OWN_RESOURCE, [resource(OWN_RESOURCE, value)])).toEqual({
        kind: 'realm',
      });
    }
  });
});

describe('needsRegisteredResources', () => {
  it('reads the registered resources unless every audience is a QAuth API audience', () => {
    expect(needsRegisteredResources(ADMIN_AUDIENCE)).toBe(false);
    expect(needsRegisteredResources([ADMIN_AUDIENCE])).toBe(false);
    expect(needsRegisteredResources([])).toBe(false);
    expect(needsRegisteredResources('my-client')).toBe(true);
    expect(needsRegisteredResources([ADMIN_AUDIENCE, RSA_RESOURCE])).toBe(true);
  });
});

describe('realmHoldsActiveTokenKey', () => {
  it("answers from the realm's active token_signing keys", async () => {
    // The signer reads the store on every call, so a status change shows at once.
    const signer = createTestSigner({ refreshIntervalMs: 0 });
    const withRsa = await signer.addRealm({ issuer: 'https://a.example', rs256: true });
    const without = await signer.addRealm({ issuer: 'https://b.example' });
    const server = { signer: signer.signer } as unknown as Pick<FastifyInstance, 'signer'>;

    expect(await realmHoldsActiveTokenKey(server, withRsa, 'RS256')).toBe(true);
    expect(await realmHoldsActiveTokenKey(server, without, 'RS256')).toBe(false);

    // A retired key signs nothing: the realm holds no active one.
    const keys = await signer.signer.getVerificationKeys('local', withRsa, 'token_signing');
    const rsaKid = keys.find((key) => key.algorithm === 'RS256')?.kid;
    if (rsaKid === undefined) throw new Error('no RS256 key');
    signer.setKeyStatus(withRsa, rsaKid, 'retired');
    expect(await realmHoldsActiveTokenKey(server, withRsa, 'RS256')).toBe(false);
  });
});
