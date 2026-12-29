import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  accessTokenAlgorithmOf,
  needsRegisteredResources,
  unlistedAlgorithmResources,
} from './access-token-algorithm';
import type {
  RegisteredResource,
  RegisteredResources,
} from './protected-resources';
import { realmHoldsActiveTokenKey } from './token-signing-key';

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
  return {
    resource: indicator,
    scopes: [],
    anyClient: true,
    clientIds: [],
    accessTokenSigningAlg,
  };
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
    expect(
      accessTokenAlgorithmOf([RSA_RESOURCE, OTHER_RSA_RESOURCE], REGISTERED)
    ).toEqual({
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
      expect(accessTokenAlgorithmOf(aud, REGISTERED)).toEqual({
        kind: 'realm',
      });
    }
    // A row with no column read (a release before #1177): the realm's own.
    expect(
      accessTokenAlgorithmOf(OWN_RESOURCE, [
        { resource: OWN_RESOURCE, scopes: [], anyClient: true, clientIds: [] },
      ])
    ).toEqual({ kind: 'realm' });
  });

  it('refuses one token for audiences of different algorithms', () => {
    expect(
      accessTokenAlgorithmOf([RSA_RESOURCE, OWN_RESOURCE], REGISTERED)
    ).toEqual({
      kind: 'conflict',
    });
    expect(
      accessTokenAlgorithmOf([RSA_RESOURCE, 'my-client'], REGISTERED)
    ).toEqual({
      kind: 'conflict',
    });
    expect(
      accessTokenAlgorithmOf([ADMIN_AUDIENCE, RSA_RESOURCE], REGISTERED)
    ).toEqual({
      kind: 'conflict',
    });
  });

  it("gives a QAuth API audience the realm's own, even when a row registers it as RS256", () => {
    const forged = [resource(ADMIN_AUDIENCE, 'RS256')];
    expect(accessTokenAlgorithmOf(ADMIN_AUDIENCE, forged)).toEqual({
      kind: 'realm',
    });
  });

  it('reads no classical value but RS256 as an algorithm', () => {
    for (const value of ['rs256', 'EdDSA', 'ES384', 'none', '']) {
      expect(
        accessTokenAlgorithmOf(OWN_RESOURCE, [resource(OWN_RESOURCE, value)])
      ).toEqual({
        kind: 'realm',
      });
    }
  });
});

describe('unlistedAlgorithmResources', () => {
  it('names each resource with an algorithm of its own that the list does not', () => {
    expect(
      unlistedAlgorithmResources([RSA_RESOURCE], RSA_RESOURCE, REGISTERED)
    ).toEqual([]);
    expect(
      unlistedAlgorithmResources(
        [RSA_RESOURCE],
        [RSA_RESOURCE, OTHER_RSA_RESOURCE],
        REGISTERED
      )
    ).toEqual([OTHER_RSA_RESOURCE]);
    expect(
      unlistedAlgorithmResources(['my-client'], RSA_RESOURCE, REGISTERED)
    ).toEqual([RSA_RESOURCE]);
  });

  it("asks no listing of a resource of the realm's own algorithm, an unregistered one or a client_id", () => {
    for (const aud of [
      OWN_RESOURCE,
      'https://unregistered.example/api',
      'my-client',
    ]) {
      expect(unlistedAlgorithmResources(null, aud, REGISTERED)).toEqual([]);
    }
    // A QAuth API audience takes the realm's own, whatever a row says.
    expect(
      unlistedAlgorithmResources(null, ADMIN_AUDIENCE, [
        resource(ADMIN_AUDIENCE, 'RS256'),
      ])
    ).toEqual([]);
  });

  it('takes no algorithm from a registration not in force (#605)', () => {
    for (const status of ['pending', 'rejected', 'disabled']) {
      const held = [{ ...resource(RSA_RESOURCE, 'RS256'), status }];
      expect(
        unlistedAlgorithmResources(null, RSA_RESOURCE, held),
        status
      ).toEqual([]);
      expect(accessTokenAlgorithmOf(RSA_RESOURCE, held), status).toEqual({
        kind: 'realm',
      });
    }
    const approved = [
      { ...resource(RSA_RESOURCE, 'RS256'), status: 'approved' },
    ];
    expect(unlistedAlgorithmResources(null, RSA_RESOURCE, approved)).toEqual([
      RSA_RESOURCE,
    ]);
  });

  it('lists nothing from a list that is not one', () => {
    for (const listed of [
      null,
      undefined,
      RSA_RESOURCE as unknown as string[],
    ]) {
      expect(
        unlistedAlgorithmResources(listed, RSA_RESOURCE, REGISTERED)
      ).toEqual([RSA_RESOURCE]);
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
    const withRsa = await signer.addRealm({
      issuer: 'https://a.example',
      rs256: true,
    });
    const without = await signer.addRealm({ issuer: 'https://b.example' });
    const server = { signer: signer.signer } as unknown as Pick<
      FastifyInstance,
      'signer' | 'jwtUtils'
    >;

    expect(await realmHoldsActiveTokenKey(server, withRsa, 'RS256')).toBe(true);
    expect(await realmHoldsActiveTokenKey(server, without, 'RS256')).toBe(
      false
    );

    // A retired key signs nothing: the realm holds no active one.
    const keys = await signer.signer.getVerificationKeys(
      'local',
      withRsa,
      'token_signing'
    );
    const rsaKid = keys.find((key) => key.algorithm === 'RS256')?.kid;
    if (rsaKid === undefined) throw new Error('no RS256 key');
    signer.setKeyStatus(withRsa, rsaKid, 'retired');
    expect(await realmHoldsActiveTokenKey(server, withRsa, 'RS256')).toBe(
      false
    );
  });
});

describe('realmHoldsActiveTokenKey for an ML-DSA set (#1241)', () => {
  // The jwt plugin lists the sets it signs plain tokens with: those the
  // operator enabled that the realm holds an active ml_dsa_token_signing key
  // of (its own tests pin that list, the hybrid pair's key left out).
  function serverSigning(...sets: string[]) {
    const getVerificationKeys = vi.fn(async () => []);
    const getIdTokenSigningAlgorithms = vi.fn(async () => ['EdDSA', ...sets]);
    const server = {
      signer: { getVerificationKeys },
      jwtUtils: { getIdTokenSigningAlgorithms },
    } as unknown as Pick<FastifyInstance, 'signer' | 'jwtUtils'>;
    return { server, getVerificationKeys, getIdTokenSigningAlgorithms };
  }

  it('answers from the sets the realm signs plain tokens with now', async () => {
    const { server, getIdTokenSigningAlgorithms, getVerificationKeys } =
      serverSigning('ML-DSA-87');

    expect(await realmHoldsActiveTokenKey(server, 'realm-a', 'ML-DSA-87')).toBe(
      true
    );
    expect(await realmHoldsActiveTokenKey(server, 'realm-a', 'ML-DSA-65')).toBe(
      false
    );
    expect(await realmHoldsActiveTokenKey(server, 'realm-a', 'ML-DSA-44')).toBe(
      false
    );
    expect(getIdTokenSigningAlgorithms).toHaveBeenCalledWith({ id: 'realm-a' });
    // The plugin's list is the whole answer: no key list is read beside it.
    expect(getVerificationKeys).not.toHaveBeenCalled();
  });

  it('counts no set the operator mode no longer enables, whatever keys the realm holds', async () => {
    // A realm that kept its ML-DSA-44 key after SIGNING_ALGORITHM_MODE moved
    // to one that names no ML-DSA set: the plugin lists none, and the token
    // is refused before its code is spent, not by the signer after.
    const { server } = serverSigning();
    expect(await realmHoldsActiveTokenKey(server, 'realm-a', 'ML-DSA-44')).toBe(
      false
    );
  });
});

describe('accessTokenAlgorithmOf for ML-DSA resources (#1241)', () => {
  const ML_DSA_RESOURCE = 'https://pq.example/api';
  const registered: RegisteredResources = [
    resource(ML_DSA_RESOURCE, 'ML-DSA-87'),
    resource(RSA_RESOURCE, 'RS256'),
  ];

  it('gives the set a resource asked for, and refuses one token for two algorithms', () => {
    expect(accessTokenAlgorithmOf(ML_DSA_RESOURCE, registered)).toEqual({
      kind: 'algorithm',
      algorithm: 'ML-DSA-87',
    });
    expect(
      accessTokenAlgorithmOf([ML_DSA_RESOURCE, RSA_RESOURCE], registered)
    ).toEqual({
      kind: 'conflict',
    });
    expect(
      unlistedAlgorithmResources(null, ML_DSA_RESOURCE, registered)
    ).toEqual([ML_DSA_RESOURCE]);
  });

  it('reads no other spelling as an ML-DSA set', () => {
    for (const value of ['ml-dsa-87', 'ML-DSA-65+EdDSA', 'ML-DSA-128']) {
      expect(
        accessTokenAlgorithmOf(ML_DSA_RESOURCE, [
          resource(ML_DSA_RESOURCE, value),
        ])
      ).toEqual({
        kind: 'realm',
      });
    }
  });
});
