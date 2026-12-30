import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import { defined } from '@qauth-labs/shared-testing/defined';
import { assert, describe, expect, it, vi } from 'vitest';

import { KEK_A, localProvider } from '../testing/keks';
import { createMemoryKeyStore } from '../testing/memory-key-store';
import { createMemorySignerStore } from '../testing/memory-signer-store';
import { createInProcessSigner } from './in-process-signer';
import { createKeyFactory } from './key-factory';
import {
  createPublishedKeyReader,
  isPublishedAt,
  PQC_ALGS_JWK_MEMBER,
  publicKeyIdentity,
  realmJwksOf,
  verificationKeysOf,
} from './published-keys';
import { isSignerError } from './signer-errors';
import type { PublicKeyRecord } from './signer-key-store';

const REALM_A = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const REALM_B = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
const NOW = 1_800_000_000_000;
const HYBRID: readonly SignatureAlgorithm[] = ['EdDSA', 'ML-DSA-65'];

async function setup() {
  const keys = createMemoryKeyStore();
  const kekProvider = localProvider({ KEK: KEK_A });
  const factory = createKeyFactory({
    store: keys,
    kekProvider,
    enabledSignatureAlgorithms: HYBRID,
    hybridSigning: true,
    now: () => NOW,
  });
  for (const realmId of [REALM_A, REALM_B])
    await factory.provisionRealmKeys(realmId);
  await factory.createKey({
    realmId: REALM_A,
    purpose: 'oid4vp_request_signing',
  });
  const store = createMemorySignerStore(keys, {
    [REALM_A]: 'https://a.example.test',
    [REALM_B]: 'https://b.example.test',
  });
  const signer = createInProcessSigner({
    store,
    kekProvider,
    enabledSignatureAlgorithms: HYBRID,
    hybridSigning: true,
    now: () => NOW,
  });
  return { store, signer };
}

describe('createPublishedKeyReader (#491, #495)', () => {
  it('answers as the in-process signer does, from the published keys alone', async () => {
    const { store, signer } = await setup();
    const listPublicKeys = vi.fn(store.listPublicKeys);
    const reader = createPublishedKeyReader(
      { listPublicKeys },
      { now: () => NOW }
    );

    for (const realmId of [REALM_A, REALM_B]) {
      expect(
        await reader.getVerificationKeys('local', realmId, 'token_signing')
      ).toEqual(
        await signer.getVerificationKeys('local', realmId, 'token_signing')
      );
      expect(await reader.getJwks('local', realmId)).toEqual(
        await signer.getJwks('local', realmId)
      );
      expect(await reader.getJwks('local', realmId, 'event_signing')).toEqual(
        await signer.getJwks('local', realmId, 'event_signing')
      );
    }
    // Public material only: no JWK carries a private member.
    const jwks = await reader.getJwks('local', REALM_A);
    expect(jwks.keys.length).toBeGreaterThan(0);
    for (const jwk of jwks.keys) {
      for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']) {
        expect(jwk).not.toHaveProperty(member);
      }
    }
  });

  it("lists the OID4VP request key as the signer does, and refuses the response key's purpose (#546)", async () => {
    const { store, signer } = await setup();
    const reader = createPublishedKeyReader(store, { now: () => NOW });

    const keys = await reader.getVerificationKeys(
      'web',
      REALM_A,
      'oid4vp_request_signing'
    );
    expect(keys).toEqual(
      await signer.getVerificationKeys('web', REALM_A, 'oid4vp_request_signing')
    );
    expect(keys).toHaveLength(1);
    expect(keys[0]?.publicJwk).toMatchObject({
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
    });
    expect(defined(keys[0]).publicJwk).not.toHaveProperty('d');
    expect(
      await reader.getVerificationKeys('web', REALM_B, 'oid4vp_request_signing')
    ).toEqual([]);
    expect(
      (await reader.getJwks('web', REALM_A)).keys.map((key) => key.kid)
    ).not.toContain(defined(keys[0]).kid);
    await expect(
      reader.getVerificationKeys(
        'web',
        REALM_A,
        'oid4vp_response_encryption' as never
      )
    ).rejects.toMatchObject({ reason: 'PURPOSE_NOT_ALLOWED' });
  });

  it('keeps one realm apart from another', async () => {
    const { store } = await setup();
    const reader = createPublishedKeyReader(store, { now: () => NOW });
    const a = await reader.getVerificationKeys(
      'local',
      REALM_A,
      'token_signing'
    );
    const b = await reader.getVerificationKeys(
      'local',
      REALM_B,
      'token_signing'
    );
    const kidsOfB = new Set(b.map((key) => key.kid));
    expect(a.some((key) => kidsOfB.has(key.kid))).toBe(false);
  });

  it('reads the store at most once per refresh interval', async () => {
    const { store } = await setup();
    let clock = NOW;
    const listPublicKeys = vi.fn(store.listPublicKeys);
    const reader = createPublishedKeyReader(
      { listPublicKeys },
      { now: () => clock, refreshIntervalMs: 1000 }
    );
    await Promise.all([1, 2, 3].map(() => reader.getJwks('local', REALM_A)));
    await reader.getVerificationKeys('local', REALM_A, 'token_signing');
    expect(listPublicKeys).toHaveBeenCalledTimes(1);
    clock += 1000;
    await reader.getJwks('local', REALM_A);
    expect(listPublicKeys).toHaveBeenCalledTimes(2);
  });

  it('reads again when the denylist changes, and leaves a denied kid out, before the interval ends (#551)', async () => {
    const { store } = await setup();
    const listPublicKeys = vi.fn(store.listPublicKeys);
    const denied = new Set<string>();
    let revision = 0;
    const reader = createPublishedKeyReader(
      { listPublicKeys },
      {
        now: () => NOW,
        keyDenylist: {
          isDenied: (realmId, kid) => denied.has(`${realmId} ${kid}`),
          revision: () => revision,
        },
      }
    );
    const [key] = await reader.getVerificationKeys(
      'local',
      REALM_A,
      'token_signing'
    );
    assert.isDefined(key);
    expect(listPublicKeys).toHaveBeenCalledTimes(1);
    await reader.getJwks('local', REALM_A);
    expect(listPublicKeys).toHaveBeenCalledTimes(1);

    // Denied, though the store still calls it active: the reader trusts the denylist.
    denied.add(`${REALM_A} ${key.kid}`);
    revision += 1;
    const after = await reader.getVerificationKeys(
      'local',
      REALM_A,
      'token_signing'
    );
    expect(listPublicKeys).toHaveBeenCalledTimes(2);
    expect(after.map((each) => each.kid)).not.toContain(key.kid);
    expect(
      (await reader.getJwks('local', REALM_A)).keys.map((jwk) => jwk.kid)
    ).not.toContain(key.kid);
    expect(listPublicKeys).toHaveBeenCalledTimes(2);
    // Another realm's keys are read again too, and keep theirs.
    expect(
      await reader.getVerificationKeys('local', REALM_B, 'token_signing')
    ).not.toEqual([]);
  });

  it('refuses a purpose with no verification keys, a bad realm id and an unknown caller', async () => {
    const { store } = await setup();
    const reader = createPublishedKeyReader(store, { now: () => NOW });
    for (const attempt of [
      reader.getVerificationKeys(
        'local',
        REALM_A,
        'data_at_rest' as 'token_signing'
      ),
      reader.getVerificationKeys('local', 'not-a-realm', 'token_signing'),
      reader.getJwks('nobody' as 'local', REALM_A),
    ]) {
      await expect(attempt).rejects.toSatisfy((error: unknown) =>
        isSignerError(error)
      );
    }
  });
});

describe('a retired key with no set end to its publication (#492)', () => {
  const published = (
    kid: string,
    status: PublicKeyRecord['status'],
    unpublishAt: number | null
  ): PublicKeyRecord => ({
    kid,
    purpose: 'token_signing',
    algorithm: 'EdDSA',
    status,
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: kid, alg: 'EdDSA' },
    publishAt: NOW - 1000,
    unpublishAt,
  });
  const records = [
    published('active', 'active', null),
    published('next', 'next', null),
    published('retired-open', 'retired', null),
    published('retired-kept', 'retired', NOW + 1),
    published('retired-ended', 'retired', NOW),
  ];

  it('is out of its window at once, while an active or next key stays open-ended', () => {
    const inWindow = (kid: string) =>
      isPublishedAt(
        records.find((record) => record.kid === kid) as PublicKeyRecord,
        NOW
      );
    expect(inWindow('active')).toBe(true);
    expect(inWindow('next')).toBe(true);
    expect(inWindow('retired-kept')).toBe(true);
    expect(inWindow('retired-open')).toBe(false);
    expect(inWindow('retired-ended')).toBe(false);
  });

  it('neither verifies nor is served, so the verification set and the JWKS agree', async () => {
    expect(
      verificationKeysOf(records, 'token_signing', NOW).map((key) => key.kid)
    ).toEqual(['active', 'retired-kept']);
    expect(realmJwksOf(records, NOW).keys.map((jwk) => jwk.kid)).toEqual([
      'active',
      'next',
      'retired-kept',
    ]);

    const reader = createPublishedKeyReader(
      { listPublicKeys: async () => records },
      { now: () => NOW }
    );
    const verifying = await reader.getVerificationKeys(
      'local',
      REALM_A,
      'token_signing'
    );
    const served = await reader.getJwks('local', REALM_A);
    expect(verifying.map((key) => key.kid)).not.toContain('retired-open');
    expect(served.keys.map((jwk) => jwk.kid)).not.toContain('retired-open');
  });
});

describe('publicKeyIdentity', () => {
  it('keeps the key type and public value only, for each key type', () => {
    expect(
      publicKeyIdentity({
        kty: 'OKP',
        crv: 'Ed25519',
        x: 'abc',
        kid: 'k',
        use: 'sig',
        alg: 'EdDSA',
      })
    ).toEqual({ kty: 'OKP', crv: 'Ed25519', x: 'abc' });
    expect(
      publicKeyIdentity({ kty: 'RSA', n: 'nn', e: 'AQAB', kid: 'r' })
    ).toEqual({
      kty: 'RSA',
      n: 'nn',
      e: 'AQAB',
    });
    expect(
      publicKeyIdentity({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'pp' })
    ).toEqual({
      kty: 'AKP',
      alg: 'ML-DSA-65',
      pub: 'pp',
    });
  });

  it('names nothing for a key type it does not know or a missing public value', () => {
    expect(publicKeyIdentity({ kty: 'oct', k: 'secret' })).toBeUndefined();
    expect(publicKeyIdentity({ kty: 'OKP', crv: 'Ed25519' })).toBeUndefined();
  });
});

// #1195: a verifier requires of a token the signatures the set of the key
// that signed it makes (ADR-022). The JWKS names them on each classical
// token key, so a realm that moves to a set keeps its older tokens, and a
// token of a set never goes without its post-quantum signatures.
describe('the post-quantum algorithms of a classical token key (#1195)', () => {
  const record = (
    overrides: Partial<PublicKeyRecord> &
      Pick<PublicKeyRecord, 'kid' | 'algorithm'>
  ): PublicKeyRecord => ({
    purpose: 'token_signing',
    status: 'active',
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: overrides.kid },
    publishAt: NOW - 1,
    unpublishAt: null,
    ...overrides,
  });
  const marker = (records: readonly PublicKeyRecord[]) =>
    Object.fromEntries(
      realmJwksOf(records, NOW).keys.map((jwk) => [
        jwk.kid,
        (jwk as Record<string, unknown>)[PQC_ALGS_JWK_MEMBER],
      ])
    );

  it('names the ML-DSA and SLH-DSA keys of the set, and none for a key outside a set', () => {
    const records = [
      record({
        kid: 'ed',
        algorithm: 'EdDSA',
        pairId: null,
        status: 'retired',
        unpublishAt: NOW + 1,
      }),
      record({ kid: 'ec', algorithm: 'ES384', pairId: 'p2' }),
      record({
        kid: 'ml87',
        algorithm: 'ML-DSA-87',
        pairId: 'p2',
        publicJwk: { kty: 'AKP' },
      }),
      record({
        kid: 'slh',
        algorithm: 'SLH-DSA-SHA2-128f',
        pairId: 'p2',
        publicJwk: { kty: 'AKP' },
      }),
      record({
        kid: 'rsa',
        algorithm: 'RS256',
        pairId: null,
        publicJwk: { kty: 'RSA' },
      }),
    ];
    expect(marker(records)).toEqual({
      ed: [],
      ec: ['ML-DSA-87', 'SLH-DSA-SHA2-128f'],
      ml87: undefined,
      slh: undefined,
      // An RS256 key leads a set of its own (#1235): outside one, it asks
      // for no post-quantum signature.
      rsa: [],
    });
  });

  it("names an RS256 key's own set, never the realm set's partners (#1235)", () => {
    const records = [
      record({ kid: 'ec', algorithm: 'ES384', pairId: 'p1' }),
      record({
        kid: 'ml87',
        algorithm: 'ML-DSA-87',
        pairId: 'p1',
        publicJwk: { kty: 'AKP' },
      }),
      record({
        kid: 'rsa',
        algorithm: 'RS256',
        pairId: 'p2',
        publicJwk: { kty: 'RSA' },
      }),
      record({
        kid: 'ml65',
        algorithm: 'ML-DSA-65',
        pairId: 'p2',
        publicJwk: { kty: 'AKP' },
      }),
    ];
    expect(marker(records)).toEqual({
      ec: ['ML-DSA-87'],
      ml87: undefined,
      rsa: ['ML-DSA-65'],
      ml65: undefined,
    });
  });

  it('names the set of an event key in the SSF JWKS (#1235)', () => {
    const records = [
      record({
        kid: 'ec',
        algorithm: 'ES384',
        pairId: 'p4',
        purpose: 'event_signing',
      }),
      record({
        kid: 'ml87',
        algorithm: 'ML-DSA-87',
        pairId: 'p4',
        purpose: 'event_signing',
        publicJwk: { kty: 'AKP' },
      }),
      record({ kid: 'token', algorithm: 'ES384', pairId: null }),
    ];
    const jwks = realmJwksOf(records, NOW, ['event_signing']);
    expect(
      Object.fromEntries(
        jwks.keys.map((jwk) => [
          jwk.kid,
          (jwk as Record<string, unknown>)[PQC_ALGS_JWK_MEMBER],
        ])
      )
    ).toEqual({ ec: ['ML-DSA-87'], ml87: undefined });
  });

  it('names the keys of an older pair, and still a key the set lost, so that its tokens fail closed', () => {
    const records = [
      record({ kid: 'ed', algorithm: 'EdDSA', pairId: 'p1' }),
      record({
        kid: 'ml65',
        algorithm: 'ML-DSA-65',
        pairId: 'p1',
        status: 'compromised',
        publicJwk: { kty: 'AKP' },
      }),
    ];
    expect(marker(records)).toEqual({ ed: ['ML-DSA-65'] });
  });

  it('marks no key of a set none of whose other keys the list holds, so that it never asks for none', () => {
    // The set's other keys left the list, as a denylist may take them out:
    // `[]` would let a guard take its tokens on the classical signature.
    expect(
      marker([record({ kid: 'ec', algorithm: 'ES384', pairId: 'p3' })])
    ).toEqual({
      ec: undefined,
    });
  });

  it('marks no key whose set the store did not read, and no key of another purpose', () => {
    const records = [
      record({ kid: 'ed', algorithm: 'EdDSA' }),
      record({
        kid: 'ev',
        algorithm: 'EdDSA',
        purpose: 'event_signing',
        pairId: null,
      }),
    ];
    expect(marker(records)).toEqual({ ed: undefined, ev: undefined });
    // The verification set tells a key outside a set from one it cannot tell.
    expect(
      verificationKeysOf(records, 'token_signing', NOW)[0]
    ).not.toHaveProperty('pairId');
    expect(
      verificationKeysOf(
        [record({ kid: 'ed', algorithm: 'EdDSA', pairId: null })],
        'token_signing',
        NOW
      )[0]
    ).toMatchObject({ pairId: null });
  });
});
