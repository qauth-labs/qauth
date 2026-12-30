import {
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';

import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { assert, describe, expect, it, vi } from 'vitest';

// A pass-through spy: the boot step's comparisons run as they do in production.
const { timingSafeEqualSpy } = vi.hoisted(() => ({
  timingSafeEqualSpy:
    vi.fn<(a: NodeJS.ArrayBufferView, b: NodeJS.ArrayBufferView) => boolean>(),
}));
vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  timingSafeEqualSpy.mockImplementation(actual.timingSafeEqual);
  return { ...actual, timingSafeEqual: timingSafeEqualSpy };
});

import { defined } from '@qauth-labs/shared-testing/defined';

import { KEK_A, localProvider } from '../testing/keks';
import { isZeroed, recordPrivateKeyExports } from '../testing/key-exports';
import {
  createMemoryKeyStore,
  type MemoryKeyStore,
  type MemoryStoredKey,
} from '../testing/memory-key-store';
import { openKeyMaterial } from './envelope';
import type {
  EnvironmentKeySettings,
  EnvironmentKeySource,
} from './environment-keys';
import type { KekProvider } from './kek-provider';
import { KeyCreationRefusedError } from './key-creation-errors';
import { createKeyFactory } from './key-factory';
import { bootRealmKeys, type BootRealmKeysOptions } from './realm-key-boot';

const REALM = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e01';
const NOW = 1_800_000_000_000;
const LATER = NOW + 60_000;
const ED25519_ONLY: readonly SignatureAlgorithm[] = ['EdDSA'];
const HYBRID_CAPABLE: readonly SignatureAlgorithm[] = [
  'EdDSA',
  'ML-DSA-65',
  'ML-DSA-87',
];
const COOKIE_SECRET = 'an-operator-session-cookie-secret-0123456789';

function pem(type: 'ed25519' | 'rsa'): string {
  const { privateKey } =
    type === 'ed25519'
      ? generateKeyPairSync('ed25519')
      : generateKeyPairSync('rsa', { modulusLength: 2048 });
  return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

function source(value: string, ...variables: string[]): EnvironmentKeySource {
  return { value, variables };
}

const ED25519_PEM = pem('ed25519');
const RSA_PEM = pem('rsa');
const SEED = randomBytes(32).toString('base64url');

/** The variables of a deployment from before the key store. */
const UPGRADE: EnvironmentKeySettings = {
  ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
  rs256: {
    privateKey: source(RSA_PEM, 'JWT_RS256_PRIVATE_KEY'),
    kid: source('rsa-1', 'JWT_RS256_KID'),
  },
  cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
};

type BootOverrides = Partial<Omit<BootRealmKeysOptions<unknown>, 'store'>>;

function boot(store: MemoryKeyStore, overrides: BootOverrides = {}) {
  return bootRealmKeys({
    store,
    kekProvider: localProvider({ KEK: KEK_A }),
    enabledSignatureAlgorithms: ED25519_ONLY,
    hybridSigning: false,
    realmId: REALM,
    now: () => NOW,
    ...overrides,
  });
}

/** The realm's keys as `purpose/algorithm`, in a stable order. */
function inventory(store: MemoryKeyStore): string[] {
  return store.rows.map(({ key }) => `${key.purpose}/${key.algorithm}`).sort();
}

function storedKey(store: MemoryKeyStore, kid: string): MemoryStoredKey {
  const row = store.rows.find(({ key }) => key.kid === kid);
  if (row === undefined) throw new Error(`no stored key ${kid}`);
  return row.key;
}

async function open(
  store: MemoryKeyStore,
  kid: string,
  provider: KekProvider
): Promise<Buffer> {
  const key = storedKey(store, kid);
  return openKeyMaterial(provider, key, {
    realmId: key.realmId,
    purpose: key.purpose,
    scopeId: key.scopeId,
    kid: key.kid,
    algorithm: key.algorithm,
  });
}

async function refusal(
  promise: Promise<unknown>
): Promise<InvalidConfigurationError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(InvalidConfigurationError);
  return error as InvalidConfigurationError;
}

describe('bootRealmKeys — first boot after the upgrade', () => {
  it('imports each configured key and creates only the standard keys still missing', async () => {
    const store = createMemoryKeyStore();

    const result = await boot(store, { environmentKeys: UPGRADE });

    expect(
      result.imported.map((key) => [key.purpose, key.algorithm, key.variables])
    ).toEqual([
      ['token_signing', 'EdDSA', ['JWT_PRIVATE_KEY']],
      ['token_signing', 'RS256', ['JWT_RS256_PRIVATE_KEY', 'JWT_RS256_KID']],
      ['cookie_hmac', 'HS256', ['SESSION_COOKIE_SECRET']],
    ]);
    expect(result.alreadyStored).toEqual([]);
    expect(
      result.generated.map((key) => `${key.purpose}/${key.algorithm}`).sort()
    ).toEqual(['data_at_rest/A256GCM', 'event_signing/EdDSA']);
    expect(inventory(store)).toEqual([
      'cookie_hmac/HS256',
      'data_at_rest/A256GCM',
      'event_signing/EdDSA',
      'token_signing/EdDSA',
      'token_signing/RS256',
    ]);
  });

  it('stores the imported keys active and published, under the configured or thumbprint kid', async () => {
    const store = createMemoryKeyStore();

    const { imported } = await boot(store, { environmentKeys: UPGRADE });

    const [ed25519, rs256, cookie] = imported;
    assert.isDefined(ed25519);
    assert.isDefined(rs256);
    assert.isDefined(cookie);
    expect(rs256.kid).toBe('rsa-1');
    expect(ed25519.kid).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(storedKey(store, ed25519.kid)).toMatchObject({
      status: 'active',
      pairId: null,
      activateAt: NOW,
      publishAt: NOW,
    });
    const published = store.rows.find(
      ({ key }) => key.kid === ed25519.kid
    )?.publicJwk;
    expect(published).toMatchObject({
      kty: 'OKP',
      crv: 'Ed25519',
      kid: ed25519.kid,
    });
    expect(storedKey(store, cookie.kid)).toMatchObject({
      status: 'active',
      publishAt: null,
    });
  });

  it('seals what the variables hold, so the stored keys open to the same keys', async () => {
    const store = createMemoryKeyStore();
    const provider = localProvider({ KEK: KEK_A });

    const { imported } = await bootRealmKeys({
      store,
      kekProvider: provider,
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      realmId: REALM,
      environmentKeys: UPGRADE,
    });

    const [ed25519, rs256, cookie] = imported;
    assert.isDefined(ed25519);
    assert.isDefined(rs256);
    assert.isDefined(cookie);
    const edMaterial = await open(store, ed25519.kid, provider);
    expect(
      createPrivateKey({
        key: edMaterial,
        format: 'der',
        type: 'pkcs8',
      }).equals(createPrivateKey(ED25519_PEM))
    ).toBe(true);
    const rsaMaterial = await open(store, rs256.kid, provider);
    expect(
      createPrivateKey({
        key: rsaMaterial,
        format: 'der',
        type: 'pkcs8',
      }).equals(createPrivateKey(RSA_PEM))
    ).toBe(true);
    expect((await open(store, cookie.kid, provider)).toString('utf8')).toBe(
      COOKIE_SECRET
    );
  });

  it('takes the realm lock inside the transaction before it reads anything', async () => {
    const store = createMemoryKeyStore();

    await boot(store, { environmentKeys: UPGRADE });

    expect(store.calls[0]).toMatchObject({ method: 'transaction' });
    expect(store.calls[1]).toMatchObject({ method: 'lockRealm' });
  });

  it('imports the Ed25519 and ML-DSA-65 keys as one hybrid pair', async () => {
    const store = createMemoryKeyStore();

    const { imported, generated } = await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
      environmentKeys: {
        ed25519: UPGRADE.ed25519,
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });

    const [ed25519, mlDsa] = imported;
    assert.isDefined(ed25519);
    assert.isDefined(mlDsa);
    const pairId = storedKey(store, ed25519.kid).pairId;
    expect(pairId).toEqual(expect.any(String));
    expect(storedKey(store, mlDsa.kid)).toMatchObject({
      algorithm: 'ML-DSA-65',
      pairId,
    });
    expect(generated.some((key) => key.purpose === 'token_signing')).toBe(
      false
    );
  });
});

describe('bootRealmKeys — a P-384 JWT_PRIVATE_KEY (#1245)', () => {
  const P384_PEM = generateKeyPairSync('ec', { namedCurve: 'P-384' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' })
    .toString();
  const ECDSA_P384: readonly SignatureAlgorithm[] = ['ES384', 'EdDSA'];
  const ECDSA_P384_HYBRID: readonly SignatureAlgorithm[] = [
    'ES384',
    'ML-DSA-65',
    'ML-DSA-87',
    'EdDSA',
  ];

  it("imports it as the realm's ES384 token key, and generates no EdDSA token key beside it", async () => {
    const store = createMemoryKeyStore();

    const { imported, generated } = await boot(store, {
      enabledSignatureAlgorithms: ECDSA_P384,
      environmentKeys: {
        ed25519: { privateKey: source(P384_PEM, 'JWT_PRIVATE_KEY') },
      },
    });

    expect(imported).toEqual([
      expect.objectContaining({ purpose: 'token_signing', algorithm: 'ES384' }),
    ]);
    expect(storedKey(store, defined(imported[0]).kid)).toMatchObject({
      algorithm: 'ES384',
      status: 'active',
      pairId: null,
    });
    expect(generated.map((key) => `${key.purpose}/${key.algorithm}`)).toEqual([
      'event_signing/ES384',
      'cookie_hmac/HS256',
      'data_at_rest/A256GCM',
    ]);
  });

  it('imports the P-384 and ML-DSA-65 keys as one hybrid pair', async () => {
    const store = createMemoryKeyStore();

    const { imported, generated } = await boot(store, {
      enabledSignatureAlgorithms: ECDSA_P384_HYBRID,
      hybridSigning: true,
      environmentKeys: {
        ed25519: { privateKey: source(P384_PEM, 'JWT_PRIVATE_KEY') },
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });

    const [es384, mlDsa] = imported;
    assert.isDefined(es384);
    assert.isDefined(mlDsa);
    expect(es384.algorithm).toBe('ES384');
    const pairId = storedKey(store, es384.kid).pairId;
    expect(pairId).toEqual(expect.any(String));
    expect(storedKey(store, mlDsa.kid)).toMatchObject({
      algorithm: 'ML-DSA-65',
      pairId,
    });
    expect(generated.some((key) => key.purpose === 'token_signing')).toBe(
      false
    );
  });

  it('replaces the stored Ed25519 token key with it: a realm signs with one classical key', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const oldKid = defined(imported[0]).kid;

    const result = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: ECDSA_P384,
      environmentKeys: {
        ed25519: { privateKey: source(P384_PEM, 'JWT_PRIVATE_KEY') },
      },
    });

    const [replacement] = result.imported;
    expect(replacement).toMatchObject({
      purpose: 'token_signing',
      algorithm: 'ES384',
    });
    expect(result.replaced).toEqual([
      { ...replacement, retiredKids: [oldKid] },
    ]);
    expect(storedKey(store, oldKid)).toMatchObject({
      status: 'retired',
      unpublishAt: LATER,
    });
    const active = store.rows
      .map(({ key }) => key)
      .filter(
        (key) => key.purpose === 'token_signing' && key.status === 'active'
      );
    expect(active.map((key) => key.algorithm).sort()).toEqual([
      'ES384',
      'RS256',
    ]);
  });

  it('refuses it while a rotation has an Ed25519 key waiting as next, and stores nothing', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: UPGRADE });
    const factory = createKeyFactory({
      store,
      kekProvider: localProvider({ KEK: KEK_A }),
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      now: () => NOW,
    });
    const [waiting] = await factory.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      algorithm: 'EdDSA',
      status: 'next',
    });
    assert.isDefined(waiting);
    const statuses = () =>
      store.rows.map(({ key }) => `${key.kid}:${key.status}`).sort();
    const before = statuses();

    const error = await refusal(
      boot(store, {
        now: () => LATER,
        enabledSignatureAlgorithms: ECDSA_P384,
        environmentKeys: {
          ed25519: { privateKey: source(P384_PEM, 'JWT_PRIVATE_KEY') },
        },
      })
    );

    expect(error.message).toContain(
      `next 'token_signing' key '${waiting.kid}' is an EdDSA key`
    );
    expect(error.message).not.toContain('PRIVATE KEY');
    expect(statuses()).toEqual(before);
  });

  it('refuses an ML-DSA-65 key that comes without the P-384 key of its pair', async () => {
    const store = createMemoryKeyStore();

    const error = await refusal(
      boot(store, {
        enabledSignatureAlgorithms: ECDSA_P384_HYBRID,
        hybridSigning: true,
        environmentKeys: {
          mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
        },
      })
    );

    expect(error.message).toContain('no Ed25519 or P-384 key comes with it');
    expect(store.rows).toEqual([]);
  });
});

describe('bootRealmKeys — a mode that names the hash-based set (#1248)', () => {
  const P384_PEM = generateKeyPairSync('ec', { namedCurve: 'P-384' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' })
    .toString();
  // `ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f`, as SIGNING_ALGORITHM_MODES lists it.
  const SLH_65: readonly SignatureAlgorithm[] = [
    'ES384',
    'ML-DSA-65',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-87',
    'ML-DSA-44',
    'EdDSA',
  ];
  const PAIR: EnvironmentKeySettings = {
    ed25519: { privateKey: source(P384_PEM, 'JWT_PRIVATE_KEY') },
    mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
  };

  it('gives an imported pair a new SLH-DSA key under its pair_id, in the same set', async () => {
    const store = createMemoryKeyStore();

    const { imported, generated } = await boot(store, {
      enabledSignatureAlgorithms: SLH_65,
      hybridSigning: true,
      environmentKeys: PAIR,
    });

    const pairId = storedKey(store, defined(imported[0]).kid).pairId;
    expect(pairId).toEqual(expect.any(String));
    const slh = generated.find((key) => key.algorithm === 'SLH-DSA-SHA2-128f');
    expect(slh).toMatchObject({
      purpose: 'token_signing',
      status: 'active',
      pairId,
      publishAt: NOW,
      activateAt: NOW,
    });
    expect(slh?.publicJwk).toMatchObject({
      kty: 'AKP',
      alg: 'SLH-DSA-SHA2-128f',
    });
    expect(
      store.rows
        .filter(({ key }) => key.pairId === pairId)
        .map(({ key }) => key.algorithm)
        .sort()
    ).toEqual(['ES384', 'ML-DSA-65', 'SLH-DSA-SHA2-128f']);
    expect(
      await open(store, slh?.kid as string, localProvider({ KEK: KEK_A }))
    ).toHaveLength(64);
    // No other token key is generated beside the set.
    expect(generated.filter((key) => key.purpose === 'token_signing')).toEqual([
      slh,
    ]);
  });

  it('generates nothing on a later boot with the same variables', async () => {
    const store = createMemoryKeyStore();
    const options = {
      enabledSignatureAlgorithms: SLH_65,
      hybridSigning: true,
      environmentKeys: PAIR,
    };
    await boot(store, options);

    const again = await boot(store, { ...options, now: () => LATER });

    expect(again.imported).toEqual([]);
    expect(again.generated).toEqual([]);
    // The token set's, and the event set's own (#1235).
    expect(
      store.rows.filter(
        ({ key }) =>
          key.algorithm === 'SLH-DSA-SHA2-128f' &&
          key.purpose === 'token_signing'
      )
    ).toHaveLength(1);
    expect(
      store.rows.filter(
        ({ key }) =>
          key.algorithm === 'SLH-DSA-SHA2-128f' &&
          key.purpose === 'event_signing'
      )
    ).toHaveLength(1);
  });

  it('keeps a pair the variables hold, without an SLH-DSA key: no key joins a set that exists', async () => {
    const store = createMemoryKeyStore();
    await boot(store, {
      enabledSignatureAlgorithms: ['ES384', 'ML-DSA-65', 'ML-DSA-87', 'EdDSA'],
      hybridSigning: true,
      environmentKeys: PAIR,
    });

    const again = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: SLH_65,
      hybridSigning: true,
      environmentKeys: PAIR,
    });
    expect(again.move).toMatchObject({
      kind: 'held',
      reasons: ['hash_based_key'],
      variables: ['JWT_PRIVATE_KEY'],
    });
    expect(
      store.rows.some(
        ({ key }) =>
          key.algorithm === 'SLH-DSA-SHA2-128f' &&
          key.purpose === 'token_signing'
      )
    ).toBe(false);
  });

  it('moves a stored pair without an SLH-DSA key to a new three-key set (#1195)', async () => {
    const store = createMemoryKeyStore();
    const first = await boot(store, {
      enabledSignatureAlgorithms: ['ES384', 'ML-DSA-65', 'ML-DSA-87', 'EdDSA'],
      hybridSigning: true,
      environmentKeys: PAIR,
    });
    const oldPair = storedKey(store, defined(first.imported[0]).kid).pairId;

    // The variables are removed: the realm holds the pair itself now.
    const again = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: SLH_65,
      hybridSigning: true,
      prepublishMs: 7 * 86_400_000,
    });
    expect(again.move).toMatchObject({
      kind: 'planned',
      activatesAt: LATER + 7 * 86_400_000,
    });
    const set = again.move?.kind === 'planned' ? again.move.keys : [];
    expect(set.map((key) => [key.algorithm, key.status])).toEqual([
      ['ES384', 'next'],
      ['ML-DSA-65', 'next'],
      ['SLH-DSA-SHA2-128f', 'next'],
    ]);
    // One new pair_id, never the old one.
    const pairIds = new Set(set.map((key) => storedKey(store, key.kid).pairId));
    expect(pairIds.size).toBe(1);
    expect(pairIds.has(oldPair)).toBe(false);
    // The stored pair still signs until the switch.
    expect(storedKey(store, defined(first.imported[0]).kid).status).toBe(
      'active'
    );
  });
});

describe('bootRealmKeys — the move to the default key set (#1195)', () => {
  const DEFAULT_MODE: readonly SignatureAlgorithm[] = [
    'ES384',
    'ML-DSA-87',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-65',
    'ML-DSA-44',
    'EdDSA',
  ];
  const WEEK = 7 * 86_400_000;

  /** A realm as a release before 0.2.11 left it: an Ed25519 token key it generated. */
  async function ed25519Realm(store: MemoryKeyStore, hybrid = false) {
    await boot(store, {
      enabledSignatureAlgorithms: hybrid ? HYBRID_CAPABLE : ED25519_ONLY,
      hybridSigning: hybrid,
    });
    const keys = store.rows.map(({ key }) => key);
    // The RS256 key leads a set of its own with hybrid signing on (#1235).
    const rs256Sets = new Set(
      keys
        .filter((key) => key.algorithm === 'RS256' && key.pairId !== null)
        .map((key) => key.pairId)
    );
    return keys.filter(
      (key) =>
        key.purpose === 'token_signing' &&
        key.status === 'active' &&
        key.algorithm !== 'RS256' &&
        (key.pairId === null || !rs256Sets.has(key.pairId))
    );
  }

  it('pre-publishes a P-384, ML-DSA-87 and SLH-DSA set for an Ed25519 realm, once', async () => {
    const store = createMemoryKeyStore();
    const [ed25519] = await ed25519Realm(store);
    assert.isDefined(ed25519);

    const result = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: DEFAULT_MODE,
      hybridSigning: true,
      prepublishMs: WEEK,
    });

    expect(result.move).toMatchObject({
      kind: 'planned',
      fromKid: ed25519.kid,
      fromAlgorithm: 'EdDSA',
      reasons: ['classical_algorithm', 'hybrid_set'],
      activatesAt: LATER + WEEK,
    });
    const keys = result.move?.kind === 'planned' ? result.move.keys : [];
    expect(
      keys.map((key) => [
        key.algorithm,
        key.status,
        key.publishAt,
        key.activateAt,
      ])
    ).toEqual([
      ['ES384', 'next', LATER, LATER + WEEK],
      ['ML-DSA-87', 'next', LATER, LATER + WEEK],
      ['SLH-DSA-SHA2-128f', 'next', LATER, LATER + WEEK],
    ]);
    expect(new Set(keys.map((key) => key.pairId)).size).toBe(1);
    expect(result.generated).toEqual(expect.arrayContaining([...keys]));
    expect(storedKey(store, ed25519.kid).status).toBe('active');

    // A later boot waits for the switch, and creates nothing.
    const again = await boot(store, {
      now: () => LATER + 60_000,
      enabledSignatureAlgorithms: DEFAULT_MODE,
      hybridSigning: true,
      prepublishMs: WEEK,
    });
    expect(again.move).toMatchObject({
      kind: 'waiting',
      nextKid: defined(keys[0]).kid,
    });
    expect(again.generated).toEqual([]);
  });

  it('moves an Ed25519 and ML-DSA-65 pair the same way, never pairing a new key with an old one', async () => {
    const store = createMemoryKeyStore();
    const pair = await ed25519Realm(store, true);
    expect(pair.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);

    const result = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: DEFAULT_MODE,
      hybridSigning: true,
      prepublishMs: WEEK,
    });
    const keys = result.move?.kind === 'planned' ? result.move.keys : [];
    expect(keys.map((key) => key.algorithm)).toEqual([
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ]);
    expect(keys.some((key) => key.pairId === defined(pair[0]).pairId)).toBe(
      false
    );
  });

  it('moves an Ed25519 realm to a P-384 key alone with hybrid signing off', async () => {
    const store = createMemoryKeyStore();
    await ed25519Realm(store);

    const result = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: ['ES384', 'EdDSA'],
      hybridSigning: false,
      prepublishMs: WEEK,
    });
    const keys = result.move?.kind === 'planned' ? result.move.keys : [];
    expect(keys.map((key) => [key.algorithm, key.status, key.pairId])).toEqual([
      ['ES384', 'next', null],
    ]);
  });

  it('keeps an Ed25519 key a variable holds with hybrid signing off, and says so', async () => {
    const store = createMemoryKeyStore();
    const environmentKeys = {
      ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
    };
    await boot(store, { environmentKeys });

    const result = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: ['ES384', 'EdDSA'],
      hybridSigning: false,
      environmentKeys,
    });
    expect(result.move).toMatchObject({
      kind: 'held',
      fromAlgorithm: 'EdDSA',
      algorithm: 'ES384',
      variables: ['JWT_PRIVATE_KEY'],
    });
    expect(
      inventory(store).filter((name) => name.startsWith('token_signing/ES384'))
    ).toEqual([]);
  });

  it('refuses the boot when a variable holds a lone Ed25519 key and hybrid signing is on', async () => {
    const store = createMemoryKeyStore();
    const environmentKeys = {
      ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
    };
    await boot(store, { environmentKeys });

    const error = await refusal(
      boot(store, {
        now: () => LATER,
        enabledSignatureAlgorithms: DEFAULT_MODE,
        hybridSigning: true,
        environmentKeys,
      })
    );
    expect(error.message).toContain('JWT_PRIVATE_KEY holds the realm');
    expect(error.message).toContain('HYBRID_SIGNING_ENABLED=false');
    expect(error.message).toContain(
      'Remove JWT_PRIVATE_KEY, and the realm moves'
    );
    expect(
      inventory(store).filter((name) => name.startsWith('token_signing/ES384'))
    ).toEqual([]);
  });

  it('tells a deployment whose key only the variable holds to import it before removing it', async () => {
    // An upgrade from a release before the key store: the key is in the
    // variable alone, and removing it would start the realm on new keys.
    const store = createMemoryKeyStore();
    const error = await refusal(
      boot(store, {
        enabledSignatureAlgorithms: DEFAULT_MODE,
        hybridSigning: true,
        environmentKeys: {
          ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
        },
      })
    );
    expect(error.message).toContain('The key store does not hold this key yet');
    expect(error.message).toContain(
      'boot once with HYBRID_SIGNING_ENABLED=false, which imports it'
    );
    expect(error.message).not.toContain(
      'Remove JWT_PRIVATE_KEY, and the realm moves'
    );
    // The refusal rolls the import back: nothing is stored.
    expect(
      inventory(store).filter((name) => name.startsWith('token_signing/'))
    ).toEqual([]);
  });

  it('plans nothing for a realm on the default set, or a fresh one', async () => {
    const store = createMemoryKeyStore();
    const fresh = await boot(store, {
      enabledSignatureAlgorithms: DEFAULT_MODE,
      hybridSigning: true,
    });
    expect(fresh.move).toBeUndefined();
    expect(
      fresh.generated
        .filter((key) => key.purpose === 'token_signing')
        .map((key) => [key.algorithm, key.status])
    ).toEqual([
      ['ES384', 'active'],
      ['ML-DSA-87', 'active'],
      ['SLH-DSA-SHA2-128f', 'active'],
      // The RS256 key a fresh realm gets leads a set of its own (#1235).
      ['RS256', 'active'],
      ['ML-DSA-87', 'active'],
      ['SLH-DSA-SHA2-128f', 'active'],
    ]);
    expect(fresh.setMoves).toEqual([]);
    const again = await boot(store, {
      now: () => LATER,
      enabledSignatureAlgorithms: DEFAULT_MODE,
      hybridSigning: true,
    });
    expect(again.move).toBeUndefined();
    expect(again.setMoves).toEqual([]);
    expect(again.generated).toEqual([]);
  });
});

// Each boot generates RSA and SLH-DSA keys: slow on a loaded runner.
describe(
  'bootRealmKeys — the RS256 and event keys get sets of their own (#1235)',
  { timeout: 30_000 },
  () => {
    const P384_ML_DSA_65: readonly SignatureAlgorithm[] = [
      'ES384',
      'ML-DSA-65',
      'ML-DSA-87',
      'ML-DSA-44',
      'EdDSA',
      'SLH-DSA-SHA2-128f',
    ];
    const WEEK = 7 * 86_400_000;

    it('gives an upgraded realm a new RS256 and ML-DSA-65 pair, published ahead, never pairing its RS256 key', async () => {
      const store = createMemoryKeyStore();
      // A realm as hybrid signing off left it: an RS256 key outside any set.
      await boot(store, {
        enabledSignatureAlgorithms: ['ES384', 'EdDSA'],
        hybridSigning: false,
      });
      const [oldRsa] = store.rows
        .map(({ key }) => key)
        .filter(
          (key) => key.purpose === 'token_signing' && key.algorithm === 'RS256'
        );
      assert.isDefined(oldRsa);
      expect(oldRsa).toMatchObject({ status: 'active', pairId: null });
      const before = new Set(store.rows.map(({ key }) => key.kid));

      const result = await boot(store, {
        now: () => LATER,
        enabledSignatureAlgorithms: P384_ML_DSA_65,
        hybridSigning: true,
        prepublishMs: WEEK,
      });

      const rsaMove = result.setMoves.find(
        (move) => move.purpose === 'token_signing'
      );
      expect(rsaMove).toMatchObject({
        kind: 'planned',
        fromKid: oldRsa.kid,
        fromAlgorithm: 'RS256',
        reasons: ['hybrid_set'],
        activatesAt: LATER + WEEK,
      });
      const keys = rsaMove?.kind === 'planned' ? rsaMove.keys : [];
      expect(
        keys.map((key) => [
          key.algorithm,
          key.status,
          key.publishAt,
          key.activateAt,
        ])
      ).toEqual([
        ['RS256', 'next', LATER, LATER + WEEK],
        ['ML-DSA-65', 'next', LATER, LATER + WEEK],
      ]);
      // A new pair: two new keys under a new pair id.
      expect(keys.every((key) => !before.has(key.kid))).toBe(true);
      expect(defined(keys[0]).pairId).not.toBeNull();
      expect(keys[1]?.pairId).toBe(defined(keys[0]).pairId);
      // The RS256 key that exists stays outside any set, and signs until the
      // switch: no ML-DSA key is paired with it.
      expect(storedKey(store, oldRsa.kid)).toMatchObject({
        status: 'active',
        pairId: null,
      });
      expect(
        store.rows.filter(
          ({ key }) => key.pairId === oldRsa.pairId && key.pairId !== null
        )
      ).toEqual([]);
      // The realm set's own move does not borrow the RS256 pair's partner.
      const tokenSet = result.move?.kind === 'planned' ? result.move.keys : [];
      expect(tokenSet.map((key) => key.algorithm)).toEqual([
        'ES384',
        'ML-DSA-65',
      ]);
      expect(defined(tokenSet[0]).pairId).not.toBe(defined(keys[0]).pairId);
    });

    it('moves the event key to its own set, and nothing with hybrid signing off', async () => {
      const store = createMemoryKeyStore();
      await boot(store, {
        enabledSignatureAlgorithms: ['ES384', 'EdDSA'],
        hybridSigning: false,
      });
      const [oldEvent] = store.rows
        .map(({ key }) => key)
        .filter((key) => key.purpose === 'event_signing');
      assert.isDefined(oldEvent);
      expect(oldEvent.pairId).toBeNull();

      const classical = await boot(store, {
        now: () => LATER,
        enabledSignatureAlgorithms: ['ES384', 'EdDSA'],
        hybridSigning: false,
      });
      expect(classical.setMoves).toEqual([]);

      const result = await boot(store, {
        now: () => LATER,
        enabledSignatureAlgorithms: P384_ML_DSA_65,
        hybridSigning: true,
        prepublishMs: WEEK,
      });
      const eventMove = result.setMoves.find(
        (move) => move.purpose === 'event_signing'
      );
      const keys = eventMove?.kind === 'planned' ? eventMove.keys : [];
      expect(
        keys.map((key) => [key.purpose, key.algorithm, key.status])
      ).toEqual([
        ['event_signing', 'ES384', 'next'],
        ['event_signing', 'ML-DSA-65', 'next'],
      ]);
      expect(keys.every((key) => key.kid !== oldEvent.kid)).toBe(true);
    });

    it('keeps an RS256 key a variable holds, without refusing to boot', async () => {
      const store = createMemoryKeyStore();
      const result = await boot(store, {
        enabledSignatureAlgorithms: P384_ML_DSA_65,
        hybridSigning: true,
        environmentKeys: { rs256: UPGRADE.rs256 },
      });
      expect(result.setMoves).toEqual([
        expect.objectContaining({
          purpose: 'token_signing',
          kind: 'held',
          fromAlgorithm: 'RS256',
          reasons: ['hybrid_set'],
        }),
      ]);
    });
  }
);

describe('bootRealmKeys — later boots', () => {
  it('imports nothing when the variables are still set, and reports them as stored', async () => {
    const store = createMemoryKeyStore();
    const first = await boot(store, { environmentKeys: UPGRADE });
    const rowsAfterFirst = store.rows.length;

    const second = await boot(store, { environmentKeys: UPGRADE });

    expect(second.imported).toEqual([]);
    expect(second.generated).toEqual([]);
    expect(second.alreadyStored).toEqual(first.imported);
    expect(store.rows).toHaveLength(rowsAfterFirst);
  });

  it('recognises a stored key by its public key, after its kid variable is removed', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: UPGRADE });

    const second = await boot(store, {
      environmentKeys: {
        rs256: { privateKey: source(RSA_PEM, 'JWT_RS256_PRIVATE_KEY') },
      },
    });

    expect(second.imported).toEqual([]);
    expect(second.alreadyStored).toEqual([
      expect.objectContaining({ algorithm: 'RS256', kid: 'rsa-1' }),
    ]);
  });

  it('replaces the active key when a variable holds a new one, retiring and unpublishing it at once', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const oldKid = defined(imported[0]).kid;

    const result = await boot(store, {
      now: () => LATER,
      environmentKeys: {
        ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
      },
    });

    const [replacement] = result.imported;
    assert.isDefined(replacement);
    expect(replacement).toMatchObject({
      purpose: 'token_signing',
      algorithm: 'EdDSA',
    });
    expect(replacement.kid).not.toBe(oldKid);
    expect(result.replaced).toEqual([
      { ...replacement, retiredKids: [oldKid] },
    ]);
    expect(result.alreadyStored).toEqual([]);
    expect(result.generated).toEqual([]);
    expect(storedKey(store, oldKid)).toMatchObject({
      status: 'retired',
      retireAt: LATER,
      unpublishAt: LATER,
    });
    expect(storedKey(store, replacement.kid)).toMatchObject({
      status: 'active',
      activateAt: LATER,
      publishAt: LATER,
    });
  });

  it('replaces the RS256 key under a new configured kid', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: UPGRADE });

    const result = await boot(store, {
      environmentKeys: {
        rs256: {
          privateKey: source(pem('rsa'), 'JWT_RS256_PRIVATE_KEY'),
          kid: source('rsa-2', 'JWT_RS256_KID'),
        },
      },
    });

    expect(result.replaced).toEqual([
      expect.objectContaining({
        algorithm: 'RS256',
        kid: 'rsa-2',
        retiredKids: ['rsa-1'],
      }),
    ]);
    expect(storedKey(store, 'rsa-1').status).toBe('retired');
  });

  it('refuses a new key under the configured kid of the key it would replace, and stores nothing', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: UPGRADE });
    const before = store.rows.map(({ key }) => `${key.kid}:${key.status}`);

    const error = await refusal(
      boot(store, {
        environmentKeys: {
          rs256: {
            privateKey: source(pem('rsa'), 'JWT_RS256_PRIVATE_KEY'),
            kid: source('rsa-1', 'JWT_RS256_KID'),
          },
        },
      })
    );

    expect(error.message).toContain('A new key needs a new kid');
    expect(error.details).toMatchObject({
      variables: ['JWT_RS256_PRIVATE_KEY', 'JWT_RS256_KID'],
      kid: 'rsa-1',
    });
    expect(store.rows.map(({ key }) => `${key.kid}:${key.status}`)).toEqual(
      before
    );
  });

  it("zeroes each configured key's DER export once the boot stored it, or refused it (#1112)", async () => {
    const store = createMemoryKeyStore();
    const replacement = pem('rsa');
    const exports = recordPrivateKeyExports();
    try {
      await boot(store, { environmentKeys: UPGRADE });
      // A new key under the stored key's kid: refused after it was read.
      await refusal(
        boot(store, {
          environmentKeys: {
            rs256: {
              privateKey: source(replacement, 'JWT_RS256_PRIVATE_KEY'),
              kid: source('rsa-1', 'JWT_RS256_KID'),
            },
          },
        })
      );
    } finally {
      exports.restore();
    }

    // The Ed25519 and RSA keys of the first boot, the RSA key of the second.
    expect(exports.buffers).toHaveLength(3);
    for (const buffer of exports.buffers) expect(isZeroed(buffer)).toBe(true);
  });

  it('changes nothing for a variable that holds a key the store retired, and reports it', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const { imported: replacements } = await boot(store, {
      environmentKeys: {
        ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
      },
    });
    const rows = store.rows.length;

    const result = await boot(store, {
      environmentKeys: { ed25519: UPGRADE.ed25519 },
    });

    expect(result.imported).toEqual([]);
    expect(result.replaced).toEqual([]);
    expect(result.alreadyStored).toEqual([]);
    expect(result.inactive).toEqual([
      {
        ...imported[0],
        status: 'retired',
        activeKid: defined(replacements[0]).kid,
      },
    ]);
    expect(store.rows).toHaveLength(rows);
    expect(storedKey(store, defined(replacements[0]).kid).status).toBe(
      'active'
    );
  });

  it('refuses a variable that holds a key the realm marked compromised', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const stored = store.rows.find(
      ({ key }) => key.kid === defined(imported[0]).kid
    );
    if (stored === undefined) throw new Error('not stored');
    (stored.key as { status: string }).status = 'compromised';

    const error = await refusal(
      boot(store, { environmentKeys: { ed25519: UPGRADE.ed25519 } })
    );

    expect(error.message).toContain('marked compromised');
  });

  it('replaces a generated cookie key with a secret the variable sets later (#493)', async () => {
    const store = createMemoryKeyStore();
    const fresh = await boot(store);
    const generated = fresh.generated.find(
      (key) => key.purpose === 'cookie_hmac'
    );
    if (generated === undefined) throw new Error('no cookie key generated');

    const result = await boot(store, {
      now: () => LATER,
      environmentKeys: {
        cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
      },
    });

    const [replacement] = result.imported;
    assert.isDefined(replacement);
    expect(replacement).toMatchObject({
      purpose: 'cookie_hmac',
      algorithm: 'HS256',
      variables: ['SESSION_COOKIE_SECRET'],
    });
    expect(result.replaced).toEqual([
      { ...replacement, retiredKids: [generated.kid] },
    ]);
    expect(result.alreadyStored).toEqual([]);
    // Never published, so nothing to unpublish: it stays the previous key.
    expect(storedKey(store, generated.kid)).toMatchObject({
      status: 'retired',
      retireAt: LATER,
      unpublishAt: null,
    });
    expect(storedKey(store, replacement.kid)).toMatchObject({
      status: 'active',
      activateAt: LATER,
      publishAt: null,
    });
    const opened = await open(
      store,
      replacement.kid,
      localProvider({ KEK: KEK_A })
    );
    expect(opened.equals(Buffer.from(COOKIE_SECRET, 'utf8'))).toBe(true);
  });

  it('replaces the stored cookie key when the variable changed after the upgrade (#493)', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const first = imported.find((key) => key.purpose === 'cookie_hmac');
    if (first === undefined) throw new Error('no cookie secret imported');
    const changed = `${COOKIE_SECRET}-changed`;

    const result = await boot(store, {
      now: () => LATER,
      environmentKeys: {
        cookieSecret: source(changed, 'SESSION_COOKIE_SECRET'),
      },
    });

    expect(result.replaced).toEqual([
      expect.objectContaining({
        purpose: 'cookie_hmac',
        retiredKids: [first.kid],
      }),
    ]);
    expect(storedKey(store, first.kid).status).toBe('retired');
    const active = store.rows.filter(
      ({ key }) => key.purpose === 'cookie_hmac' && key.status === 'active'
    );
    expect(active).toHaveLength(1);
    const opened = await open(
      store,
      defined(active[0]).key.kid,
      localProvider({ KEK: KEK_A })
    );
    expect(opened.equals(Buffer.from(changed, 'utf8'))).toBe(true);
  });

  it('recognises the stored cookie secret by its bytes, whatever its kid, and imports nothing', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const first = imported.find((key) => key.purpose === 'cookie_hmac');
    const rows = store.rows.length;

    const result = await boot(store, {
      environmentKeys: {
        cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
      },
    });

    expect(result.imported).toEqual([]);
    expect(result.replaced).toEqual([]);
    expect(result.alreadyStored).toEqual([first]);
    expect(store.rows).toHaveLength(rows);
  });

  it('compares the cookie secret with each stored key in constant time', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: UPGRADE });
    await boot(store, {
      environmentKeys: {
        cookieSecret: source(
          `${COOKIE_SECRET}-changed`,
          'SESSION_COOKIE_SECRET'
        ),
      },
    });
    timingSafeEqualSpy.mockClear();

    // Two stored keys now: the active one, then the retired one, which matches.
    await boot(store, {
      environmentKeys: {
        cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
      },
    });

    expect(timingSafeEqualSpy).toHaveBeenCalledTimes(2);
    for (const [a, b] of timingSafeEqualSpy.mock.calls) {
      // Digests of both, so the length check says nothing about the secret.
      expect([
        Buffer.from(a as Uint8Array).length,
        Buffer.from(b as Uint8Array).length,
      ]).toEqual([32, 32]);
    }
  });

  it('changes nothing for a cookie secret the store retired, and reports it', async () => {
    // A node that still has the old value during a rolling restart: it must
    // not put the old key back.
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const first = imported.find((key) => key.purpose === 'cookie_hmac');
    if (first === undefined) throw new Error('no cookie secret imported');
    const { imported: replacements } = await boot(store, {
      environmentKeys: {
        cookieSecret: source(
          `${COOKIE_SECRET}-changed`,
          'SESSION_COOKIE_SECRET'
        ),
      },
    });
    const rows = store.rows.length;

    const result = await boot(store, {
      environmentKeys: {
        cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
      },
    });

    expect(result.imported).toEqual([]);
    expect(result.replaced).toEqual([]);
    expect(result.inactive).toEqual([
      { ...first, status: 'retired', activeKid: defined(replacements[0]).kid },
    ]);
    expect(store.rows).toHaveLength(rows);
    expect(storedKey(store, defined(replacements[0]).kid).status).toBe(
      'active'
    );
  });

  it('refuses a cookie secret the realm marked compromised', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, { environmentKeys: UPGRADE });
    const first = imported.find((key) => key.purpose === 'cookie_hmac');
    const stored = store.rows.find(({ key }) => key.kid === first?.kid);
    if (stored === undefined) throw new Error('not stored');
    (stored.key as { status: string }).status = 'compromised';

    const error = await refusal(
      boot(store, {
        environmentKeys: {
          cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
        },
      })
    );

    expect(error.message).toContain('marked compromised');
    expect(error.details).toMatchObject({
      variables: ['SESSION_COOKIE_SECRET'],
      kid: first?.kid,
    });
  });

  it('refuses to replace the cookie key under the development KEK, and stores nothing', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { kekProvider: localProvider({}) });
    const before = store.rows.map(({ key }) => `${key.kid}:${key.status}`);

    const error = await refusal(
      boot(store, {
        kekProvider: localProvider({}),
        environmentKeys: {
          cookieSecret: source(COOKIE_SECRET, 'SESSION_COOKIE_SECRET'),
        },
      })
    );

    expect(error.details).toMatchObject({
      variables: ['SESSION_COOKIE_SECRET'],
    });
    expect(store.rows.map(({ key }) => `${key.kid}:${key.status}`)).toEqual(
      before
    );
  });

  it('refuses an ML-DSA-65 key that would join an Ed25519 key stored without one', async () => {
    const store = createMemoryKeyStore();
    await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      environmentKeys: { ed25519: UPGRADE.ed25519 },
    });

    const error = await refusal(
      boot(store, {
        enabledSignatureAlgorithms: HYBRID_CAPABLE,
        hybridSigning: true,
        environmentKeys: {
          ed25519: UPGRADE.ed25519,
          mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
        },
      })
    );

    expect(error.message).toContain('set JWT_PRIVATE_KEY to a new key as well');
    expect(error.details).toMatchObject({
      variables: ['JWT_MLDSA_PRIVATE_KEY'],
    });
  });

  it('turns hybrid signing on when both keys of the pair are new: the Ed25519 key is replaced', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      environmentKeys: { ed25519: UPGRADE.ed25519 },
    });

    const result = await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
      environmentKeys: {
        ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });

    const [ed25519, mlDsa] = result.imported;
    assert.isDefined(ed25519);
    assert.isDefined(mlDsa);
    expect(result.replaced).toEqual([
      { ...ed25519, retiredKids: [defined(imported[0]).kid] },
    ]);
    const pairId = storedKey(store, ed25519.kid).pairId;
    expect(pairId).toEqual(expect.any(String));
    expect(storedKey(store, mlDsa.kid)).toMatchObject({
      status: 'active',
      pairId,
    });
  });

  it('replaces both keys of a hybrid pair as a new pair', async () => {
    const store = createMemoryKeyStore();
    const hybrid = {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
    };
    const first = await boot(store, {
      ...hybrid,
      environmentKeys: {
        ed25519: UPGRADE.ed25519,
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });
    const oldPair = storedKey(store, defined(first.imported[0]).kid).pairId;

    const result = await boot(store, {
      ...hybrid,
      environmentKeys: {
        ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
        mlDsa: {
          seed: source(
            randomBytes(32).toString('base64url'),
            'JWT_MLDSA_PRIVATE_KEY'
          ),
        },
      },
    });

    expect(
      result.replaced.map((key) => [key.algorithm, key.retiredKids])
    ).toEqual([
      ['EdDSA', [defined(first.imported[0]).kid]],
      ['ML-DSA-65', [defined(first.imported[1]).kid]],
    ]);
    const [ed25519, mlDsa] = result.imported;
    assert.isDefined(ed25519);
    assert.isDefined(mlDsa);
    const newPair = storedKey(store, ed25519.kid).pairId;
    expect(newPair).not.toBe(oldPair);
    expect(storedKey(store, mlDsa.kid).pairId).toBe(newPair);
    for (const { kid } of first.imported)
      expect(storedKey(store, kid).status).toBe('retired');
  });

  it('replaces a stored ML-DSA-87 partner with the configured ML-DSA-65 key, leaving one partner (#1198)', async () => {
    const store = createMemoryKeyStore();
    const hybrid = {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
    };
    const factory = createKeyFactory({
      store,
      kekProvider: localProvider({ KEK: KEK_A }),
      ...hybrid,
      now: () => NOW,
    });
    const [lead, partner] = await factory.createKey({
      realmId: REALM,
      purpose: 'token_signing',
      companion: 'ML-DSA-87',
    });
    assert.isDefined(lead);
    assert.isDefined(partner);

    const result = await boot(store, {
      ...hybrid,
      environmentKeys: {
        ed25519: UPGRADE.ed25519,
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });

    expect(
      result.replaced.map((key) => [key.algorithm, key.retiredKids])
    ).toEqual([
      ['EdDSA', [lead.kid]],
      ['ML-DSA-65', [partner.kid]],
    ]);
    const active = store.rows
      .map(({ key }) => key)
      .filter(
        (key) =>
          key.purpose === 'token_signing' &&
          key.status === 'active' &&
          key.algorithm !== 'RS256'
      );
    expect(active.map((key) => key.algorithm).sort()).toEqual([
      'EdDSA',
      'ML-DSA-65',
    ]);
    expect(storedKey(store, partner.kid).status).toBe('retired');
  });

  it('refuses a new Ed25519 key while the ML-DSA-65 variable still holds the stored half', async () => {
    const store = createMemoryKeyStore();
    const hybrid = {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
    };
    const mlDsa = { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') };
    await boot(store, {
      ...hybrid,
      environmentKeys: { ed25519: UPGRADE.ed25519, mlDsa },
    });
    const before = store.rows.map(({ key }) => `${key.kid}:${key.status}`);

    const error = await refusal(
      boot(store, {
        ...hybrid,
        environmentKeys: {
          ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
          mlDsa,
        },
      })
    );

    expect(error.message).toContain(
      'set JWT_MLDSA_PRIVATE_KEY to a new key as well'
    );
    expect(error.details).toMatchObject({ variables: ['JWT_PRIVATE_KEY'] });
    expect(store.rows.map(({ key }) => `${key.kid}:${key.status}`)).toEqual(
      before
    );
  });

  it('retires the hybrid partner of a replaced key when hybrid signing is off', async () => {
    const store = createMemoryKeyStore();
    const first = await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
      environmentKeys: {
        ed25519: UPGRADE.ed25519,
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });
    const [oldEd25519, oldMlDsa] = first.imported.map((key) => key.kid);
    assert.isDefined(oldMlDsa);

    const result = await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      environmentKeys: {
        ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
      },
    });

    expect(result.replaced).toEqual([
      expect.objectContaining({
        algorithm: 'EdDSA',
        retiredKids: [oldEd25519, oldMlDsa],
      }),
    ]);
    expect(storedKey(store, oldMlDsa)).toMatchObject({
      status: 'retired',
      unpublishAt: NOW,
    });
    expect(storedKey(store, defined(result.imported[0]).kid).pairId).toBeNull();
  });
});

describe('bootRealmKeys — the OID4VP verifier key (#546)', () => {
  function verifierPem(type: 'pkcs8' | 'sec1' = 'pkcs8') {
    const { privateKey } = generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    return privateKey.export({ type, format: 'pem' }).toString();
  }
  const verifier = (value: string) => ({
    oid4vpRequestSigning: {
      privateKey: source(value, 'OID4VP_VERIFIER_SIGNING_KEY'),
    },
  });

  it('imports it once as the active, published ES256 request key, and finds it on later boots', async () => {
    const store = createMemoryKeyStore();
    const value = verifierPem('sec1');

    const first = await boot(store, {
      environmentKeys: { ...UPGRADE, ...verifier(value) },
    });
    const [key] = first.imported.filter(
      (one) => one.purpose === 'oid4vp_request_signing'
    );
    assert.isDefined(key);

    expect(key).toMatchObject({
      purpose: 'oid4vp_request_signing',
      algorithm: 'ES256',
      variables: ['OID4VP_VERIFIER_SIGNING_KEY'],
    });
    expect(storedKey(store, key.kid)).toMatchObject({
      status: 'active',
      publishAt: NOW,
    });
    expect(
      store.rows.find((row) => row.key.kid === key.kid)?.publicJwk
    ).toMatchObject({
      kty: 'EC',
      crv: 'P-256',
      alg: 'ES256',
      kid: key.kid,
    });
    expect(
      store.rows.find((row) => row.key.kid === key.kid)?.publicJwk
    ).not.toHaveProperty('d');
    // Stored as PKCS#8, whatever form the variable held.
    const material = await open(store, key.kid, localProvider({ KEK: KEK_A }));
    expect(
      createPrivateKey({ key: material, format: 'der', type: 'pkcs8' }).equals(
        createPrivateKey(value)
      )
    ).toBe(true);

    const second = await boot(store, {
      now: () => LATER,
      environmentKeys: verifier(value),
    });
    expect(second.imported).toEqual([]);
    expect(second.alreadyStored).toEqual([key]);
  });

  it('replaces the stored key when the variable holds a new one', async () => {
    const store = createMemoryKeyStore();
    const { imported } = await boot(store, {
      environmentKeys: verifier(verifierPem()),
    });
    const [old] = imported;
    assert.isDefined(old);

    const result = await boot(store, {
      now: () => LATER,
      environmentKeys: verifier(verifierPem()),
    });

    const [replacement] = result.imported;
    expect(result.replaced).toEqual([
      { ...replacement, retiredKids: [old.kid] },
    ]);
    expect(storedKey(store, old.kid)).toMatchObject({
      status: 'retired',
      retireAt: LATER,
      unpublishAt: LATER,
    });
  });

  it('refuses to import it under the development KEK', async () => {
    const store = createMemoryKeyStore();

    const error = await refusal(
      boot(store, {
        kekProvider: localProvider({}, [] as never[]),
        environmentKeys: verifier(verifierPem()),
      })
    );

    expect(error.message).toContain('no KEK is set');
    expect(error.details).toEqual({
      variables: ['OID4VP_VERIFIER_SIGNING_KEY'],
    });
    expect(
      store.rows.filter((row) => row.key.purpose === 'oid4vp_request_signing')
    ).toEqual([]);
  });

  it('creates no request key when none is configured', async () => {
    const store = createMemoryKeyStore();

    await boot(store, { environmentKeys: UPGRADE });

    expect(
      store.rows.filter((row) => row.key.purpose.startsWith('oid4vp'))
    ).toEqual([]);
  });
});

describe('bootRealmKeys — a fresh deployment', () => {
  it('generates the standard keys and an RS256 signing key', async () => {
    const store = createMemoryKeyStore();

    const result = await boot(store);

    expect(result.imported).toEqual([]);
    expect(inventory(store)).toEqual([
      'cookie_hmac/HS256',
      'data_at_rest/A256GCM',
      'event_signing/EdDSA',
      'token_signing/EdDSA',
      'token_signing/RS256',
    ]);
    expect(store.rows.every(({ key }) => key.status === 'active')).toBe(true);
  });

  it('generates no RS256 key on a realm that imported its signing key', async () => {
    const store = createMemoryKeyStore();

    await boot(store, { environmentKeys: { ed25519: UPGRADE.ed25519 } });

    expect(inventory(store)).not.toContain('token_signing/RS256');
  });

  it('generates no RS256 key on a realm that already had signing keys', async () => {
    const store = createMemoryKeyStore();
    await boot(store, { environmentKeys: { ed25519: UPGRADE.ed25519 } });

    const second = await boot(store);

    expect(second.generated).toEqual([]);
  });

  it('generates the hybrid pair with hybrid signing on', async () => {
    const store = createMemoryKeyStore();

    await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
    });

    expect(inventory(store)).toContain('token_signing/ML-DSA-65');
    expect(inventory(store)).toContain('token_signing/RS256');
  });
});

describe('bootRealmKeys — the KEK', () => {
  it('refuses to import a key another realm already stores, naming the variable, and stores nothing (#491)', async () => {
    const store = createMemoryKeyStore();
    const otherRealm = '0190d7a2-6f4e-7c1a-9b3e-5a8d2c4f6e02';
    await boot(store, {
      realmId: otherRealm,
      environmentKeys: {
        ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
      },
    });
    const before = store.rows.length;

    const error = await refusal(
      boot(store, {
        environmentKeys: {
          ed25519: { privateKey: source(ED25519_PEM, 'JWT_PRIVATE_KEY') },
        },
      })
    );
    expect(error.message).toContain(
      'another realm of this deployment already stores'
    );
    expect(error.details).toEqual({ variables: ['JWT_PRIVATE_KEY'] });
    expect(store.rows.length).toBe(before);

    // A key of its own imports as before.
    await expect(
      boot(store, {
        environmentKeys: {
          ed25519: { privateKey: source(pem('ed25519'), 'JWT_PRIVATE_KEY') },
        },
      })
    ).resolves.toMatchObject({
      imported: [expect.objectContaining({ algorithm: 'EdDSA' })],
    });
  });

  it('refuses to import under the development KEK, naming the variables', async () => {
    const store = createMemoryKeyStore();
    const warnings: unknown[] = [];

    const error = await refusal(
      bootRealmKeys({
        store,
        // No KEK and no KEK_PATH: outside production the provider falls back
        // to the published development KEK.
        kekProvider: localProvider({}, warnings as never[]),
        enabledSignatureAlgorithms: ED25519_ONLY,
        hybridSigning: false,
        realmId: REALM,
        environmentKeys: UPGRADE,
      })
    );

    expect(error.message).toContain('no KEK is set');
    expect(error.details).toEqual({
      variables: [
        'JWT_PRIVATE_KEY',
        'JWT_RS256_PRIVATE_KEY',
        'JWT_RS256_KID',
        'SESSION_COOKIE_SECRET',
      ],
    });
    expect(store.rows).toEqual([]);
  });

  it('refuses the development KEK when it is set explicitly', async () => {
    const { DEV_KEK_DEFAULT } = await import('./kek-sources');

    await refusal(
      bootRealmKeys({
        store: createMemoryKeyStore(),
        kekProvider: localProvider({ KEK: DEV_KEK_DEFAULT }),
        enabledSignatureAlgorithms: ED25519_ONLY,
        hybridSigning: false,
        realmId: REALM,
        environmentKeys: { ed25519: UPGRADE.ed25519 },
      })
    );
  });

  it('lets a fresh deployment generate its keys under the development KEK', async () => {
    const store = createMemoryKeyStore();

    await bootRealmKeys({
      store,
      kekProvider: localProvider({}),
      enabledSignatureAlgorithms: ED25519_ONLY,
      hybridSigning: false,
      realmId: REALM,
    });

    expect(store.rows).toHaveLength(5);
  });
});

describe('bootRealmKeys — what is stored', () => {
  it('stores no imported private key, PEM or secret in plaintext in any column', async () => {
    const store = createMemoryKeyStore();
    await boot(store, {
      enabledSignatureAlgorithms: HYBRID_CAPABLE,
      hybridSigning: true,
      environmentKeys: {
        ...UPGRADE,
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
      },
    });

    const secrets: Buffer[] = [
      createPrivateKey(ED25519_PEM).export({ type: 'pkcs8', format: 'der' }),
      createPrivateKey(RSA_PEM).export({ type: 'pkcs8', format: 'der' }),
      Buffer.from(SEED, 'base64url'),
      Buffer.from(COOKIE_SECRET, 'utf8'),
    ];
    // The raw scalar of the Ed25519 key: the last 32 bytes of its PKCS#8 form.
    secrets.push(defined(secrets[0]).subarray(defined(secrets[0]).length - 32));
    const texts = [ED25519_PEM, RSA_PEM, SEED, COOKIE_SECRET];
    // The private JWK members of both PEM keys, as a JWK would carry them.
    const privateJwks = [ED25519_PEM, RSA_PEM].map(
      (value) =>
        createPrivateKey(value).export({ format: 'jwk' }) as Record<
          string,
          string
        >
    );
    texts.push(
      defined(privateJwks[0]?.['d']),
      defined(privateJwks[1]?.['d']),
      defined(privateJwks[1]?.['p'])
    );

    for (const { key, publicJwk } of store.rows) {
      for (const value of Object.values(key)) {
        if (Buffer.isBuffer(value)) {
          for (const secret of secrets)
            expect(value.includes(secret)).toBe(false);
        }
        if (typeof value === 'string') {
          for (const text of texts) expect(value.includes(text)).toBe(false);
        }
      }
      const serialised = JSON.stringify(publicJwk ?? {});
      for (const text of texts) expect(serialised.includes(text)).toBe(false);
      expect(publicJwk ?? {}).not.toHaveProperty('d');
    }
  });
});

describe('bootRealmKeys — refusals before anything is read', () => {
  it('refuses a realm id that is not a UUID', async () => {
    await expect(
      boot(createMemoryKeyStore(), { realmId: 'master' })
    ).rejects.toBeInstanceOf(KeyCreationRefusedError);
  });

  it('refuses an ML-DSA-65 key with hybrid signing off', async () => {
    const store = createMemoryKeyStore();

    await refusal(
      boot(store, {
        enabledSignatureAlgorithms: HYBRID_CAPABLE,
        environmentKeys: {
          mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
        },
      })
    );
    expect(store.calls).toEqual([]);
  });
});
