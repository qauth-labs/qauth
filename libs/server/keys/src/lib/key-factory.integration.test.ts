/**
 * Real-Postgres integration tests for key creation (issue #463).
 *
 * `createKey` and `provisionRealmKeys` run against the migrated schema of
 * `realm_keys` and `realm_public_keys` (#461), so the CHECKs, the foreign key
 * between the two tables and the one-active-key index see every row the
 * factory writes. Each stored key is opened again and compared with its
 * published public half, and every stored byte string is searched for a
 * plaintext PKCS#8 header.
 *
 * Requires Docker; self-skips without it, like the other container suites.
 */
import { createPrivateKey } from 'node:crypto';

import {
  deriveMlDsaPublicKey,
  getSignatureBackend,
  type SignatureAlgorithm,
} from '@qauth-labs/core-crypto';
import {
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { Pool, type PoolClient } from 'pg';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { KEK_A, localProvider } from '../testing/keks';
import { createPgKeyStore } from '../testing/pg-key-store';
import { openKeyMaterial } from './envelope';
import { createKeyFactory, type KeyFactoryOptions } from './key-factory';
import {
  defaultAlgorithmOf,
  isHashBasedCompanion,
  isHybridCompanion,
  isLeadAlgorithm,
  KEY_PURPOSES,
  type KeyAlgorithm,
  type KeyPurpose,
  type KeyPurposeDefinition,
} from './key-purposes';
import type { RealmKeyStore } from './key-store';

/** A `realm_keys` row as node-postgres returns it. */
interface KeyRow {
  realm_id: string;
  purpose: string;
  scope_id: string | null;
  algorithm: KeyAlgorithm;
  kid: string;
  status: string;
  pair_id: string | null;
  ciphertext: Buffer;
  iv: Buffer;
  wrapped_dek: Buffer;
  kek_ref: string;
  aad_version: number;
  publish_at: string | null;
  activate_at: string | null;
  retire_at: string | null;
  unpublish_at: string | null;
  created_at: string;
}

/** A `realm_public_keys` row as node-postgres returns it. */
interface PublicKeyRow {
  realm_id: string;
  kid: string;
  purpose: string;
  algorithm: string;
  status: string;
  public_jwk: Record<string, unknown>;
  publish_at: string;
  unpublish_at: string | null;
}

const NOW = 1_800_000_000_000;
/** What SIGNING_ALGORITHM_MODE=ecdsa-p384 enables, the mode of a deployment with hybrid signing off (#1195). */
const CLASSICAL_MODE: readonly SignatureAlgorithm[] = ['ES384', 'EdDSA'];
const PKCS8_ALGORITHMS: readonly KeyAlgorithm[] = [
  'EdDSA',
  'ES384',
  'RS256',
  'ES256',
  'ECDH-ES',
];

/**
 * The start of every PKCS#8 private key this library writes (RFC 5208 §5):
 * version 0, then the algorithm identifier, as DER. Ed25519 (RFC 8410), EC on
 * P-256 and on P-384 (RFC 5480, #1245) and rsaEncryption (RFC 8017).
 */
const PKCS8_HEADERS = [
  '020100300506032b6570',
  '020100301306072a8648ce3d020106082a8648ce3d030107',
  '020100301006072a8648ce3d020106052b81040022',
  '020100300d06092a864886f70d0101010500',
].map((hex) => Buffer.from(hex, 'hex'));

const PUBLIC_MEMBERS: Record<string, readonly string[]> = {
  OKP: ['kty', 'crv', 'x'],
  EC: ['kty', 'crv', 'x', 'y'],
  RSA: ['kty', 'n', 'e'],
};

describe('key creation integration (real Postgres)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  let dockerUp = false;
  const kekProvider = localProvider({ KEK: KEK_A });

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    container = await startPostgresContainer({ schema: 'migrated' });
    pool = new Pool({ connectionString: container.connectionString });
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !pool) {
      testCtx.skip();
      return;
    }
    await pool.query(truncateDomainTablesStatement());
  });

  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  function factory(
    overrides: Partial<KeyFactoryOptions<PoolClient>> = {}
  ): ReturnType<typeof createKeyFactory<PoolClient>> {
    return createKeyFactory<PoolClient>({
      store: createPgKeyStore(db()),
      kekProvider,
      enabledSignatureAlgorithms: CLASSICAL_MODE,
      hybridSigning: false,
      now: () => NOW,
      ...overrides,
    });
  }

  // What SIGNING_ALGORITHM_MODE=ecdsa-p384+ml-dsa-65 enables (#1198, #1241,
  // #1195): the mode names no SLH-DSA key, so a set is a pair.
  const hybridOn = {
    enabledSignatureAlgorithms: [
      'ES384',
      'ML-DSA-65',
      'ML-DSA-87',
      'ML-DSA-44',
      'EdDSA',
      'SLH-DSA-SHA2-128f',
    ],
    hybridSigning: true,
  } as const;

  async function seedRealm(client: Pool | PoolClient = db()): Promise<string> {
    const { rows } = await client.query<{ id: string }>(
      'INSERT INTO realms (name) VALUES ($1) RETURNING id',
      [`realm-${Math.random().toString(36).slice(2)}`]
    );
    return defined(rows[0]).id;
  }

  async function keyRows(realmId?: string): Promise<KeyRow[]> {
    const { rows } = await db().query<KeyRow>(
      realmId === undefined
        ? 'SELECT * FROM realm_keys ORDER BY created_at, id'
        : 'SELECT * FROM realm_keys WHERE realm_id = $1 ORDER BY created_at, id',
      realmId === undefined ? [] : [realmId]
    );
    return rows;
  }

  async function publicRows(realmId: string): Promise<PublicKeyRow[]> {
    const { rows } = await db().query<PublicKeyRow>(
      'SELECT * FROM realm_public_keys WHERE realm_id = $1',
      [realmId]
    );
    return rows;
  }

  /** Open a stored row with the KEK and the row's own identity. */
  function open(row: KeyRow): Promise<Buffer> {
    return openKeyMaterial(
      kekProvider,
      {
        ciphertext: row.ciphertext,
        iv: row.iv,
        wrappedDek: row.wrapped_dek,
        kekRef: row.kek_ref,
        aadVersion: row.aad_version,
      },
      {
        realmId: row.realm_id,
        purpose: row.purpose,
        scopeId: row.scope_id,
        kid: row.kid,
        algorithm: row.algorithm,
      }
    );
  }

  /** The public members the stored private material implies, as a JWK subset. */
  function impliedPublicJwk(
    row: KeyRow,
    material: Buffer
  ): Record<string, unknown> {
    if (row.algorithm === 'ML-DSA-65') {
      const backend = getSignatureBackend('ML-DSA-65', ['EdDSA', 'ML-DSA-65']);
      const privateKey = backend.importKey(
        material.toString('base64url'),
        'private'
      );
      const derived = deriveMlDsaPublicKey(privateKey);
      privateKey.destroy();
      return {
        kty: 'AKP',
        pub: Buffer.from(derived.material()).toString('base64url'),
      };
    }
    const privateKey = createPrivateKey({
      key: material,
      format: 'der',
      type: 'pkcs8',
    });
    const jwk = { ...privateKey.export({ format: 'jwk' }) } as Record<
      string,
      unknown
    >;
    const members = defined(PUBLIC_MEMBERS[String(jwk['kty'])]);
    return Object.fromEntries(members.map((member) => [member, jwk[member]]));
  }

  /** Assert that no stored byte string of `row` holds a plaintext private key. */
  function expectNoPlaintextKey(row: KeyRow, material: Buffer): void {
    for (const stored of [row.ciphertext, row.iv, row.wrapped_dek]) {
      for (const header of PKCS8_HEADERS)
        expect(stored.includes(header)).toBe(false);
      expect(stored.includes(material.subarray(0, 16))).toBe(false);
      expect(stored.includes(Buffer.from('PRIVATE KEY'))).toBe(false);
    }
  }

  /**
   * Every purpose and algorithm pair one realm may hold at once: without the
   * hybrid companions and the hash-based key of a set of three (#1248), which
   * are never created alone, and without the lead
   * algorithms other than the default (ES384), which a realm holds instead of
   * EdDSA, never beside it (#1245).
   */
  function everyPurposeAndAlgorithm(): [KeyPurpose, KeyAlgorithm][] {
    return (Object.keys(KEY_PURPOSES) as KeyPurpose[]).flatMap((purpose) => {
      const definition: KeyPurposeDefinition = KEY_PURPOSES[purpose];
      return definition.algorithms
        .filter((algorithm) => !isHybridCompanion(definition, algorithm))
        .filter((algorithm) => !isHashBasedCompanion(definition, algorithm))
        .filter(
          (algorithm) =>
            !isLeadAlgorithm(definition, algorithm) ||
            algorithm === definition.defaultAlgorithm
        )
        .map((algorithm): [KeyPurpose, KeyAlgorithm] => [purpose, algorithm]);
    });
  }

  function scopeFor(purpose: KeyPurpose): string | undefined {
    return KEY_PURPOSES[purpose].scoped ? `${purpose}-owner` : undefined;
  }

  describe('createKey', () => {
    it.each(
      (Object.keys(KEY_PURPOSES) as KeyPurpose[]).filter(
        // An ML-DSA key needs a mode that enables ML-DSA (#1241).
        (purpose) =>
          purpose !== 'trust_anchor' && purpose !== 'ml_dsa_token_signing'
      )
    )('stores a %s key in a standard deployment', async (purpose) => {
      const realmId = await seedRealm();
      const definition = KEY_PURPOSES[purpose];

      const [created] = await factory().createKey({
        realmId,
        purpose,
        scopeId: scopeFor(purpose),
      });
      assert.isDefined(created);

      const [row, ...others] = await keyRows(realmId);
      assert.isDefined(row);
      expect(others).toEqual([]);
      expect(row).toMatchObject({
        purpose,
        scope_id: scopeFor(purpose) ?? null,
        algorithm: defaultAlgorithmOf(definition, CLASSICAL_MODE),
        kid: created.kid,
        status: 'active',
        pair_id: null,
        activate_at: String(NOW),
        publish_at: definition.published ? String(NOW) : null,
      });

      const material = await open(row);
      expectNoPlaintextKey(row, material);

      const published = await publicRows(realmId);
      if (!definition.published) {
        expect(published).toEqual([]);
        return;
      }
      expect(published).toHaveLength(1);
      expect(published[0]).toMatchObject({
        kid: created.kid,
        purpose,
        algorithm: defaultAlgorithmOf(definition, CLASSICAL_MODE),
        status: 'active',
        publish_at: String(NOW),
      });
      expect(published[0]?.public_jwk).toMatchObject({
        kid: created.kid,
        ...impliedPublicJwk(row, material),
      });
    });

    it('stores a trust_anchor key in a federation-operator deployment', async () => {
      const realmId = await seedRealm();

      await factory({ federationOperator: true }).createKey({
        realmId,
        purpose: 'trust_anchor',
      });

      expect((await keyRows(realmId)).map((row) => row.purpose)).toEqual([
        'trust_anchor',
      ]);
      expect(await publicRows(realmId)).toHaveLength(1);
    });

    it('holds no plaintext PKCS#8 header in any stored byte string, for every algorithm', async () => {
      const realmId = await seedRealm();
      const keys = factory({ ...hybridOn, federationOperator: true });

      for (const [purpose, algorithm] of everyPurposeAndAlgorithm()) {
        await keys.createKey({
          realmId,
          purpose,
          algorithm,
          scopeId: scopeFor(purpose),
        });
      }
      // The other companion comes only with a pair of its own (#1198).
      await keys.createKey({
        realmId,
        purpose: 'token_signing',
        companion: 'ML-DSA-87',
        status: 'next',
      });
      // A realm whose mode lists ES384 and ML-DSA-87 beside ML-DSA-65, for its token and event keys (#1245).
      const p384RealmId = await seedRealm();
      const p384 = factory({
        enabledSignatureAlgorithms: [
          'ES384',
          'ML-DSA-65',
          'ML-DSA-87',
          'EdDSA',
        ],
        hybridSigning: true,
      });
      for (const purpose of ['token_signing', 'event_signing'] as const) {
        await p384.createKey({ realmId: p384RealmId, purpose });
      }
      // An SLH-DSA key comes only in a set of three, in a realm whose mode
      // names it: here SIGNING_ALGORITHM_MODE=ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f
      // (#1248).
      const slhRealmId = await seedRealm();
      const slh = factory({
        enabledSignatureAlgorithms: [
          'ES384',
          'ML-DSA-87',
          'SLH-DSA-SHA2-128f',
          'ML-DSA-65',
          'ML-DSA-44',
          'EdDSA',
        ],
        hybridSigning: true,
      });
      await slh.createKey({ realmId: slhRealmId, purpose: 'token_signing' });

      const rows = [
        ...(await keyRows(realmId)),
        ...(await keyRows(p384RealmId)),
        ...(await keyRows(slhRealmId)),
      ];
      expect(new Set(rows.map((row) => row.algorithm))).toEqual(
        new Set([
          'EdDSA',
          'ES384',
          'RS256',
          'ES256',
          'ML-DSA-44',
          'ML-DSA-65',
          'ML-DSA-87',
          'SLH-DSA-SHA2-128f',
          'ECDH-ES',
          'HS256',
          'A256GCM',
        ])
      );
      for (const row of rows) {
        const material = await open(row);
        if (PKCS8_ALGORITHMS.includes(row.algorithm)) {
          expect(
            PKCS8_HEADERS.some((header) => material.includes(header))
          ).toBe(true);
        }
        expectNoPlaintextKey(row, material);
      }
      for (const { public_jwk: jwk } of [
        ...(await publicRows(realmId)),
        ...(await publicRows(p384RealmId)),
        ...(await publicRows(slhRealmId)),
      ]) {
        for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']) {
          expect(jwk).not.toHaveProperty(member);
        }
      }
    });

    it('stores the two keys of a hybrid pair under one pair_id', async () => {
      const realmId = await seedRealm();

      const created = await factory(hybridOn).createKey({
        realmId,
        purpose: 'token_signing',
      });

      const rows = await keyRows(realmId);
      expect(rows.map((row) => row.algorithm).sort()).toEqual([
        'ES384',
        'ML-DSA-65',
      ]);
      expect(defined(rows[0]).pair_id).not.toBeNull();
      expect(rows[1]?.pair_id).toBe(defined(rows[0]).pair_id);
      expect(created[0]?.pairId).toBe(defined(rows[0]).pair_id);

      const published = await publicRows(realmId);
      expect(published.map((row) => row.public_jwk['kty']).sort()).toEqual([
        'AKP',
        'EC',
      ]);
      for (const row of rows) {
        const material = await open(row);
        const publicRow = published.find(
          (candidate) => candidate.kid === row.kid
        );
        expect(publicRow?.public_jwk).toMatchObject(
          impliedPublicJwk(row, material)
        );
      }
    });

    it('stores one token key with hybrid signing off', async () => {
      const realmId = await seedRealm();

      await factory().createKey({ realmId, purpose: 'token_signing' });

      const rows = await keyRows(realmId);
      expect(rows.map((row) => [row.algorithm, row.pair_id])).toEqual([
        ['ES384', null],
      ]);
    });
  });

  describe('provisionRealmKeys', () => {
    it('creates the four standard keys in one transaction', async () => {
      const realmId = await seedRealm();

      const created = await factory().provisionRealmKeys(realmId);

      expect(created).toHaveLength(4);
      const rows = await keyRows(realmId);
      expect(
        rows.map((row) => [row.purpose, row.algorithm, row.status])
      ).toEqual([
        ['token_signing', 'ES384', 'active'],
        ['event_signing', 'ES384', 'active'],
        ['cookie_hmac', 'HS256', 'active'],
        ['data_at_rest', 'A256GCM', 'active'],
      ]);
      expect(
        (await publicRows(realmId)).map((row) => row.purpose).sort()
      ).toEqual(['event_signing', 'token_signing']);
      for (const row of rows) expectNoPlaintextKey(row, await open(row));
    });

    it('creates none of the keys when one cannot be stored', async () => {
      const realmId = await seedRealm();
      const store = createPgKeyStore(db());
      const failing: RealmKeyStore<PoolClient> = {
        ...store,
        async create(input, tx) {
          if (input.key.purpose === 'cookie_hmac') {
            // A real database error, after two keys were already inserted.
            await tx.query('SELECT 1 / 0');
          }
          return store.create(input, tx);
        },
      };

      await expect(
        factory({ store: failing }).provisionRealmKeys(realmId)
      ).rejects.toThrow(/division by zero/);

      expect(await keyRows(realmId)).toEqual([]);
      expect(await publicRows(realmId)).toEqual([]);
    });

    it('adds the ML-DSA-65 token and event keys, each set under a pair_id of its own, with hybrid signing on', async () => {
      const realmId = await seedRealm();

      await factory(hybridOn).provisionRealmKeys(realmId);

      const rows = await keyRows(realmId);
      expect(rows).toHaveLength(6);
      const tokenKeys = rows.filter((row) => row.purpose === 'token_signing');
      expect(tokenKeys.map((row) => row.algorithm).sort()).toEqual([
        'ES384',
        'ML-DSA-65',
      ]);
      expect(defined(tokenKeys[0]).pair_id).not.toBeNull();
      expect(tokenKeys[1]?.pair_id).toBe(defined(tokenKeys[0]).pair_id);
      // The event key leads a set of its own (ADR-022 §5, #1235).
      const eventKeys = rows.filter((row) => row.purpose === 'event_signing');
      expect(eventKeys.map((row) => row.algorithm).sort()).toEqual([
        'ES384',
        'ML-DSA-65',
      ]);
      expect(defined(eventKeys[0]).pair_id).not.toBeNull();
      expect(eventKeys[1]?.pair_id).toBe(defined(eventKeys[0]).pair_id);
      expect(defined(eventKeys[0]).pair_id).not.toBe(
        defined(tokenKeys[0]).pair_id
      );
    });

    it('fills only the missing keys when called again', async () => {
      const realmId = await seedRealm();
      await factory().createKey({ realmId, purpose: 'token_signing' });

      await factory().provisionRealmKeys(realmId);
      expect(await factory().provisionRealmKeys(realmId)).toEqual([]);

      expect((await keyRows(realmId)).map((row) => row.purpose)).toEqual([
        'token_signing',
        'event_signing',
        'cookie_hmac',
        'data_at_rest',
      ]);
    });

    it('creates a realm and its keys together in the caller’s transaction', async () => {
      const client = await db().connect();
      let realmId: string;
      try {
        await client.query('BEGIN');
        realmId = await seedRealm(client);
        const created = await factory().provisionRealmKeys(realmId, {
          tx: client,
        });

        // Written inside the caller's transaction: visible to it, not yet to others.
        expect(created).toHaveLength(4);
        const inside = await client.query(
          'SELECT kid FROM realm_keys WHERE realm_id = $1',
          [realmId]
        );
        expect(inside.rows.map((row) => row.kid).sort()).toEqual(
          created.map((key) => key.kid).sort()
        );
        expect(await keyRows(realmId)).toEqual([]);

        await client.query('ROLLBACK');
      } finally {
        client.release();
      }

      expect(await keyRows(realmId)).toEqual([]);
      const { rows } = await db().query('SELECT id FROM realms WHERE id = $1', [
        realmId,
      ]);
      expect(rows).toEqual([]);
    });
  });

  describe('scoped keys (#547)', () => {
    const DAY_MS = 86_400_000;

    it('shows a webhook secret once and stores only its sealed form', async () => {
      const realmId = await seedRealm();

      const [key] = await factory().createKey({
        realmId,
        purpose: 'webhook_signing',
        scopeId: 'sub-1',
      });
      assert.isDefined(key);

      const [row] = await keyRows(realmId);
      assert.isDefined(row);
      const material = await open(row);
      expect(key.secret).toBe(`whsec_${material.toString('base64')}`);
      expectNoPlaintextKey(row, material);
      expect(await publicRows(realmId)).toEqual([]);
      expect(Number(row.created_at)).toBe(NOW);
    });

    it('rotates an upstream key and keeps the retired one published for the retention', async () => {
      const realmId = await seedRealm();
      let clock = NOW;
      const keys = factory({ now: () => clock });
      const scope = {
        realmId,
        purpose: 'upstream_client_assertion',
        scopeId: 'idp-1',
      } as const;
      const [old] = await keys.createKey(scope);
      assert.isDefined(old);
      const [next] = await keys.createKey({ ...scope, status: 'next' });
      assert.isDefined(next);

      await expect(keys.activateNextKey(scope)).rejects.toMatchObject({
        reason: 'OVERLAP_NOT_ELAPSED',
      });
      clock += 7 * DAY_MS;
      await keys.activateNextKey(scope);

      const statuses = Object.fromEntries(
        (await keyRows(realmId)).map((row) => [
          row.kid,
          [row.status, row.activate_at, row.retire_at, row.unpublish_at],
        ])
      );
      expect(statuses).toEqual({
        [old.kid]: [
          'retired',
          String(NOW),
          String(clock),
          String(clock + 14 * DAY_MS),
        ],
        [next.kid]: ['active', String(clock), null, null],
      });
      const published = Object.fromEntries(
        (await publicRows(realmId)).map((row) => [
          row.kid,
          [row.status, row.unpublish_at],
        ])
      );
      expect(published).toEqual({
        [old.kid]: ['retired', String(clock + 14 * DAY_MS)],
        [next.kid]: ['active', null],
      });
    });

    it('deletes a scope with its public rows, inside the owner’s transaction', async () => {
      const realmId = await seedRealm();
      const keys = factory();
      const scope = {
        realmId,
        purpose: 'upstream_client_assertion',
        scopeId: 'idp-1',
      } as const;
      await keys.createKey(scope);
      await keys.createKey({ ...scope, status: 'next' });
      await keys.createKey({ ...scope, scopeId: 'idp-2' });

      const client = await db().connect();
      try {
        await client.query('BEGIN');
        await expect(
          keys.deleteScopedKeys({ ...scope, tx: client })
        ).resolves.toHaveLength(2);
        await client.query('ROLLBACK');
      } finally {
        client.release();
      }
      expect(await keyRows(realmId)).toHaveLength(3);

      await expect(keys.deleteScopedKeys(scope)).resolves.toHaveLength(2);
      expect((await keyRows(realmId)).map((row) => row.scope_id)).toEqual([
        'idp-2',
      ]);
      expect(await publicRows(realmId)).toHaveLength(1);
    });
  });
});
