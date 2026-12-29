import { randomUUID } from 'node:crypto';

import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import type { Signer } from '@qauth-labs/server-keys';
import {
  bootRealmKeys,
  createInProcessSigner,
  createKeyFactory,
  createLocalKekProvider,
  createSlhDsaSigningPool,
  type HashBasedSigner,
  type NewStoredKeyRow,
  type PublicKeyRecord,
  type RealmKeyBootStore,
  type SignerKeyRecord,
  type SignerKeyStore,
  type SlhDsaSigningPool,
  type StoredKeyStatus,
  type WrappedSignerKey,
} from '@qauth-labs/server-keys/custody';

import {
  prepublishTokenKeys,
  rotateTokenKeys,
  type TokenKeyPrepublication,
  type TokenKeyPrepublicationOptions,
  type TokenKeyRotation,
  type TokenKeyRotationOptions,
} from './key-rotation';

/**
 * The real in-process signer over keys held in memory, for unit tests that
 * sign and verify tokens without a database: the JWT plugin's own and the
 * auth server's (issue #491). Never exported from the package entry point.
 *
 * Each realm gets its keys from the real key factory, sealed under a test KEK,
 * so a token signed here carries the realm's `iss` and `kid` exactly as one
 * signed in production does.
 */

/** The KEK every test signer seals its keys under: 32 bytes of 0x7e. */
const TEST_KEK = Buffer.alloc(32, 0x7e).toString('base64');

/** Options of {@link createTestSigner}. */
export interface TestSignerOptions {
  /**
   * `HYBRID_SIGNING_ENABLED`: each realm then gets an EdDSA (or, with
   * `es384`, ES384) and ML-DSA pair, ML-DSA-65 unless the realm names another
   * (`hybridCompanion`).
   */
  readonly hybridSigning?: boolean;
  /**
   * `SIGNING_ALGORITHM_MODE` names an ML-DSA set, so every ML-DSA parameter
   * set is enabled, with hybrid signing off as well as on (#1241): a realm
   * may then hold the keys of plain ML-DSA tokens (`mlDsaTokenKeys`). On
   * whenever `hybridSigning` is.
   */
  readonly mlDsa?: boolean;
  /** How long the signer trusts a key lookup, in ms. The production default when absent. */
  readonly refreshIntervalMs?: number;
  /**
   * Where the signer reads each provider's client record (#1073), such as
   * the repository store over a stubbed database: `addUpstreamClient` then
   * only creates the provider's key, and its client id and assertion issuer
   * go unread. The records `addUpstreamClient` keeps in memory when absent.
   */
  readonly upstreamClients?: Pick<SignerKeyStore, 'findUpstreamClient'>;
  /**
   * What makes the hash-based signatures of a set with an SLH-DSA key
   * (#1248), such as a signing pool or a stand-in that refuses. The crypto
   * library's SLH-DSA backend when absent.
   */
  readonly hashBasedSigner?: HashBasedSigner;
  /**
   * Make the hash-based signatures on a signing pool of this many worker
   * threads (#1248), as the signer plugin does with `PQC_HBS_SIGNING_THREADS`:
   * for a test that measures the pool. {@link TestSigner.hashBasedPool} is
   * the pool, which the test closes. Not with {@link hashBasedSigner}.
   */
  readonly hashBasedSigningThreads?: number;
  /**
   * How long a signature may wait for a thread of that pool, in ms: the
   * pool's own default (1 s) when absent. A throughput measurement that
   * queues many signatures at once on a loaded host raises it.
   */
  readonly hashBasedSigningMaxWaitMs?: number;
}

/** A realm to add to a {@link TestSigner}. */
export interface TestRealmKeys {
  /** The realm's issuer, which the signer puts in every token's `iss`. */
  readonly issuer: string;
  /** The realm id. A new UUID when absent. */
  readonly id?: string;
  /** Add an RS256 `token_signing` key beside the standard keys. */
  readonly rs256?: boolean;
  /**
   * The realm signs with ES384 (#1245): its `token_signing` and
   * `event_signing` keys are P-384 keys, as on a deployment whose
   * `SIGNING_ALGORITHM_MODE` names `ecdsa-p384`. EdDSA when absent.
   */
  readonly es384?: boolean;
  /**
   * The second key of the realm's token pair with hybrid signing on:
   * `ML-DSA-87` for a realm that chose it (#1198). ML-DSA-65 when absent.
   */
  readonly hybridCompanion?: 'ML-DSA-65' | 'ML-DSA-87';
  /**
   * The realm's token set has a hash-based third key, SLH-DSA-SHA2-128f
   * (#1248), as under a `SIGNING_ALGORITHM_MODE` that names one: its hybrid
   * tokens are then `v1-rc.1` tokens with three signatures. Needs
   * `hybridSigning`.
   */
  readonly hashBased?: boolean;
  /**
   * The `ml_dsa_token_signing` keys the realm holds, one active key per
   * parameter set (#1241): what signs a plain ML-DSA token for a client or a
   * resource that asked for one. Needs a signer whose mode enables ML-DSA
   * (`mlDsa` or `hybridSigning`). None when absent.
   */
  readonly mlDsaTokenKeys?: readonly (
    | 'ML-DSA-44'
    | 'ML-DSA-65'
    | 'ML-DSA-87'
  )[];
  /**
   * An Ed25519 private key, PKCS#8 PEM, to import as the realm's EdDSA
   * `token_signing` key, as the key boot step imports `JWT_PRIVATE_KEY`: for
   * a test that signs a token the way a release before the key store did.
   */
  readonly ed25519PrivateKey?: string;
  /**
   * An EC P-256 private key, PEM, to import as the realm's ES256
   * `oid4vp_request_signing` key, as the key boot step imports
   * `OID4VP_VERIFIER_SIGNING_KEY` (#546): for a test that signs OID4VP request
   * objects.
   */
  readonly oid4vpRequestSigningKey?: string;
}

/** What {@link createTestSigner} returns. */
export interface TestSigner {
  readonly signer: Signer;
  /** Create a realm with the standard keys (and RS256 when asked); returns its id. */
  addRealm(realm: TestRealmKeys): Promise<string>;
  /**
   * Change the status of a realm's key, as a rotation or a retirement would.
   * It sets no `unpublishAt`, so a key it retires neither verifies nor is
   * published; `rotateTokenKeys` retires a key that does.
   */
  setKeyStatus(realmId: string, kid: string, status: StoredKeyStatus): void;
  /**
   * Publish a new `next` `token_signing` key of one algorithm in the realm
   * (#494): in its JWKS at once, signing nothing until `rotateTokenKeys`
   * activates it. See `prepublishTokenKeys`. A signer whose refresh interval
   * is not `0` sees it only after that interval.
   */
  prepublishTokenKeys(
    realmId: string,
    options?: TokenKeyPrepublicationOptions
  ): Promise<TokenKeyPrepublication>;
  /**
   * Rotate the realm's `token_signing` keys of one algorithm (#492): its
   * pre-published `next` key, or a new one, becomes active and the old one
   * retired, published until its retention ends. See `rotateTokenKeys`. A
   * signer whose refresh interval is not `0` sees it only after that interval.
   */
  rotateTokenKeys(
    realmId: string,
    options?: TokenKeyRotationOptions
  ): Promise<TokenKeyRotation>;
  /**
   * Configure an upstream provider for the realm (#601): the client id the
   * signer signs its assertions as, and an active `upstream_client_assertion`
   * key scoped to the provider, which `getUpstreamJwks` then publishes.
   */
  addUpstreamClient(
    realmId: string,
    providerId: string,
    client: TestUpstreamClient
  ): Promise<void>;
  /** Every store read the signer made, by method name, in order. */
  readonly storeReads: string[];
  /** The signing pool of {@link TestSignerOptions.hashBasedSigningThreads}, when one was asked for. */
  readonly hashBasedPool?: Pick<
    SlhDsaSigningPool,
    'sign' | 'threads' | 'stats' | 'close'
  >;
}

/** An upstream provider a {@link TestSigner} signs client assertions toward. */
export interface TestUpstreamClient {
  /** The client id at the provider: every assertion's `sub`, and its `iss` unless `assertionIssuer` is set. */
  readonly clientId: string;
  /** The assertions' `iss` when it is not the client id, such as a developer account's team id (#671). */
  readonly assertionIssuer?: string;
  /** The assertion key's algorithm. The purpose's default (`RS256`) when absent. */
  readonly algorithm?: 'RS256' | 'ES256' | 'EdDSA';
}

interface MemoryRow {
  key: Omit<NewStoredKeyRow, 'status'> & { status: StoredKeyStatus };
  publicJwk?: Record<string, unknown>;
  /** Epoch ms. When the key stops signing; `null` until a rotation retires it. */
  retireAt: number | null;
  /**
   * Epoch ms. When a retired key's retention ends; a retired published key
   * with `null` is out of its JWKS at once, a retired unpublished one kept.
   */
  unpublishAt: number | null;
}

/** The signer of `options`, with no realm yet. */
export function createTestSigner(options: TestSignerOptions = {}): TestSigner {
  const hybridSigning = options.hybridSigning === true;
  // The enabled lists of the `ed25519` and `ed25519+ml-dsa-65` modes
  // (SIGNING_ALGORITHM_MODES): ES384 is enabled in both, for `es384` realms.
  // With ML-DSA on, every set, as `ed25519+ml-dsa-65` enables them (#1241).
  const enabledSignatureAlgorithms: readonly SignatureAlgorithm[] =
    hybridSigning || options.mlDsa === true
      ? [
          'EdDSA',
          'ML-DSA-65',
          'ML-DSA-87',
          'ML-DSA-44',
          'ES384',
          'SLH-DSA-SHA2-128f',
        ]
      : ['EdDSA', 'ES384'];
  const kekProvider = createLocalKekProvider({
    env: { KEK: TEST_KEK, NODE_ENV: 'test' },
    warn: () => undefined,
  });
  const rows: MemoryRow[] = [];
  const issuers = new Map<string, string>();
  const upstreamClients = new Map<
    string,
    { clientId: string; assertionIssuer?: string }
  >();
  const storeReads: string[] = [];

  /** A row with its sealed material, as `realm_keys` holds it. */
  function wrappedKey(
    realmId: string,
    kid: string
  ): WrappedSignerKey | undefined {
    const row = rows.find(
      ({ key }) => key.realmId === realmId && key.kid === kid
    );
    if (row === undefined) return undefined;
    const { key } = row;
    return {
      realmId: key.realmId,
      purpose: key.purpose,
      scopeId: key.scopeId,
      kid: key.kid,
      algorithm: key.algorithm,
      status: key.status,
      ciphertext: key.ciphertext,
      iv: key.iv,
      wrappedDek: key.wrappedDek,
      kekRef: key.kekRef,
      aadVersion: key.aadVersion,
    };
  }

  const keyStore: RealmKeyBootStore<null> = {
    transaction: async (work) => {
      const snapshot = rows.map((row) => ({ ...row }));
      try {
        return await work(null);
      } catch (error) {
        rows.splice(0, rows.length, ...snapshot);
        throw error;
      }
    },
    findByKid: async (realmId, kid) =>
      rows.find((row) => row.key.realmId === realmId && row.key.kid === kid)
        ?.key,
    listByRealm: async (realmId, filter) =>
      rows
        .filter(
          ({ key }) =>
            key.realmId === realmId &&
            (filter.purpose === undefined || key.purpose === filter.purpose) &&
            (filter.scopeId === undefined || key.scopeId === filter.scopeId) &&
            (filter.status === undefined || key.status === filter.status)
        )
        .map(({ key, retireAt, unpublishAt }) => ({
          ...key,
          retireAt,
          unpublishAt,
        })),
    create: async (input) => {
      rows.push({
        key: { ...input.key },
        ...(input.publicJwk ? { publicJwk: input.publicJwk } : {}),
        retireAt: null,
        unpublishAt: null,
      });
      return input.key;
    },
    // As the repository does: only a key in the status the step starts from moves.
    updateStatus: async (realmId, kid, change) => {
      const from = change.status === 'active' ? 'next' : 'active';
      const row = rows.find(
        ({ key }) =>
          key.realmId === realmId && key.kid === kid && key.status === from
      );
      if (row === undefined) return undefined;
      if (change.status === 'active') {
        row.key = {
          ...row.key,
          status: 'active',
          activateAt: change.activateAt,
        };
      } else {
        row.key = { ...row.key, status: 'retired' };
        row.retireAt = change.retireAt;
        row.unpublishAt = change.unpublishAt;
      }
      return row.key;
    },
    deleteByScope: async () => [],
    lockRealm: async () => undefined,
    getWrappedKey: async (realmId, kid) => wrappedKey(realmId, kid),
    anotherRealmPublishes: async (realmId, identity) =>
      rows.some(
        ({ key, publicJwk }) =>
          key.realmId !== realmId &&
          publicJwk !== undefined &&
          Object.entries(identity).every(
            ([name, value]) =>
              (publicJwk as Record<string, unknown>)[name] === value
          )
      ),
    listPublicKeys: async (realmId) =>
      rows.flatMap(({ key, publicJwk }) =>
        key.realmId === realmId && publicJwk !== undefined
          ? [
              {
                kid: key.kid,
                purpose: key.purpose,
                status: key.status,
                publicJwk,
              },
            ]
          : []
      ),
  };

  const signerStore: SignerKeyStore = {
    async findRealmIssuer(realmId) {
      storeReads.push('findRealmIssuer');
      return issuers.get(realmId);
    },
    async listKeys(realmId, filter): Promise<readonly SignerKeyRecord[]> {
      storeReads.push('listKeys');
      return rows
        .filter(
          ({ key }) =>
            key.realmId === realmId &&
            key.purpose === filter.purpose &&
            key.scopeId === filter.scopeId
        )
        .map(({ key, retireAt, unpublishAt }, index) => ({
          kid: key.kid,
          algorithm: key.algorithm,
          status: key.status,
          pairId: key.pairId,
          activateAt: key.activateAt,
          // A key `setKeyStatus` retired has no time of its own.
          retireAt:
            retireAt ?? (key.status === 'retired' ? key.createdAt : null),
          unpublishAt,
          createdAt: key.createdAt + index,
        }));
    },
    async getWrappedKey(realmId, kid): Promise<WrappedSignerKey | undefined> {
      storeReads.push('getWrappedKey');
      return wrappedKey(realmId, kid);
    },
    async listPublicKeys(realmId): Promise<readonly PublicKeyRecord[]> {
      storeReads.push('listPublicKeys');
      return rows.flatMap(({ key, publicJwk, unpublishAt }) =>
        key.realmId === realmId &&
        publicJwk !== undefined &&
        key.publishAt !== null
          ? [
              {
                kid: key.kid,
                purpose: key.purpose,
                algorithm: key.algorithm,
                status: key.status,
                publicJwk,
                publishAt: key.publishAt,
                unpublishAt,
                // As `realm_public_keys` copies it (#1248).
                pairId: key.pairId,
              },
            ]
          : []
      );
    },
    async findUpstreamClient(realmId, providerId) {
      storeReads.push('findUpstreamClient');
      if (options.upstreamClients !== undefined) {
        return options.upstreamClients.findUpstreamClient(realmId, providerId);
      }
      return upstreamClients.get(`${realmId}/${providerId}`);
    },
  };

  const factory = createKeyFactory({
    store: keyStore,
    kekProvider,
    enabledSignatureAlgorithms,
    hybridSigning,
  });
  if (
    options.hashBasedSigner !== undefined &&
    options.hashBasedSigningThreads !== undefined
  ) {
    throw new Error(
      'createTestSigner: hashBasedSigner and hashBasedSigningThreads exclude each other'
    );
  }
  const hashBasedPool =
    options.hashBasedSigningThreads === undefined
      ? undefined
      : createSlhDsaSigningPool({
          threads: options.hashBasedSigningThreads,
          ...(options.hashBasedSigningMaxWaitMs === undefined
            ? {}
            : { maxWaitMs: options.hashBasedSigningMaxWaitMs }),
        });
  const hashBasedSigner = options.hashBasedSigner ?? hashBasedPool;

  return {
    signer: createInProcessSigner({
      store: signerStore,
      kekProvider,
      enabledSignatureAlgorithms,
      hybridSigning,
      ...(options.refreshIntervalMs === undefined
        ? {}
        : { refreshIntervalMs: options.refreshIntervalMs }),
      ...(hashBasedSigner === undefined ? {} : { hashBasedSigner }),
    }),
    ...(hashBasedPool === undefined ? {} : { hashBasedPool }),
    async addRealm(realm) {
      const id = realm.id ?? randomUUID();
      issuers.set(id, realm.issuer);
      if (realm.ed25519PrivateKey === undefined) {
        const classical =
          realm.es384 === true ? { algorithm: 'ES384' as const } : {};
        if (
          realm.hybridCompanion !== undefined ||
          realm.es384 === true ||
          realm.hashBased === true
        ) {
          await factory.createKey({
            realmId: id,
            purpose: 'token_signing',
            ...classical,
            ...(hybridSigning && realm.hybridCompanion !== undefined
              ? { companion: realm.hybridCompanion }
              : {}),
            ...(realm.hashBased === true ? { hashBased: true } : {}),
          });
        }
        if (realm.es384 === true) {
          await factory.createKey({
            realmId: id,
            purpose: 'event_signing',
            ...classical,
          });
        }
        await factory.provisionRealmKeys(id);
      } else {
        await bootRealmKeys({
          store: keyStore,
          kekProvider,
          enabledSignatureAlgorithms,
          hybridSigning,
          realmId: id,
          environmentKeys: {
            ed25519: {
              privateKey: {
                value: realm.ed25519PrivateKey,
                variables: ['JWT_PRIVATE_KEY'],
              },
            },
          },
        });
      }
      if (realm.rs256 === true) {
        await factory.createKey({
          realmId: id,
          purpose: 'token_signing',
          algorithm: 'RS256',
        });
      }
      for (const algorithm of realm.mlDsaTokenKeys ?? []) {
        await factory.createKey({
          realmId: id,
          purpose: 'ml_dsa_token_signing',
          algorithm,
        });
      }
      if (realm.oid4vpRequestSigningKey !== undefined) {
        // The realm has its token keys by now, so the step imports this key alone.
        await bootRealmKeys({
          store: keyStore,
          kekProvider,
          enabledSignatureAlgorithms,
          hybridSigning,
          realmId: id,
          environmentKeys: {
            oid4vpRequestSigning: {
              privateKey: {
                value: realm.oid4vpRequestSigningKey,
                variables: ['OID4VP_VERIFIER_SIGNING_KEY'],
              },
            },
          },
        });
      }
      return id;
    },
    setKeyStatus(realmId, kid, status) {
      const row = rows.find(
        ({ key }) => key.realmId === realmId && key.kid === kid
      );
      if (row === undefined)
        throw new Error(`No key ${kid} in realm ${realmId}`);
      row.key = { ...row.key, status };
    },
    prepublishTokenKeys(realmId, prepublication) {
      return prepublishTokenKeys(keyStore, factory, realmId, prepublication);
    },
    rotateTokenKeys(realmId, rotation) {
      return rotateTokenKeys(keyStore, factory, realmId, rotation);
    },
    async addUpstreamClient(realmId, providerId, client) {
      await factory.createKey({
        realmId,
        purpose: 'upstream_client_assertion',
        scopeId: providerId,
        ...(client.algorithm === undefined
          ? {}
          : { algorithm: client.algorithm }),
      });
      upstreamClients.set(`${realmId}/${providerId}`, {
        clientId: client.clientId,
        ...(client.assertionIssuer === undefined
          ? {}
          : { assertionIssuer: client.assertionIssuer }),
      });
    },
    storeReads,
  };
}
