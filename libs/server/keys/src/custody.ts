// Key custody: the KEK provider, envelope encryption, key generation, the key
// factory and the in-process signer (ADR-019 Decision 9).
//
// ADR-019 provisions the KEK to the signer role alone, so only the signer's
// wiring may import this entry point; everything else reaches keys through the
// `Signer` interface of `@qauth-labs/server-keys`. The key custody guard in
// .oxlintrc.json enforces it (issue #464).
export {
  encodeKeyAad,
  KEY_AAD_VERSION,
  type KeyAad,
  keyAad,
  type KeyIdentity,
  SUPPORTED_KEY_AAD_VERSIONS,
} from './lib/aad';
export {
  DATA_AT_REST_VERSION,
  MAX_DATA_CONTEXT_LENGTH,
} from './lib/data-at-rest';
export {
  createLocalKekProvider,
  LOCAL_KEK_PROVIDER,
} from './lib/default-kek-provider';
export {
  DATA_KEY_BYTES,
  IV_BYTES,
  openKeyMaterial,
  rewrapDataKey,
  type SealedKeyMaterial,
  sealKeyMaterial,
  TAG_BYTES,
  unwrapDataKey,
} from './lib/envelope';
export {
  describeSource,
  type EnvironmentKey,
  type EnvironmentKeySettings,
  type EnvironmentKeySource,
  MIN_RSA_MODULUS_BITS,
  prepareEnvironmentKeys,
  type PrepareEnvironmentKeysOptions,
} from './lib/environment-keys';
export {
  createInProcessSigner,
  createInProcessSignerWithKeyLists,
  DEFAULT_SIGNER_KEY_CACHE_SIZE,
  DEFAULT_SIGNER_REFRESH_INTERVAL_MS,
  type HashBasedSigner,
  type InProcessSignerOptions,
  type InProcessSignerWithKeyLists,
  type SignerKeyLists,
} from './lib/in-process-signer';
export type {
  KekEnv,
  KekProvider,
  KekProviderContext,
  KekProviderHealth,
  KekProviderModule,
  KekWarning,
  WrappedDataKey,
} from './lib/kek-provider';
export {
  type KekProviderContractOptions,
  runKekProviderContract,
} from './lib/kek-provider-contract';
export {
  createKekRewrap,
  type KekRefCensus,
  type KekRefCount,
  type KekRewrap,
  type KekRewrapCandidate,
  type KekRewrapFailure,
  type KekRewrapOptions,
  type KekRewrapProgress,
  type KekRewrapRefusalReason,
  KekRewrapRefusedError,
  type KekRewrapReport,
  type KekRewrapStore,
  type KekRotationRecord,
  type RewrapAllInput,
  type WrappedDekChange,
} from './lib/kek-rewrap';
export { computeKekRef, DEV_KEK_DEFAULT, KEK_BYTES } from './lib/kek-sources';
export {
  type ActivatedKey,
  type ActivateNextKeyInput,
  type CreatedKey,
  createKeyFactory,
  type CreateKeyInput,
  type ImportKeyInput,
  type KeyFactory,
  type KeyFactoryOptions,
  MAX_IMPORTED_KEY_ID_LENGTH,
  MAX_IMPORTED_KEY_PEM_LENGTH,
  MAX_SCOPE_ID_LENGTH,
  type ProvisionRealmKeysOptions,
  type ScopedKeyInput,
} from './lib/key-factory';
export {
  assertAllowedBySigningMode,
  type GeneratedKeyMaterial,
  generateKeyMaterial,
  type GenerateKeyMaterialOptions,
  isAllowedBySigningMode,
  jwkThumbprintKid,
  RANDOM_KID_BYTES,
  SYMMETRIC_KEY_BYTES,
} from './lib/key-generation';
export {
  createKeyRotation,
  type KeyRetirementRecord,
  type KeyRotation,
  type KeyRotationFailure,
  type KeyRotationNowRecord,
  type KeyRotationOptions,
  type KeyRotationReport,
  type KeyRotationRunOptions,
  type KeyRotationStore,
  type RetiredNowKey,
  type RetireNowInput,
  type RotatedNowKeys,
  type RotateNowInput,
} from './lib/key-rotation';
export type {
  NewKeyStatus,
  NewStoredKey,
  NewStoredKeyRow,
  RealmKeyStore,
  StoredKeyFilter,
  StoredKeyStatus,
  StoredKeyStatusChange,
  StoredKeySummary,
} from './lib/key-store';
export {
  DEFAULT_KEK_PROVIDER,
  type ImportKekProviderModule,
  KEK_PROVIDER_NAME,
  kekProviderPackage,
  loadKekProvider,
} from './lib/load-kek-provider';
export {
  bootRealmKeys,
  type BootRealmKeysOptions,
  type EnvironmentKeyOutcome,
  type InactiveKeyOutcome,
  type RealmKeyBootStore,
  type RealmKeysBootResult,
  type ReplacedKeyOutcome,
  type StoredPublicKey,
} from './lib/realm-key-boot';
export type {
  PublicKeyRecord,
  SignerKeyRecord,
  SignerKeyStore,
  UpstreamClientRecord,
  WrappedSignerKey,
} from './lib/signer-key-store';
export {
  createSlhDsaSigningPool,
  DEFAULT_SLH_DSA_MAX_WAIT_MS,
  DEFAULT_SLH_DSA_QUEUE_PER_THREAD,
  type SlhDsaQueueFull,
  type SlhDsaSigningPool,
  type SlhDsaSigningPoolOptions,
  type SlhDsaSigningPoolStats,
} from './lib/slh-dsa-signing-pool';
