import type { SignatureAlgorithm } from '@qauth-labs/core-crypto';
import {
  createRealmsRepository,
  type DbClient,
  type RealmPublicKeysRepository,
} from '@qauth-labs/infra-db';
import {
  isKeyPurpose,
  KEY_ALGORITHMS,
  type KeyAlgorithm,
  KeyCreationRefusedError,
  type KeyPurpose,
  RECOMMENDED_RSA_MODULUS_BITS,
  rsaModulusBits,
} from '@qauth-labs/server-keys';
import {
  bootRealmKeys,
  type CreatedKey,
  createKeyFactory,
  type EnvironmentKeySettings,
  type KekEnv,
  type KekProvider,
  type KekWarning,
  loadKekProvider,
  type NewKeyStatus,
  type RealmKeysBootResult,
} from '@qauth-labs/server-keys/custody';
import type { FastifyBaseLogger } from 'fastify';

import { createRepositoryKeyStore } from './repository-key-stores';

/**
 * The realm keys' boot step and the operator's key creation, over the
 * database repositories (ADR-019 Decision 9, issue #485).
 *
 * Both need the KEK, so both live in the signer's wiring, the one project
 * besides `@qauth-labs/server-keys` that may import its `custody` entry point.
 */

/** What the key boot step reads, besides the database and the KEK. */
export interface RealmKeysBootSettings {
  /**
   * The realm whose keys the step imports and creates, by name: the default
   * realm (`DEFAULT_REALM_NAME`). Its own boot step creates it first.
   */
  readonly realmName: string;
  /**
   * The keys the deployment configured in variables, as the configuration
   * resolved them, with the names of the variables that set them. Pass the
   * ML-DSA-65 seed only with hybrid signing on.
   */
  readonly environmentKeys: EnvironmentKeySettings;
  /**
   * How long the set a realm moves to (#1195) is published before it signs,
   * in ms: the scheduled rotation's pre-publication window
   * (`KEY_PREPUBLISH_DAYS`). Defaults to 7 days.
   */
  readonly prepublishMs?: number;
}

/** What the key boot step and key creation work with. */
export interface RealmKeysDependencies {
  readonly db: DbClient;
  readonly kekProvider: KekProvider;
  /** `cryptoEnv.enabledSignatureAlgorithms` (`SIGNING_ALGORITHM_MODE`). */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
  /** `HYBRID_SIGNING_ENABLED`. */
  readonly hybridSigning: boolean;
}

/**
 * The message logged at every boot for a key variable whose key is in the
 * store. It names the variable, never its value.
 *
 * Tokens are signed through the realm's key store (#491), and the session
 * cookie with the realm's cookie key from the signer (#493), so a key variable
 * is read only by the key boot step: a new key in a token variable replaces the
 * stored key, and a different secret in `SESSION_COOKIE_SECRET` replaces the
 * stored cookie key, until rotation through the store ships (#544, #551).
 */
export function keyVariableWarning(
  variable: string,
  purpose: KeyPurpose
): string {
  if (purpose === 'cookie_hmac') {
    return `${variable} is in the realm's key store, which signs the session cookie: the variable is read only at boot, where a different secret in it replaces the stored cookie key. Cookies the replaced key signed keep verifying until the next replacement. Remove it unless you may roll back to a release that signs the cookie with it.`;
  }
  if (purpose === 'oid4vp_request_signing') {
    return `${variable} is in the realm's key store, which signs the OID4VP request objects: the variable is read only at boot, where a new key in it replaces the stored key. Keep the certificate chain variables, which are public and name the stored key. Remove ${variable} unless you may roll back to a release that signs with it.`;
  }
  return `${variable} is in the realm's key store, which signs the tokens: the variable is read only at boot, where a new key in it replaces the stored key and unpublishes the old one at once. Remove it unless you may roll back to a release that signs with it.`;
}

/**
 * The message logged at boot for a key variable that held a new key, which
 * replaced the realm's active key of its algorithm. The log line carries the
 * new and the retired `kid`s.
 *
 * A replaced signing key leaves the JWKS at once. A replaced cookie key stays
 * the realm's previous cookie key (#493), which verifies the cookies it signed
 * until the next replacement.
 */
export function keyReplacedWarning(
  variables: readonly string[],
  algorithm: string,
  purpose: KeyPurpose = 'token_signing'
): string {
  if (purpose === 'cookie_hmac') {
    return `${variables.join(' and ')} held a session cookie secret the realm's key store lacked: the store now holds it as the active cookie key, which signs every new cookie, and retired the key it replaced. Cookies that key signed keep verifying until the next replacement: replace a leaked secret twice.`;
  }
  if (purpose === 'oid4vp_request_signing') {
    return `${variables.join(' and ')} held a new OID4VP verifier key: the realm's key store now holds it as the active request-object key, and retired the key it replaced. The certificate chain must name the new key, or the boot stops.`;
  }
  return `${variables.join(' and ')} held a new ${algorithm} key: the realm's key store now holds it as the active key, and retired and unpublished the key it replaced at once. Tokens that key signed no longer verify.`;
}

/**
 * The message logged at every boot for a key variable whose key the store
 * holds, but not as its active key: a key a replacement retired. The log line
 * carries both `kid`s.
 */
export function keyInactiveWarning(
  variables: readonly string[],
  algorithm: string,
  status: string,
  purpose: KeyPurpose = 'token_signing'
): string {
  if (purpose === 'cookie_hmac') {
    return `${variables.join(' and ')} holds a session cookie secret the realm's key store holds as ${status}, not as its active cookie key, and the store does not make it active again: the active cookie key signs the session cookie. Set the variable to the active secret, or to a new secret to replace it.`;
  }
  if (purpose === 'oid4vp_request_signing') {
    return `${variables.join(' and ')} holds an OID4VP verifier key the realm's key store holds as ${status}, not as its active key, and the store does not make it active again: its active key signs the request objects. Set the variable to the active key, or to a new key to replace it.`;
  }
  return `${variables.join(' and ')} holds an ${algorithm} key the realm's key store holds as ${status}, not as its active key, and the store does not make it active again: once tokens are signed through the key store, its active key signs. Set the variable to the active key, or to a new key to replace it.`;
}

/**
 * Run the key boot step for a realm named by `settings.realmName`: import
 * each configured key the realm's store lacks, replacing the active key of its
 * algorithm, create the standard keys it still lacks, and an RS256 signing key
 * on a fresh realm (`bootRealmKeys`).
 *
 * Then log one line with what was imported and generated, by `kid`, one
 * warning per replaced key and per variable that holds a retired key, and one
 * warning per key variable that is still set: nothing signs with it any more,
 * and a new key or secret in it replaces the stored one at the next boot.
 *
 * @throws Error when the realm does not exist
 * @throws KeyCreationRefusedError (`HYBRID_PAIR_INCOMPLETE`) when hybrid
 *   signing is on and the realm's active token keys are half a pair: the
 *   ML-DSA-65 key is missing
 * @throws the errors of `bootRealmKeys`: an `InvalidConfigurationError` names
 *   the variables when a configured key cannot be imported, when an import
 *   would use the published development KEK, for half a hybrid pair, or for a
 *   new key under a stored key's configured `kid`
 */
export async function bootRealmKeysByName(
  deps: RealmKeysDependencies & {
    readonly log: Pick<FastifyBaseLogger, 'info' | 'warn'>;
  },
  settings: RealmKeysBootSettings
): Promise<RealmKeysBootResult> {
  const realm = await createRealmsRepository(deps.db).findByName(
    settings.realmName
  );
  if (realm === undefined) {
    throw new Error(
      `The realm "${settings.realmName}" does not exist, so its keys cannot be provisioned: the default realm's boot step creates it before the key step runs.`
    );
  }

  let result: RealmKeysBootResult;
  try {
    result = await bootRealmKeys({
      store: createRepositoryKeyStore(deps.db),
      kekProvider: deps.kekProvider,
      enabledSignatureAlgorithms: deps.enabledSignatureAlgorithms,
      hybridSigning: deps.hybridSigning,
      realmId: realm.id,
      environmentKeys: settings.environmentKeys,
      ...(settings.prepublishMs === undefined
        ? {}
        : { prepublishMs: settings.prepublishMs }),
    });
  } catch (error) {
    // Hybrid signing on, and the realm holds an active post-quantum key of a
    // set without its classical key: no token could be signed with the set.
    // A classical key without its partners is no refusal since #1195: the
    // realm moves to a new set.
    if (
      error instanceof KeyCreationRefusedError &&
      error.reason === 'HYBRID_PAIR_INCOMPLETE'
    ) {
      throw new KeyCreationRefusedError(
        'HYBRID_PAIR_INCOMPLETE',
        `HYBRID_SIGNING_ENABLED=true needs the realm's token keys as a hybrid set, but the realm "${realm.name}" holds an active post-quantum token key without the classical (EdDSA or ES384) key of its set. Set JWT_PRIVATE_KEY and JWT_MLDSA_PRIVATE_KEY to a new pair, which replaces the stored keys at boot, or turn hybrid signing off. (${error.message})`
      );
    }
    throw error;
  }

  deps.log.info(
    {
      realm: realm.name,
      imported: result.imported.map(
        ({ purpose, algorithm, kid, variables }) => ({
          purpose,
          algorithm,
          kid,
          variables,
        })
      ),
      generated: result.generated.map(
        ({ purpose, algorithm, kid, status }) => ({
          purpose,
          algorithm,
          kid,
          status,
        })
      ),
    },
    'realm keys ready'
  );

  logKeyMove(deps, realm.name, result.move);
  for (const setMove of result.setMoves)
    logKeySetMove(deps, realm.name, setMove);

  for (const {
    purpose,
    algorithm,
    kid,
    variables,
    retiredKids,
  } of result.replaced) {
    deps.log.warn(
      { realm: realm.name, purpose, algorithm, kid, retiredKids, variables },
      keyReplacedWarning(variables, algorithm, purpose)
    );
  }
  for (const {
    purpose,
    algorithm,
    kid,
    status,
    activeKid,
    variables,
  } of result.inactive) {
    deps.log.warn(
      {
        realm: realm.name,
        purpose,
        algorithm,
        kid,
        status,
        activeKid,
        variables,
      },
      keyInactiveWarning(variables, algorithm, status, purpose)
    );
  }

  const variables = new Map<string, KeyPurpose>();
  for (const key of [
    ...result.imported,
    ...result.alreadyStored,
    ...result.inactive,
  ]) {
    for (const variable of key.variables) variables.set(variable, key.purpose);
  }
  for (const [variable, purpose] of variables) {
    deps.log.warn(
      { variable, realm: realm.name },
      keyVariableWarning(variable, purpose)
    );
  }
  return result;
}

/** What a key set of `keys` is, in words: `ES384, ML-DSA-87 and SLH-DSA-SHA2-128f`. */
function setName(algorithms: readonly string[]): string {
  if (algorithms.length < 2) return algorithms.join('');
  return `${algorithms.slice(0, -1).join(', ')} and ${algorithms.at(-1)}`;
}

/**
 * The message logged at the boot that moves the realm's token key set to the
 * one the mode gives a new realm (#1195). The log line carries the `kid`s.
 */
export function keyMovePlannedMessage(
  realmName: string,
  from: string,
  algorithms: readonly string[],
  activatesAt: number
): string {
  return `The realm "${realmName}" moves from its ${from} token key to a new ${setName(algorithms)} key set: the new keys are published now and sign from ${new Date(activatesAt).toISOString()}, once the scheduled key rotation switches to them; the old keys then retire like rotated keys, and the tokens they signed keep verifying until they expire. Update every @qauth-labs/resource-guard to a release that verifies ES384, ML-DSA-87 and SLH-DSA-SHA2-128f before then, and add ES384 to allowedAlgorithms where you set it.`;
}

/**
 * The message logged at every boot while a key variable holds the realm's
 * token key, which therefore does not move to the mode's set (#1195).
 */
export function keyMoveHeldMessage(
  variables: readonly string[],
  from: string,
  algorithm: string
): string {
  return `${variables.join(' and ')} holds the realm's ${from} token key, so the realm keeps it: QAuth moves a realm to the ${algorithm} key set SIGNING_ALGORITHM_MODE names only from keys it holds itself. Remove ${variables.join(' and ')}, and the realm moves to a key set it generates, published ahead for KEY_PREPUBLISH_DAYS and then switched to; or set it to a key of the mode's algorithms, which replaces the stored key at boot.`;
}

/** Log what the boot step did about moving the realm's token key set (#1195). */
function logKeyMove(
  deps: { readonly log: Pick<FastifyBaseLogger, 'info' | 'warn'> },
  realmName: string,
  move: RealmKeysBootResult['move']
): void {
  if (move === undefined) return;
  const base = {
    realm: realmName,
    purpose: 'token_signing',
    fromKid: move.fromKid,
    fromAlgorithm: move.fromAlgorithm,
    reasons: move.reasons,
  };
  if (move.kind === 'planned') {
    deps.log.warn(
      {
        ...base,
        keys: move.keys.map(({ kid, algorithm }) => ({ kid, algorithm })),
        activatesAt: new Date(move.activatesAt).toISOString(),
      },
      keyMovePlannedMessage(
        realmName,
        move.fromAlgorithm,
        move.keys.map(({ algorithm }) => algorithm),
        move.activatesAt
      )
    );
  } else if (move.kind === 'held') {
    deps.log.warn(
      { ...base, variables: move.variables, algorithm: move.algorithm },
      keyMoveHeldMessage(move.variables, move.fromAlgorithm, move.algorithm)
    );
  } else {
    deps.log.info(
      { ...base, nextKid: move.nextKid },
      `The realm "${realmName}" moves from its ${move.fromAlgorithm} token key to the key set SIGNING_ALGORITHM_MODE names after the switch already planned`
    );
  }
}

/** How a key of `purpose` is named in a boot message: `RS256 token key`, `ES384 event key`. */
function keyName(purpose: string, algorithm: string): string {
  return `${algorithm} ${purpose === 'event_signing' ? 'event' : 'token'} key`;
}

/**
 * The message logged at the boot that moves one of the realm's other key
 * sets, its RS256 token key's or its event key's, to a hybrid set (#1235).
 */
export function keySetMovePlannedMessage(
  realmName: string,
  purpose: string,
  from: string,
  algorithms: readonly string[],
  activatesAt: number
): string {
  return `The realm "${realmName}" moves its ${keyName(purpose, from)} to a new ${setName(algorithms)} key set: the new keys are published now and sign from ${new Date(activatesAt).toISOString()}, once the scheduled key rotation switches to them; the old key then retires like a rotated key, and the tokens it signed keep verifying until they expire. From then on, the ${purpose === 'event_signing' ? 'Security Event Tokens' : 'tokens'} it signs are hybrid, and their post-quantum signatures are served at the reference endpoint.`;
}

/**
 * The message logged at every boot while a key variable holds the realm's
 * RS256 token key, which therefore signs classical ID tokens alone (#1235).
 */
export function keySetMoveHeldMessage(
  variables: readonly string[],
  from: string
): string {
  return `${variables.join(' and ')} holds the realm's ${from} token key, so it keeps signing classical tokens alone: QAuth gives a key a hybrid set only when it holds the key itself. Remove ${variables.join(' and ')} once the key store holds the key, and the realm moves it to a new hybrid key set it generates, published ahead for KEY_PREPUBLISH_DAYS and then switched to. While hybrid signing is on, an id_token_hint this key signed only names its client at logout.`;
}

/** Log what the boot step did about moving one of the realm's other key sets (#1235). */
function logKeySetMove(
  deps: { readonly log: Pick<FastifyBaseLogger, 'info' | 'warn'> },
  realmName: string,
  move: RealmKeysBootResult['setMoves'][number]
): void {
  const base = {
    realm: realmName,
    purpose: move.purpose,
    fromKid: move.fromKid,
    fromAlgorithm: move.fromAlgorithm,
    reasons: move.reasons,
  };
  if (move.kind === 'planned') {
    deps.log.warn(
      {
        ...base,
        keys: move.keys.map(({ kid, algorithm }) => ({ kid, algorithm })),
        activatesAt: new Date(move.activatesAt).toISOString(),
      },
      keySetMovePlannedMessage(
        realmName,
        move.purpose,
        move.fromAlgorithm,
        move.keys.map(({ algorithm }) => algorithm),
        move.activatesAt
      )
    );
  } else if (move.kind === 'held') {
    deps.log.warn(
      { ...base, variables: move.variables },
      keySetMoveHeldMessage(move.variables, move.fromAlgorithm)
    );
  } else {
    deps.log.info(
      { ...base, nextKid: move.nextKid },
      `The realm "${realmName}" moves its ${keyName(move.purpose, move.fromAlgorithm)} to a hybrid key set after the switch already planned`
    );
  }
}

/**
 * The `kid`s of the token keys the key variables hold, as a boot result
 * names them: the scheduled rotation never moves them (#1195).
 */
export function heldTokenKids(
  result: RealmKeysBootResult
): ReadonlySet<string> {
  return new Set(
    [...result.imported, ...result.alreadyStored]
      .filter((key) => key.purpose === 'token_signing')
      .map((key) => key.kid)
  );
}

/** The issue that explains the RSA key size warning. */
const RSA_KEY_SIZE_ISSUE = 'https://github.com/qauth-labs/qauth/issues/1251';

/** At most this many short RSA keys get a warning line each; one line counts the rest. */
export const MAX_SHORT_RSA_KEY_WARNINGS = 20;

/**
 * The message logged at boot for an RSA key in use that is shorter than
 * {@link RECOMMENDED_RSA_MODULUS_BITS} (#1251). It names the variables when
 * the key came from one; the log line carries the realm, purpose, `kid` and
 * length.
 */
export function shortRsaKeyWarning(
  bits: number,
  variables: readonly string[] = []
): string {
  const key =
    variables.length > 0
      ? `The RSA key that ${variables.join(' and ')} set has ${bits} bits`
      : `An RSA key in use in the realm's key store has ${bits} bits`;
  const replace =
    variables.length > 0
      ? `configure a key of at least ${RECOMMENDED_RSA_MODULUS_BITS} bits, which replaces the stored key at boot`
      : `rotate it, which generates a ${RECOMMENDED_RSA_MODULUS_BITS}-bit key, or import a key of at least ${RECOMMENDED_RSA_MODULUS_BITS} bits`;
  return `${key}. QAuth generates RSA keys of ${RECOMMENDED_RSA_MODULUS_BITS} bits, the interim classical size CNSA 1.0 names, and a later release may refuse shorter ones: ${replace}. See ${RSA_KEY_SIZE_ISSUE}.`;
}

/** What {@link warnShortRsaKeys} reads, and where it logs. */
export interface ShortRsaKeyDependencies {
  readonly realmPublicKeys: Pick<
    RealmPublicKeysRepository,
    'listShortRsaKeysInUse'
  >;
  readonly log: Pick<FastifyBaseLogger, 'warn'>;
}

/**
 * Log one warning for each RSA key in use, `active` or `next`, in every
 * realm, that is shorter than {@link RECOMMENDED_RSA_MODULUS_BITS} (#1251).
 * Such keys are accepted: a configured or imported key of at least 2048 bits,
 * or one an earlier release generated. `boot`, the default realm's key boot
 * step, names the variables of the keys that came from one.
 *
 * At most {@link MAX_SHORT_RSA_KEY_WARNINGS} keys get a line each, and one
 * more line counts the rest. A failed read is logged and does not stop the
 * boot: the keys work as they did.
 *
 * @returns how many short RSA keys are in use
 */
export async function warnShortRsaKeys(
  deps: ShortRsaKeyDependencies,
  boot?: { readonly realmName: string; readonly result: RealmKeysBootResult }
): Promise<number> {
  let rows: Awaited<
    ReturnType<RealmPublicKeysRepository['listShortRsaKeysInUse']>
  >;
  try {
    rows = await deps.realmPublicKeys.listShortRsaKeysInUse(
      RECOMMENDED_RSA_MODULUS_BITS - 1
    );
  } catch (error) {
    deps.log.warn(
      { err: error },
      'The sizes of the stored RSA keys could not be read.'
    );
    return 0;
  }
  const variablesByKid = new Map<string, readonly string[]>();
  if (boot !== undefined) {
    const { imported, alreadyStored, inactive } = boot.result;
    for (const key of [...imported, ...alreadyStored, ...inactive]) {
      variablesByKid.set(key.kid, key.variables);
    }
  }

  let short = 0;
  for (const row of rows) {
    const bits = rsaModulusBits(row.publicJwk);
    if (bits === undefined || bits >= RECOMMENDED_RSA_MODULUS_BITS) continue;
    short += 1;
    if (short > MAX_SHORT_RSA_KEY_WARNINGS) continue;
    const variables =
      row.realmName === boot?.realmName
        ? (variablesByKid.get(row.kid) ?? [])
        : [];
    deps.log.warn(
      {
        realm: row.realmName,
        purpose: row.purpose,
        algorithm: row.algorithm,
        kid: row.kid,
        status: row.status,
        bits,
        ...(variables.length > 0 ? { variables } : {}),
      },
      shortRsaKeyWarning(bits, variables)
    );
  }
  if (short > MAX_SHORT_RSA_KEY_WARNINGS) {
    deps.log.warn(
      { shortRsaKeys: short, logged: MAX_SHORT_RSA_KEY_WARNINGS },
      `${short - MAX_SHORT_RSA_KEY_WARNINGS} more RSA keys in use are shorter than ${RECOMMENDED_RSA_MODULUS_BITS} bits. See ${RSA_KEY_SIZE_ISSUE}.`
    );
  }
  return short;
}

/**
 * Run the key boot step for the realm named by `settings.realmName`, as
 * {@link bootRealmKeysByName} does, loading the KEK provider from `kekEnv`
 * first: for a caller outside the signer's wiring, such as a test harness that
 * empties the database and runs the boot steps again, or that gives a second
 * realm its standard keys.
 *
 * @throws the errors of `loadKekProvider` and of {@link bootRealmKeysByName}
 */
export async function bootRealmKeysWithKekEnv(
  deps: CreateRealmKeyDependencies & {
    readonly log: Pick<FastifyBaseLogger, 'info' | 'warn'>;
  },
  settings: RealmKeysBootSettings
): Promise<RealmKeysBootResult> {
  const kekProvider = await loadKekProvider({
    env: deps.kekEnv,
    warn: deps.warn,
  });
  return bootRealmKeysByName(
    {
      db: deps.db,
      kekProvider,
      enabledSignatureAlgorithms: deps.enabledSignatureAlgorithms,
      hybridSigning: deps.hybridSigning,
      log: deps.log,
    },
    settings
  );
}

/** What {@link createRealmKey} works with: it loads the KEK provider itself. */
export interface CreateRealmKeyDependencies extends Omit<
  RealmKeysDependencies,
  'kekProvider'
> {
  /** The KEK provider's settings (`KEK_PROVIDER`, `KEK`, `KEK_PATH`, …, `NODE_ENV`). */
  readonly kekEnv: KekEnv;
  /** Receives the KEK provider's warnings, such as the development KEK fallback. */
  readonly warn: (warning: KekWarning) => void;
}

/** Input of {@link createRealmKey}: what the operator asked for. */
export interface CreateRealmKeyInput {
  /** The realm, by name. */
  readonly realmName: string;
  /** A key purpose, such as `token_signing`. */
  readonly purpose: string;
  /** One of the purpose's algorithms; its default when absent. */
  readonly algorithm?: string;
  /** The owner of a scoped key, for a scoped purpose only. */
  readonly scopeId?: string;
  /** `active` (the default) or `next`. */
  readonly status?: NewKeyStatus;
  /**
   * The post-quantum partner of a hybrid `token_signing` pair: `ML-DSA-65` or
   * `ML-DSA-87` (#1198). The purpose's own when absent. Given for anything
   * but the lead key of a pair, under hybrid signing, it is refused.
   */
  readonly companion?: string;
}

/** What {@link createRealmKey} stored, as its `onCreated` step reads it. */
export interface CreatedRealmKeys {
  readonly realmId: string;
  /**
   * The stored keys, the requested one first. A webhook key carries its
   * `secret` here: a record of the creation names its members one by one, and
   * never that one.
   */
  readonly keys: readonly CreatedKey[];
}

/** Options of {@link createRealmKey}. */
export interface CreateRealmKeyOptions {
  /**
   * Runs once the keys are stored, inside their transaction (`tx`), so what
   * it writes commits with them, and a throw stores no key: the operator
   * command records the creation here (#1842).
   */
  readonly onCreated?: (
    created: CreatedRealmKeys,
    tx: DbClient
  ) => Promise<void>;
}

/**
 * Create one key for a realm, as an operator does with
 * `auth-server:keys:create` on a host that holds the KEK: for example an
 * RS256 `token_signing` key for an OpenID Foundation conformance run.
 *
 * The key is generated, sealed and stored under the realm's key lock, so it
 * never races a node's boot step. With hybrid signing on, an EdDSA
 * `token_signing` key comes with its ML-DSA key: ML-DSA-65, or the
 * `companion` the input names (#1198). A realm's partner changes only so: a
 * `next` pair of the other set, which the rotation switches to whole.
 *
 * @returns the stored keys, with their `kid`s and public JWKs; never material
 * @throws Error when the realm does not exist
 * @throws KeyCreationRefusedError for an unknown purpose or algorithm, or one
 *   the deployment does not create (see `createKeyFactory`)
 * @throws ActiveKeyConflictError when the realm already has an active key of
 *   the purpose and algorithm: create the new one as `next`
 * @throws whatever `options.onCreated` throws, with no key stored
 */
export async function createRealmKey(
  deps: CreateRealmKeyDependencies,
  input: CreateRealmKeyInput,
  options: CreateRealmKeyOptions = {}
): Promise<readonly CreatedKey[]> {
  const { purpose } = input;
  if (!isKeyPurpose(purpose)) {
    throw new KeyCreationRefusedError(
      'UNKNOWN_PURPOSE',
      `Unknown key purpose '${purpose}'`
    );
  }
  const algorithm = resolveAlgorithm(input.algorithm);
  const companion = resolveAlgorithm(input.companion);
  const kekProvider = await loadKekProvider({
    env: deps.kekEnv,
    warn: deps.warn,
  });
  try {
    const realm = await createRealmsRepository(deps.db).findByName(
      input.realmName
    );
    if (realm === undefined) {
      throw new Error(`The realm "${input.realmName}" does not exist`);
    }

    const store = createRepositoryKeyStore(deps.db);
    const factory = createKeyFactory({
      store,
      kekProvider,
      enabledSignatureAlgorithms: deps.enabledSignatureAlgorithms,
      hybridSigning: deps.hybridSigning,
    });
    return await store.transaction(async (tx) => {
      await store.lockRealm(realm.id, tx);
      const keys = await factory.createKey({
        realmId: realm.id,
        purpose,
        ...(algorithm === undefined ? {} : { algorithm }),
        ...(input.scopeId === undefined ? {} : { scopeId: input.scopeId }),
        ...(input.status === undefined ? {} : { status: input.status }),
        ...(companion === undefined ? {} : { companion }),
        tx,
      });
      await options.onCreated?.({ realmId: realm.id, keys }, tx);
      return keys;
    });
  } finally {
    await kekProvider.close?.();
  }
}

function resolveAlgorithm(
  algorithm: string | undefined
): KeyAlgorithm | undefined {
  if (algorithm === undefined) return undefined;
  if (!(KEY_ALGORITHMS as readonly string[]).includes(algorithm)) {
    throw new KeyCreationRefusedError(
      'ALGORITHM_NOT_ALLOWED',
      `Unknown key algorithm '${algorithm}' (known: ${KEY_ALGORITHMS.join(', ')})`
    );
  }
  return algorithm as KeyAlgorithm;
}
