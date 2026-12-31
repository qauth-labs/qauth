import type { ServiceRole } from '../schemas/service-roles';

/**
 * The configuration key registry's vocabulary (ADR-018 §5, ADR-019 Decision 10).
 *
 * Every environment key QAuth reads has one {@link ConfigKey} entry. The entry
 * is the contract: its tier says what may change and when, its role says who
 * owns the value, and the configuration page on the docs site is generated
 * from it.
 */

/**
 * How far a key is promised to stay as it is (ADR-018 §5).
 *
 * - `stable`: follows the deprecation policy. A rename keeps the old name
 *   working, with a warning, for at least 12 months, and the old name goes
 *   only in a new major release.
 * - `advanced`: may change in a minor release.
 * - `experimental`: may change at any time. The server warns at boot when one
 *   is set.
 */
export type KeyTier = 'stable' | 'advanced' | 'experimental';

/** The tiers in the order the configuration page lists them. */
export const KEY_TIERS: readonly KeyTier[] = [
  'stable',
  'advanced',
  'experimental',
];

/**
 * Who owns a key's value (ADR-019 Decision 10).
 *
 * - `deployment`: the environment owns it, for the whole deployment.
 * - `realm-seed`: a realm policy. The environment only seeds a new realm's
 *   default; the realm row owns the value from then on. Until realm policies
 *   live on the realm row, the server reads these keys process-wide.
 */
export type KeyRole = 'deployment' | 'realm-seed';

/**
 * Whether a key's value takes part in the configuration digest, the
 * fingerprint of the settings each auth server node compares with the nodes
 * already running when it boots (ADR-019 Decision 8, issue #499).
 *
 * - `shared`: a deployment-wide setting every node of a release holds with
 *   the same value, such as the issuer, the signing mode or a feature switch.
 *   A node whose value differs from a running node's refuses to boot.
 * - `node`: a setting of the node itself, which may differ from node to
 *   node: where it listens, which roles it runs, the files it reads, its pool
 *   sizes, timeouts and caches, its logs and its telemetry export. Every key
 *   of the developer portal is one too: its processes compare no digest.
 * - `secret`: never part of the digest, neither its value nor a hash of it.
 *   Every key marked `secret` has this class.
 * - `realm-seed`: seeds a new realm's policy, which the realm row owns once
 *   the realm exists (ADR-019 Decision 10), so nodes stay consistent whatever
 *   their environment holds. Only a `realm-seed` key has this class, and
 *   every one that is not secret has it, unless the server still reads its
 *   environment value at run time: such a seed is `shared`.
 */
export type KeyDigestClass = 'shared' | 'node' | 'secret' | 'realm-seed';

/** The digest classes, for the classification test. */
export const KEY_DIGEST_CLASSES: readonly KeyDigestClass[] = [
  'shared',
  'node',
  'secret',
  'realm-seed',
];

/**
 * The area that owns a key: the part of QAuth whose pull requests add, tier
 * and document it.
 */
export type KeyOwner =
  | 'server'
  | 'observability'
  | 'events'
  | 'storage'
  | 'realms'
  | 'tokens'
  | 'authority-tree'
  | 'signing'
  | 'key-custody'
  | 'accounts'
  | 'sessions'
  | 'mail'
  | 'client-registration'
  | 'id-jag'
  | 'passkeys'
  | 'wallet-federation'
  | 'plugins'
  | 'rate-limits'
  | 'developer-portal'
  | 'testing';

/**
 * What a key is when it is not set.
 *
 * - a string: the literal value the schema falls back to, written as it would
 *   be in the environment (`''` for an empty list).
 * - `null`: no default. Unset leaves the setting off or absent.
 * - `{ required: true }`: no default, and the process refuses to start
 *   without it.
 * - `{ computed }`: the default depends on other keys, in words. A secret's
 *   default is always written this way, so its value is never printed.
 */
export type KeyDefault =
  | string
  | null
  | { readonly required: true }
  | { readonly computed: string };

/** A previous name of a key that still works, with a warning. */
export interface KeyAlias {
  /** The old name. */
  readonly name: string;
  /** The release that deprecated the old name. */
  readonly deprecatedSince: string;
}

/** One configuration key: the registry's entry for it. */
export interface ConfigKey {
  /** The environment variable name. */
  readonly name: string;
  readonly tier: KeyTier;
  readonly role: KeyRole;
  /**
   * The realm policy path a `realm-seed` key seeds, such as
   * `tokens.accessTokenLifespanSeconds`. `undefined` for a `deployment` key.
   */
  readonly seeds: string | undefined;
  /**
   * The value is a secret. The configuration page and the boot log never show
   * it, not even as a default.
   */
  readonly secret: boolean;
  readonly default: KeyDefault;
  /** The first release that reads the key, such as `0.1.0`. */
  readonly since: string;
  /** Previous names that still work. See `applyKeyAliases`. */
  readonly aliases: readonly KeyAlias[];
  /** One sentence for the configuration page. */
  readonly docs: string;
  readonly owner: KeyOwner;
  /**
   * Values of this key that are experimental while the key itself is not. The
   * server warns at boot when the key is set to one of them.
   */
  readonly experimentalValues: readonly string[];
  /**
   * The key exists for test and development stacks only, such as `VITEST`,
   * which the test runner sets.
   */
  readonly developmentOnly: boolean;
  /**
   * Whether the value takes part in the configuration digest (#499).
   * `undefined` is a key nobody classified: the classification test fails on
   * it, and the digest refuses to be built while one is read.
   */
  readonly digest: KeyDigestClass | undefined;
  /**
   * For a `shared` key that only nodes of some roles may set, those roles:
   * two nodes compare it only when each holds one of them. `KEK_PROVIDER`
   * names `signer`, since a node without the signer may not name a KEK
   * provider (ADR-019 Decision 9). `undefined`: every node compares it.
   */
  readonly digestRoles: readonly ServiceRole[] | undefined;
}

/**
 * An entry as written in the registry files. The fields most keys leave at
 * their default are optional here and filled in by {@link defineKeys}.
 */
export type ConfigKeyInput = Omit<
  ConfigKey,
  | 'seeds'
  | 'secret'
  | 'aliases'
  | 'experimentalValues'
  | 'developmentOnly'
  | 'digest'
  | 'digestRoles'
> &
  Partial<
    Pick<
      ConfigKey,
      | 'seeds'
      | 'secret'
      | 'aliases'
      | 'experimentalValues'
      | 'developmentOnly'
      | 'digest'
      | 'digestRoles'
    >
  >;

/**
 * A key's digest class when its entry names none: `secret` for a secret and
 * `realm-seed` for a realm policy seed, which no entry has to repeat.
 * Every other key names its class.
 */
function derivedDigestClass(input: ConfigKeyInput): KeyDigestClass | undefined {
  if (input.digest !== undefined) return input.digest;
  if (input.secret === true) return 'secret';
  if (input.role === 'realm-seed') return 'realm-seed';
  return undefined;
}

/** Fill in the optional fields of registry entries. */
export function defineKeys(
  inputs: readonly ConfigKeyInput[]
): readonly ConfigKey[] {
  return inputs.map((input) =>
    Object.freeze({
      ...input,
      seeds: input.seeds,
      secret: input.secret ?? false,
      aliases: Object.freeze([...(input.aliases ?? [])]),
      experimentalValues: Object.freeze([...(input.experimentalValues ?? [])]),
      developmentOnly: input.developmentOnly ?? false,
      digest: derivedDigestClass(input),
      digestRoles:
        input.digestRoles === undefined
          ? undefined
          : Object.freeze([...input.digestRoles]),
    })
  );
}

/**
 * One configuration warning for the boot log. `main.ts` logs each one once,
 * after the logger exists.
 */
export interface ConfigWarning {
  /** The variable the warning is about. */
  readonly variable: string;
  /** What the operator should know or do, in one line. */
  readonly message: string;
}

/** A deprecated configuration name that this deployment still sets. */
export interface EnvDeprecationWarning extends ConfigWarning {
  /** The variable that replaces it. */
  readonly replacement: string;
}
