/**
 * The fixed list of key purposes (ADR-019 Decision 9, issue #463).
 *
 * `realm_keys.purpose` stores one of these names, and every key a realm holds
 * belongs to exactly one of them. The list is part of the wire-level promise
 * once keys exist: a stored row names its purpose, and the purpose is bound
 * into the associated data that seals its material (`encodeKeyAad`). A purpose
 * that has no consumer yet still has its entry here, so its name and rules are
 * settled before the first key of it is stored.
 */

/**
 * What a key does.
 *
 * - `signing` — an asymmetric key pair that signs; its public half verifies.
 * - `encryption` — an asymmetric key-agreement pair (ECDH-ES): peers encrypt to
 *   the public half, and the private half decrypts.
 * - `symmetric` — a 32-byte secret, used for an HMAC or for AES-256-GCM. It has
 *   no public half and is never published.
 */
export type KeyKind = 'signing' | 'encryption' | 'symmetric';

/**
 * Every algorithm a stored key can be for, as `realm_keys.algorithm` stores it.
 *
 * The JOSE names (RFC 7518, RFC 8037, RFC 9964) are used throughout, also for
 * the symmetric secrets that never appear in a JOSE object: `HS256` is
 * HMAC-SHA-256 and `A256GCM` is AES-256-GCM. `ML-DSA-44`, `ML-DSA-65` and
 * `ML-DSA-87` are the FIPS 204 parameter sets, NIST categories 2, 3 and 5
 * (#1198; ML-DSA-44 since #1241, for plain ML-DSA tokens only).
 * `ES384` (#1245) is ECDSA on P-384, the classical half of QAuth's tokens
 * from ADR-005's 2026-12-05 amendment on. `SLH-DSA-SHA2-128f` (FIPS 205,
 * #1248) is the hash-based third key of a hybrid set (ADR-022, the
 * 2026-12-05 amendment).
 */
export const KEY_ALGORITHMS = [
  'EdDSA',
  'RS256',
  'ES256',
  'ES384',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
  'ECDH-ES',
  'HS256',
  'A256GCM',
] as const;

/** An algorithm a stored key can be for. See {@link KEY_ALGORITHMS}. */
export type KeyAlgorithm = (typeof KEY_ALGORITHMS)[number];

/** The kind of key each algorithm needs. A purpose lists algorithms of its own kind only. */
export const KEY_ALGORITHM_KINDS: Readonly<Record<KeyAlgorithm, KeyKind>> =
  Object.freeze({
    EdDSA: 'signing',
    RS256: 'signing',
    ES256: 'signing',
    ES384: 'signing',
    'ML-DSA-44': 'signing',
    'ML-DSA-65': 'signing',
    'ML-DSA-87': 'signing',
    'SLH-DSA-SHA2-128f': 'signing',
    'ECDH-ES': 'encryption',
    HS256: 'symmetric',
    A256GCM: 'symmetric',
  });

/** The default rotation period, in days (ADR-019 Decision 9). The operator can change it. */
export const DEFAULT_KEY_ROTATION_PERIOD_DAYS = 90;

/**
 * How long a `next` key is published, or a new webhook secret handed out and
 * signing beside the old one, before it replaces the active key, in days
 * (ADR-019, answers of 2026-10-09: the retired-key lifetime).
 */
export const DEFAULT_KEY_PREPUBLISH_DAYS = 7;

/** How long a retired key stays published after it stops signing, in days (ADR-019, same answer). */
export const DEFAULT_KEY_RETIRED_RETENTION_DAYS = 14;

/**
 * How a purpose's keys rotate by default.
 *
 * - `automatic` — the rotation job (#542) replaces the key every `periodDays`,
 *   with the overlap ADR-019 Decision 9 describes.
 * - `manual` — the key changes only when someone asks. Used where a party
 *   outside this deployment holds a copy of the key or of its public half, so
 *   a scheduled change would break that party without notice.
 */
export type KeyRotationDefault =
  | { readonly mode: 'automatic'; readonly periodDays: number }
  | { readonly mode: 'manual' };

const AUTOMATIC: KeyRotationDefault = Object.freeze({
  mode: 'automatic',
  periodDays: DEFAULT_KEY_ROTATION_PERIOD_DAYS,
});
const MANUAL: KeyRotationDefault = Object.freeze({ mode: 'manual' });

/** The rules of one key purpose. */
export interface KeyPurposeDefinition {
  /** What the purpose's keys are for, in one line. */
  readonly description: string;
  /** What its keys do. Every algorithm in {@link algorithms} is of this kind. */
  readonly kind: KeyKind;
  /** The algorithms its keys may have. */
  readonly algorithms: readonly KeyAlgorithm[];
  /**
   * The algorithm a new key gets when the caller names none, unless
   * `SIGNING_ALGORITHM_MODE` names another of {@link leadAlgorithms} (see
   * {@link defaultAlgorithmOf}). One of {@link algorithms}.
   */
  readonly defaultAlgorithm: KeyAlgorithm;
  /**
   * The algorithms that stand in for {@link defaultAlgorithm} (#1245): the
   * classical algorithms a key that signs the purpose's own tokens may have,
   * `EdDSA` and `ES384`. They count as one algorithm. A realm holds one
   * active key and one next key of them at a time, and never an active or
   * next key of one beside an active or next key of another: a realm signs
   * with one classical algorithm, and moving it to another is a planned
   * switch (#1195), never a key created beside the old one. A hybrid pair's
   * first key is of one of them. `SIGNING_ALGORITHM_MODE` names the one a new
   * key gets when the caller names none. Absent: {@link defaultAlgorithm}
   * alone.
   */
  readonly leadAlgorithms?: readonly KeyAlgorithm[];
  /**
   * Whether each key belongs to one owner inside the realm, named by
   * `realm_keys.scope_id`, such as a webhook subscription. A scoped purpose
   * needs a scope id; an unscoped one refuses it.
   */
  readonly scoped: boolean;
  /**
   * Whether the public half is stored in `realm_public_keys`, where roles that
   * hold no private key can read it. Where a published key then appears (the
   * realm JWKS, an entity configuration, client metadata) is its consumer's
   * decision. Symmetric purposes are never published.
   */
  readonly published: boolean;
  /** How its keys rotate unless the operator says otherwise. */
  readonly rotation: KeyRotationDefault;
  /**
   * The default algorithm of the second key of a hybrid pair (ADR-005). With
   * hybrid signing on, a new key of one of {@link leadAlgorithms} is created
   * together with a second key, and both share one `pair_id`. The second key
   * is of the algorithm the realm's current pair has, so a realm keeps its
   * choice through every rotation; of this one when the realm has no pair
   * yet, unless `SIGNING_ALGORITHM_MODE` names another of
   * {@link hybridCompanions} (#1245); and of another only when the operator
   * asks for it, which creates a new pair: the choice is never edited in
   * place (#1198). A key of a companion algorithm is never created on its own.
   */
  readonly hybridCompanion?: KeyAlgorithm;
  /**
   * Every algorithm the second key of a hybrid pair may have, the default
   * {@link hybridCompanion} among them (#1198). Each is one of
   * {@link algorithms}. Absent: {@link hybridCompanion} alone.
   */
  readonly hybridCompanions?: readonly KeyAlgorithm[];
  /**
   * The algorithm of a hybrid set's hash-based key (ADR-022, the 2026-12-05
   * amendment; #1248): `SLH-DSA-SHA2-128f`, a third key under the set's
   * `pair_id`, beside the {@link hybridCompanion} it never replaces. A new set
   * gets one when `SIGNING_ALGORITHM_MODE` names it ({@link namesHashBasedSet})
   * or, through a rotation, when the set it replaces has one; it is created,
   * published, activated, rotated and retired with the set's other keys, never
   * on its own and never added to a set that exists. It takes its own place:
   * a realm holds one active and one next key of it.
   */
  readonly hashBasedCompanion?: KeyAlgorithm;
  /**
   * Whether only a federation-operator deployment may create the purpose's
   * keys. Every other deployment refuses them (ADR-019 Decision 9).
   */
  readonly federationOperatorOnly?: boolean;
  /**
   * Whether `createKey` returns a new key's secret, once (`CreatedKey.secret`).
   * Only a symmetric purpose whose secret a party outside the deployment
   * verifies with: the subscriber of a webhook. No later call returns it.
   */
  readonly secretShownOnce?: boolean;
  /**
   * Whether a key of the purpose may be imported (`KeyFactory.importKey`)
   * besides being generated: a private key a party outside the deployment
   * issued, such as the client-assertion key a provider hands the developer
   * who registered its client (Sign in with Apple's `.p8` key, #1073). Only a
   * signing purpose whose keys no QAuth token is verified with: a key that
   * has been outside QAuth must never sign what a relying party trusts as
   * QAuth's.
   */
  readonly importable?: boolean;
}

/**
 * The key purposes of ADR-019 Decision 9, including the two added on
 * 2026-10-10, and their rules.
 *
 * Choices the record leaves open, settled here:
 *
 * - `federation_entity` and `trust_anchor` default to `RS256`, the one
 *   algorithm OpenID Federation 1.0 §3 asks every implementation to verify.
 *   Both rotate manually: a superior's subordinate statement lists the
 *   entity's keys, so a new key needs the superior's statement updated.
 *   They are the longest-lived keys a realm holds, so their post-quantum key
 *   is ML-DSA-87, the highest FIPS 204 level (ADR-005, the 2026-12-05
 *   amendment; #1198), as the second key of a hybrid pair. It is not listed
 *   yet: no QAuth code signs with either purpose until OpenID Federation is
 *   built, and the pair's rules (how an entity statement carries the second
 *   signature) come with that work. Until then, a key of either purpose is
 *   classical.
 * - `oid4vp_request_signing` is `ES256` only (HAIP §7). It rotates manually:
 *   its X.509 certificate names the key, and the verifier's `x509_hash`
 *   client id is the certificate's hash.
 * - `oid4vp_response_encryption` is an ECDH-ES P-256 key (HAIP §5) whose
 *   public half wallets encrypt to.
 * - `webhook_signing` is a Standard Webhooks HMAC secret that the subscriber
 *   receives once, so it rotates manually. `createKey` returns it in the
 *   `whsec_` form; nothing returns it again.
 * - `upstream_client_assertion` keys are registered with the upstream
 *   provider, so they rotate manually. They are published so the signer can
 *   serve them to a provider that fetches a JWKS. A provider that issues the
 *   key itself, such as Sign in with Apple, hands it to the developer, so the
 *   purpose takes an imported key too (#1073).
 * - `agent_upstream_identity` is scoped: each key belongs to one upstream app
 *   identity (ADR-014 §13 `adapter_ref`). The platform holds its public half,
 *   so it is neither published nor rotated automatically.
 * - `agent_wrap` is one AES-256-GCM key per realm. It wraps uploaded upstream
 *   keys and pass-through tokens (ADR-016 §4).
 * - `token_signing` and `event_signing` keys sign hybrid while hybrid signing
 *   is on (ADR-022 §5, #1235): every classical key of either purpose, the
 *   realm's EdDSA or ES384 key and an RS256 key alike, leads a set of its
 *   own ({@link leadsHybridSet}), with an ML-DSA key and, where the mode names
 *   it, an SLH-DSA key under its `pair_id`. A set's partners are never shared
 *   with another set, so a realm with an ES384 and an RS256 token key holds
 *   two ML-DSA keys of the purpose, one in each set.
 * - `ml_dsa_token_signing` (#1241, ADR-022 as amended 2026-12-06) holds the
 *   keys of plain ML-DSA tokens: an ID token for a client that registered
 *   `id_token_signed_response_alg` with an ML-DSA value, its logout tokens,
 *   and an access token for a resource that asked for an ML-DSA algorithm.
 *   One key per parameter set, each its own place, so a realm may hold an
 *   ML-DSA-44, an ML-DSA-65 and an ML-DSA-87 key at once. They are apart
 *   from the second key of a `token_signing` hybrid pair, which signs only
 *   beside its classical key: the associated data of each key binds its
 *   purpose, so neither signs as the other. No realm gets one when it is
 *   created; the operator creates the first key of a parameter set, and the
 *   job rotates it from then on like the realm's other token keys. They are
 *   published in the realm JWKS (`REALM_JWKS_PURPOSES`).
 */
export const KEY_PURPOSES = freezeRegistry({
  token_signing: {
    description: 'Signs access tokens, ID tokens and logout tokens.',
    kind: 'signing',
    algorithms: [
      'EdDSA',
      'ES384',
      'RS256',
      'ML-DSA-65',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ],
    // ES384 since #1195 (ADR-005, the 2026-12-05 amendment). The mode names
    // the algorithm a new key gets (`defaultAlgorithmOf`); this is the one a
    // list that names neither lead algorithm falls back to.
    defaultAlgorithm: 'ES384',
    leadAlgorithms: ['EdDSA', 'ES384'],
    scoped: false,
    published: true,
    rotation: AUTOMATIC,
    // ML-DSA-87 since #1195 (ADR-005, the 2026-12-05 amendment); ML-DSA-65
    // stays a realm's explicit choice, through the mode or a new set.
    hybridCompanion: 'ML-DSA-87',
    hybridCompanions: ['ML-DSA-65', 'ML-DSA-87'],
    // The hash-based third key of a hybrid set (ADR-022, #1248), where the
    // mode names it, as the default mode does since #1195.
    hashBasedCompanion: 'SLH-DSA-SHA2-128f',
  },
  ml_dsa_token_signing: {
    description:
      'Signs plain ML-DSA ID tokens, logout tokens and access tokens for the clients and resources that ask for them.',
    kind: 'signing',
    algorithms: ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
    defaultAlgorithm: 'ML-DSA-65',
    scoped: false,
    published: true,
    rotation: AUTOMATIC,
  },
  event_signing: {
    description: 'Signs Security Event Tokens.',
    kind: 'signing',
    algorithms: [
      'EdDSA',
      'ES384',
      'RS256',
      'ML-DSA-65',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ],
    // ES384 since #1235, as the token key's since #1195: the event key moves
    // with its post-quantum partners (ADR-022 §7, step 5).
    defaultAlgorithm: 'ES384',
    leadAlgorithms: ['EdDSA', 'ES384'],
    scoped: false,
    published: true,
    rotation: AUTOMATIC,
    // Every Security Event Token is hybrid while hybrid signing is on
    // (ADR-022 §5, #1235): the event key leads a set of its own, as the
    // token key does, with the same companions.
    hybridCompanion: 'ML-DSA-87',
    hybridCompanions: ['ML-DSA-65', 'ML-DSA-87'],
    hashBasedCompanion: 'SLH-DSA-SHA2-128f',
  },
  federation_entity: {
    description: "Signs the realm's OpenID Federation entity statements.",
    kind: 'signing',
    algorithms: ['RS256', 'ES256', 'EdDSA'],
    defaultAlgorithm: 'RS256',
    scoped: false,
    published: true,
    rotation: MANUAL,
  },
  trust_anchor: {
    description: 'Signs subordinate statements as a federation trust anchor.',
    kind: 'signing',
    algorithms: ['RS256', 'ES256', 'EdDSA'],
    defaultAlgorithm: 'RS256',
    scoped: false,
    published: true,
    rotation: MANUAL,
    federationOperatorOnly: true,
  },
  oid4vp_request_signing: {
    description: 'Signs OID4VP request objects as the verifier.',
    kind: 'signing',
    algorithms: ['ES256'],
    defaultAlgorithm: 'ES256',
    scoped: false,
    published: true,
    rotation: MANUAL,
  },
  oid4vp_response_encryption: {
    description:
      'Decrypts OID4VP responses that wallets encrypt to its public half.',
    kind: 'encryption',
    algorithms: ['ECDH-ES'],
    defaultAlgorithm: 'ECDH-ES',
    scoped: false,
    published: true,
    rotation: AUTOMATIC,
  },
  data_at_rest: {
    description: 'Encrypts data the realm stores.',
    kind: 'symmetric',
    algorithms: ['A256GCM'],
    defaultAlgorithm: 'A256GCM',
    scoped: false,
    published: false,
    rotation: AUTOMATIC,
  },
  cookie_hmac: {
    description: "Signs the realm's browser cookies.",
    kind: 'symmetric',
    algorithms: ['HS256'],
    defaultAlgorithm: 'HS256',
    scoped: false,
    published: false,
    rotation: AUTOMATIC,
  },
  webhook_signing: {
    description: 'Signs the payloads of one webhook subscription.',
    kind: 'symmetric',
    algorithms: ['HS256'],
    defaultAlgorithm: 'HS256',
    scoped: true,
    published: false,
    rotation: MANUAL,
    secretShownOnce: true,
  },
  upstream_client_assertion: {
    description:
      'Signs client assertions to one upstream provider (private_key_jwt).',
    kind: 'signing',
    algorithms: ['RS256', 'ES256', 'EdDSA'],
    defaultAlgorithm: 'RS256',
    scoped: true,
    published: true,
    rotation: MANUAL,
    importable: true,
  },
  agent_upstream_identity: {
    description:
      'The private key of one upstream app identity a credential adapter mints from.',
    kind: 'signing',
    algorithms: ['RS256', 'ES256', 'EdDSA'],
    defaultAlgorithm: 'RS256',
    scoped: true,
    published: false,
    rotation: MANUAL,
  },
  agent_wrap: {
    description: 'Wraps uploaded upstream keys and pass-through tokens.',
    kind: 'symmetric',
    algorithms: ['A256GCM'],
    defaultAlgorithm: 'A256GCM',
    scoped: false,
    published: false,
    rotation: AUTOMATIC,
  },
} as const satisfies Record<string, KeyPurposeDefinition>);

/** Freeze the registry, its entries and their algorithm lists, so no caller can change a rule. */
function freezeRegistry<T extends Record<string, KeyPurposeDefinition>>(
  registry: T
): T {
  for (const definition of Object.values(registry)) {
    Object.freeze(definition.algorithms);
    if (definition.leadAlgorithms !== undefined)
      Object.freeze(definition.leadAlgorithms);
    if (definition.hybridCompanions !== undefined)
      Object.freeze(definition.hybridCompanions);
    Object.freeze(definition);
  }
  return Object.freeze(registry);
}

/** A key purpose. See {@link KEY_PURPOSES}. */
export type KeyPurpose = keyof typeof KEY_PURPOSES;

/**
 * The keys every realm gets when it is created (`provisionRealmKeys`): token
 * and event signing, the cookie HMAC and data at rest.
 */
export const STANDARD_REALM_KEY_PURPOSES = Object.freeze([
  'token_signing',
  'event_signing',
  'cookie_hmac',
  'data_at_rest',
] as const satisfies readonly KeyPurpose[]);

/** Whether `value` names a key purpose. */
export function isKeyPurpose(value: string): value is KeyPurpose {
  return Object.hasOwn(KEY_PURPOSES, value);
}

/** The rules of `purpose`. */
export function getKeyPurpose(purpose: KeyPurpose): KeyPurposeDefinition {
  return KEY_PURPOSES[purpose];
}

/**
 * Every algorithm the second key of one of `definition`'s hybrid pairs may
 * have: {@link KeyPurposeDefinition.hybridCompanions}, or the default
 * companion alone. Empty for a purpose without hybrid pairs.
 */
export function hybridCompanionsOf(
  definition: KeyPurposeDefinition
): readonly KeyAlgorithm[] {
  if (definition.hybridCompanions !== undefined)
    return definition.hybridCompanions;
  return definition.hybridCompanion === undefined
    ? []
    : [definition.hybridCompanion];
}

/**
 * Whether `algorithm` is one a hybrid pair's second key of `definition` may
 * have: a key of it is created only with a key of the purpose's default
 * algorithm, never on its own, and it rotates with that key.
 */
export function isHybridCompanion(
  definition: KeyPurposeDefinition,
  algorithm: string
): boolean {
  return (hybridCompanionsOf(definition) as readonly string[]).includes(
    algorithm
  );
}

/**
 * Whether `algorithm` is the hash-based key of one of `definition`'s hybrid
 * sets ({@link KeyPurposeDefinition.hashBasedCompanion}, #1248): created only
 * with a key of a lead algorithm and its ML-DSA key, never on its own.
 */
export function isHashBasedCompanion(
  definition: KeyPurposeDefinition,
  algorithm: string
): boolean {
  return (
    definition.hashBasedCompanion !== undefined &&
    definition.hashBasedCompanion === algorithm
  );
}

/**
 * Whether `algorithm` is one of the keys a hybrid set of `definition` has
 * beside its lead key: its ML-DSA key ({@link isHybridCompanion}) or its
 * hash-based key ({@link isHashBasedCompanion}). Such a key is never created,
 * rotated or retired on its own.
 */
export function isSetCompanion(
  definition: KeyPurposeDefinition,
  algorithm: string
): boolean {
  return (
    isHybridCompanion(definition, algorithm) ||
    isHashBasedCompanion(definition, algorithm)
  );
}

/**
 * Whether a key of `algorithm` leads a hybrid set of `definition` (ADR-022
 * §5, #1235): the purpose pairs its keys, and `algorithm` is one of its
 * classical algorithms, not a set's partner. For `token_signing` and
 * `event_signing` that is EdDSA, ES384 and RS256: each classical key gets
 * partners of its own, and its set is generated, published, rotated and
 * retired together. The lead algorithms ({@link leadAlgorithmsOf}) are one
 * key place among them; RS256 is a place of its own, beside it.
 */
export function leadsHybridSet(
  definition: KeyPurposeDefinition,
  algorithm: string
): boolean {
  return (
    hybridCompanionsOf(definition).length > 0 &&
    (definition.algorithms as readonly string[]).includes(algorithm) &&
    !isSetCompanion(definition, algorithm)
  );
}

/** The one hash-based parameter set a hybrid set takes (ADR-022). */
const HASH_BASED_SET_ALGORITHM: KeyAlgorithm = 'SLH-DSA-SHA2-128f';

/**
 * Whether `SIGNING_ALGORITHM_MODE` names the hash-based set (#1248), read from
 * the ordered list it enables (`SIGNING_ALGORITHM_MODES` in
 * `@qauth-labs/server-config`): a mode that names it lists
 * `SLH-DSA-SHA2-128f` right after the ML-DSA set it names; every other mode
 * with an ML-DSA set lists it last, so that a realm keeps signing and
 * verifying the sets it has. Then a realm's new hybrid sets get an SLH-DSA key.
 */
export function namesHashBasedSet(
  enabledSignatureAlgorithms: readonly string[]
): boolean {
  const firstMlDsa = enabledSignatureAlgorithms.findIndex((algorithm) =>
    algorithm.startsWith('ML-DSA-')
  );
  return (
    firstMlDsa >= 0 &&
    enabledSignatureAlgorithms[firstMlDsa + 1] === HASH_BASED_SET_ALGORITHM
  );
}

/**
 * The algorithms that stand in for `definition`'s default algorithm:
 * {@link KeyPurposeDefinition.leadAlgorithms}, or the default algorithm
 * alone.
 */
export function leadAlgorithmsOf(
  definition: KeyPurposeDefinition
): readonly KeyAlgorithm[] {
  return definition.leadAlgorithms ?? [definition.defaultAlgorithm];
}

/**
 * Whether `algorithm` is one of `definition`'s lead algorithms
 * ({@link leadAlgorithmsOf}): with hybrid signing on and a purpose that has
 * hybrid companions, a new key of it leads a pair.
 */
export function isLeadAlgorithm(
  definition: KeyPurposeDefinition,
  algorithm: string
): boolean {
  return (leadAlgorithmsOf(definition) as readonly string[]).includes(
    algorithm
  );
}

/**
 * Whether keys of `a` and `b` take one place in a realm (#1198, #1245): the
 * same algorithm, two hybrid companions of the purpose (ML-DSA-65 and
 * ML-DSA-87), or two of its lead algorithms (EdDSA and ES384). A realm holds
 * one active key and one next key per place.
 */
export function shareKeyPlace(
  definition: KeyPurposeDefinition,
  a: string,
  b: string
): boolean {
  if (a === b) return true;
  if (isHybridCompanion(definition, a) && isHybridCompanion(definition, b))
    return true;
  return (
    (definition.leadAlgorithms?.length ?? 0) > 1 &&
    isLeadAlgorithm(definition, a) &&
    isLeadAlgorithm(definition, b)
  );
}

/**
 * The algorithm a new key of `definition` gets when the caller names none
 * (#1245): the first of its lead algorithms that `enabledSignatureAlgorithms`
 * lists, which puts the algorithm `SIGNING_ALGORITHM_MODE` names first
 * (`SIGNING_ALGORITHM_MODES` in `@qauth-labs/server-config`), so an
 * `ecdsa-p384` deployment's new token and event keys are ES384. The purpose's
 * {@link KeyPurposeDefinition.defaultAlgorithm} when it has one lead
 * algorithm, or the mode lists none of them.
 */
export function defaultAlgorithmOf(
  definition: KeyPurposeDefinition,
  enabledSignatureAlgorithms: readonly string[]
): KeyAlgorithm {
  const leads = leadAlgorithmsOf(definition);
  if (leads.length < 2) return definition.defaultAlgorithm;
  const chosen = enabledSignatureAlgorithms.find((algorithm) =>
    (leads as readonly string[]).includes(algorithm)
  );
  return (chosen as KeyAlgorithm | undefined) ?? definition.defaultAlgorithm;
}

/**
 * The algorithm of the second key of a new hybrid pair of `definition` when
 * the caller names none and the realm has no pair to keep (#1245): the first
 * of its hybrid companions that `enabledSignatureAlgorithms` lists, which puts
 * the ML-DSA set `SIGNING_ALGORITHM_MODE` names first (ML-DSA-87 under
 * `ecdsa-p384+ml-dsa-87`). The purpose's
 * {@link KeyPurposeDefinition.hybridCompanion} when the mode lists none.
 */
export function defaultCompanionOf(
  definition: KeyPurposeDefinition,
  enabledSignatureAlgorithms: readonly string[]
): KeyAlgorithm | undefined {
  const companions = hybridCompanionsOf(definition);
  const chosen = enabledSignatureAlgorithms.find((algorithm) =>
    (companions as readonly string[]).includes(algorithm)
  );
  return (
    (chosen as KeyAlgorithm | undefined) ??
    definition.hybridCompanion ??
    companions[0]
  );
}

/**
 * The purposes whose keys an emergency retirement retires: the ones that sign
 * the realm's tokens, whose `kid` every verify site checks the denylist for.
 */
export const RETIRABLE_KEY_PURPOSES = Object.freeze([
  'token_signing',
  'ml_dsa_token_signing',
] as const satisfies readonly KeyPurpose[]);

/** A purpose of {@link RETIRABLE_KEY_PURPOSES}. */
export type RetirableKeyPurpose = (typeof RETIRABLE_KEY_PURPOSES)[number];

/** Whether an emergency retirement retires keys of `purpose`. */
export function isRetirableKeyPurpose(
  purpose: string
): purpose is RetirableKeyPurpose {
  return (RETIRABLE_KEY_PURPOSES as readonly string[]).includes(purpose);
}
