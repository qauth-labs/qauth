import {
  isKeyPurpose,
  KEY_PURPOSES,
  keyPlacesOf,
  keyRotationSettingsFromDays,
  type PlannedKeyRotation,
  plannedKeyRotation,
  realmJwksOf,
  type ResolvedKeyRotationSettings,
  resolveKeyRotationSettings,
  shareKeyPlace,
} from '@qauth-labs/fastify-plugin-signer';
import { z } from 'zod';

import { rfc3339, rfc3339OrNull } from '../../api-conventions/time';
import { RealmKeyConflictError } from '../../helpers/realm-key-errors';
import {
  type RealmSessionSettings,
  realmSessionSettings,
  seenSinceOf,
} from '../../helpers/realm-session-settings';
import {
  type KeyServer,
  type KeyTransaction,
  type RealmKeyMetadata,
  type RealmKeyState,
  retiredWith,
  rotatedWith,
  rotates,
} from './key-state';

/**
 * WHAT THE ADMIN API SHOWS OF A REALM'S KEYS (ADR-019 Decision 9, ADR-020 §3
 * and its Appendix, issue #1510).
 *
 * Everything here is computed from a key's metadata: its `kid`, purpose,
 * algorithm, state and dates. The admin role reads no more than that
 * (`realmPublicKeys.listMetadata`, a database function that names no column of
 * a key's material), so a process that serves the admin API without the signer
 * shows the same, and holds no private key.
 *
 * - **The next rotation** is what the scheduled rotation will do
 *   (`plannedKeyRotation` of the key library): when the next key is published,
 *   and when it signs at the earliest.
 * - **What a retirement ends** is what the retirement itself computes
 *   (`planKeyRetirement`): the keys that go with the one named, and since when
 *   they signed. The sessions and refresh tokens used since then end with them.
 * - **The JWKS** is the set the realm's `jwks_uri` serves, built from the
 *   published keys as that endpoint builds it, read now rather than from a cache.
 */

/** The deployment's settings the key pages show and compute with. */
export interface KeySettings extends RealmSessionSettings {
  readonly rotation: ResolvedKeyRotationSettings;
  /** The windows as the deployment names them, in days. */
  readonly periodDays: number;
  readonly prepublishDays: number;
  readonly retiredRetentionDays: number;
  /** `HYBRID_SIGNING_ENABLED`. */
  readonly hybridSigning: boolean;
  /** `SIGNING_ALGORITHM_MODE`. */
  readonly algorithmMode: string;
}

/** The settings of this process, which every node of the deployment shares (#499). */
export async function keySettings(): Promise<KeySettings> {
  // Read when a call needs them, not when the module loads: the operation
  // registry imports it, and the environment is read and checked at import.
  const { env } = await import('../../../config/env');
  const days = {
    periodDays: env.KEY_ROTATION_PERIOD_DAYS,
    prepublishDays: env.KEY_PREPUBLISH_DAYS,
    retiredRetentionDays: env.KEY_RETIRED_RETENTION_DAYS,
  };
  return {
    rotation: resolveKeyRotationSettings(
      keyRotationSettingsFromDays({
        ...days,
        ...(env.KEY_ROTATION_TEST_DAY_SECONDS === undefined
          ? {}
          : { dayMs: env.KEY_ROTATION_TEST_DAY_SECONDS * 1000 }),
      })
    ),
    ...days,
    hybridSigning: env.HYBRID_SIGNING_ENABLED,
    algorithmMode: env.SIGNING_ALGORITHM_MODE,
    ...(await realmSessionSettings()),
  };
}

const timestamp = z.iso.datetime();

/** One key of a realm. Never its material. */
export const adminRealmKeySchema = z
  .object({
    kid: z
      .string()
      .meta({ description: 'The key id: the kid of the tokens it signs.' }),
    algorithm: z.string().meta({
      description: "The key's algorithm, such as ES384 or ML-DSA-87.",
    }),
    status: z.enum(['next', 'active', 'retired', 'compromised']).meta({
      description:
        'next: published and waiting, it signs nothing yet. active: it signs or encrypts. retired: it signs no more, and still verifies or decrypts until unpublishAt. compromised: retired in an emergency, out of the JWKS, and nothing it signed is accepted.',
    }),
    setId: z.uuid().nullable().meta({
      description:
        'The hybrid set the key belongs to: keys of one set sign together and rotate together. null for a key outside any set.',
    }),
    owner: z.string().nullable().meta({
      description:
        'What a key that is not the whole realm’s belongs to: one webhook subscription, sign-in provider or upstream app; null for a key of the realm.',
    }),
    createdAt: timestamp,
    publishAt: timestamp.nullable().meta({
      description:
        'When its public half is published; null for a key that never is.',
    }),
    activateAt: timestamp.nullable().meta({
      description:
        'When it started, or starts, to sign or encrypt; null for a next key whose moment is not fixed yet.',
    }),
    retireAt: timestamp
      .nullable()
      .meta({ description: 'When it stopped, or stops, signing.' }),
    unpublishAt: timestamp.nullable().meta({
      description:
        'When a retired key leaves the JWKS and stops verifying or decrypting; null while it is not retired, and for one that is kept with no end.',
    }),
    compromisedAt: timestamp.nullable().meta({
      description: 'When it was retired in an emergency.',
    }),
  })
  .meta({ id: 'AdminRealmKey' });

/** The next scheduled rotation of one of a purpose's active keys. */
export const adminKeyRotationPlanSchema = z
  .object({
    activeKids: z.array(z.string()).meta({
      description:
        'The keys that sign now and are replaced: one key, or a whole hybrid set.',
    }),
    nextKids: z.array(z.string()).meta({
      description:
        'The next keys that wait already; empty while the rotation has not begun.',
    }),
    publishAt: timestamp.meta({
      description:
        'When the next keys were, or are to be, created and published.',
    }),
    signsAt: timestamp.meta({
      description:
        'The earliest moment the next keys sign in place of the active ones. The rotation job makes the switch at its first run after it.',
    }),
  })
  .meta({ id: 'AdminKeyRotationPlan' });

/** One purpose and the realm's keys for it. */
export const adminKeyPurposeSchema = z
  .object({
    purpose: z
      .string()
      .meta({ description: 'What the keys are for, such as token_signing.' }),
    description: z.string(),
    published: z.boolean().meta({
      description:
        'Whether the public halves are published, so a verifier outside QAuth has them.',
    }),
    automaticRotation: z.boolean().meta({
      description:
        'Whether the keys are replaced on the rotation schedule, and so whether keys.rotate takes one.',
    }),
    rotations: z.array(adminKeyRotationPlanSchema).meta({
      description:
        'The next planned rotation of each active key; empty for a purpose nothing rotates on a schedule.',
    }),
    keys: z.array(adminRealmKeySchema).meta({
      description:
        'active first, then next, retired and compromised, the newest first in each.',
    }),
  })
  .meta({ id: 'AdminKeyPurpose' });

/** A realm's JWKS, as its jwks_uri serves it. */
const adminRealmJwksSchema = z
  .object({
    keys: z.array(
      z.looseObject({
        kty: z.string(),
        kid: z.string().optional(),
        alg: z.string().optional(),
        use: z.string().optional(),
      })
    ),
  })
  .meta({
    id: 'AdminRealmJwks',
    description:
      "The realm's JWK Set as its jwks_uri serves it: public keys only.",
  });

/** Whether the realm signs hybrid tokens. */
const adminHybridSigningSchema = z
  .object({
    enabled: z.boolean().meta({
      description:
        'HYBRID_SIGNING_ENABLED: whether tokens carry a post-quantum signature too.',
    }),
    algorithmMode: z.string().meta({
      description:
        'SIGNING_ALGORITHM_MODE: the key set a realm’s new token keys get.',
    }),
    tokenAlgorithms: z.array(z.string()).meta({
      description: "The algorithms of the realm's active token_signing keys.",
    }),
  })
  .meta({
    id: 'AdminHybridSigning',
    description:
      'The hybrid-signing state. Read only: both switches are deployment settings, set in the environment.',
  });

/** What `keys.list` answers. */
export const adminRealmKeysSchema = z
  .object({
    purposes: z.array(adminKeyPurposeSchema).meta({
      description: 'Every purpose the realm holds a key for.',
    }),
    jwks: adminRealmJwksSchema,
    hybridSigning: adminHybridSigningSchema,
    rotationSettings: z
      .object({
        periodDays: z.int().meta({ description: 'KEY_ROTATION_PERIOD_DAYS.' }),
        prepublishDays: z.int().meta({ description: 'KEY_PREPUBLISH_DAYS.' }),
        retiredRetentionDays: z
          .int()
          .meta({ description: 'KEY_RETIRED_RETENTION_DAYS.' }),
      })
      .meta({
        id: 'AdminKeyRotationSettings',
        description:
          'The windows of the rotation schedule, which the deployment sets.',
      }),
  })
  .meta({ id: 'AdminRealmKeys' });

/** What retiring a key would end. */
export const adminKeyRetirementImpactSchema = z
  .object({
    kids: z.array(z.string()).meta({
      description:
        'The keys that go: the one named, and the rest of its hybrid set.',
    }),
    replaced: z.boolean().meta({
      description:
        'Whether a new key signs in their place at once: true when one of them is the active key.',
    }),
    signedSince: timestamp.nullable().meta({
      description:
        'The earliest moment one of them may have signed. null when none ever signed: then no session ends.',
    }),
    sessions: z.int().min(0).meta({
      description: 'The live sessions used since then, which end.',
    }),
    refreshFamilies: z.int().min(0).meta({
      description:
        'The sign-ins whose refresh tokens were created or used since then, which are revoked.',
    }),
  })
  .meta({
    id: 'AdminKeyRetirementImpact',
    description:
      'What retiring the key would end now: every token it signed is refused, whatever its expiry, and the sessions and refresh tokens used since it began to sign end. The counts move while people sign in.',
  });

/** What `keys.get` answers: one key, and what an operation on it would do. */
export const adminRealmKeyDetailSchema = adminRealmKeySchema
  .extend({
    purpose: z.string(),
    rotation: adminKeyRotationPlanSchema.nullable().meta({
      description:
        'The next planned rotation the key takes part in; null for a key that signs no more and for one nothing rotates on a schedule.',
    }),
    rotatable: z
      .boolean()
      .meta({ description: 'Whether keys.rotate takes the key as it stands.' }),
    retirement: adminKeyRetirementImpactSchema.nullable().meta({
      description:
        'What keys.retire would end; null for a key it does not take: one of another purpose than token_signing, or one compromised already.',
    }),
  })
  .meta({ id: 'AdminRealmKeyDetail' });

export type AdminRealmKey = z.infer<typeof adminRealmKeySchema>;
export type AdminKeyRotationPlan = z.infer<typeof adminKeyRotationPlanSchema>;
export type AdminKeyPurpose = z.infer<typeof adminKeyPurposeSchema>;
export type AdminRealmKeys = z.infer<typeof adminRealmKeysSchema>;
export type AdminRealmKeyDetail = z.infer<typeof adminRealmKeyDetailSchema>;

/** One key, as the admin API shows it: member by member, so nothing else ever shows. */
export function adminRealmKeyOf(key: RealmKeyMetadata): AdminRealmKey {
  return {
    kid: key.kid,
    algorithm: key.algorithm,
    status: key.status,
    setId: key.pairId,
    owner: key.scopeId,
    createdAt: rfc3339(key.createdAt),
    publishAt: rfc3339OrNull(key.publishAt),
    activateAt: rfc3339OrNull(key.activateAt),
    retireAt: rfc3339OrNull(key.retireAt),
    unpublishAt: rfc3339OrNull(key.unpublishAt),
    compromisedAt: rfc3339OrNull(key.compromisedAt),
  };
}

/** The key and the rest of its hybrid set among `keys`, those of one status. */
function setOf(
  key: RealmKeyMetadata,
  keys: readonly RealmKeyMetadata[]
): readonly RealmKeyMetadata[] {
  if (key.pairId === null) return [key];
  return [
    key,
    ...keys.filter(
      (other) =>
        other.kid !== key.kid &&
        other.pairId === key.pairId &&
        other.status === key.status
    ),
  ];
}

/** A planned rotation, with the active keys it replaces. */
interface PurposeRotation {
  readonly active: readonly RealmKeyMetadata[];
  readonly plan: PlannedKeyRotation;
}

/**
 * The planned rotation of each active key, or hybrid set, among `keys`, the
 * realm's keys of `purpose`.
 */
function rotationsOf(
  purpose: string,
  keys: readonly RealmKeyMetadata[],
  settings: KeySettings,
  now: number
): PurposeRotation[] {
  if (!rotates(purpose)) return [];
  const found: PurposeRotation[] = [];
  const counted = new Set<string>();
  for (const algorithm of keyPlacesOf(KEY_PURPOSES[purpose])) {
    const plan = plannedKeyRotation({
      purpose,
      algorithm,
      keys,
      settings: settings.rotation,
      hybridSigning: settings.hybridSigning,
      now,
    });
    if (plan === null) continue;
    // `plannedKeyRotation` answers only for a place with one active key: the
    // first active key of a place not taken yet, with its set.
    const lead = keys.find(
      (key) =>
        key.status === 'active' &&
        !counted.has(key.kid) &&
        shareKeyPlace(KEY_PURPOSES[purpose], algorithm, key.algorithm)
    );
    if (lead === undefined) continue;
    const active = setOf(lead, keys);
    for (const key of active) counted.add(key.kid);
    found.push({ active, plan });
  }
  return found;
}

function rotationPlanOf({
  active,
  plan,
}: PurposeRotation): AdminKeyRotationPlan {
  return {
    activeKids: active.map((key) => key.kid),
    nextKids: plan.next.map((key) => key.kid),
    publishAt: rfc3339(plan.publishAt),
    signsAt: rfc3339(plan.switchAt),
  };
}

const STATUS_ORDER: Readonly<Record<RealmKeyMetadata['status'], number>> =
  Object.freeze({
    active: 0,
    next: 1,
    retired: 2,
    compromised: 3,
  });

/** Active first, then next, retired and compromised; the newest first in each. */
function byStatus(a: RealmKeyMetadata, b: RealmKeyMetadata): number {
  return (
    STATUS_ORDER[a.status] - STATUS_ORDER[b.status] ||
    b.createdAt - a.createdAt ||
    (a.kid < b.kid ? -1 : a.kid > b.kid ? 1 : 0)
  );
}

/** What `keys.list` answers of the realm, read in `tx`. */
export async function readRealmKeys(
  server: KeyServer,
  realmId: string,
  settings: KeySettings,
  now: number,
  tx?: KeyTransaction
): Promise<AdminRealmKeys> {
  const keys = await server.repositories.realmPublicKeys.listMetadata(
    realmId,
    tx
  );
  const published = await server.repositories.realmPublicKeys.listByRealm(
    realmId,
    tx
  );
  const held = new Set(keys.map((key) => key.purpose));
  // The purposes in the key library's order, then any this release does not know.
  const purposes = [
    ...Object.keys(KEY_PURPOSES).filter((purpose) => held.has(purpose)),
    ...[...held].filter((purpose) => !isKeyPurpose(purpose)).sort(),
  ];
  return {
    purposes: purposes.map((purpose): AdminKeyPurpose => {
      const definition = isKeyPurpose(purpose)
        ? KEY_PURPOSES[purpose]
        : undefined;
      const ofPurpose = keys.filter((key) => key.purpose === purpose);
      return {
        purpose,
        description: definition?.description ?? '',
        published: definition?.published ?? false,
        automaticRotation: rotates(purpose),
        rotations: rotationsOf(purpose, ofPurpose, settings, now).map(
          rotationPlanOf
        ),
        keys: [...ofPurpose].sort(byStatus).map(adminRealmKeyOf),
      };
    }),
    jwks: {
      keys: realmJwksOf(published, now).keys.map((jwk) => ({
        ...jwk,
        kty: String(jwk.kty),
      })),
    },
    hybridSigning: {
      enabled: settings.hybridSigning,
      algorithmMode: settings.algorithmMode,
      tokenAlgorithms: keys
        .filter(
          (key) => key.purpose === 'token_signing' && key.status === 'active'
        )
        .map((key) => key.algorithm)
        .sort(),
    },
    rotationSettings: {
      periodDays: settings.periodDays,
      prepublishDays: settings.prepublishDays,
      retiredRetentionDays: settings.retiredRetentionDays,
    },
  };
}

/** `value()`, or `null` where the keys do not allow the operation. */
function unlessConflict<T>(value: () => T): T | null {
  try {
    return value();
  } catch (error) {
    if (error instanceof RealmKeyConflictError) return null;
    throw error;
  }
}

/** What `keys.get` answers of the key, read in `tx`. */
export async function readRealmKeyDetail(
  server: KeyServer,
  realmId: string,
  state: RealmKeyState,
  settings: KeySettings,
  now: number,
  tx?: KeyTransaction
): Promise<AdminRealmKeyDetail> {
  const { key, keys } = state;
  const rotation = rotationsOf(key.purpose, keys, settings, now).find(
    ({ active, plan }) =>
      active.some((other) => other.kid === key.kid) ||
      plan.next.some((other) => other.kid === key.kid)
  );
  const outlook = unlessConflict(() => retiredWith(state, now));
  const since = outlook?.signedSince ?? null;
  const [sessions, refreshFamilies] =
    since === null
      ? [0, 0]
      : [
          await server.repositories.sessions.countLiveForRealm(
            realmId,
            {
              now,
              defaultMaxLifespanMs: settings.defaultMaxLifespanSeconds * 1000,
              // As the sign-out itself counts a use written an interval late.
              activeSince: seenSinceOf(since, settings) ?? undefined,
            },
            tx
          ),
          await server.repositories.refreshTokens.countFamiliesOfRealmActiveSince(
            realmId,
            since,
            now,
            tx
          ),
        ];
  return {
    ...adminRealmKeyOf(key),
    purpose: key.purpose,
    rotation: rotation === undefined ? null : rotationPlanOf(rotation),
    rotatable: unlessConflict(() => rotatedWith(state)) !== null,
    retirement:
      outlook === null
        ? null
        : {
            kids: outlook.retiring.map((retired) => retired.kid),
            replaced: outlook.replaced,
            signedSince: rfc3339OrNull(outlook.signedSince),
            sessions,
            refreshFamilies,
          },
  };
}
