import { z } from 'zod';

import { defineEventType } from '../definition';
import { extensibleEnum } from '../envelope';
import { QAUTH_KEK_ROTATED, QAUTH_KEY_EMERGENCY_RETIRED } from '../ssf-mapping';
import { operationApprovals } from './admin';
import { FIRST_RELEASE, recordId } from './fields';

/**
 * The realm's keys (ADR-019 Decision 9). A rotation is routine and records no
 * security event; an emergency retirement does, on every event route, so a
 * verifier outside QAuth drops the key before its JWKS cache expires.
 * Emergency retirement itself is #551, which emits this type; #540 defines it
 * and its SSF event first, so the event exists before the operation does.
 *
 * The scheduled rotation (#542) records each of its steps as an admin event,
 * in the step's transaction: the realm's audit trail shows when each key was
 * created, switched to and retired, by QAuth itself (actor `system`). A
 * rotation an admin starts before it is due (`keys.rotate`, #1510) records the
 * next key the same way, with the admin as its actor.
 *
 * A KEK rotation run on a host that holds both KEKs (`auth-server:keys:rewrap`,
 * #545) approves itself, as an emergency retirement from the host does, so
 * it is announced on every event route too (#1137): whoever holds the host
 * and the KEK stands outside the approval rule only on the condition that
 * each use is recorded and announced (ADR-019 Decision 7).
 */

/**
 * The key purposes whose public keys QAuth publishes (`published` in
 * `@qauth-labs/server-keys`' purpose table): the keys a verifier outside
 * QAuth may hold. Retiring a key nobody outside sees, such as the
 * data-at-rest key, is no event a receiver can act on, and naming it would
 * tell every receiver of the realm about QAuth's internal keys.
 */
export const PUBLISHED_KEY_PURPOSES = [
  'token_signing',
  'ml_dsa_token_signing',
  'event_signing',
  'federation_entity',
  'trust_anchor',
  'oid4vp_request_signing',
  'oid4vp_response_encryption',
  'upstream_client_assertion',
] as const;

export const keyEmergencyRetired = defineEventType({
  name: 'key.emergency_retired',
  version: 1,
  rc: 0,
  title: 'Key retired in an emergency',
  description:
    'An operator or an admin retired a published key of the realm that may be compromised (ADR-019 Decision 9): it left the JWKS at once, no verifier in the auth server accepts it, and a new key took its place. A key QAuth does not publish, such as the data-at-rest key, is not recorded as this type.',
  category: 'admin',
  severity: 'critical',
  since: FIRST_RELEASE,
  data: z.strictObject({
    keyId: z
      .string()
      .min(1)
      .max(255)
      .describe('The `kid` of the retired key. Never the key itself.'),
    purpose: extensibleEnum(PUBLISHED_KEY_PURPOSES).describe(
      'What the key was for, one of the purposes whose keys QAuth publishes, such as `token_signing` or `event_signing`. The set may grow in a minor release.'
    ),
    approvals: operationApprovals(
      'an operator retired the key with the break-glass command on the server host'
    ),
  }),
  security: true,
  ssf: {
    event: QAUTH_KEY_EMERGENCY_RETIRED,
    subject: 'key',
    members: { kid: { data: 'keyId' }, purpose: { data: 'purpose' } },
  },
  ssfNote:
    "Recorded once per retired `kid` by the emergency retirement (`auth-server:keys:retire`, #551, and the admin API's `keys.retire`, #1510): retiring one key of a hybrid pair retires both, and sends two events. A receiver that caches the realm's JWKS drops the key on it, without waiting for its cache to expire.",
});

/**
 * The longest KEK reference (`MAX_KEK_REF_LENGTH` of `@qauth-labs/server-keys`,
 * whose tests check that the two agree).
 */
export const KEK_REF_MAX_LENGTH = 1024;

/** The longest operating-system user name a host security operation records. */
const OPERATING_SYSTEM_USER_MAX_LENGTH = 255;

const kekRefSchema = (description: string) =>
  z.string().min(1).max(KEK_REF_MAX_LENGTH).describe(description);

export const keyKekRotated = defineEventType({
  name: 'key.kek_rotated',
  version: 1,
  rc: 0,
  title: 'Key encryption key rotation started',
  description:
    "An operator started a KEK rotation on a host that holds both KEKs, with `auth-server:keys:rewrap` (ADR-019 Decisions 7 and 9): the run re-wraps every stored key's data key from the old KEK to the new one. The command approves its own run, as whoever holds the host and both KEKs stands outside the approval rule, so every run is announced: once in every realm that holds a stored key, in the transaction that uses the run's approval up and writes its admin audit rows, before any key moves. It announces the run, not its end: a run may stop part way, and only the command's report of the stored keys per KEK reference says whether the old KEK still holds any. A run whose event cannot be written moves no key. No published key changes. A rotation that admins approve through the admin API is recorded as that operation's admin event, not as this type.",
  category: 'admin',
  severity: 'critical',
  since: 'v0.2.11',
  data: z.strictObject({
    fromKekRef: kekRefSchema(
      "The `kek_ref` of the old KEK, which the keys move from: for the default provider the first 8 bytes of the KEK's SHA-256 in hex, for a key service adapter its key and version. Never the KEK."
    ),
    toKekRef: kekRefSchema(
      'The `kek_ref` of the new KEK, which the keys move to: the KEK the host wraps under. Never the KEK.'
    ),
    operatingSystemUser: z
      .string()
      .min(1)
      .max(OPERATING_SYSTEM_USER_MAX_LENGTH)
      .describe(
        "The operating-system user that ran the command, as the host names it: the envelope's `actor.id` too. Each realm's admin audit log records it with the run."
      ),
    approvalId: recordId(
      'The id of the approval the command made on the host for its own run, used once. The admin audit row of the run carries it as its trace id in every realm, so the rows and events of one run are found together.'
    ),
  }),
  security: true,
  ssf: {
    event: QAUTH_KEK_ROTATED,
    subject: 'realm',
    members: {
      from_kek_ref: { data: 'fromKekRef' },
      to_kek_ref: { data: 'toKekRef' },
      operating_system_user: { data: 'operatingSystemUser' },
    },
  },
  ssfNote:
    'Recorded once per realm that holds a stored key, for each run of `auth-server:keys:rewrap` (#1137). Every stream of the realm that requested the event receives it. A receiver has no key to drop: the event says that the host operator acted outside the approval rule.',
});

/**
 * The purposes whose keys the scheduled rotation replaces (`rotation: automatic`
 * and not scoped in `@qauth-labs/server-keys`' purpose table): published ones
 * and the ones QAuth keeps to itself alike, as an admin event goes to the
 * realm's audit trail and not to a security event receiver.
 */
export const ROTATING_KEY_PURPOSES = [
  'token_signing',
  'ml_dsa_token_signing',
  'event_signing',
  'oid4vp_response_encryption',
  'data_at_rest',
  'cookie_hmac',
  'agent_wrap',
] as const;

/** The algorithms a rotating key may have (`KEY_ALGORITHMS` in `@qauth-labs/server-keys`). */
export const ROTATING_KEY_ALGORITHMS = [
  'EdDSA',
  'ES384',
  'RS256',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
  'ECDH-ES',
  'A256GCM',
  'HS256',
] as const;

/**
 * The most keys one rotation step names: a hybrid set, of two keys or of
 * three with its hash-based key (#1248), and a key beside it.
 */
const ROTATION_KEYS_MAX = 4;

const rotatedKeySchema = z
  .strictObject({
    keyId: z
      .string()
      .min(1)
      .max(255)
      .describe('The `kid` of the key. Never the key itself.'),
    algorithm: extensibleEnum(ROTATING_KEY_ALGORITHMS).describe(
      "The key's algorithm, such as `EdDSA` or `ES384`, `ML-DSA-65` or `ML-DSA-87` for the second key of a hybrid set, `SLH-DSA-SHA2-128f` for its hash-based third key, or `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` for a key of plain ML-DSA tokens. The set may grow in a minor release."
    ),
  })
  .describe('One key of the step.');

const rotatingPurposeSchema = extensibleEnum(ROTATING_KEY_PURPOSES).describe(
  'What the keys are for, one of the purposes the rotation replaces on a schedule, such as `token_signing` or `cookie_hmac`. The set may grow in a minor release.'
);

export const keyNextCreated = defineEventType({
  name: 'key.next_created',
  version: 1,
  rc: 0,
  title: 'Next key created',
  description:
    "The scheduled key rotation, or an admin who started one before it was due, created the realm's next key for a purpose (ADR-019 Decision 9): a published key is in its JWKS from now on (the realm's, or the SSF transmitter's for an event signing key) but signs nothing yet, and the key it will replace keeps signing. Emitted in the transaction that stores the key.",
  category: 'admin',
  severity: 'info',
  since: 'v0.2.5',
  data: z.strictObject({
    purpose: rotatingPurposeSchema,
    created: z
      .array(rotatedKeySchema)
      .min(1)
      .max(ROTATION_KEYS_MAX)
      .describe('The new keys: one key, or every key of a hybrid set.'),
    activatesAt: z.iso
      .datetime()
      .describe(
        'The earliest moment the new keys may sign, as an RFC 3339 time in UTC: once the active key has served its period, unless an admin started the rotation before that, and the new keys have been published for the pre-publication window, and, for a cookie key, once the cookie key retired before it has left its retention. The switch itself is recorded as `key.rotated`.'
      ),
    approvals: operationApprovals('the scheduled rotation created the key'),
  }),
});

export const keyRotated = defineEventType({
  name: 'key.rotated',
  version: 1,
  rc: 0,
  title: 'Key rotated',
  description:
    'The scheduled key rotation switched a purpose of the realm to its next key (ADR-019 Decision 9): from `activatesAt` the new keys sign and the old keys only verify or decrypt, until `retainedUntil`. Emitted in the transaction that writes the switch, which takes effect a little later so every node learns of the new keys first.',
  category: 'admin',
  severity: 'info',
  since: 'v0.2.5',
  data: z.strictObject({
    purpose: rotatingPurposeSchema,
    activated: z
      .array(rotatedKeySchema)
      .min(1)
      .max(ROTATION_KEYS_MAX)
      .describe(
        'The keys that sign from `activatesAt`: one key, or every key of a hybrid set.'
      ),
    retired: z
      .array(rotatedKeySchema)
      .min(1)
      .max(ROTATION_KEYS_MAX)
      .describe('The keys that stop signing at `activatesAt`.'),
    activatesAt: z.iso
      .datetime()
      .describe(
        'When the new keys start to sign and the old ones stop, as an RFC 3339 time in UTC.'
      ),
    retainedUntil: z.iso
      .datetime()
      .optional()
      .describe(
        'When the retired keys leave the JWKS and the verification set, or stop verifying cookies or decrypting stored data, as an RFC 3339 time in UTC. Absent when they are kept with no end, as a data-at-rest key is while a ciphertext it sealed may still be stored.'
      ),
  }),
});

export const KEY_EVENT_TYPES = [
  keyEmergencyRetired,
  keyKekRotated,
  keyNextCreated,
  keyRotated,
] as const;
