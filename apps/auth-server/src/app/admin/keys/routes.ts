import {
  KeyChangeRefusedError,
  type KeyPurpose,
  type KeyRetirementRecord,
  type KeyRotationNowRecord,
  type NextKeyCreatedStep,
  type ScheduledKeyRotation,
} from '@qauth-labs/fastify-plugin-signer';
import {
  BadRequestError,
  NotFoundError,
  PreconditionFailedError,
  TemporarilyUnavailableError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ifMatchHeadersSchema } from '../../api-conventions/conditional-requests';
import { rfc3339, rfc3339OrNull } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { invalidateKeyDenylist } from '../../helpers/key-denylist';
import { KEY_EMERGENCY_RETIRED_EVENT } from '../../helpers/key-retirement';
import { RealmKeyConflictError } from '../../helpers/realm-key-errors';
import type { RealmSignOut } from '../../helpers/realm-sign-out';
import { emitUserEvent } from '../../helpers/user-events';
import {
  KEY_NEXT_CREATED_EVENT,
  nextCreatedData,
} from '../../jobs/key-rotation';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
  requestAuthorizedOperation,
} from '../pipeline';
import {
  adminRealmSessionRevocationOf,
  adminRealmSessionRevocationSchema,
} from '../sessions/sessions';
import { createSignOutRunner, startRealmSignOut } from '../sessions/sign-out';
import {
  approvedKeyRetirement,
  approvedKeyRotation,
  type UnmovedCheck,
} from './approved-key-operation';
import { readRealmKey, REALM_KEY_ENTITY, realmKeyVersion } from './key-state';
import {
  adminRealmKeyDetailSchema,
  adminRealmKeysSchema,
  keySettings,
  readRealmKeyDetail,
  readRealmKeys,
} from './keys';
import { KEY_OPERATION_IDS } from './operations';
import {
  KEY_RETIREMENT_WINDOW_MS,
  KEY_RETIREMENTS_PER_HOUR,
} from './retirement-limit';

/**
 * THE KEY ROUTES OF THE ADMIN API (ADR-019 Decisions 7 and 9, issue #1510),
 * under `/admin/v1-rc.0/realms/{realmId}/keys`:
 *
 *   GET  …                  — keys.list
 *   GET  …/{kid}            — keys.get
 *   POST …/{kid}/rotate     — keys.rotate, If-Match, an approval
 *   POST …/{kid}/retire     — keys.retire, If-Match, an approval
 *
 * The reads use the keys' metadata alone, which every process of the `admin`
 * role may read. A rotation and a retirement create keys, which only a
 * process that holds the KEK can seal: they run through the signer's key
 * library in the call's own transaction, under an approval of exactly the
 * approved change (`./approved-key-operation.ts`). A process of the `admin`
 * role without the signer holds no private key and answers them 503, and the
 * approval stays unused: ADR-019 Decision 9 keeps the KEK where the signer is.
 *
 * A retirement does what the break-glass command does (`helpers/
 * key-retirement.ts`): one `key.emergency_retired` per key, the refresh
 * tokens and sessions of the realm used since the key began to sign ended,
 * and, once it committed, the `kid` denylist replaced, so every node refuses
 * the key's tokens within seconds. Its sessions end as a realm-wide sign-out
 * does, whose record the answer holds.
 */

const KEYS_PATH = '/admin/v1-rc.0/realms/:realmId/keys';

const realmParams = z.object({ realmId: pathIdSchema });
const keyParams = realmParams.extend({
  // A kid is at most 255 characters of printable ASCII; the router refuses a
  // longer path segment than its own limit first.
  kid: z
    .string()
    .min(1)
    .max(255)
    .regex(/^[\x21-\x7e]+$/)
    .meta({ description: 'The key id, as keys.list names it.' }),
});

const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const timestamp = z.iso.datetime();

const namedKeySchema = z
  .object({ kid: z.string(), algorithm: z.string() })
  .meta({ id: 'AdminNamedKey' });

/** What `keys.rotate` answers. */
export const adminKeyRotationSchema = z
  .object({
    purpose: z.string(),
    rotations: z
      .array(
        z.object({
          keys: z.array(namedKeySchema).meta({
            description: 'The next key, or every key of the next hybrid set.',
          }),
          created: z.boolean().meta({
            description:
              'Whether this call created it: false when it waited already.',
          }),
          signsAt: timestamp.meta({
            description:
              'The earliest moment it signs: once it has been published long enough.',
          }),
        })
      )
      .meta({ description: 'One entry per key, or hybrid set, that rotates.' }),
  })
  .meta({ id: 'AdminKeyRotation' });

/** What `keys.retire` answers. */
export const adminKeyRetirementSchema = z
  .object({
    retired: z.array(namedKeySchema).meta({
      description:
        'The keys that went: the one named, and the rest of its hybrid set.',
    }),
    retiredAt: timestamp,
    replacements: z.array(namedKeySchema).meta({
      description:
        'The keys that sign in their place; empty when none of them signed.',
    }),
    signedSince: timestamp.nullable(),
    sessionRevocation: adminRealmSessionRevocationSchema.nullable().meta({
      description:
        'The sign-out of the sessions used since then, which goes on after the answer: realms.sessionRevocations.get reads how far it is. null when the keys never signed.',
    }),
  })
  .meta({ id: 'AdminKeyRetirement' });

/** The operations the routes serve, each one the registry holds. */
type KeyOperations = Record<keyof typeof KEY_OPERATION_IDS, AdminOperation>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function keyOperations(fastify: FastifyInstance): KeyOperations | undefined {
  const entries = Object.entries(KEY_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const held = entries.filter(([, operation]) => operation !== undefined);
  if (held.length === 0) return undefined;
  if (held.length < entries.length) {
    throw new Error(
      'The admin operation registry holds only some key operations'
    );
  }
  return Object.fromEntries(entries) as KeyOperations;
}

/** The signer's key library on this process, or 503 when it holds no KEK. */
function keyCustody(
  request: FastifyRequest,
  operationId: string
): ScheduledKeyRotation {
  const keys = request.server.keyRotation;
  if (keys === null || keys === undefined) {
    throw new TemporarilyUnavailableError(60, {
      reason: 'signer_service_not_reachable',
      operation: operationId,
    });
  }
  return keys;
}

/**
 * A refusal of the key library, as the admin API answers it. The state was
 * read before the approval was asked for, so one of these is a key that
 * moved in the moment since, but for a purpose the library alone refuses.
 */
function keyRefusal(error: unknown, kid: string): never {
  if (!(error instanceof KeyChangeRefusedError)) throw error;
  if (error.reason === 'UNKNOWN_KEY')
    throw new NotFoundError(REALM_KEY_ENTITY, kid);
  throw error.statusCode === 409
    ? new RealmKeyConflictError(error.message)
    : new BadRequestError(error.message);
}

/** Refuses with 412 when the key or one of its purpose is no longer as it was approved. */
function unmovedSince(
  request: FastifyRequest,
  realmId: string,
  kid: string
): UnmovedCheck {
  const { operationId, stateVersion } = requestClassification(request);
  const tx = adminTransaction(request);
  return async () => {
    const state = await readRealmKey(request.server, realmId, kid, tx);
    if (realmKeyVersion(state) !== stateVersion) {
      throw new PreconditionFailedError({ operation: operationId });
    }
  };
}

const namedKey = ({
  kid,
  algorithm,
}: {
  readonly kid: string;
  readonly algorithm: string;
}) => ({
  kid,
  algorithm,
});

/** Register the routes behind the admin pipeline. */
export async function realmKeyRoutes(fastify: FastifyInstance): Promise<void> {
  const operations = keyOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const signOut = createSignOutRunner(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    KEYS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List a realm's keys",
        description:
          "The realm's keys by purpose (#1510): each one's kid, algorithm, state and dates, the hybrid set it belongs to, and for each purpose that rotates on a schedule the next planned rotation, when its next key is published and when it signs at the earliest. With them the JWKS the realm's jwks_uri serves, read now, the deployment's hybrid-signing state and its rotation windows, both read only. It answers metadata alone: never a private key, a wrapped data key or the reference of the KEK. The KEK itself is rotated on a host that holds both KEKs, with auth-server:keys:rewrap, and by no route.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        response: { 200: adminRealmKeysSchema },
      },
    },
    async (request, reply) => {
      const answer = await readRealmKeys(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        await keySettings(),
        Date.now(),
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return answer;
    }
  );

  typed.get(
    `${KEYS_PATH}/:kid`,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read one key of a realm',
        description:
          "One key of the realm (#1510), as keys.list shows it, with its next planned rotation, whether keys.rotate takes it, and what keys.retire would end now: the keys that go with it, since when they signed, and the live sessions and refresh-token families used since then. The ETag is the version keys.rotate and keys.retire take in If-Match; it moves when the key or another of its purpose changes state. A key the realm does not hold, another realm's included, is 404.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: keyParams,
        response: { 200: adminRealmKeyDetailSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const state = await readRealmKey(
        request.server,
        realmId,
        request.params.kid,
        tx
      );
      const answer = await readRealmKeyDetail(
        request.server,
        realmId,
        state,
        await keySettings(),
        Date.now(),
        tx
      );
      reply.header('etag', `"${realmKeyVersion(state)}"`);
      reply.header('cache-control', 'no-store');
      return answer;
    }
  );

  typed.post(
    `${KEYS_PATH}/:kid/rotate`,
    {
      config: { operation: operations.rotate.id },
      schema: {
        ...operationSchemaExtensions(operations.rotate),
        ...common,
        summary: 'Rotate a key before it is due',
        description:
          "Starts the rotation of an active key before its schedule does (#1510, ADR-019 Decision 9). Every active key of its purpose rotates with it, both keys of a hybrid set and each algorithm. The next key is created and published at once and signs nothing until it has been published for KEY_PREPUBLISH_DAYS; the active key signs until then, and no token or session ends. A next key that waits already is answered with created false, and no second one is made, so calling again is safe. Recorded as key.next_created with the admin as its actor. A security operation with the effect key-custody (ADR-019 Decision 7): it needs keys.security and an approval, filed with approvals.create for exactly this key; where the realm's mandatory set lists it, two admins approve. If-Match names the key's ETag, as keys.get answers it (428 without it, 412 when it moved). 409 for a key that is not active, or of a purpose no schedule rotates. 503 on a process of the admin role that does not run the signer, which alone holds the KEK a new key is sealed under; the approval stays unused. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428, 503],
        params: keyParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminKeyRotateRequest'),
        response: { 200: adminKeyRotationSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { kid } = request.params;
      const tx = adminTransaction(request);
      const keys = keyCustody(request, operations.rotate.id);
      const { key } = await readRealmKey(request.server, realmId, kid, tx);
      const purpose = key.purpose as KeyPurpose;
      const actor = adminEventActor(caller);
      let record: KeyRotationNowRecord;
      try {
        record = await keys.rotateNow({
          realmId,
          purpose,
          approval: approvedKeyRotation(
            requestAuthorizedOperation(request),
            () => purpose,
            unmovedSince(request, realmId, kid)
          ),
          tx,
          // The hooks run in a savepoint of the call's transaction; what they
          // write goes through the call's own handle, as every write does.
          onStep: async (step: NextKeyCreatedStep) => {
            await emitUserEvent(
              request,
              KEY_NEXT_CREATED_EVENT,
              nextCreatedData(step),
              {
                tx,
                realmId,
                actor,
              }
            );
          },
          // The pipeline writes the audit row from the change recorded below.
          onAudit: async () => undefined,
        });
      } catch (error) {
        keyRefusal(error, kid);
      }
      const rotations = record.next.map((next) => ({
        keys: next.keys.map(namedKey),
        created: next.created,
        signsAt: rfc3339(next.activatesAt),
      }));
      recordAdminChange(request, kid, {
        change: { before: null, after: { kid, purpose, rotations } },
        annotations: {},
      } as AdminChange);
      // Every next key was waiting already: the call only says when each signs.
      if (!rotations.some(({ created }) => created)) recordUnchanged(request);
      reply.header('cache-control', 'no-store');
      return { purpose, rotations };
    }
  );

  typed.post(
    `${KEYS_PATH}/:kid/retire`,
    {
      config: { operation: operations.retire.id },
      schema: {
        ...operationSchemaExtensions(operations.retire),
        ...common,
        summary: 'Retire a key in an emergency',
        description:
          "Retires a key that signs tokens, a token_signing or an ml_dsa_token_signing one, that may be compromised, at once (#1510, #551, ADR-019 Decision 9), with the rest of its hybrid set. In the call's transaction the keys leave the realm's JWKS, a new key signs in place of an active one with no pre-publication, every refresh token of the realm created or used since the key began to sign is revoked and the unredeemed codes minted since then are spent. Once it committed, every node refuses every token the keys signed within seconds, whatever its expiry, and the sessions used since then end in batches, each client with a backchannel_logout_uri told: sessionRevocation is that sign-out, whose progress realms.sessionRevocations.get reads. keys.get says before what a retirement would end. Recorded as key.emergency_retired, once per key, which every event route sends. It cannot be undone. A server whose key variable, such as JWT_PRIVATE_KEY, still holds a retired key refuses to start, so remove the variable before the next restart. A security operation with the effect key-custody (ADR-019 Decision 7): it needs keys.security and an approval, filed with approvals.create for exactly this key; where the realm's mandatory set lists it, or keys.rotate or a bulk sign-out, two admins approve. If-Match names the key's ETag, as keys.get answers it (428 without it, 412 when it moved). 409 for a key of another purpose and for one retired so already. 503 on a process of the admin role that does not run the signer, which alone holds the KEK a new key is sealed under; the approval stays unused, and auth-server:keys:retire on the signer's host retires the key. 429 past 12 retirements of the realm in an hour; the approval stays unused then too, and the command has no such limit. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428, 429, 503],
        params: keyParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminKeyRetireRequest'),
        response: { 200: adminKeyRetirementSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { kid } = request.params;
      const tx = adminTransaction(request);
      const keys = keyCustody(request, operations.retire.id);
      const actor = adminEventActor(caller);
      const settings = await keySettings();
      let started: RealmSignOut | null = null;
      let record: KeyRetirementRecord;
      try {
        record = await keys.retireNow({
          realmId,
          kid,
          approval: approvedKeyRetirement(
            requestAuthorizedOperation(request),
            unmovedSince(request, realmId, kid)
          ),
          tx,
          // In a savepoint of the call's transaction, as the rotation's hook.
          onRetired: async (done: KeyRetirementRecord) => {
            // This one is among those counted, and the realm's key lock is
            // held: two at once cannot both pass as the last. The throw takes
            // the whole call back, the approval's use too.
            const retirements =
              await request.server.repositories.realmPublicKeys.countRetirementsSince(
                realmId,
                done.retiredAt - KEY_RETIREMENT_WINDOW_MS,
                tx
              );
            if (retirements > KEY_RETIREMENTS_PER_HOUR) {
              throw new TooManyRequestsError(
                `The realm has had ${KEY_RETIREMENTS_PER_HOUR} emergency key retirements in the last hour; try again later, or use auth-server:keys:retire on the signer's host`
              );
            }
            if (done.signedSince !== null) {
              started = await startRealmSignOut(
                request.server,
                {
                  realmId,
                  reason: 'key_retired',
                  retiredKid: kid,
                  activeSince: done.signedSince,
                  requestedBy: actor,
                },
                settings,
                tx
              );
            }
            // Last: an admin event holds the realm's event chain until the
            // call ends, and every other admin call takes it with its rows
            // locked. The tokens and codes locked after it could deadlock.
            for (const retired of done.retired) {
              await emitUserEvent(
                request,
                KEY_EMERGENCY_RETIRED_EVENT,
                { keyId: retired.kid, purpose: done.purpose },
                { tx, realmId, actor }
              );
            }
          },
        });
      } catch (error) {
        keyRefusal(error, kid);
      }
      const signOutRecord = started as RealmSignOut | null;

      const { server } = request;
      const denied = record.retired.map((retired) => ({
        realmId,
        kid: retired.kid,
      }));
      afterAdminCommit(request, () => {
        // This node refuses the keys before the answer is sent; the others as
        // soon as the snapshot is replaced.
        server.keyDenylist?.add(denied);
        tasks.run(
          () =>
            invalidateKeyDenylist(
              server.keyDenylist,
              {
                redis: () => server.redis,
                listDenied: () =>
                  server.repositories.realmPublicKeys.listDenied(),
              },
              server.log,
              denied
            ),
          'the key denylist was not replaced after a retirement'
        );
      });
      if (signOutRecord !== null) signOut(request, signOutRecord);

      const answer = {
        retired: record.retired.map(namedKey),
        retiredAt: rfc3339(record.retiredAt),
        replacements: record.replacements.map(namedKey),
        signedSince: rfc3339OrNull(record.signedSince),
        sessionRevocation:
          signOutRecord === null
            ? null
            : adminRealmSessionRevocationOf(signOutRecord),
      };
      recordAdminChange(request, kid, {
        change: {
          before: {
            keys: record.retired.map((retired) => ({
              ...namedKey(retired),
              status: retired.previousStatus,
            })),
          },
          after: {
            keys: [
              ...record.retired.map((retired) => ({
                ...namedKey(retired),
                status: 'compromised',
              })),
              ...record.replacements.map((key) => ({
                ...namedKey(key),
                status: 'active',
              })),
            ],
            signedSince: answer.signedSince,
            sessionRevocationId: signOutRecord?.id ?? null,
          },
        },
        annotations: {},
      } as AdminChange);
      reply.header('cache-control', 'no-store');
      return answer;
    }
  );
}
