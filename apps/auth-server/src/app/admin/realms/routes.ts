import {
  type PolicyDiff,
  PolicySchemaVersionError,
  PolicySecretStoreUnavailableError,
  PolicyVersionConflictError,
  REALM_POLICY_REGISTRY,
  type RealmPolicyChange,
  RealmPolicyNotFoundError,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { BOT_CHALLENGE_PROVIDERS } from '@qauth-labs/server-config';
import {
  NotFoundError,
  PreconditionFailedError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import {
  InvalidRealmHostError,
  RealmWithoutIssuerError,
  resolveRpId,
} from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import {
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  type Classification,
  mergeClassifications,
  type OperationClassification,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import {
  checkRealmPolicies,
  REALM_POLICIES_REFUSED_MESSAGE,
  unprocessablePolicyField,
  updateRealmPolicies,
} from '../../helpers/realm-policy-update';
import { sandboxPairingOf } from '../../helpers/sandbox-realm';
import { requestClassification } from '../../plugins/admin-operations';
import { refuseWorkloadIssuersBeyondGranter } from '../administration/operations';
import type { ChangedField } from '../applied-change';
import { eligibleApproverCount } from '../approvals/eligibility';
import { callerAccount } from '../approvals/standing';
import { requestApprovalRequirement } from '../approvals/two-admin';
import { changePreview, changePreviewSchema } from '../change-preview';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { openRequestSealedValue } from '../secrets/sealed-values';
import { SEALED_VALUE_SCHEMA } from '../secrets/secret-members';
import {
  checkPolicyPatch,
  policyPatchDiff,
  readPolicyState,
  REALM_OPERATION_IDS,
  REALM_POLICY_SECRET_MEMBERS,
} from './operations';
import { previewPolicyPatch } from './preview';

/**
 * THE REALM ROUTES OF THE ADMIN API (ADR-019 Decisions 7 and 10, issue #517):
 *
 *   GET   /admin/v1-rc.0/realms/{realmId}                   — realms.get, with its ETag
 *   PATCH /admin/v1-rc.0/realms/{realmId}/policies          — realms.policies.update,
 *                                                            a JSON Merge Patch, If-Match required
 *   POST  /admin/v1-rc.0/realms/{realmId}/policies/preview  — realms.policies.preview (#589),
 *                                                            the same patch, nothing written
 *
 * The first two answer the realm representation. Its `ETag` is the version of the
 * realm's policies (`policies_version`), which the patch names in `If-Match`;
 * the pipeline answers 428 without one and 412 with another
 * (`plugins/admin-operations.ts`), and the store's write is conditional on it,
 * under the realm row's lock, so a write in between is 412 too.
 *
 * A patch names fields of the policy groups; a member the policies do not
 * have is a malformed request (400 `validation_error`, decided 2026-10-22),
 * and a merged document the policy schema or a rule refuses is 422
 * `unprocessable_content`, naming each field. A secret field takes only a
 * value sealed with `secrets.seal` for this operation and its member (#984),
 * or `null` to clear it; the handler opens it in the operation's
 * transaction, the policy store hands it to the realm's secret store, and no
 * response, log or audit record ever holds it.
 *
 * The preview takes the same body, refused as the patch is before the store
 * writes (400, 415, 422, 503; `policyStore.check` runs the store's rules), and
 * answers what the patch would change and need (`AdminChangePreview`,
 * `../change-preview.ts`), with the realm's `ETag` in its body. It needs
 * only `realms.read`, as reading the realm does: it shows nothing a read of
 * the realm does not, but how many admins could give a second approval:
 * among the grants on the realm, and for an operator-realm caller the grants
 * on every realm, which only that realm sees (#489). It never opens a
 * sealed value, so one that does not open, like the sandbox ceiling the
 * database checks, is refused by the patch alone. It writes nothing, and
 * its audit row, as every admin call's, records the read and no change.
 */

/** The path of a realm, as the admin listener routes it. */
const REALM_PATH = '/admin/v1-rc.0/realms/:realmId';

const realmParams = z.object({ realmId: pathIdSchema });

const isoTime = z.iso.datetime();

/** A host of a realm (ADR-019 Decision 1, #694). */
export const realmHostSchema = z
  .object({
    host: z.string().meta({
      description:
        'The host, as stored: lower case, ASCII (an IDN in its A-label form), no port.',
    }),
    kind: z.enum(['primary', 'endpoint']).meta({
      description:
        "primary: the realm's issuer host, permanent from the realm's creation, and the default passkey RP ID. endpoint: a name a server-to-server caller addresses the realm by, which answers no browser route.",
    }),
  })
  .meta({ id: 'AdminRealmHost' });

/** What every realm representation says of the realm's identity and hosts (#694). */
export const realmIdentity = {
  issuer: z.string().nullable().meta({
    description:
      "The realm's issuer, permanent once set (ADR-019 Decision 1): every token it issues names it. Null only for a realm created before realms had issuers, until its boot gives it one.",
  }),
  hosts: z.array(realmHostSchema).meta({
    description:
      'The hosts a request reaches the realm on: the issuer host first, then each endpoint host. Every host belongs to one realm.',
  }),
};

/**
 * The realm representation (#517). `policies` is the `representation` view of
 * the policy registry: every group and field, each secret `<name>` only as
 * `<name>Set`. The view's schema strips what it does not name, so a value
 * that is not in it never reaches a response serialized with it.
 */
export const realmSchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    enabled: z.boolean(),
    operator: z.boolean().meta({
      description:
        'Whether this is the operator realm, whose admins may hold grants on other realms.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
    ...realmIdentity,
    sandboxOf: z.uuid().nullable().meta({
      description:
        'The live realm this realm is the sandbox of (ADR-019 Decision 11), or null. Read-only.',
    }),
    sandbox: z.uuid().nullable().meta({
      description: "This realm's sandbox, or null. Read-only.",
    }),
    passkeyRelyingParty: z
      .object({
        domain: z.string().nullable().meta({
          description:
            "The WebAuthn relying party ID (RP ID) the realm's passkeys are bound to: the domain an operator set, or the issuer's host. Null while the realm has none to take it from.",
        }),
        lockedAt: isoTime.nullable().meta({
          description:
            'When the first passkey bound the RP ID, from which time it never changes, or null while no passkey has.',
        }),
        userVerification: z.literal('required').meta({
          description:
            'Every passkey ceremony requires user verification (ADR-017 Decision 5).',
        }),
      })
      .meta({
        description:
          "The realm's passkey policy, read-only: set when the realm is created, and locked by its first passkey (#696).",
      }),
    botChallenge: z
      .object({
        provider: z.enum(BOT_CHALLENGE_PROVIDERS).meta({
          description:
            'The provider of the bot challenge: the built-in proof of work (`pow`), or a hosted one (`hosted`).',
        }),
        hostedName: z.string().nullable().meta({
          description:
            'The name the hosted provider goes by, or null for the proof of work.',
        }),
      })
      .meta({
        description:
          "The deployment's bot challenge provider (BOT_CHALLENGE_PROVIDER), read-only: the same for every realm; when the challenge is asked is the realm's `botChallenge` policy (#696).",
      }),
    policySchemaVersion: z.string().meta({
      description:
        'The version of the realm policy schema `policies` follows (ADR-018 §5).',
    }),
    policies: REALM_POLICY_REGISTRY.schema('representation').meta({
      description:
        'The realm policies, every field set; a secret field shows only whether it is set, as <name>Set.',
    }),
  })
  .meta({ id: 'AdminRealm' });

export type RealmResource = z.infer<typeof realmSchema>;

/** A tree of the registry's fields, by segment, for the patch body schema. */
type FieldTree = Map<string, FieldTree | (typeof REALM_POLICY_FIELDS)[number]>;

const REALM_POLICY_FIELDS = REALM_POLICY_REGISTRY.fields();

/**
 * The body of a policy patch: the groups and fields of the registry, each
 * optional, and no other member (400 for one). A field takes any JSON value,
 * `null` included (it then takes its default): its type and bounds are
 * checked on the merged document, which answers 422 naming the field. A
 * group is an object, never `null`: a whole group is changed field by field.
 * A secret field takes a sealed value or `null`; the `<name>Set` flag of the
 * representation is taken back and changes nothing.
 */
export function policyPatchBodySchema(): z.ZodType {
  const root: FieldTree = new Map();
  for (const entry of REALM_POLICY_FIELDS) {
    let node = root;
    for (const segment of entry.segments.slice(0, -1)) {
      let next = node.get(segment);
      if (!(next instanceof Map)) {
        next = new Map();
        node.set(segment, next);
      }
      node = next;
    }
    node.set(memberName(entry.segments), entry);
  }
  const groupOf = (tree: FieldTree): z.ZodType => {
    const shape: Record<string, z.ZodType> = {};
    for (const [name, member] of tree) {
      if (member instanceof Map) {
        shape[name] = groupOf(member).optional();
      } else if (member.field.secret) {
        shape[name] = SEALED_VALUE_SCHEMA.nullable()
          .optional()
          .meta({
            description: `${member.field.doc.summary} A value sealed with secrets.seal for realms.policies.update and this member sets it, null clears it, leaving it out keeps it.`,
          });
        shape[`${name}Set`] = z
          .boolean()
          .optional()
          .meta({
            description: `Whether ${member.path} is set, as the representation shows it; it sets and clears nothing.`,
          });
      } else {
        shape[name] = z
          .unknown()
          .optional()
          .meta({
            description: `${member.field.doc.summary} null gives it its default; the merged value is checked against the policy schema (422).`,
          });
      }
    }
    return z.strictObject(shape);
  };
  return groupOf(root).meta({ id: 'AdminRealmPolicyPatch' });
}

/** The realm's representation and its `ETag`, read in `tx`. */
/**
 * The realm's passkey RP ID, or null while it has none: no issuer to take it
 * from, or a stored one that is no host. A representation shows it and
 * decides nothing by it; a ceremony reads it with `resolveRpId` and fails.
 */
function rpIdOf(row: Parameters<typeof resolveRpId>[0]): string | null {
  try {
    return resolveRpId(row);
  } catch (error) {
    if (
      error instanceof RealmWithoutIssuerError ||
      error instanceof InvalidRealmHostError
    ) {
      return null;
    }
    throw error;
  }
}

export async function realmResource(
  request: FastifyRequest,
  realmId: string
): Promise<{ readonly etag: string; readonly body: RealmResource }> {
  const tx = adminTransaction(request);
  const row = await request.server.repositories.realms.findById(realmId, tx);
  if (row === undefined) throw new NotFoundError('Realm', realmId);
  const state = await readPolicyState(request, realmId, tx);
  const pairing = await sandboxPairingOf(
    request.server.repositories.realms,
    row,
    tx
  );
  const hosts = await request.server.repositories.realms.listHosts(realmId, tx);
  return {
    etag: `"${state.version}"`,
    body: {
      id: row.id,
      name: row.name,
      enabled: row.enabled,
      operator: row.isOperator,
      createdAt: rfc3339(row.createdAt),
      updatedAt: rfc3339(row.updatedAt),
      issuer: row.issuer,
      hosts: hosts.map(({ host, kind }) => ({ host, kind })),
      sandboxOf: pairing.sandboxOf,
      sandbox: pairing.sandbox,
      passkeyRelyingParty: {
        domain: rpIdOf(row),
        lockedAt:
          row.webauthnRpIdLockedAt === null
            ? null
            : rfc3339(row.webauthnRpIdLockedAt),
        userVerification: 'required',
      },
      botChallenge: {
        provider: env.BOT_CHALLENGE_PROVIDER,
        hostedName:
          env.BOT_CHALLENGE_PROVIDER === 'hosted'
            ? (env.BOT_CHALLENGE_HOSTED_NAME ?? null)
            : null,
      },
      policySchemaVersion: state.schemaVersion,
      policies: state.policies as RealmResource['policies'],
    },
  };
}

/** The value at `segments` of `root`, or `undefined`. */
function valueAt(root: unknown, segments: readonly string[]): unknown {
  let node: unknown = root;
  for (const segment of segments) {
    if (
      typeof node !== 'object' ||
      node === null ||
      !Object.hasOwn(node, segment)
    ) {
      return undefined;
    }
    node = (node as Record<string, unknown>)[segment];
  }
  return node;
}

/** The name of the member the path `segments` ends at. */
function memberName(segments: readonly string[]): string {
  const name = segments.at(-1);
  if (name === undefined) throw new RangeError('A policy path names a member');
  return name;
}

/** Set `value` at `segments` of `root`, making the groups on the way. */
function setAt(
  root: Record<string, unknown>,
  segments: readonly string[],
  value: unknown
): void {
  let node = root;
  for (const segment of segments.slice(0, -1)) {
    const next = Object.hasOwn(node, segment) ? node[segment] : undefined;
    if (typeof next === 'object' && next !== null && !Array.isArray(next)) {
      node = next as Record<string, unknown>;
    } else {
      const created: Record<string, unknown> = {};
      node[segment] = created;
      node = created;
    }
  }
  node[memberName(segments)] = value;
}

/**
 * The patch the policy store applies: the request's body, each sealed secret
 * opened for this operation, its member and the realm (#984), and the
 * representation's `<name>Set` flags left for the store to drop.
 */
async function openedPatch(
  request: FastifyRequest
): Promise<Record<string, unknown>> {
  const patch = structuredClone(request.body) as Record<string, unknown>;
  const secrets = REALM_POLICY_FIELDS.filter((entry) => entry.field.secret);
  for (const [index, entry] of secrets.entries()) {
    const value = valueAt(patch, entry.segments);
    if (value === undefined || value === null) continue;
    // The member the value was sealed for: its JSON Pointer in the body.
    const member = REALM_POLICY_SECRET_MEMBERS[index];
    if (member === undefined)
      throw new Error(`No secret member is declared for ${entry.path}`);
    const { sealed } = value as { sealed: string };
    setAt(
      patch,
      entry.segments,
      await openRequestSealedValue(request, member, sealed, entry.path)
    );
  }
  return patch;
}

/** What `diff` needs, field by field, as `realms.policies.update` classifies a change. */
function classificationOfDiff(diff: PolicyDiff): Classification {
  return mergeClassifications([
    { class: 'write', effects: [], permissions: ['realms.policies.write'] },
    ...diff.changes
      .filter((change) => change.class === 'security')
      .map((change): Classification => ({
        class: 'security',
        effects: [...change.effects],
        permissions: ['realms.policies.security'],
      })),
  ]);
}

/**
 * The guard of the store's write: the change about to be stored needs no
 * more than the request was classified and authorized for. The write is
 * conditional on the version the classification read, so it never does;
 * should it, the state the request was judged against is gone: 412.
 */
function requireWithin(
  diff: PolicyDiff,
  classification: OperationClassification
): void {
  const needed = classificationOfDiff(diff);
  const security = needed.class === 'security';
  const exceeds =
    (security && classification.class !== 'security') ||
    needed.effects.some((effect) => !classification.effects.includes(effect)) ||
    (security &&
      !classification.permissions.includes('realms.policies.security'));
  if (exceeds) {
    throw new PreconditionFailedError({
      operation: REALM_OPERATION_IDS.updatePolicies,
    });
  }
}

/**
 * The audit record of a policy change: the changed fields before and after,
 * under `policies`, and the counter. A secret field appears as whether it is
 * set, annotated `secret`, so the audit log stores its marker only.
 */
export function auditedChange(change: RealmPolicyChange): AdminChange {
  const before: Record<string, unknown> = {};
  const after: Record<string, unknown> = {};
  const annotations: Record<string, 'secret'> = {};
  for (const entry of change.diff.changes) {
    const segments = entry.path.split('.');
    setAt(before, segments, entry.before);
    setAt(after, segments, entry.after);
    if (entry.secret) annotations[`policies.${entry.path}`] = 'secret';
  }
  return {
    change: {
      before: { policiesVersion: change.version, policies: before },
      after: { policiesVersion: change.version + 1, policies: after },
    },
    annotations,
  } as AdminChange;
}

/**
 * The changed policies as the event of the change lists them, each by its
 * path in the policy document as one name, such as `password.minScore`: under
 * its group alone, `password`, the event would hide every one. A secret field
 * is listed and never shown, set again included.
 */
export function changedPolicies(change: RealmPolicyChange): ChangedField[] {
  return [
    {
      path: ['policiesVersion'],
      before: change.version,
      after: change.version + 1,
    },
    ...change.diff.changes.map((entry): ChangedField => ({
      path: ['policies', entry.path],
      before: entry.before,
      after: entry.after,
      hidden: entry.secret,
    })),
  ];
}

/** A refusal of the policy store as the admin API answers it. Names no other realm. */
function storeRefusal(error: unknown, realmId: string): unknown {
  if (error instanceof PolicyVersionConflictError) {
    return new PreconditionFailedError({
      operation: REALM_OPERATION_IDS.updatePolicies,
    });
  }
  if (error instanceof RealmPolicyNotFoundError)
    return new NotFoundError('Realm', realmId);
  if (error instanceof PolicySecretStoreUnavailableError) {
    return new UnprocessableContentError(
      error.paths.map((path) =>
        unprocessablePolicyField({
          path,
          message:
            'is a secret, and this server has no secret store to keep it in',
        })
      ),
      REALM_POLICIES_REFUSED_MESSAGE
    );
  }
  // Written by a later release during a rolling upgrade: a node of that
  // release writes them. The reason goes to the log only.
  if (error instanceof PolicySchemaVersionError && error.reason === 'newer') {
    return new TemporarilyUnavailableError(30, {
      operation: REALM_OPERATION_IDS.updatePolicies,
    });
  }
  return error;
}

/** The realm operations, by their key in {@link REALM_OPERATION_IDS}. */
type RealmOperations = Record<keyof typeof REALM_OPERATION_IDS, AdminOperation>;

/**
 * The realm operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * realm route, and the server's own registry (`OPERATION_REGISTRY`) holds
 * them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function realmOperations(
  fastify: FastifyInstance
): RealmOperations | undefined {
  const entries = Object.entries(REALM_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some realm operations; it lacks ${missing
        .map(
          ([key]) =>
            REALM_OPERATION_IDS[key as keyof typeof REALM_OPERATION_IDS]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as RealmOperations;
}

/** Register the realm routes behind the admin pipeline. */
export const realmRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = realmOperations(fastify);
  if (operations === undefined) return;
  // One body schema for the patch and its preview: they take the same patch,
  // and the document holds it once (`AdminRealmPolicyPatch`).
  const patchBody = policyPatchBodySchema();
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    REALM_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read a realm and its policies',
        description:
          "The ETag is the realm's version, which moves when its policies change, when it is disabled or enabled, and when its hosts change: a policy patch names it in If-Match.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        response: { 200: realmSchema },
      },
    },
    async (request, reply) => {
      const { etag, body } = await realmResource(
        request,
        requestAdminCaller(request).targetRealm.id
      );
      reply.header('etag', etag);
      return body;
    }
  );

  typed.patch(
    `${REALM_PATH}/policies`,
    {
      config: { operation: operations.updatePolicies.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.updatePolicies),
        ...common,
        summary: "Change a realm's policies",
        description:
          'A JSON Merge Patch (RFC 7396) of the policies, judged on the merged document: a change a field’s annotation makes a security change needs realms.policies.security and an approval, any other realms.policies.write. If-Match names the ETag of the realm (428 without it, 412 when the policies moved). A secret field takes a value secrets.seal sealed for this operation and its member, or null to clear it.',
        'x-qauth-errors': [400, 401, 403, 404, 412, 415, 422, 428, 503],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: realmParams,
        headers: ifMatchHeadersSchema,
        body: patchBody,
        response: { 200: realmSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const classification = requestClassification(request);
      const patch = await openedPatch(request);
      let stored: RealmPolicyChange | undefined;
      try {
        await updateRealmPolicies(request.server, realmId, patch, {
          // The version the classification was made against: the write is
          // conditional on it, under the realm row's lock.
          expectedVersion: Number(classification.stateVersion),
          tx: adminTransaction(request),
          guard: (change) => {
            requireWithin(change.diff, classification);
            stored = change;
          },
        });
      } catch (error) {
        throw storeRefusal(error, realmId);
      }
      if (stored === undefined)
        throw new Error('The policy store wrote without its guard');
      // The authority again, in the transaction that writes: a grant may have
      // changed since the state was read. A refusal rolls the write back.
      const caller = requestAdminCaller(request);
      await refuseWorkloadIssuersBeyondGranter(
        request.server,
        caller,
        caller.targetRealm,
        stored.diff.changes,
        adminTransaction(request)
      );
      recordAdminChange(request, realmId, auditedChange(stored), {
        fields: changedPolicies(stored),
      });
      // The patch named only values the realm holds: its version moved alone.
      if (stored.diff.changes.length === 0) recordUnchanged(request);
      const { etag, body } = await realmResource(request, realmId);
      reply.header('etag', etag);
      return body;
    }
  );

  typed.post(
    `${REALM_PATH}/policies/preview`,
    {
      config: { operation: operations.previewPolicies.id },
      // After the pipeline's stages, as the patch's.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.previewPolicies),
        ...common,
        summary: "Preview a change of a realm's policies",
        description:
          'Takes the JSON Merge Patch realms.policies.update takes and answers what it would change and need, without saving it: each changed field before and after, tightening, loosening or neutral, its class, effects, permissions and scopes; for the whole patch, its class and scopes, whether it needs an approval, whether a second admin is recommended or mandatory, how many other admins could approve it, and the realm’s current ETag, which the save names in If-Match. It is judged by the same diff and classification as the save, and refused as the save is before it writes (400, 415, 422, and 503 while a later release’s policies are stored), the policy rules included; a sealed value is taken as setting its secret, unopened, so a value that does not open, and the sandbox ceiling the database checks, are refused by the save alone. It writes nothing, needs only realms.read, and shows a secret field only as set or not set. eligibleApprovers counts the other admins a second admin’s approval could come from: those with a grant on the realm, and, for a caller of the operator realm, those with a grant on every realm.',
        'x-qauth-errors': [400, 401, 403, 404, 415, 422, 503],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: realmParams,
        body: patchBody,
        response: { 200: changePreviewSchema },
      },
    },
    async (request) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const tx = adminTransaction(request);
      const state = await readPolicyState(request, realmId, tx);
      checkPolicyPatch(request, request.body, state);
      // What the save refuses before it writes, its rules included (the mail
      // transport's, for one), against the same policies.
      try {
        await checkRealmPolicies(request.server, realmId, request.body, { tx });
      } catch (error) {
        throw storeRefusal(error, realmId);
      }
      // As the save is: a caller that may not make the change learns nothing
      // here of the service accounts.
      if (caller.permissions.has('realms.policies.security')) {
        await refuseWorkloadIssuersBeyondGranter(
          request.server,
          caller,
          caller.targetRealm,
          policyPatchDiff(request.body, state).changes,
          tx
        );
      }
      const { registry } = request.server.adminApi;
      const preview = previewPolicyPatch(
        registry,
        realmId,
        request.body,
        state
      );
      const approval =
        preview.classification.class === 'security'
          ? {
              twoAdmin: requestApprovalRequirement(request.server, {
                operation: operations.updatePolicies,
                realm: caller.targetRealm,
                body: request.body,
              }).twoAdmin,
              eligibleApprovers: await eligibleApproverCount(request.server, {
                targetRealm: caller.targetRealm,
                requester: callerAccount(caller),
                callerRealm: caller.issuerRealm,
                tx,
              }),
            }
          : null;
      return changePreview(
        {
          etag: `"${state.version}"`,
          classification: preview.classification,
          changes: preview.changes,
          approval,
        },
        registry.permissions
      );
    }
  );
};
