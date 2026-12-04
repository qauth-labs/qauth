import {
  PolicySchemaVersionError,
  PolicySecretStoreUnavailableError,
  PolicyVersionConflictError,
  RealmPolicyNotFoundError,
} from '@qauth-labs/fastify-plugin-realm-policy';
import { REALM_FILE_FORMAT, REALM_FILE_SCHEMA_ID } from '@qauth-labs/realm-file';
import { NotFoundError, TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyPluginAsync, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { type AdminOperation, operationSchemaExtensions } from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { updateRealmPolicies } from '../../helpers/realm-policy-update';
import { emitUserEvent } from '../../helpers/user-events';
import { requestClassification } from '../../plugins/admin-operations';
import { type ClientCheckContext, clientCheckContext } from '../clients/operations';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import {
  type AppliedImport,
  applyPlan,
  type ApplyPlanDependencies,
  ImportApplyError,
  PlanChangedError,
} from './apply';
import { IMPORT_OPERATION_IDS } from './operations';
import { type ImportPlan, importPlanSchema } from './plan';
import { planOfRequest, REALM_FILE_REFUSED_MESSAGE } from './request-plan';
import { MAX_IMPORT_CLIENTS } from './state';

export { REALM_FILE_REFUSED_MESSAGE } from './request-plan';

/**
 * THE IMPORT ROUTES OF THE ADMIN API (ADR-018 §5, ADR-019 Decisions 7 and 11,
 * ADR-020 fork G, issues #518 and #531):
 *
 *   POST /admin/v1-rc.0/realms/{realmId}/imports        — realms.imports.plan, the dry run
 *   POST /admin/v1-rc.0/realms/{realmId}/imports/apply  — realms.imports.apply
 *
 * Each body carries a realm file (`urn:qauth:realm-file:v1-rc.0`) and
 * whether the import prunes. The dry run's `mode` is `dry-run`: it answers
 * the import plan (`AdminImportPlan`, `./plan.ts`), reads the realm in the
 * handler's transaction, and writes nothing but the audit row every admin
 * call leaves. The apply's is `apply`, and it names the digest of the plan
 * the dry run answered (`planDigest`), also as its `If-Match`: it applies
 * that plan (`./apply.ts`), in one transaction, and answers it with the
 * secret of each client it created that authenticates with one, once. Each
 * is its own operation (decided with the owner, d-1203-61): an operation
 * that reads state takes `If-Match`, which the dry run does not need.
 *
 * A file the format refuses, one with a section the import does not plan
 * yet, and one that names a client no realm file manages are answered 422,
 * each issue a JSON Pointer into the body, `/file/...`; no message quotes a
 * value. Neither shows a secret.
 */

/** The path of the imports of a realm, as the admin listener routes it. */
const IMPORTS_PATH = '/admin/v1-rc.0/realms/:realmId/imports';

const realmParams = z.object({ realmId: z.uuid() });

/** The realm file member of an import's body. */
const fileSchema = z.record(z.string(), z.unknown()).meta({
  description: `The realm file, as JSON: format ${REALM_FILE_FORMAT}, whose JSON Schema is ${REALM_FILE_SCHEMA_ID}. A file the format refuses is answered 422, naming each member at fault.`,
});

/** The prune member of an import's body. */
const pruneSchema = z.boolean().optional().meta({
  description:
    'Whether an item the realm has and the file leaves out is deleted. Left out: false, and nothing is deleted.',
});

/** The body of a dry run. */
const importRequestSchema = z
  .strictObject({
    mode: z.literal('dry-run').meta({
      description:
        'dry-run: answer the plan and apply nothing. An import is applied at /imports/apply, with the digest of the plan this answers.',
    }),
    prune: pruneSchema,
    file: fileSchema,
  })
  .meta({ id: 'AdminRealmImportRequest' });

/** A plan digest: SHA-256, base64url, unpadded. */
const PLAN_DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The body of an apply. */
const importApplyRequestSchema = z
  .strictObject({
    mode: z.literal('apply').meta({
      description: 'apply: apply the plan of the file whose digest planDigest names.',
    }),
    prune: pruneSchema,
    planDigest: z.string().regex(PLAN_DIGEST_PATTERN).meta({
      description:
        "The digest of the plan the dry run answered for the same file and prune flag (AdminImportPlan's digest). The import applies only that plan: when the plan of the file against the realm as it stands has another digest, it answers 409 plan_changed and applies nothing.",
    }),
    file: fileSchema,
  })
  .meta({ id: 'AdminRealmImportApplyRequest' });

/** `If-Match` of an apply. */
const applyHeadersSchema = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The plan digest, quoted as an entity-tag ("<planDigest>"), or *: 428 without it, 412 when it names another plan than the body.',
  }),
});

/** The answer of an apply: the plan applied, and the secrets made for it. */
const importApplyResultSchema = z
  .object({
    ...importPlanSchema.shape,
    createdClientSecrets: z
      .array(
        z.object({
          id: z.uuid().meta({ description: "The client's id in the admin API." }),
          client_id: z.string().meta({ description: "The client's OAuth client_id." }),
          clientSecret: z.string().meta({
            description:
              'The client secret, shown this once: only its hash is stored, and no log or audit row holds it.',
          }),
        })
      )
      .meta({
        description:
          'The secret of each client the import created that authenticates with one (client_secret_basic, client_secret_post), in the order of the plan; empty when it created none. Never answered again: a lost secret is rotated.',
      }),
  })
  .meta({ id: 'AdminImportApplyResult' });

type ImportRequest = z.infer<typeof importRequestSchema>;
type ImportApplyRequest = z.infer<typeof importApplyRequestSchema>;

/**
 * The import operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * import route.
 */
function importOperations(
  fastify: FastifyInstance
): { plan: AdminOperation; apply: AdminOperation } | undefined {
  const plan = fastify.adminApi.registry.get(IMPORT_OPERATION_IDS.plan);
  const apply = fastify.adminApi.registry.get(IMPORT_OPERATION_IDS.apply);
  if (plan === undefined && apply === undefined) return undefined;
  if (plan === undefined || apply === undefined) {
    throw new Error('The registry holds one import operation without the other');
  }
  return { plan, apply };
}

/**
 * The audit row of an applied import: the plan as it shows (a URL's
 * credentials masked, a secret field only set or not set), each change with
 * what it was, and the clients given a secret, by `client_id`, never the
 * secret.
 */
export function auditedImport(plan: ImportPlan, applied: AppliedImport): AdminChange {
  const policies = plan.changes.some((change) => change.section === 'policies');
  return {
    change: {
      before: { policiesVersion: plan.baseVersion },
      after: {
        policiesVersion: policies ? plan.baseVersion + 1 : plan.baseVersion,
        import: {
          digest: plan.digest,
          prune: plan.prune,
          class: plan.class,
          effects: [...plan.effects],
          permissions: [...plan.permissions],
          secretsToSet: [...plan.secretsToSet],
          warnings: [...plan.warnings],
          changes: plan.changes.map((change) => ({
            section: change.section,
            key: change.key,
            path: change.path,
            op: change.op,
            direction: change.direction,
            class: change.class,
            effects: [...change.effects],
            secret: change.secret,
            before: change.before,
            after: change.after,
          })),
          clientsGivenASecret: applied.createdClientSecrets.map(({ clientId }) => clientId),
        },
      },
    },
    annotations: {},
  } as AdminChange;
}

/** A refusal of the policy store as the apply answers it. Names no other realm. */
function storeRefusal(error: unknown, realmId: string): unknown {
  if (error instanceof PolicyVersionConflictError) {
    return new PlanChangedError('the realm policies moved');
  }
  if (error instanceof RealmPolicyNotFoundError) return new NotFoundError('Realm', realmId);
  if (error instanceof PolicySecretStoreUnavailableError) {
    return new UnprocessableContentError(
      error.paths.map((path) => ({
        pointer: `/file/policies/${path.split('.').join('/')}`,
        message: `${path} is a secret, and this server has no secret store to keep it in`,
      })),
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  if (error instanceof PolicySchemaVersionError && error.reason === 'newer') {
    return new TemporarilyUnavailableError(30, { operation: IMPORT_OPERATION_IDS.apply });
  }
  if (error instanceof ImportApplyError) {
    return new UnprocessableContentError(
      [{ pointer: '/file', message: error.message }],
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  return error;
}

/** What `applyPlan` writes with, in the admin handler of `request`. */
function applyDependencies(
  request: FastifyRequest,
  realmId: string,
  clientChecks: ClientCheckContext
): ApplyPlanDependencies {
  const fastify = request.server;
  return {
    clientChecks,
    repositories: fastify.repositories,
    policyStore: {
      update: async (id, patch, options) => {
        try {
          return await updateRealmPolicies(fastify, id, patch, options);
        } catch (error) {
          // A rule of the policies refused the document the file gives:
          // its pointers name the policy document, a part of the file.
          if (error instanceof UnprocessableContentError) {
            throw new UnprocessableContentError(
              error.fields.map((field) => ({
                ...field,
                pointer: `/file/policies${field.pointer}`,
              })),
              REALM_FILE_REFUSED_MESSAGE
            );
          }
          throw error;
        }
      },
    },
    hashSecret: (secret) => fastify.passwordHasher.hashPassword(secret),
    emit: async (tx, event, actor) => {
      await emitUserEvent(request, event.type, event.data as never, {
        tx,
        realmId,
        subject: { type: 'client', id: event.clientId },
        actor,
      });
    },
  };
}

/** Register the import routes behind the admin pipeline. */
export const importRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = importOperations(fastify);
  if (operations === undefined) return;

  typed.post(
    IMPORTS_PATH,
    {
      config: { operation: operations.plan.id },
      schema: {
        ...operationSchemaExtensions(operations.plan),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Plan the import of a realm file',
        description: `A dry run: answers every change importing the file would make to the realm's policies and to the clients the operator manages, without applying it. Each change names its section, its item (a client's client_id) and its field, the value before and after, whether it tightens, loosens or neither (an unknown direction counts as loosening), and the class, effects, permissions and scopes of the single operation it equals: a policy change as realms.policies.update judges it, a client's field as clients.update does, and creating or deleting a client is a security change, as clients.create and clients.delete are. The plan's class is the strictest of its changes, and its digest, over the realm, the base policies version, the prune flag and the changes, is what the approval of the import binds to. A client the file leaves out stays unless prune is true. secretsToSet names the secrets the file's choices need and the realm lacks, such as mail.smtp.password once the file selects smtp: they are set on the realm, never by an import. A file the format refuses (422, each member at fault under /file), one holding a section this release does not import (cimd_clients, resources, system_client), one naming a client no realm file manages (a developer's, a self-registered or CIMD client, the system client, a service account's), and one that would create a client under the system client's client_id or a CIMD client_id are refused. It needs realms.import.plan, and realms.read and clients.read, since the plan shows the realm's policies and clients as they stand; it applies nothing and shows no secret. A realm with more than ${MAX_IMPORT_CLIENTS} clients is refused (422).`,
        'x-qauth-errors': [400, 401, 403, 404, 415, 422, 503],
        params: realmParams,
        body: importRequestSchema,
        response: { 200: importPlanSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const { plan } = await planOfRequest(request, realm, request.body as ImportRequest, {
        operationId: IMPORT_OPERATION_IDS.plan,
        tx: adminTransaction(request),
      });
      reply.header('cache-control', 'no-store');
      return plan;
    }
  );

  typed.post(
    `${IMPORTS_PATH}/apply`,
    {
      config: { operation: operations.apply.id },
      schema: {
        ...operationSchemaExtensions(operations.apply),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Apply the import of a realm file',
        description: `Applies the plan the dry run answered for the same file and prune flag, which planDigest and If-Match name: the plan is made again from the file against the realm as it stands, and when its digest differs the answer is 409 plan_changed and nothing is applied. Each change needs the permissions the dry run lists for it, and the import needs them all, with realms.import.plan, realms.read and clients.read: a caller who lacks one is refused the whole import (403). A plan with a security change needs qauth:admin:security and an approval (403 approval_required), filed with approvals.create for this request, whose canonical request holds the file and the digest; where the realm makes any operation's second approval mandatory, an import of a security change needs a second admin's too. A plan with no security change needs only qauth:admin:write. The realm's policies are applied first, through the policy store at the plan's base version, then its clients, in one transaction: a failure anywhere applies nothing. A created client is managed by the operator, owned by no developer, and when it authenticates with a client secret gets a new one, answered once in createdClientSecrets: only its hash is stored, and no log or audit row holds it. A secret the realm needs (secretsToSet) is set on the realm, never by an import. A client the import writes must pass the checks clients.create and clients.update make (422), and a member no admin operation writes yet (audience, id_jag_targets, webauthn_allowed_origins, hosted_flows, registration_challenge) is neither changed nor set on a created client through this operation (422): the seed manifest sets them on the host, and a security plan whose every line the approval page cannot show in full is refused (422): import it in smaller files. The audit row holds the plan, every change with its values as the plan shows them, and which clients were given a secret. Applying the same file again answers an empty plan and changes nothing. A realm with more than ${MAX_IMPORT_CLIENTS} clients is refused (422).`,
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428, 503],
        params: realmParams,
        headers: applyHeadersSchema,
        body: importApplyRequestSchema,
        response: { 200: importApplyResultSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realm = caller.targetRealm;
      const tx = adminTransaction(request);
      // The plan again, in the handler's transaction: the request was
      // classified, authorized and approved for the plan its state held,
      // and only that plan is applied.
      const { plan } = await planOfRequest(request, realm, request.body as ImportApplyRequest, {
        operationId: IMPORT_OPERATION_IDS.apply,
        tx,
      });
      if (plan.digest !== requestClassification(request).stateVersion) {
        throw new PlanChangedError('the realm moved since the request was authorized');
      }
      let applied: AppliedImport;
      try {
        applied = await applyPlan(
          tx,
          plan,
          adminEventActor(caller),
          applyDependencies(request, realm.id, await clientCheckContext(request, realm))
        );
      } catch (error) {
        throw storeRefusal(error, realm.id);
      }
      recordAdminChange(request, auditedImport(plan, applied));
      reply.header('cache-control', 'no-store');
      return {
        ...plan,
        createdClientSecrets: applied.createdClientSecrets.map(
          ({ id, clientId, clientSecret }) => ({
            id,
            client_id: clientId,
            clientSecret,
          })
        ),
      };
    }
  );
};
