import {
  PolicySchemaVersionError,
  PolicySecretStoreUnavailableError,
  PolicyVersionConflictError,
  RealmPolicyNotFoundError,
} from '@qauth-labs/fastify-plugin-realm-policy';
import {
  REALM_FILE_FORMAT,
  REALM_FILE_SCHEMA_ID,
} from '@qauth-labs/realm-file';
import {
  NotFoundError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import { boundedArray } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { updateRealmPolicies } from '../../helpers/realm-policy-update';
import { emitUserEvent } from '../../helpers/user-events';
import { requestClassification } from '../../plugins/admin-operations';
import { WORKLOAD_ISSUERS_POLICY } from '../administration/operations';
import type { ClientCheckContext } from '../clients/operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  adminEventActor,
  adminTransaction,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from '../pipeline';
import { profileFieldNames } from '../upstream-providers/operations';
import {
  type AppliedImport,
  applyPlan,
  type ApplyPlanDependencies,
  ImportApplyError,
  PlanChangedError,
} from './apply';
import { auditedImport, importedFields } from './audit';
import { importCheckContext } from './client-checks';
import { assertImportLimits } from './limit-checks';
import { IMPORT_OPERATION_IDS, refuseImportBeyondGranter } from './operations';
import { importPlanSchema } from './plan';
import {
  MAX_PROMOTION_PATH_LENGTH,
  MAX_SELECTED_PATHS,
  SANDBOX_EXPORT_PERMISSION,
  SANDBOX_SOURCE,
} from './promotion';
import { planOfRequest, REALM_FILE_REFUSED_MESSAGE } from './request-plan';
import { MAX_IMPORT_CLIENTS } from './state';

export { auditedImport, importedFields } from './audit';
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
 * is its own operation (decided on #531, 2026-12-03): an operation
 * that reads state takes `If-Match`, which the dry run does not need.
 *
 * A file the format refuses, one with a section the import does not plan
 * yet, one that names a client no realm file manages, and one past a limit of
 * the single operations (#1851, `./limit-checks.ts`) are answered 422,
 * each issue a JSON Pointer into the body, `/file/...`; no message quotes a
 * value. Neither shows a secret.
 *
 * Instead of a file, a body may name the realm's paired sandbox as its
 * `source` (#555, `./promotion.ts`): a promotion, planned and applied as an
 * import of the sandbox's own realm file, its environment-bound values
 * withheld unless `source.select` names them. A refusal of that file points
 * under `/source`.
 */

/** The path of the imports of a realm, as the admin listener routes it. */
const IMPORTS_PATH = '/admin/v1-rc.0/realms/:realmId/imports';

const realmParams = z.object({ realmId: pathIdSchema });

/** The realm file member of an import's body. */
const fileSchema = z.record(z.string(), z.unknown()).meta({
  description: `The realm file, as JSON: format ${REALM_FILE_FORMAT}, whose JSON Schema is ${REALM_FILE_SCHEMA_ID}. A file the format refuses is answered 422, naming each member at fault.`,
});

/**
 * The source member of an import's body, one instance shared by both
 * routes, so the document holds one component of it.
 */
const sourceSchema = z
  .strictObject({
    type: z.literal(SANDBOX_SOURCE).meta({
      description:
        "sandbox: promote the configuration of the realm's paired sandbox realm (ADR-019 Decision 11).",
    }),
    realmId: z.uuid().meta({
      description:
        'The sandbox realm: the paired sandbox of the realm the import targets, as realms.get shows it in sandbox. Any other realm, and a realm with no sandbox, is refused (422). The caller needs realms.export on it (403 otherwise).',
    }),
    select: boundedArray(
      z.array(z.string().min(1).max(MAX_PROMOTION_PATH_LENGTH)),
      MAX_SELECTED_PATHS
    )
      .optional()
      .meta({
        description:
          "The environment-bound values of the sandbox to promote, by the path the plan's withheld list gives each, such as /policies/posture/maxEnvironmentLaxity or /clients/web/redirect_uris/http:~1~1localhost~1callback. Every other one is withheld, and the live realm keeps its own value. A path that is not one of them is refused (422). Left out: none is promoted.",
      }),
  })
  .meta({
    id: 'AdminRealmImportSource',
    description:
      "A promotion (ADR-019 Decision 11): the realm file of the realm's paired sandbox, as realms.export answers it, stands for the file. No secret is read from the sandbox, so none is copied.",
  });

/** A body carries a file or names a source, not both and not neither. */
const oneSource = (body: {
  readonly file?: unknown;
  readonly source?: unknown;
}): boolean => (body.file === undefined) !== (body.source === undefined);

const ONE_SOURCE_MESSAGE =
  'carries a realm file (file) or names the sandbox to promote (source): exactly one of them';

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
    file: fileSchema.optional(),
    source: sourceSchema.optional(),
  })
  .refine(oneSource, { message: ONE_SOURCE_MESSAGE })
  .meta({
    id: 'AdminRealmImportRequest',
    description:
      'Exactly one of file and source: the realm file, or the sandbox to promote.',
  });

/** A plan digest: SHA-256, base64url, unpadded. */
const PLAN_DIGEST_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The body of an apply. */
const importApplyRequestSchema = z
  .strictObject({
    mode: z.literal('apply').meta({
      description:
        'apply: apply the plan of the file whose digest planDigest names.',
    }),
    prune: pruneSchema,
    planDigest: z.string().regex(PLAN_DIGEST_PATTERN).meta({
      description:
        "The digest of the plan the dry run answered for the same file or source and prune flag (AdminImportPlan's digest). The import applies only that plan: when the plan of the file, or of the sandbox, against the realm as it stands has another digest, it answers 409 plan_changed and applies nothing.",
    }),
    file: fileSchema.optional(),
    source: sourceSchema.optional(),
  })
  .refine(oneSource, { message: ONE_SOURCE_MESSAGE })
  .meta({
    id: 'AdminRealmImportApplyRequest',
    description:
      'Exactly one of file and source: the realm file, or the sandbox to promote.',
  });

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
          id: z
            .uuid()
            .meta({ description: "The client's id in the admin API." }),
          client_id: z
            .string()
            .meta({ description: "The client's OAuth client_id." }),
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
    throw new Error(
      'The registry holds one import operation without the other'
    );
  }
  return { plan, apply };
}

/** A refusal of the policy store as the apply answers it. Names no other realm. */
function storeRefusal(error: unknown, realmId: string): unknown {
  if (error instanceof PolicyVersionConflictError) {
    return new PlanChangedError('the realm policies moved');
  }
  if (error instanceof RealmPolicyNotFoundError)
    return new NotFoundError('Realm', realmId);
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
    return new TemporarilyUnavailableError(30, {
      operation: IMPORT_OPERATION_IDS.apply,
    });
  }
  if (error instanceof ImportApplyError) {
    return new UnprocessableContentError(
      [{ pointer: '/file', message: error.message }],
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  return error;
}

/**
 * What `applyPlan` writes with, in the admin handler of `request`. Its events
 * go to `events`, for the handler to write once every section is applied: an
 * admin event holds the realm's event chain until the call ends, and every
 * other admin call takes it with its rows locked, so a row the import locked
 * after it could deadlock.
 */
function applyDependencies(
  request: FastifyRequest,
  realmId: string,
  clientChecks: ClientCheckContext,
  events: (() => Promise<unknown>)[]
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
    profileFields: (tx, id) => profileFieldNames(fastify, id, tx),
    hashSecret: (secret) => fastify.passwordHasher.hashPassword(secret),
    emit: async (tx, event, actor) => {
      events.push(() =>
        emitUserEvent(request, event.type, event.data as never, {
          tx,
          realmId,
          ...('userId' in event
            ? { userId: event.userId }
            : { subject: { type: 'client', id: event.clientId } }),
          actor,
        })
      );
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
        description: `A dry run: answers every change importing the file would make to the realm's policies, to the clients the operator manages, to the resources the operator registers, to its scope catalog, to its roles and groups, to its token mappers, and to its generic OpenID Connect identity providers, without applying it. Each change names its section, its item (a client's client_id, a role's name, a client role's as <client_id>/<name>, a group's name, a token mapper's attachment and name, as client:<client_id>/<name> or scope:<scope>/<name>, or an identity provider's alias) and its field, the value before and after, whether it tightens, loosens or neither (an unknown direction counts as loosening), and the class, effects, permissions and scopes of the single operation it equals: a policy change as realms.policies.update judges it, a client's field as clients.update does, creating or deleting a client is a security change, as clients.create and clients.delete are, giving a client a role it holds as itself or taking one is a security change, as clients.serviceAccountRoles.assign and .remove are, creating a role is a write, as roles.create is, and every other change of a role, every change of a group, of a token mapper and of an identity provider is a security change, as mappers.create, mappers.update, mappers.delete and the upstreamProviders operations are. A role whose client the file neither holds nor creates, or whose client the import deletes, a group or a client carrying a role the realm will not hold, a role added to a client without the client_credentials grant, and a token mapper whose client or scope the realm will not hold, whose definition the mapper language refuses against the resources the realm registers and approves once the file is applied, or that leaves a client or a scope with more mappers than one holds, are refused (422). The plan's class is the strictest of its changes, and its digest, over the realm, the base policies version, the prune flag and the changes, is what the approval of the import binds to. An identity provider the file creates has no client secret, and one it sends to another issuer or token endpoint loses the stored one: secretsToSet names it. While accounts are linked to a provider, a file that changes its issuer, its key set or token endpoint set by hand, or whether its endpoints are set by hand is refused (422): upstreamProviders.update unlinks them. A mapper of a provider that names no field of the user profile schema once the file is applied, and more providers than a realm holds, are refused too. So is a value clients.create refuses, such as a 51st scope or a scope with a space, on a client the file creates or in a member it changes, and a resource the file registers, or whose access_token_signing_alg it changes, while the realm holds no active key of that algorithm: the refusal names the key and the command that makes it. What the file leaves as it is is not checked. A client, resource, scope, role, group, mapper or identity provider the file leaves out stays unless prune is true, and onlyInRealm then names it, so a check of the realm against its file sees it although it is no change; a deleted provider ends the link of every account linked to it, and the plan warns how many; a client the import deletes takes its roles and mappers with it, and a scope its mappers. A realm file never names an account: the members of a group and the roles an account holds stay as they are. secretsToSet names the secrets the file's choices need and the realm lacks, such as mail.smtp.password once the file selects smtp: they are set on the realm, never by an import. A file the format refuses (422, each member at fault under /file), one holding a section this release does not import (cimd_clients, system_client), one naming a resource server a developer registered (#605), one naming a client no realm file manages (a developer's, a self-registered or CIMD client, the system client, a service account's), and one that would create a client under the system client's client_id or a CIMD client_id are refused. It needs realms.import.plan, and realms.read, clients.read, resourceServers.read, scopes.read, roles.read, groups.read, mappers.read, upstreamProviders.read and upstreamProviders.mappers.read, since the plan shows the realm's policies, clients, resources, scopes, roles, groups, mappers and identity providers as they stand; a change of a resource is a security change, as resourceServers.create, update and delete are, and a resource the file registers is approved; it applies nothing and shows no secret. A realm with more than ${MAX_IMPORT_CLIENTS} clients is refused (422). Instead of a file, source may name the realm's paired sandbox: a promotion (ADR-019 Decision 11). The sandbox's realm file, as realms.export answers it, is planned against this realm, and every value that describes the sandbox's environment is withheld unless source.select names it: the environment ceiling, the mail transport and sender, the CIMD trust list, the CI issuers, a client's environment and back-channel logout URI, a client created or deleted whole that describes its environment, each redirect URI that uses http or a loopback host, an identity provider created or deleted whole, and the issuer, client id and endpoints of one both realms hold. The plan lists each withheld value in withheld with its reason, the realm keeps its own value for it (a pruning promotion deletes nothing it names), and a change that promotes a selected one is marked selected. source.realmId must be this realm's paired sandbox (422 otherwise), and the caller needs ${SANDBOX_EXPORT_PERMISSION} on the sandbox (403 otherwise). No secret is read from the sandbox, so none is copied: secretsToSet names this realm's own. A refusal of the sandbox's file points under /source, a client named by its client_id and a resource by its indicator; an index within a client's list counts in the list as the plan would write it. Only an operator-realm admin promotes: a realm-local admin acts on its own realm alone, never on its sandbox.`,
        'x-qauth-errors': [400, 401, 403, 404, 415, 422, 503],
        params: realmParams,
        body: importRequestSchema,
        response: { 200: importPlanSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const planned = await planOfRequest(
        request,
        realm,
        request.body as ImportRequest,
        {
          operationId: IMPORT_OPERATION_IDS.plan,
          tx: adminTransaction(request),
        }
      );
      await assertImportLimits(request, realm.id, planned);
      reply.header('cache-control', 'no-store');
      return planned.plan;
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
        description: `Applies the plan the dry run answered for the same file and prune flag, which planDigest and If-Match name: the plan is made again from the file against the realm as it stands, and when its digest differs the answer is 409 plan_changed and nothing is applied. Each change needs the permissions the dry run lists for it, and the import needs them all, with realms.import.plan, realms.read, clients.read, resourceServers.read, scopes.read, roles.read, groups.read, mappers.read, upstreamProviders.read and upstreamProviders.mappers.read: a caller who lacks one is refused the whole import (403). A plan with a security change needs qauth:admin:security and an approval (403 approval_required), filed with approvals.create for this request, whose canonical request holds the file and the digest; where the realm makes any operation's second approval mandatory, an import of a security change needs a second admin's too. A plan with no security change needs only qauth:admin:write. The realm's policies are applied first, through the policy store at the plan's base version, then its clients, then the resources the operator registers, then its scope catalog, then its roles, then those its clients hold as themselves, then its groups, then its token mappers, then its identity providers, in one transaction: a failure anywhere applies nothing. A created client is managed by the operator, owned by no developer, and when it authenticates with a client secret gets a new one, answered once in createdClientSecrets: only its hash is stored, and no log or audit row holds it. A secret the realm needs (secretsToSet) is set on the realm, never by an import. The addresses of an identity provider the import adds or changes are checked as upstreamProviders.create checks them (422), a provider is never given a client secret, and deleting one ends the link of every account linked to it. A client the import writes must pass the checks clients.create and clients.update make, those of its values included (422), a resource it registers, or whose access_token_signing_alg it changes, needs the realm's active key of that algorithm (422), checked again as the import is applied, and a member no admin operation writes yet (audience, spawn_allowlist, registered_rights, event_audiences, id_jag_targets, webauthn_allowed_origins, hosted_flows, registration_challenge) is neither changed nor set on a created client through this operation (422): the seed manifest sets them on the host, and a security plan whose every line the approval page cannot show in full is refused (422): import it in smaller files. The audit row holds the plan, every change with its values as the plan shows them, and which clients were given a secret. Applying the same file again answers an empty plan and changes nothing. A realm with more than ${MAX_IMPORT_CLIENTS} clients is refused (422). A promotion (source instead of file) is applied the same way, with the same selection: its plan is made again from the sandbox as it stands, so a sandbox change that changes what the plan applies changes the digest (409 plan_changed), while a change to a value the promotion withholds and does not select applies nothing and changes no digest; its audit row also names the source, both realms, the selected paths and how many values it withheld. A selected path the sandbox no longer offers then is no refusal: the plan differs, and the apply answers 409 plan_changed.`,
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
      const planned = await planOfRequest(
        request,
        realm,
        request.body as ImportApplyRequest,
        { operationId: IMPORT_OPERATION_IDS.apply, tx, applying: true }
      );
      const { plan, refusal } = planned;
      if (plan.digest !== requestClassification(request).stateVersion) {
        throw new PlanChangedError(
          'the realm moved since the request was authorized'
        );
      }
      // The realm's row before the service accounts its entries name are read,
      // as a service account's deletion takes it.
      if (
        plan.changes.some((change) => change.path === WORKLOAD_ISSUERS_POLICY)
      ) {
        await request.server.repositories.realms.lockPolicyRecord(realm.id, tx);
      }
      await refuseImportBeyondGranter(request, plan);
      // Checked again as it is applied: a key may have gone since the
      // approval was filed (#1851).
      await assertImportLimits(request, realm.id, planned);
      const events: (() => Promise<unknown>)[] = [];
      let applied: AppliedImport;
      try {
        applied = await applyPlan(
          tx,
          plan,
          adminEventActor(caller),
          applyDependencies(
            request,
            realm.id,
            await importCheckContext(request, realm, plan),
            events
          )
        );
        for (const write of events) await write();
      } catch (error) {
        throw refusal(storeRefusal(error, realm.id));
      }
      recordAdminChange(request, realm.id, auditedImport(plan, applied), {
        fields: importedFields(plan),
        // An event of one client's trust does not tell of the import.
        ownEventsArePartial: true,
      });
      if (plan.changes.length === 0) recordUnchanged(request);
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
