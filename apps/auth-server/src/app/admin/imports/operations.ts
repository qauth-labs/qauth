import { ForbiddenError } from '@qauth-labs/shared-errors';
import {
  SECURITY_EFFECTS,
  type SecurityEffect,
} from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  Classification,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import {
  refuseAdminClientAuthority,
  refuseWorkloadIssuersBeyondGranter,
} from '../administration/operations';
import { ADMIN_CLIENT_PERMISSION } from '../clients/fields';
import {
  CLIENT_OPERATION_DEFINITIONS,
  CLIENT_OPERATION_IDS,
} from '../clients/operations';
import {
  REALM_OPERATION_DEFINITIONS,
  REALM_OPERATION_IDS,
} from '../realms/operations';
import { importApprovalFields } from './approval-fields';
import {
  importedClientProblems,
  unwritableMemberProblems,
} from './client-checks';
import { PlanChangedError } from './errors';
import { importLimitProblems } from './limit-checks';
import type { ImportPlan } from './plan';
import type { PromotionSourceBody } from './promotion';
import { importedProviderProblems } from './provider-checks';
import { planOfRequest } from './request-plan';

/**
 * THE REALM-FILE IMPORT OPERATIONS OF THE ADMIN API (ADR-019 Decisions 7 and
 * 11, ADR-020 fork G, issues #518 and #531).
 *
 * `realms.imports.plan` is the dry run: it takes a realm file and answers its
 * import plan (`./plan.ts`), every change with what it needs, and writes
 * nothing but the audit row every admin call leaves. A read: it needs
 * `realms.import.plan`, and since a plan shows the realm's policies and
 * clients as they stand, `realms.read` and `clients.read` too, so the plan
 * shows nothing a read of the realm and its clients would not.
 *
 * `realms.imports.apply` applies one (#531). Its state is the plan itself,
 * made again from the request's file against the realm as it stands, and
 * bound to the digest the request names (`planDigest`): a plan that moved
 * since the dry run is refused, 409 `plan_changed`, before anything else.
 * Each request is authorized change by change (API-02): it needs the
 * permissions of every change and the dry run's, so a caller who lacks the
 * permission of one change is refused the whole import. A plan with a
 * security change is a security operation, with the effect `import` beside
 * those of its changes, and needs an approval, whose canonical request holds
 * the file and the digest; a plan with none needs only `qauth:admin:write`;
 * an empty plan is a read. It is self-protecting (#521): an import can
 * rewrite the realm's mandatory two-admin set, so once the realm makes any
 * operation mandatory, an import of a security change needs a second admin.
 * A security plan whose every line the approval page cannot show in full is
 * refused before it is filed (422), as a client change's is.
 *
 * A promotion from the paired sandbox (#555, `./promotion.ts`) is an import
 * like any other: the same two operations, its plan made from the sandbox's
 * realm file with every environment-bound value it does not select withheld.
 * Its state read also needs `realms.export` on the sandbox, and binds the
 * plan the sandbox gives as it stands: a sandbox that moved since the dry run
 * changes the digest, and the apply answers 409 `plan_changed`.
 *
 * Kept apart from the routes, as every area's definitions are: the registry
 * imports this module.
 */

/** The ids of the import operations. */
export const IMPORT_OPERATION_IDS = Object.freeze({
  plan: 'realms.imports.plan',
  apply: 'realms.imports.apply',
} as const);

/**
 * What every import needs, as a plan shows the realm's policies, clients,
 * resources, scope catalog, roles, groups, token mappers and identity
 * providers: the dry run's permissions.
 */
const PLAN_PERMISSIONS: readonly string[] = Object.freeze([
  'realms.import.plan',
  'realms.read',
  'clients.read',
  'resourceServers.read',
  'scopes.read',
  'roles.read',
  'groups.read',
  'mappers.read',
  'upstreamProviders.read',
  'upstreamProviders.mappers.read',
]);

/** The message of an import whose plan an approver could not be shown in full. */
export const IMPORT_NOT_SHOWN_MESSAGE =
  'The import cannot be shown to an approver in full: import it in smaller files.';

/** The members of an apply's body that its state reads: a file, or a promotion's source (#555). */
interface ApplyBody {
  readonly file?: unknown;
  readonly source?: PromotionSourceBody;
  readonly prune?: boolean;
  readonly planDigest: string;
}

/** The effects the single operations that an import's changes equal may have. */
function changeEffects(): SecurityEffect[] {
  const equals = new Set<string>([
    REALM_OPERATION_IDS.updatePolicies,
    CLIENT_OPERATION_IDS.create,
    CLIENT_OPERATION_IDS.update,
    CLIENT_OPERATION_IDS.delete,
  ]);
  const declared = new Set(
    [...REALM_OPERATION_DEFINITIONS, ...CLIENT_OPERATION_DEFINITIONS]
      .filter((definition) => equals.has(definition.id))
      .flatMap((definition) => definition.effects)
  );
  // A client created or deleted with an admin scope changes who administers.
  declared.add('administration');
  // An identity provider decides who signs in (#714).
  declared.add('credential-path');
  declared.add('import');
  return SECURITY_EFFECTS.filter((effect) => declared.has(effect));
}

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/**
 * Whether `plan` changes a client that obtains admin tokens, or that would:
 * what `clients.update` holds to the granter ceiling.
 */
const changesAdminClient = (plan: ImportPlan): boolean =>
  plan.changes.some(
    (change) =>
      change.section === 'clients' &&
      change.op === 'update' &&
      change.permissions.includes(ADMIN_CLIENT_PERMISSION)
  );

/**
 * Refuse a plan that changes a client that obtains admin tokens to a caller
 * without `admins.security`, and when an admin of the realm holds more than
 * the caller, as `clients.update` does (`refuseAdminClientAuthority`): the import grants nothing the single
 * operation would not. So is a plan that trusts a workload issuer for a
 * service account that holds more than the caller, as `realms.policies.update`
 * refuses it. Read in the handler's transaction when there is one.
 *
 * @throws ForbiddenError naming the permissions the caller lacks
 */
export async function refuseImportBeyondGranter(
  request: FastifyRequest,
  plan: ImportPlan
): Promise<void> {
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'realms.imports.apply reads its realm only behind the admin pipeline'
    );
  }
  // A caller that may not make the change is refused by its classification,
  // and learns nothing here of the service accounts.
  if (caller.permissions.has('realms.policies.security')) {
    await refuseWorkloadIssuersBeyondGranter(
      request.server,
      caller,
      caller.targetRealm,
      plan.changes.filter((change) => change.section === 'policies'),
      request.adminPipeline?.transaction
    );
  }
  if (!changesAdminClient(plan)) return;
  await refuseAdminClientAuthority(
    request.server,
    caller,
    caller.targetRealm,
    request.adminPipeline?.transaction
  );
}

/**
 * The plan of the request's file against its realm as it stands, read in
 * the handler's transaction when there is one, bound to the digest the
 * request names.
 *
 * @throws PlanChangedError (409) when the plan's digest is not the request's
 * @throws UnprocessableContentError (422) when the file cannot be planned, a
 *   client, an identity provider or a resource it writes fails the checks of
 *   its single operations, or a security plan cannot be shown to an approver
 *   in full
 */
async function loadApplyState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<ImportPlan> {
  // The realm the authority stage resolved; read off the pipeline's state,
  // not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'realms.imports.apply reads its realm only behind the admin pipeline'
    );
  }
  // Every apply needs the dry run's permissions, whatever it changes. The
  // pipeline reads the state of a caller that holds any one declared
  // permission; one that cannot read the realm, its clients, its roles, its
  // groups, its mappers and its identity providers learns nothing of them here, neither from a refusal of the file nor from
  // whether its digest matches.
  if (PLAN_PERMISSIONS.some((id) => !caller.permissions.has(id))) {
    throw new ForbiddenError(
      'The caller lacks a permission this admin operation needs'
    );
  }
  const body = input.body as ApplyBody;
  const planned = await planOfRequest(request, caller.targetRealm, body, {
    operationId: IMPORT_OPERATION_IDS.apply,
    applying: true,
    // Inside a handler, the
    // read takes the handler's transaction (#887).
    tx: request.adminPipeline?.transaction,
  });
  const { file, state, plan, refusal } = planned;
  if (plan.digest !== body.planDigest) {
    throw new PlanChangedError(
      'the plan of the file differs from the one the request names (planDigest): plan the import again and review what changed'
    );
  }
  // A client the import writes passes the checks clients.create and
  // clients.update make, and changes no member no admin operation writes:
  // the import grants nothing the single operations would not. A changed
  // client's row is read in the same transaction as the plan. An identity
  // provider's addresses are checked as its own operations check them. The
  // limits the dry run holds the plan to come first (#1851).
  const refused = [
    ...(await importLimitProblems(request, caller.targetRealm.id, planned)),
    ...unwritableMemberProblems(file, plan),
    ...(await importedClientProblems(
      request,
      caller.targetRealm,
      file,
      plan,
      request.adminPipeline?.transaction
    )),
    ...(await importedProviderProblems(
      request,
      caller.targetRealm,
      file,
      plan,
      state,
      request.adminPipeline?.transaction
    )),
  ];
  if (refused.length > 0) {
    throw refusal(
      new UnprocessableContentError(refused, planned.refusedMessage)
    );
  }
  if (plan.class === 'security') {
    const { problems } = importApprovalFields(plan);
    if (problems.length > 0) {
      throw refusal(
        new UnprocessableContentError(problems, IMPORT_NOT_SHOWN_MESSAGE)
      );
    }
  }
  await refuseImportBeyondGranter(request, plan);
  return plan;
}

/**
 * What one apply needs: the dry run's permissions and every change's, the
 * strictest class among them, and for a security plan `import` and the
 * effects of its changes. A body that names another digest than the plan's
 * classifies as nothing narrower than the declaration (fail closed); the
 * state read refuses it before.
 */
export function classifyImportApply(
  input: ClassifyInput,
  plan: ImportPlan
): Classification {
  if ((input.body as Partial<ApplyBody> | null)?.planDigest !== plan.digest) {
    throw new Error(
      'The request names another plan than the one its state holds'
    );
  }
  const permissions = [
    ...new Set([...PLAN_PERMISSIONS, ...plan.permissions]),
  ].sort(byCodeUnit);
  if (plan.changes.length === 0)
    return { class: 'read', effects: [], permissions };
  if (plan.class !== 'security')
    return { class: 'write', effects: [], permissions };
  const effects = SECURITY_EFFECTS.filter(
    (effect) => effect === 'import' || plan.effects.includes(effect)
  );
  return { class: 'security', effects, permissions };
}

/**
 * What an approver of an import is shown: the plan's lines
 * (`./approval-fields.ts`), from the state the approval is bound to.
 */
export function renderImportApply(input: RenderInput): RenderedOperation {
  const plan = input.state as ImportPlan | undefined;
  if (plan === undefined)
    throw new Error('An import renders from the plan its state holds');
  const { fields, problems } = importApprovalFields(plan);
  if (problems.length > 0)
    throw new Error('An import that cannot be shown in full is never filed');
  const count = plan.changes.length;
  return {
    title: `Apply a realm-file import to realm ${plan.realmId}: ${count} ${count === 1 ? 'change' : 'changes'}`,
    fields,
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const IMPORT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: IMPORT_OPERATION_IDS.plan,
      class: 'read',
      effects: [],
      permissions: [...PLAN_PERMISSIONS],
      description:
        "Plan the import of a realm file into a realm as a dry run: every change it would make to the realm's policies, its operator-managed clients, the resources the operator registers, its scope catalog, its roles, its groups, its token mappers and its identity providers, each before and after with its direction, class, effects, permissions and scopes, what the whole import would need, the secrets the realm would still need set, and the digest its approval binds to; it applies nothing, deletes an item the file leaves out only when it prunes, and never shows a secret.",
    },
    {
      id: IMPORT_OPERATION_IDS.apply,
      class: 'security',
      changes: 'realm',
      effects: changeEffects(),
      permissions: [
        ...PLAN_PERMISSIONS,
        'realms.policies.write',
        'realms.policies.security',
        'clients.write',
        'clients.security',
        ADMIN_CLIENT_PERMISSION,
        'resourceServers.security',
        'scopes.security',
        'roles.write',
        'roles.security',
        'groups.security',
        'mappers.security',
        'upstreamProviders.security',
        'upstreamProviders.mappers.security',
      ],
      conditionalPermissions: [ADMIN_CLIENT_PERMISSION],
      description:
        "Apply the import of a realm file whose dry-run plan the request names by its digest: the realm's policies, then its operator-managed clients, then the resources the operator registers, then its scope catalog, then its roles and its groups, then its token mappers, then its identity providers, in one transaction, refused with 409 plan_changed when the plan moved since; each change needs its own permissions, a plan with a security change needs qauth:admin:security, an approval and, where the realm makes any operation mandatory, a second admin's, and a client created with a client secret answers it once.",
      loadState: loadApplyState as AdminOperationDefinition['loadState'],
      stateVersion: (state: unknown) => (state as ImportPlan).digest,
      classify: (request: ClassifyInput, state: unknown) =>
        classifyImportApply(request, state as ImportPlan),
      render: renderImportApply,
      selfProtecting: true,
    } as AdminOperationDefinition,
  ]);
