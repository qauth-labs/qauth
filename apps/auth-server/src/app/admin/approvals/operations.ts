import { NotFoundError } from '@qauth-labs/shared-errors';
import { SECURITY_EFFECTS } from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';

import type {
  AdminOperation,
  AdminOperationDefinition,
  Classification,
} from '../../helpers/admin-operations';
import type { PermissionRegistry } from '../../helpers/admin-permissions';
import { approvalStanding, approvalVersion, callerAccount } from './standing';

/**
 * THE APPROVAL ENGINE'S OWN OPERATIONS (ADR-019 Decision 7, issue #512).
 *
 * - `approvals.create` files an approval for one request of a security
 *   operation, and `approvals.cancel` withdraws one. Each takes the
 *   classification of the operation the approval is for (a dynamic
 *   `classify`): whoever files or withdraws an approval needs every
 *   permission that operation declares, and `qauth:admin:security`; whoever
 *   files one that shows stored values needs to be able to read them. Their
 *   declaration is the strictest any approval can need, every effect and
 *   every permission of the catalog, which a request gets when the operation
 *   it names is unknown or is not a security operation.
 * - `approvals.get` reads one, with `approvals.read`. Only its requester, an
 *   account that approved it and one that may still approve it read it;
 *   anyone else gets 404.
 * - `approvals.list` lists the ones the caller may read, with
 *   `approvals.read` (#1321): its own requests, those awaiting its approval,
 *   by status, each with whether the caller may approve it and, if not, why.
 * - `securityOperations.list` lists the security operations of the registry
 *   (#1321), whose ids a realm's mandatory two-admin set
 *   (`admin.twoAdminMandatoryOperations`) names, with `realms.read`, which
 *   reads that set.
 *
 * Approving happens through the factor (`approvals.approve`, `./engine.ts`),
 * on the approval page, never through an admin route.
 *
 * Filing and withdrawing are security operations by their classification, so
 * the approval gate lets these two through by identity
 * ({@link isApprovalEngineOperation}): an approval is not needed to ask for
 * one.
 */

/** The ids of the engine's operations. */
export const APPROVAL_OPERATION_IDS = Object.freeze({
  create: 'approvals.create',
  get: 'approvals.get',
  cancel: 'approvals.cancel',
  list: 'approvals.list',
  listSecurityOperations: 'securityOperations.list',
} as const);

/** Marks the `classify` functions the engine made, across module copies. */
const ENGINE_CLASSIFY = Symbol.for('qauth.adminApprovals.engineClassify');

const ENGINE_IDS: ReadonlySet<string> = new Set([
  APPROVAL_OPERATION_IDS.create,
  APPROVAL_OPERATION_IDS.cancel,
]);

/** `classify`, marked as the engine's own. */
function engineClassify<T extends object>(classify: T): T {
  Object.defineProperty(classify, ENGINE_CLASSIFY, { value: true });
  return classify;
}

/**
 * Whether `operation` is `approvals.create` or `approvals.cancel` as the
 * engine defines them: its id and its `classify` both. The approval gate lets
 * these through, and no renderer is asked of them.
 */
export function isApprovalEngineOperation(
  operation: AdminOperation | undefined
): boolean {
  // oxlint-disable-next-line typescript/unbound-method -- its brand is read, it is not called
  const classify = operation?.classify as
    | (object & { [ENGINE_CLASSIFY]?: unknown })
    | undefined;
  return (
    operation !== undefined &&
    ENGINE_IDS.has(operation.id) &&
    classify !== undefined &&
    classify[ENGINE_CLASSIFY] === true
  );
}

/**
 * The classification of filing or withdrawing an approval for the operation
 * `id` names: its declaration, which holds for every request of it, with the
 * declared permissions of class `security` when it has any. An approval is
 * asked only for a security change, which needs those; what else a request
 * of the operation needs, such as a write permission for the other fields of
 * a mixed patch (#517), is checked when the request runs with the approval.
 * Without this, a caller who may make a security-only change of an
 * operation that declares a write permission too could never file it. Nor
 * is a permission only some requests need (`conditionalPermissions`) asked
 * for here: the operation's `loadState` refuses the filing that needs it.
 *
 * With `showsState`, for a filing: an operation that reads state is answered
 * with values of that state, those the request replaces, so filing it needs
 * the read permission of each area it changes too ({@link readPermissionOf}),
 * unless it shows them masked (`masksState`).
 *
 * @throws {Error} when `id` names no security operation of the registry, or
 *   one of the engine's own: the request then fails closed
 */
function declarationOf(
  permissions: PermissionRegistry,
  lookup: (id: string) => AdminOperation | undefined,
  id: unknown,
  showsState = false
): Classification {
  const operation = typeof id === 'string' ? lookup(id) : undefined;
  if (
    operation === undefined ||
    operation.class !== 'security' ||
    isApprovalEngineOperation(operation)
  ) {
    throw new Error('the approval names no security operation of this server');
  }
  const security = operation.permissions.filter(
    (permission) =>
      permissions.get(permission)?.class === 'security' &&
      operation.conditionalPermissions?.includes(permission) !== true
  );
  const needed = security.length > 0 ? security : [...operation.permissions];
  return {
    class: operation.class,
    effects: [...operation.effects],
    permissions:
      showsState &&
      operation.loadState !== undefined &&
      operation.masksState !== true
        ? [
            ...new Set([
              ...needed,
              ...needed.flatMap((id) => readPermissionOf(permissions, id)),
            ]),
          ]
        : needed,
  };
}

/**
 * The read permission of the area `id` belongs to: `clients.read` for
 * `clients.security`, `realms.read` for `realms.policies.security`; none when
 * the catalog has none.
 */
function readPermissionOf(
  permissions: PermissionRegistry,
  id: string
): string[] {
  const area = id.split('.').slice(0, -1);
  for (; area.length > 0; area.pop()) {
    const read = [...area, 'read'].join('.');
    if (permissions.get(read)?.class === 'read') return [read];
  }
  return [];
}

/** What `approvals.cancel` classifies against: the approval it withdraws. */
interface CancelState {
  readonly operationId: string;
  readonly version: string;
}

/**
 * The approval a cancellation names, for its classification. An approval the
 * caller may not read is answered as one that does not exist: 404 before any
 * permission is checked.
 */
async function loadCancelState(request: FastifyRequest): Promise<CancelState> {
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'approvals.cancel reads its approval only behind the admin pipeline'
    );
  }
  const { approvalId } = request.params as { approvalId: string };
  const approval = await request.server.repositories.adminApprovals.findById(
    caller.targetRealm.id,
    approvalId
  );
  if (
    approval === undefined ||
    !approvalStanding(
      approval,
      callerAccount(caller),
      caller.rolePermissions.has('approvals.approve')
    ).mayRead
  ) {
    throw new NotFoundError('Approval', approvalId);
  }
  return {
    operationId: approval.operationId,
    version: approvalVersion(approval),
  };
}

/**
 * The engine's operations, as definitions for `createOperationRegistry`.
 * `lookup` finds an operation in the registry being built; it is read only
 * when a request is classified.
 */
export function approvalOperationDefinitions(
  permissions: PermissionRegistry,
  lookup: (id: string) => AdminOperation | undefined
): AdminOperationDefinition[] {
  const every = {
    class: 'security' as const,
    effects: [...SECURITY_EFFECTS],
    permissions: permissions.active.map((permission) => permission.id),
  };
  return [
    {
      id: APPROVAL_OPERATION_IDS.create,
      ...every,
      description:
        'File an approval request for one request of a security operation: it needs the security permissions that operation declares, or all it declares when it has none, and the read permission of what it changes when the approval shows its stored values.',
      classify: engineClassify((request: { readonly body: unknown }) =>
        declarationOf(
          permissions,
          lookup,
          (request.body as { operation?: unknown } | null)?.operation,
          true
        )
      ),
    },
    {
      id: APPROVAL_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['approvals.read'],
      description:
        'Read an approval request: its requester, an approver of it, or an admin who may approve it.',
    },
    {
      id: APPROVAL_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['approvals.read'],
      description:
        'List the approval requests the caller may read, newest first: its own requests, those awaiting its approval, by status, each with whether the caller may approve it and, if not, why.',
    },
    {
      id: APPROVAL_OPERATION_IDS.listSecurityOperations,
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description:
        "List the server's security operations, with their effects: the operation ids a realm's mandatory two-admin set (admin.twoAdminMandatoryOperations) names.",
    },
    {
      id: APPROVAL_OPERATION_IDS.cancel,
      ...every,
      description:
        'Withdraw an approval request the caller filed: it needs the security permissions the operation it is for declares, or all it declares when it has none.',
      loadState: loadCancelState,
      stateVersion: (state: unknown) => (state as CancelState).version,
      classify: engineClassify((_request: unknown, state: unknown) =>
        declarationOf(permissions, lookup, (state as CancelState).operationId)
      ),
    } as AdminOperationDefinition,
  ];
}
