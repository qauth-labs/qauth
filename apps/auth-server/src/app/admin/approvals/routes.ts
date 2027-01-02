import type { AdminApproval } from '@qauth-labs/fastify-plugin-db';
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import {
  boundedArray,
  boundedRecord,
  SECURITY_EFFECTS,
} from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  decodeCursor,
  encodeCursor,
  type PagePosition,
} from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  CanonicalRequestError,
  newApprovalNonce,
  opHashOf,
} from '../../approvals/op-hash';
import {
  type AdminOperation,
  classifyRequest,
  OPERATION_ID_PATTERN,
  operationSchemaExtensions,
  operationStateVersion,
} from '../../helpers/admin-operations';
import { InvalidCursorError } from '../../helpers/api-request-errors';
import {
  ApprovalStateError,
  ApprovalUnavailableError,
} from '../../helpers/approval-required';
import type { RealmRow } from '../../helpers/request-realm';
import { requestClassification } from '../../plugins/admin-operations';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminCaller,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
  type RouteSchemaPart,
} from '../pipeline';
import { canonicalRequest, MAX_FILED_MEMBERS } from './canonical-request';
import { renderOperation } from './display';
import {
  approverJudge,
  eligibleApprovers,
  type JudgedRefusal,
} from './eligibility';
import {
  APPROVAL_LIFETIME_MS,
  approvalResource,
  approvalUrlOf,
  openApprovalDisplay,
} from './engine';
import {
  APPROVAL_OPERATION_IDS,
  isApprovalEngineOperation,
} from './operations';
import {
  approvalStanding,
  approvalVersion,
  callerAccount,
  parseApprovalVersion,
  shownStatus,
} from './standing';
import {
  approvalsFromOthers,
  APPROVE_PERMISSION,
  operationApprovalRequirement,
} from './two-admin';

/**
 * THE APPROVAL ROUTES OF THE ADMIN API (ADR-019 Decision 7, issue #512).
 *
 * - `POST /admin/v1-rc.0/realms/{realmId}/approvals` files an approval for
 *   one request of a security operation (`approvals.create`).
 * - `GET  …/approvals/{approvalId}` reads one (`approvals.get`).
 * - `POST …/approvals/{approvalId}/cancel` withdraws one
 *   (`approvals.cancel`), with `If-Match` naming the version its `ETag` gave.
 * - `GET  …/approvals` lists the ones the caller may read
 *   (`approvals.list`, #1321), each with whether the caller may approve it.
 * - `GET  /admin/v1-rc.0/realms/{realmId}/security-operations` lists the
 *   security operations a realm's mandatory two-admin set names
 *   (`securityOperations.list`, #1321).
 *
 * They sit behind the admin pipeline like every admin route, so each call is
 * authorized, runs in one transaction and writes its audit row. An approval
 * the caller may not read answers 404, exactly as an unknown one. Approving
 * is not here: it happens through the factor on the approval page
 * (`./engine.ts`).
 */

const APPROVALS_PATH = '/admin/v1-rc.0/realms/:realmId/approvals';
const SECURITY_OPERATIONS_PATH =
  '/admin/v1-rc.0/realms/:realmId/security-operations';

/** The cursors of the approval list carry this name. */
const APPROVAL_LIST = 'admin.approvals';

/** The cursors of the security operation list carry this name. */
const SECURITY_OPERATION_LIST = 'admin.securityOperations';

/**
 * The most approvals one page of the approval list reads before it answers,
 * whatever it keeps: a page that keeps fewer than `limit` answers with a
 * cursor to read on from (#1321).
 */
const MAX_SCANNED_APPROVALS = 1000;

/** The fewest approvals the approval list reads at a time, whatever its `limit`. */
const SCAN_BATCH = 100;

/** The statuses an approval is shown with. */
const APPROVAL_STATUSES = [
  'pending',
  'approved',
  'denied',
  'cancelled',
  'consumed',
  'expired',
] as const;

const realmParams = z.object({ realmId: pathIdSchema });
const approvalParams = z.object({
  realmId: pathIdSchema,
  approvalId: pathIdSchema,
});

/** A path parameter or a query value, as HTTP carries it: text. */
const textValue = z.string().max(2048);

const createBody = z
  .strictObject({
    operation: z.string().max(128).regex(OPERATION_ID_PATTERN).meta({
      description: 'The id of the security operation the approval is for.',
    }),
    params: boundedRecord(
      z.record(z.string().max(128), textValue),
      MAX_FILED_MEMBERS
    )
      .optional()
      .meta({
        description:
          "The operation's path parameters but `realmId`, which is the realm of the approval's path.",
      }),
    query: boundedRecord(
      z.record(
        z.string().max(128),
        z.union([
          textValue,
          boundedArray(z.array(textValue), MAX_FILED_MEMBERS),
        ])
      ),
      MAX_FILED_MEMBERS
    )
      .optional()
      .meta({ description: "The operation's query, as its URL carries it." }),
    body: z
      .unknown()
      .optional()
      .meta({ description: "The operation's body, as it will be sent." }),
    reason: z.string().min(1).max(500).optional().meta({
      description:
        'Why the requester asks. An approver sees it as quoted text, never as the operation.',
    }),
  })
  .meta({
    description:
      'The request of a security operation an approval is filed for.',
  });

const isoTime = z.iso.datetime();

const approvalSchema = z
  .object({
    id: z.uuid(),
    realmId: z.uuid(),
    status: z.enum(APPROVAL_STATUSES),
    operation: z.string(),
    method: z.string(),
    params: z.record(z.string(), z.unknown()),
    query: z.record(z.string(), z.unknown()),
    reason: z.string().nullable(),
    requester: z.object({
      kind: z.enum(['human', 'service_account']),
      realmId: z.uuid(),
      accountId: z.uuid(),
    }),
    approvalsRequired: z.int().min(1).max(2),
    approvals: z.array(
      z.object({
        realmId: z.uuid(),
        accountId: z.uuid(),
        credential: z.string(),
        factor: z.string(),
        approvedAt: isoTime,
      })
    ),
    createdAt: isoTime,
    expiresAt: isoTime,
    usedAt: isoTime.nullable(),
    approvalUrl: z.url().meta({
      description:
        "The approval page, on the requester's realm: `/approvals/{realmId}/{approvalId}` under its issuer, `realmId` naming the realm the approval acts on.",
    }),
    display: z
      .object({
        operation: z.string(),
        title: z.string(),
        fields: z.array(
          z.object({
            label: z.string(),
            value: z.string(),
            before: z.string().optional(),
          })
        ),
        reason: z
          .object({
            type: z.literal('quote'),
            source: z.literal('requester'),
            text: z.string(),
          })
          .nullable(),
      })
      .nullable()
      .meta({
        description:
          "The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead.",
      }),
  })
  .meta({
    description: 'An approval request for one request of a security operation.',
  });

/** A filed approval: the approval, and what the two-admin rule makes of it (#521). */
const filedApprovalSchema = approvalSchema
  .extend({
    twoAdmin: z.enum(['recommended', 'mandatory']).meta({
      description:
        "Whether a second admin's approval is recommended, as for every security operation, or mandatory, where the realm requires it for this request (`admin.twoAdminMandatoryOperations`). `approvalsRequired` is 2 exactly when it is mandatory.",
    }),
    eligibleApprovers: z.int().min(0).meta({
      description:
        'How many admins other than the requester could give a second approval now: those with a live grant holding approvals.approve on the realm made before the request, none created, granted a role or changed in the last 7 days. It counts the grants the caller’s realm sees: for a caller of another realm than the operator realm, none on every realm. Zero is the admin console’s cue for its single-admin warning.',
    }),
  })
  .meta({
    description:
      'An approval request for one request of a security operation, as filed, with what the two-admin rule makes of it.',
  });

/**
 * Why the caller may not give an approval it reads an approval, as the
 * approval list answers it (#1321).
 */
const CALLER_REFUSALS = [
  'own_request',
  'already_approved',
  'not_pending',
  'recent_change',
  'requester_passkey',
  'shared_passkey',
  'no_passkey',
  'no_factor',
] as const;

type CallerRefusal = (typeof CALLER_REFUSALS)[number];

/** An account that is no approver of a request: the list shows it nothing of it. */
const NOT_AN_APPROVER = Symbol('not an approver');

/**
 * The two-admin rule's refusal (`./two-admin.ts`), as the approval list names
 * it, or {@link NOT_AN_APPROVER} for an account the rule gives no approval
 * right for the request: a service account, an account of another realm, or
 * one no grant made before the request let approve its operation.
 */
function callerRefusalOf(
  refusal: JudgedRefusal | null
): CallerRefusal | null | typeof NOT_AN_APPROVER {
  switch (refusal) {
    case null:
      return null;
    case 'requester':
      return 'own_request';
    case 'service-account':
    case 'other-realm':
    case 'no-approval-right':
      return NOT_AN_APPROVER;
    case 'new-account':
    case 'new-grant':
    case 'security-change':
      return 'recent_change';
    case 'requester-credential':
      return 'requester_passkey';
    case 'approver-credential':
      return 'shared_passkey';
    case 'no-credential':
      return 'no_passkey';
    case 'no-factor':
      return 'no_factor';
  }
}

const listQuery = pageQuerySchema.extend({
  view: z.enum(['mine', 'waiting']).optional().meta({
    description:
      "`mine`: only the caller's own requests. `waiting`: only the pending requests the caller may approve now. Absent: every request the caller may read.",
  }),
  status: z.enum(APPROVAL_STATUSES).optional().meta({
    description:
      'Only the requests with this status, as each is shown: an open request past its expiry is `expired`.',
  }),
});

/** One approval of the list: the approval as `approvals.get` reads it, and where the caller stands. */
const approvalListItemSchema = approvalSchema
  .extend({
    caller: z
      .object({
        mayApprove: z.boolean().meta({
          description:
            "Whether the caller may give the request an approval now, on its approval page (`approvalUrl`): an approval of an admin other than the requester, as the two-admin rule judges it. A requester's own step-up is not counted here: `approvals` says whether it is in.",
        }),
        refusal: z.enum(CALLER_REFUSALS).nullable().meta({
          description:
            "Why the caller may not approve it; `null` when it may. `own_request`: the caller filed it. `already_approved`: the caller gave it an approval. `not_pending`: it waits for no approval any more. `recent_change`: in the 7 days before the request the caller's account was created, was granted a role, or had its credentials, identifier or contact address changed. `requester_passkey`: every passkey the caller could approve with is registered to the requester's account. `shared_passkey`: none of the caller's passkeys may give it an approval, and at least one only because it gave the request an approval already or is registered to an account that did. `no_passkey`: the deployment's approval factor holds no passkey of the caller's. `no_factor`: the deployment has no approval factor, so its approval page takes no approval.",
        }),
      })
      .meta({ description: 'Where the caller stands towards the request.' }),
  })
  .meta({
    description:
      'An approval request the caller may read, as approvals.get reads it, with whether the caller may approve it.',
  });

/** One security operation, as `securityOperations.list` answers it. */
const securityOperationSchema = z
  .object({
    operation: z.string().meta({
      description:
        "The operation's id, its operationId in the admin API's OpenAPI document, as the mandatory two-admin set names it.",
    }),
    description: z
      .string()
      .meta({ description: 'What the operation does, in one sentence.' }),
    effects: z.array(z.enum(SECURITY_EFFECTS)).meta({
      description:
        'The effects that make it a security operation (ADR-019 Decision 7).',
    }),
  })
  .meta({ description: 'A security operation of this server.' });

/**
 * The position after which a page of the security operation list starts:
 * after the operation its cursor names.
 *
 * @throws {InvalidCursorError} when the cursor does not parse, another list
 *   issued it, or it names no operation of the list
 */
function securityOperationStart(
  operations: readonly AdminOperation[],
  cursor: string | undefined
): number {
  if (cursor === undefined) return 0;
  let parsed: unknown;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error('not base64url');
    parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new InvalidCursorError();
  }
  const { l, i } = (parsed ?? {}) as { l?: unknown; i?: unknown };
  const index = operations.findIndex((operation) => operation.id === i);
  if (l !== SECURITY_OPERATION_LIST || index < 0)
    throw new InvalidCursorError();
  return index + 1;
}

/** The audit diff of an approval: what was filed, never the body it was filed with. */
function approvalSummary(
  approval: AdminApproval
): NonNullable<AdminChange['change']['after']> {
  return {
    id: approval.id,
    operation: approval.operationId,
    method: approval.method,
    params: approval.params as Record<string, string>,
    query: approval.query as Record<string, string>,
    reason: approval.reason,
    status: approval.status,
    approvalsRequired: approval.approvalsRequired,
    expiresAt: approval.expiresAt,
  };
}

/** The most refusal reasons a filing's 400 names. */
const MAX_NAMED_REASONS = 5;

/**
 * The messages of a failed parse's `custom` issues: the reasons a route's own
 * refinements give, fixed strings its schema writes, such as a plugin
 * configure's "config holds a secret member". No other issue's message is
 * named, since one such as an unrecognized key's quotes the request.
 */
function customReasons(error: unknown): string[] {
  const issues = (error as { issues?: unknown } | null | undefined)?.issues;
  if (!Array.isArray(issues)) return [];
  const reasons = issues
    .filter(
      (issue: unknown): issue is { code: 'custom'; message: string } =>
        typeof issue === 'object' &&
        issue !== null &&
        (issue as { code?: unknown }).code === 'custom' &&
        typeof (issue as { message?: unknown }).message === 'string'
    )
    .map((issue) => issue.message);
  return [...new Set(reasons)].slice(0, MAX_NAMED_REASONS);
}

/**
 * `value` as the route's schema part parses it, or a refusal naming the part
 * and the reasons the route's own refinements give ({@link customReasons}).
 */
function parsedPart(
  part: RouteSchemaPart | undefined,
  value: unknown,
  name: string
): unknown {
  if (part === undefined) return value;
  const parsed = part.safeParse(value);
  if (!parsed.success) {
    const reasons = customReasons(parsed.error);
    throw new BadRequestError(
      `The ${name} of the operation do not pass its route's validation${reasons.length > 0 ? `: ${reasons.join('; ')}` : ''}`
    );
  }
  return parsed.data;
}

/**
 * The URL of the approval page, from the row of the realm the requester lives
 * in. `realms` keeps the rows read, for a caller that builds many.
 */
async function approvalUrlFor(
  request: FastifyRequest,
  caller: AdminCaller,
  approval: AdminApproval,
  realms = new Map<string, Promise<RealmRow | undefined>>()
): Promise<string> {
  let realm: RealmRow | undefined = caller.issuerRealm;
  if (approval.requesterRealmId !== caller.issuerRealm.id) {
    let read = realms.get(approval.requesterRealmId);
    if (read === undefined) {
      read = request.server.repositories.realms.findById(
        approval.requesterRealmId,
        adminTransaction(request)
      );
      realms.set(approval.requesterRealmId, read);
    }
    realm = await read;
  }
  if (realm === undefined)
    throw new Error("The approval's requester realm is gone");
  return approvalUrlOf(realm, approval);
}

/** The approval of the path, in the caller's realm, or 404 when the caller may not read it. */
async function readableApproval(
  request: FastifyRequest,
  caller: AdminCaller,
  approvalId: string
): Promise<{ approval: AdminApproval; isRequester: boolean }> {
  const approval = await request.server.repositories.adminApprovals.findById(
    caller.targetRealm.id,
    approvalId,
    adminTransaction(request)
  );
  const standing =
    approval &&
    approvalStanding(
      approval,
      callerAccount(caller),
      caller.rolePermissions.has('approvals.approve')
    );
  if (approval === undefined || !standing?.mayRead) {
    throw new NotFoundError('Approval', approvalId);
  }
  return { approval, isRequester: standing.isRequester };
}

/** The engine's operations in the pipeline's registry. */
function engineOperations(fastify: FastifyInstance): {
  create: AdminOperation;
  get: AdminOperation;
  cancel: AdminOperation;
  list: AdminOperation;
  listSecurityOperations: AdminOperation;
} {
  const { registry } = fastify.adminApi;
  const create = registry.get(APPROVAL_OPERATION_IDS.create);
  const get = registry.get(APPROVAL_OPERATION_IDS.get);
  const cancel = registry.get(APPROVAL_OPERATION_IDS.cancel);
  const list = registry.get(APPROVAL_OPERATION_IDS.list);
  const listSecurityOperations = registry.get(
    APPROVAL_OPERATION_IDS.listSecurityOperations
  );
  if (
    !isApprovalEngineOperation(create) ||
    get === undefined ||
    !isApprovalEngineOperation(cancel) ||
    create === undefined ||
    cancel === undefined ||
    list === undefined ||
    listSecurityOperations === undefined
  ) {
    throw new Error(
      'The admin operation registry holds no approval operations: build it with createAdminOperationRegistry'
    );
  }
  return { create, get, cancel, list, listSecurityOperations };
}

/** The request an approval is filed for, with the state it meets. */
interface Filing {
  readonly operation: AdminOperation;
  readonly filed: {
    readonly method: string;
    readonly params: unknown;
    readonly query: unknown;
    readonly body: unknown;
  };
  readonly state: unknown;
  readonly stateVersion: string | null;
}

/** Each filing, read before its transaction and stored by its handler. */
const filings = new WeakMap<FastifyRequest, Filing>();

/**
 * Read the request an approval is filed for and the state it meets, as the
 * pipeline reads an operation's own: before the handler's transaction, since
 * a state read may look up a host the request names, and a transaction that
 * waits on one keeps a connection of the pool every realm shares. The
 * approval binds the version read here, so one the state has left meanwhile
 * approves nothing.
 */
async function readFiling(request: FastifyRequest): Promise<void> {
  const caller = requestAdminCaller(request);
  const {
    operation: operationId,
    params = {},
    query = {},
    body,
  } = request.body as z.infer<typeof createBody>;
  const operation = request.server.adminApi.registry.get(operationId);
  if (
    operation === undefined ||
    operation.class !== 'security' ||
    isApprovalEngineOperation(operation)
  ) {
    throw new BadRequestError(
      'The approval names no security operation of this server'
    );
  }
  const route = request.server.adminApi.routeOf(operation.id);
  if (route === undefined) {
    throw new BadRequestError(
      'No route of this listener performs the operation'
    );
  }
  if (Object.hasOwn(params, 'realmId')) {
    throw new BadRequestError(
      "The operation's realm is the realm of the approval's path: params do not name it"
    );
  }
  const realmId = caller.targetRealm.id;
  const filed = {
    method: route.method,
    params: parsedPart(route.params, { ...params, realmId }, 'path parameters'),
    query: parsedPart(route.querystring, query, 'query'),
    body: parsedPart(route.body, body, 'body'),
  };

  // An operation that reads state is filed against the state it meets
  // now (#517): its renderer shows the values the request replaces from
  // that state, never from the request (#902), and the approval approves
  // the request against that version only. A request the state makes
  // invalid is refused here, never filed.
  let state: unknown;
  let stateVersion: string | null = null;
  if (operation.loadState !== undefined) {
    state = await operation.loadState(request, filed);
    stateVersion = operationStateVersion(operation, state);
  }
  filings.set(request, { operation, filed, state, stateVersion });
}

/** Register the approval routes behind the admin pipeline. */
export const approvalRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const { registry } = fastify.adminApi;
  const operations = engineOperations(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.post(
    APPROVALS_PATH,
    {
      config: { operation: operations.create.id },
      // After the pipeline's stages and before its transaction.
      preHandler: readFiling,
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'File an approval for one request of a security operation',
        // 409: the state an operation's request reads refuses it before
        // anything is filed (users.verify: a disabled account, or one an
        // operator already verified, #1052; users.delete: a service
        // account's account, or one that holds an admin grant, #681).
        // 409 too: the realm requires a second admin and no other admin can
        // give the approval (`approval_unavailable`, #521).
        'x-qauth-errors': [400, 401, 403, 404, 409, 422, 503],
        params: realmParams,
        body: createBody,
        response: { 201: filedApprovalSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const { reason } = request.body;
      const realmId = caller.targetRealm.id;
      const filing = filings.get(request);
      if (filing === undefined)
        throw new Error('The state of the filed request was not read');
      const { operation, filed, state, stateVersion } = filing;

      let canonical;
      try {
        canonical = canonicalRequest({
          operationId: operation.id,
          ...filed,
          realmId,
          requester: callerAccount(caller),
          stateVersion,
        });
      } catch (error) {
        if (error instanceof CanonicalRequestError)
          throw new BadRequestError(error.message);
        throw error;
      }

      // Rendered before anything is stored: an operation whose renderer fails
      // on this request files nothing an approver could not be shown. What it
      // rendered is what every reader of the approval is shown from now on;
      // the body itself is never stored (#901).
      const display = renderOperation(
        {
          operationId: operation.id,
          request: canonical,
          reason: reason ?? null,
          ...(operation.loadState === undefined ? {} : { state }),
        },
        registry
      );
      // The two-admin rule (#521): how many approvals this request needs on
      // the realm as it stands, and who besides the requester could give a
      // second one now. Where the realm requires a second admin and no one
      // could give it, the request fails closed: nothing is filed.
      const now = Date.now();
      const requirement = await operationApprovalRequirement(
        request.server,
        {
          operation,
          realm: caller.targetRealm,
          body: filed.body,
          effects: classifyRequest(
            registry,
            operation,
            filed,
            state,
            stateVersion
          ).effects,
        },
        adminTransaction(request)
      );
      const approvers = await eligibleApprovers(request.server, {
        targetRealm: caller.targetRealm,
        requester: callerAccount(caller),
        callerRealm: caller.issuerRealm,
        operationId: operation.id,
        tx: adminTransaction(request),
        now,
      });
      if (
        approvalsFromOthers(
          requirement.approvalsRequired,
          callerAccount(caller).kind
        ) > approvers.total
      ) {
        throw new ApprovalUnavailableError();
      }

      const nonce = newApprovalNonce();
      const approval = await request.server.repositories.adminApprovals.create(
        {
          realmId,
          // A service account's request (#522) needs every approval from a
          // human admin: its own step-up has nothing to stand on.
          requesterKind: callerAccount(caller).kind,
          requesterRealmId: caller.issuerRealm.id,
          requesterId: caller.userId,
          operationId: operation.id,
          method: canonical.method,
          params: { ...canonical.params },
          query: { ...canonical.query },
          display,
          opHash: opHashOf(canonical, nonce),
          nonce,
          reason: reason ?? null,
          classification: {
            class: operation.class,
            effects: [...operation.effects],
            permissions: [...operation.permissions],
          },
          approvalsRequired: requirement.approvalsRequired,
          createdAt: now,
          expiresAt: now + APPROVAL_LIFETIME_MS,
        },
        adminTransaction(request)
      );
      recordAdminChange(request, approval.id, {
        change: { before: null, after: approvalSummary(approval) },
        annotations: {},
      });
      reply
        .code(201)
        .header('etag', `"${approvalVersion(approval)}"`)
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realmId}/approvals/${approval.id}`
        );
      return {
        ...approvalResource(approval, {
          now,
          approvalUrl: approvalUrlOf(caller.issuerRealm, approval),
          display: openApprovalDisplay(approval, now),
        }),
        twoAdmin: requirement.twoAdmin,
        eligibleApprovers: approvers.visible,
      };
    }
  );

  typed.get(
    APPROVALS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the approval requests the caller may read',
        description:
          "The approval requests of the realm the caller may read, newest first, one page at a time: its own, those it gave an approval, and those another admin still has to approve when its grants made before the request let it approve the request's operation; no other admin's request shows. view=mine keeps the caller's own; view=waiting keeps the pending ones the caller may approve now, as the two-admin rule judges it; status keeps one status as shown. Each item is the approval as approvals.get answers it, its rendered display while it is open and the requester's reason as quoted text, with caller.mayApprove and, when it is false, caller.refusal. A page may hold fewer items than limit and still name a next cursor.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: listQuery,
        response: { 200: pageSchema(approvalListItemSchema) },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const tx = adminTransaction(request);
      const { limit, cursor, view, status } = request.query;
      const account = callerAccount(caller);
      const holdsApprove = caller.rolePermissions.has(APPROVE_PERMISSION);
      const now = Date.now();
      // The two-admin rule for the caller, read once for the page (#521):
      // the same checks the approval page makes before its factor is asked.
      const judge = approverJudge(request.server, {
        approver: account,
        targetRealm: caller.targetRealm,
        factor: request.server.approvalFactor ?? null,
        tx,
      });
      const realms = new Map<string, Promise<RealmRow | undefined>>();

      /** The approval as the list shows it, or `null` when the caller may not see it here. */
      const itemOf = async (approval: AdminApproval) => {
        // The engine's own read rule decides what shows; the query only
        // narrows what is scanned.
        const standing = approvalStanding(approval, account, holdsApprove);
        if (!standing.mayRead) return null;
        if (view === 'mine' && !standing.isRequester) return null;
        const shown = shownStatus(approval, now);
        if (status !== undefined && shown !== status) return null;
        let refusal: CallerRefusal | null;
        if (standing.isRequester) refusal = 'own_request';
        else if (standing.hasApproved) refusal = 'already_approved';
        else {
          // An account the two-admin rule gives no approval right for the
          // request reads nothing of it here, whatever its status (#1321).
          const judged = callerRefusalOf(await judge.refusal(approval, now));
          if (judged === NOT_AN_APPROVER) return null;
          refusal = shown === 'pending' ? judged : 'not_pending';
        }
        if (view === 'waiting' && refusal !== null) return null;
        return {
          ...approvalResource(approval, {
            now,
            approvalUrl: await approvalUrlFor(
              request,
              caller,
              approval,
              realms
            ),
            display: openApprovalDisplay(approval, now),
          }),
          caller: { mayApprove: refusal === null, refusal },
        };
      };

      const items: NonNullable<Awaited<ReturnType<typeof itemOf>>>[] = [];
      let last: PagePosition | undefined;
      let after =
        cursor === undefined ? undefined : decodeCursor(APPROVAL_LIST, cursor);
      let scanned = 0;
      let nextCursor: string | null = null;
      const batch = Math.max(limit + 1, SCAN_BATCH);
      scan: for (;;) {
        const rows =
          await request.server.repositories.adminApprovals.pageReadable(
            caller.targetRealm.id,
            { ...account, holdsApprove },
            {
              now,
              ...(view === 'mine' ? { requestedByReader: true } : {}),
              ...(view === 'waiting' ? { awaitingReader: true } : {}),
              ...(status === undefined ? {} : { status }),
            },
            { limit: batch, ...(after === undefined ? {} : { after }) },
            tx
          );
        for (const row of rows) {
          if (scanned === MAX_SCANNED_APPROVALS && after !== undefined) {
            // Bounded: the rest of the list is read on from where this stopped.
            nextCursor = encodeCursor(APPROVAL_LIST, after);
            break scan;
          }
          const item = await itemOf(row);
          if (item !== null) {
            if (items.length === limit) {
              // One more than the page holds: the next page starts after
              // the last one it holds.
              nextCursor =
                last === undefined ? null : encodeCursor(APPROVAL_LIST, last);
              break scan;
            }
            items.push(item);
            last = { at: row.createdAt, id: row.id };
          }
          after = { at: row.createdAt, id: row.id };
          scanned += 1;
        }
        if (rows.length < batch) break;
      }
      reply.header('cache-control', 'no-store');
      return { items, nextCursor };
    }
  );

  typed.get(
    SECURITY_OPERATIONS_PATH,
    {
      config: { operation: operations.listSecurityOperations.id },
      schema: {
        ...operationSchemaExtensions(operations.listSecurityOperations),
        ...common,
        summary: "List the server's security operations",
        description:
          "Every security operation of this server's operation registry, by id, with what it does and its effects, one page at a time: the operation ids a realm's mandatory two-admin set (admin.twoAdminMandatoryOperations) names, which realms.policies.update changes. The approval engine's own approvals.create and approvals.cancel, which no approval is ever asked for, are not listed.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(securityOperationSchema) },
      },
    },
    async (request, reply) => {
      const security = registry.all
        .filter(
          (operation) =>
            operation.class === 'security' &&
            !isApprovalEngineOperation(operation)
        )
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      const start = securityOperationStart(security, request.query.cursor);
      const page = security.slice(start, start + request.query.limit);
      const last = page.at(-1);
      reply.header('cache-control', 'no-store');
      return {
        items: page.map((operation) => ({
          operation: operation.id,
          description: operation.description,
          effects: [...operation.effects],
        })),
        nextCursor:
          last !== undefined && start + page.length < security.length
            ? Buffer.from(
                JSON.stringify({ l: SECURITY_OPERATION_LIST, i: last.id }),
                'utf8'
              ).toString('base64url')
            : null,
      };
    }
  );

  typed.get(
    `${APPROVALS_PATH}/:approvalId`,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read an approval request',
        'x-qauth-errors': [400, 401, 403, 404],
        params: approvalParams,
        response: { 200: approvalSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const { approval } = await readableApproval(
        request,
        caller,
        request.params.approvalId
      );
      reply.header('etag', `"${approvalVersion(approval)}"`);
      const now = Date.now();
      return approvalResource(approval, {
        now,
        approvalUrl: await approvalUrlFor(request, caller, approval),
        display: openApprovalDisplay(approval, now),
      });
    }
  );

  typed.post(
    `${APPROVALS_PATH}/:approvalId/cancel`,
    {
      config: { operation: operations.cancel.id },
      schema: {
        ...operationSchemaExtensions(operations.cancel),
        ...common,
        summary: 'Withdraw an approval request the caller filed',
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 428],
        params: approvalParams,
        headers: z.looseObject({
          'if-match': z.string().meta({
            description: "The approval's version, as its ETag gave it.",
          }),
        }),
        response: { 200: approvalSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const version = requestClassification(request).stateVersion ?? '';
      const expected = parseApprovalVersion(version);
      if (expected === undefined) {
        throw new Error(
          'approvals.cancel was classified against no version of its approval'
        );
      }
      const { approval, isRequester } = await readableApproval(
        request,
        caller,
        request.params.approvalId
      );
      if (!isRequester) {
        throw new ForbiddenError(
          'Only its requester withdraws an approval request; an approver declines it on the approval page'
        );
      }
      const now = Date.now();
      const cancelled = await request.server.repositories.adminApprovals.cancel(
        approval.realmId,
        approval.id,
        {
          requesterRealmId: caller.issuerRealm.id,
          requesterId: caller.userId,
          expected,
          now,
        },
        adminTransaction(request)
      );
      if (cancelled === undefined) {
        // The write is conditional on the version the classification read.
        if (approvalVersion(approval) !== version) {
          throw new PreconditionFailedError({
            operation: operations.cancel.id,
          });
        }
        throw new ApprovalStateError();
      }
      recordAdminChange(request, approval.id, {
        change: {
          before: approvalSummary(approval),
          after: approvalSummary(cancelled),
        },
        annotations: {},
      });
      reply.header('etag', `"${approvalVersion(cancelled)}"`);
      return approvalResource(cancelled, {
        now,
        approvalUrl: await approvalUrlFor(request, caller, cancelled),
        display: null,
      });
    }
  );
};
