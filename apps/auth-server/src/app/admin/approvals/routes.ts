import type { AdminApproval } from '@qauth-labs/fastify-plugin-db';
import {
  BadRequestError,
  ForbiddenError,
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyPluginAsync, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  type AdminOperation,
  OPERATION_ID_PATTERN,
  operationSchemaExtensions,
  operationStateVersion,
} from '../../helpers/admin-operations';
import { ApprovalStateError, ApprovalUnavailableError } from '../../helpers/approval-required';
import { requestClassification } from '../../plugins/admin-operations';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminCaller,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
  type RouteSchemaPart,
} from '../pipeline';
import {
  canonicalRequest,
  CanonicalRequestError,
  newApprovalNonce,
  opHashOf,
} from './canonical-request';
import { renderOperation } from './display';
import { eligibleApprovers } from './eligibility';
import {
  APPROVAL_LIFETIME_MS,
  approvalResource,
  approvalUrlOf,
  openApprovalDisplay,
} from './engine';
import { APPROVAL_OPERATION_IDS, isApprovalEngineOperation } from './operations';
import { approvalStanding, approvalVersion, callerAccount, parseApprovalVersion } from './standing';
import { approvalsFromOthers, operationApprovalRequirement } from './two-admin';

/**
 * THE APPROVAL ROUTES OF THE ADMIN API (ADR-019 Decision 7, issue #512).
 *
 * - `POST /admin/v1-rc.0/realms/{realmId}/approvals` files an approval for
 *   one request of a security operation (`approvals.create`).
 * - `GET  …/approvals/{approvalId}` reads one (`approvals.get`).
 * - `POST …/approvals/{approvalId}/cancel` withdraws one
 *   (`approvals.cancel`), with `If-Match` naming the version its `ETag` gave.
 *
 * They sit behind the admin pipeline like every admin route, so each call is
 * authorized, runs in one transaction and writes its audit row. An approval
 * the caller may not read answers 404, exactly as an unknown one. Approving
 * is not here: it happens through the factor on the approval page
 * (`./engine.ts`).
 */

const APPROVALS_PATH = '/admin/v1-rc.0/realms/:realmId/approvals';

const realmParams = z.object({ realmId: z.uuid() });
const approvalParams = z.object({ realmId: z.uuid(), approvalId: z.uuid() });

/** A path parameter or a query value, as HTTP carries it: text. */
const textValue = z.string().max(2048);

const createBody = z
  .strictObject({
    operation: z
      .string()
      .max(128)
      .regex(OPERATION_ID_PATTERN)
      .meta({ description: 'The id of the security operation the approval is for.' }),
    params: z.record(z.string().max(128), textValue).optional().meta({
      description:
        "The operation's path parameters but `realmId`, which is the realm of the approval's path.",
    }),
    query: z
      .record(z.string().max(128), z.union([textValue, z.array(textValue).max(32)]))
      .optional()
      .meta({ description: "The operation's query, as its URL carries it." }),
    body: z.unknown().optional().meta({ description: "The operation's body, as it will be sent." }),
    reason: z.string().min(1).max(500).optional().meta({
      description:
        'Why the requester asks. An approver sees it as quoted text, never as the operation.',
    }),
  })
  .meta({ description: 'The request of a security operation an approval is filed for.' });

const isoTime = z.iso.datetime();

const approvalSchema = z
  .object({
    id: z.uuid(),
    realmId: z.uuid(),
    status: z.enum(['pending', 'approved', 'denied', 'cancelled', 'consumed', 'expired']),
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
          z.object({ label: z.string(), value: z.string(), before: z.string().optional() })
        ),
        reason: z
          .object({ type: z.literal('quote'), source: z.literal('requester'), text: z.string() })
          .nullable(),
      })
      .nullable()
      .meta({
        description:
          "The operation as an approver sees it, rendered when the approval was filed and stored then: from the request, and for an operation that reads state from the state it changes, whose version the approval binds; a field's `before`, the value it replaces, comes from that state, never from the request. Typed display data, never HTML. Null once the approval is used, cancelled, denied or expired. The reason, params and query beside it are raw: show this instead.",
      }),
  })
  .meta({ description: 'An approval request for one request of a security operation.' });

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

/** The audit diff of an approval: what was filed, never the body it was filed with. */
function approvalSummary(approval: AdminApproval): NonNullable<AdminChange['change']['after']> {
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
function parsedPart(part: RouteSchemaPart | undefined, value: unknown, name: string): unknown {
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

/** The URL of the approval page, from the row of the realm the requester lives in. */
async function approvalUrlFor(
  request: FastifyRequest,
  caller: AdminCaller,
  approval: AdminApproval
): Promise<string> {
  const realm =
    approval.requesterRealmId === caller.issuerRealm.id
      ? caller.issuerRealm
      : await request.server.repositories.realms.findById(
          approval.requesterRealmId,
          adminTransaction(request)
        );
  if (realm === undefined) throw new Error("The approval's requester realm is gone");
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
} {
  const { registry } = fastify.adminApi;
  const create = registry.get(APPROVAL_OPERATION_IDS.create);
  const get = registry.get(APPROVAL_OPERATION_IDS.get);
  const cancel = registry.get(APPROVAL_OPERATION_IDS.cancel);
  if (
    !isApprovalEngineOperation(create) ||
    get === undefined ||
    !isApprovalEngineOperation(cancel) ||
    create === undefined ||
    cancel === undefined
  ) {
    throw new Error(
      'The admin operation registry holds no approval operations: build it with createAdminOperationRegistry'
    );
  }
  return { create, get, cancel };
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
        'x-qauth-errors': [400, 401, 403, 404, 409, 422],
        params: realmParams,
        body: createBody,
        response: { 201: filedApprovalSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const { operation: operationId, params = {}, query = {}, body, reason } = request.body;
      const operation = registry.get(operationId);
      if (
        operation === undefined ||
        operation.class !== 'security' ||
        isApprovalEngineOperation(operation)
      ) {
        throw new BadRequestError('The approval names no security operation of this server');
      }
      const route = fastify.adminApi.routeOf(operation.id);
      if (route === undefined) {
        throw new BadRequestError('No route of this listener performs the operation');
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
        if (error instanceof CanonicalRequestError) throw new BadRequestError(error.message);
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
        { operation, realm: caller.targetRealm, body: filed.body },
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
        approvalsFromOthers(requirement.approvalsRequired, callerAccount(caller).kind) >
        approvers.total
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
      recordAdminChange(request, {
        change: { before: null, after: approvalSummary(approval) },
        annotations: {},
      });
      reply
        .code(201)
        .header('etag', `"${approvalVersion(approval)}"`)
        .header('location', `/admin/v1-rc.0/realms/${realmId}/approvals/${approval.id}`);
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
      const { approval } = await readableApproval(request, caller, request.params.approvalId);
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
        throw new Error('approvals.cancel was classified against no version of its approval');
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
          throw new PreconditionFailedError({ operation: operations.cancel.id });
        }
        throw new ApprovalStateError();
      }
      recordAdminChange(request, {
        change: { before: approvalSummary(approval), after: approvalSummary(cancelled) },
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
