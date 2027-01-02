import type { AccountApproval } from '@qauth-labs/fastify-plugin-db';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { ACCOUNT_APPROVAL_PAGE_PATH_PREFIX } from '@qauth-labs/shared-interaction-contract';
import { boundedRecord } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { fileAccountApproval } from '../../account-approvals/filing';
import { approvalPersonOf } from '../../account-approvals/gate';
import type { ApprovableOperations } from '../../account-approvals/operations';
import { shownAccountStatus } from '../../account-approvals/status';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { rfc3339 } from '../../api-conventions/time';
import {
  AGENT_ROUTE_CONFIG,
  type ApprovalOperationId,
  createAgentPersonLimit,
} from '../../helpers/account-agent-limits';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ApprovalStateError } from '../../helpers/approval-required';
import { buildRealmUrl } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import { emitUserEvent } from '../../helpers/user-events';

/**
 * The account API's approvals (#1665; ADR-014 Decisions 15 and 17, ADR-019
 * Decision 7): a person files one for an operation of their account that asks for
 * a passkey approval, and repeats the operation with it once they approved it on
 * QAuth's own page.
 *
 *   POST   /approvals               — file one; the answer says where to approve it
 *   GET    /approvals/{approvalId}  — where it stands
 *   DELETE /approvals/{approvalId}  — take it back
 *
 * Registered only while `AUTHORITY_TREE_ENABLED` is on, as every operation that
 * asks for one is, so each is `experimental`. Every one refuses an act-chain
 * token, and a token of a tree never gets here: no agent and no admin asks in the
 * person's name. Approving is no operation of this API: it takes the passkey, on
 * the realm's own host.
 */

/** The most path parameters or query members a filed call names. */
const MAX_FILED_MEMBERS = 32;

/** An operation id of the account API. */
const OPERATION_ID = /^account(?:\.[a-z][A-Za-z]*)+$/;

/** The path parameters or the query of the call, as its URL carries them, decoded. */
const urlMembers = (description: string) =>
  boundedRecord(
    z.record(
      z
        .string()
        .max(128)
        .regex(/^[A-Za-z][A-Za-z0-9_]*$/),
      z
        .string()
        .max(2048)
        .regex(/^[!-;=?-~]+$/)
    ),
    MAX_FILED_MEMBERS
  )
    .optional()
    .meta({ description });

/** The call an approval is filed for, as the contract's `ApprovalRequest` states it. */
const approvalRequestSchema = z.strictObject({
  operation: z.string().max(128).regex(OPERATION_ID).meta({
    description:
      'The operation to approve: one whose `x-qauth-approval` is `passkey`.',
  }),
  params: urlMembers('Its path parameters, by name.'),
  query: urlMembers('Its query, by name.'),
  body: z.unknown().optional().meta({
    description:
      'Its body, exactly as it will be sent. It is neither stored nor logged: the approval keeps a hash of the whole call.',
  }),
});

type ApprovalRequestBody = z.infer<typeof approvalRequestSchema>;

/** An approval, as the contract's `Approval` states it. */
const approvalSchema = z.object({
  id: z.uuid(),
  operation: z.string(),
  status: z.enum([
    'pending',
    'approved',
    'declined',
    'withdrawn',
    'used',
    'expired',
  ]),
  approvalUrl: z.url().meta({
    description:
      'The approval page on the realm, to open in any browser the person is signed in with, on another device too.',
  }),
  createdAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  usedAt: z.iso.datetime().nullable(),
});

type ApprovalRepresentation = z.infer<typeof approvalSchema>;

const approvalParamsSchema = z.object({ approvalId: z.uuid() });

type ApprovalParams = z.infer<typeof approvalParamsSchema>;

/** `approval` as the API answers it now. Its text is the approval page's to show. */
function toRepresentation(
  request: FastifyRequest,
  approval: AccountApproval
): ApprovalRepresentation {
  return {
    id: approval.id,
    operation: approval.operationId,
    status: shownAccountStatus(approval, Date.now()),
    approvalUrl: buildRealmUrl(
      requestRealm(request),
      `${ACCOUNT_APPROVAL_PAGE_PATH_PREFIX}${approval.id}`
    ),
    createdAt: rfc3339(approval.createdAt),
    expiresAt: rfc3339(approval.expiresAt),
    usedAt: approval.usedAt === null ? null : rfc3339(approval.usedAt),
  };
}

/**
 * @param operations - the operations an approval can be filed for, which fill as
 *   the routes of the account API register
 */
export function registerAccountApprovalRoutes(
  fastify: FastifyInstance,
  operations: ApprovableOperations
): void {
  const operation = (
    operationId: ApprovalOperationId,
    operationClass: 'read' | 'write'
  ) =>
    accountOperation(
      {
        operationId,
        operationClass,
        permission: `approvals.${operationClass}`,
        freshAuthentication: 'none',
        actChain: 'refused',
      },
      { onAccepted: createAgentPersonLimit(fastify, operationId) }
    );
  const create = operation('account.approvals.create', 'write');
  const read = operation('account.approvals.get', 'read');
  const withdraw = operation('account.approvals.withdraw', 'write');
  const common = {
    tags: ['Account API'],
    security: familyTokenSecurity(),
    'x-qauth-stability': 'experimental',
  } as const;

  fastify.post<{ Body: ApprovalRequestBody }>('/approvals', {
    preValidation: create.guard,
    schema: {
      description:
        "File an approval for one call of an operation that asks for a passkey approval, with the path parameters, the query and the body it will be called with. Nothing runs. The answer's `approvalUrl` is the page where the token's user, and nobody else, approves it with a passkey or declines it. It counts for five minutes and for one call: the operation is then sent again with the approval's id in `QAuth-Approval`. An account whose primary identity is not proved is 403 `account_not_verified`. One with no passkey that approves is 409 `passkey_required`: none at all, or only ones added after a sign-in with the password alone, still in their waiting time. An operation that asks for no approval, a request it would refuse, and one too long to show whole on that page are 400; a row that is not the user's is 404. An act-chain token is refused.",
      ...common,
      ...create.schema,
      'x-qauth-errors': [400, 401, 403, 404, 409, 503],
      body: approvalRequestSchema,
      response: { 201: approvalSchema },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const approval = await fileAccountApproval(
        request,
        operations,
        request.body
      );
      return reply.code(201).send(toRepresentation(request, approval));
    },
  });

  fastify.get<{ Params: ApprovalParams }>('/approvals/:approvalId', {
    preValidation: read.guard,
    schema: {
      description:
        "Read where one of the token's user's approvals stands: `pending` until the user approves it with a passkey (`approved`) or declines it (`declined`), `used` once the operation ran on it, `withdrawn`, or `expired`. An act-chain token is refused. An approval of another user is 404, as one that does not exist.",
      ...common,
      ...read.schema,
      'x-qauth-errors': [400, 401, 403, 404],
      params: approvalParamsSchema,
      response: { 200: approvalSchema },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request) => {
      const { approvalId } = request.params;
      const approval = await fastify.repositories.accountApprovals.findOwned({
        ...approvalPersonOf(request),
        id: approvalId,
      });
      if (approval === undefined)
        throw new NotFoundError('Approval', approvalId);
      return toRepresentation(request, approval);
    },
  });

  fastify.delete<{ Params: ApprovalParams }>('/approvals/:approvalId', {
    preValidation: withdraw.guard,
    schema: {
      description:
        "Take one of the token's user's approvals back while it is pending or approved: the operation never runs with it. One that is used, declined, withdrawn or expired is 409. An act-chain token is refused. An approval of another user is 404.",
      ...common,
      ...withdraw.schema,
      'x-qauth-errors': [400, 401, 403, 404, 409],
      params: approvalParamsSchema,
      response: { 204: z.null() },
    },
    config: AGENT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const { approvalId } = request.params;
      const person = approvalPersonOf(request);
      const key = { ...person, id: approvalId };
      const { repositories } = fastify;
      await fastify.db.transaction(async (tx) => {
        const withdrawn = await repositories.accountApprovals.withdraw(
          key,
          Date.now(),
          tx
        );
        if (withdrawn === undefined) {
          const found = await repositories.accountApprovals.findOwned(key, tx);
          if (found === undefined)
            throw new NotFoundError('Approval', approvalId);
          throw new ApprovalStateError();
        }
        await emitUserEvent(
          request,
          'urn:qauth:event:user.approval_withdrawn:v1-rc.0',
          { approvalId, operation: withdrawn.operationId },
          {
            tx,
            ...person,
            clientId: request.jwtPayload?.clientId ?? null,
            actor: 'user',
          }
        );
      });
      return reply.code(204).send(null);
    },
  });
}
