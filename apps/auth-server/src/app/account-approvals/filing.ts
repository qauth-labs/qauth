import type { AccountApproval } from '@qauth-labs/fastify-plugin-db';
import { BadRequestError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import {
  CanonicalRequestError,
  newApprovalNonce,
  opHashOf,
} from '../approvals/op-hash';
import { PasskeyRequiredError } from '../helpers/account-operation-errors';
import { emitUserEvent } from '../helpers/user-events';
import { assertVerifiedAccount } from '../helpers/verified-owner';
import {
  accountCanonicalRequest,
  type AccountRequestParts,
} from './canonical-request';
import { accountApprovalDisplay, AccountApprovalTooLongError } from './display';
import { approvalPersonOf } from './gate';
import type { ApprovableOperation, ApprovableOperations } from './operations';
import { ACCOUNT_APPROVAL_LIFETIME_MS } from './status';

/**
 * FILING AN APPROVAL OF AN ACCOUNT OPERATION (ADR-019 Decision 7, #1665): the
 * person names the operation with the parameters and the body they will call it
 * with. What is stored is the hash of the canonical request, and what QAuth's
 * renderer makes of it. The request itself is neither stored nor logged, and no
 * refusal quotes it: a body may be a key.
 */

/** The request an approval is filed for, as the person sent it. */
export interface FiledRequest {
  readonly operation: string;
  readonly params?: Readonly<Record<string, string>> | undefined;
  readonly query?: Readonly<Record<string, string>> | undefined;
  readonly body?: unknown;
}

/** One part of `filed`, as the operation's route parses it. */
function parsed(
  schema: ApprovableOperation['params'],
  value: unknown,
  name: string
): unknown {
  if (schema === undefined) return value;
  const result = schema.safeParse(value);
  if (!result.success)
    throw new BadRequestError(
      `The ${name} of the operation does not pass its validation`
    );
  return result.data;
}

/** `filed` as the route of `operation` would hand it to its handler. */
function partsOf(
  operation: ApprovableOperation,
  filed: FiledRequest
): AccountRequestParts {
  if (operation.body === undefined && filed.body !== undefined)
    throw new BadRequestError('The operation takes no body');
  return {
    params: parsed(operation.params, filed.params ?? {}, 'params'),
    query: parsed(operation.query, filed.query ?? {}, 'query'),
    body: parsed(operation.body, filed.body, 'body'),
  };
}

/** The values of the body's secret members. */
function secretsOf(
  { secretMembers = [] }: ApprovableOperation['definition'],
  body: unknown
): unknown[] {
  if (typeof body !== 'object' || body === null) return [];
  const members = body as Record<string, unknown>;
  return secretMembers.map((name) => members[name]);
}

/** What the person is shown of the call: the text of the operation's renderer, whole. */
function displayOf(
  { definition }: ApprovableOperation,
  parts: AccountRequestParts,
  row: unknown
): AccountApproval['display'] {
  try {
    return accountApprovalDisplay(
      definition.render({ ...parts, row }),
      secretsOf(definition, parts.body)
    );
  } catch (error) {
    if (error instanceof AccountApprovalTooLongError)
      throw new BadRequestError(
        'The call is too long to show whole on the approval page'
      );
    throw error;
  }
}

/**
 * File an approval for one call of an operation, for the person the token names.
 *
 * @throws {BadRequestError} for an operation that asks for no approval, for a request
 *   its route would refuse, and for one too long to show whole
 * @throws {AccountNotVerifiedError} when the account is no verified owner
 *   (ADR-015 Decision 8), which is recorded
 * @throws {PasskeyRequiredError} when the account holds no passkey that approves
 * @throws what the operation's `loadRow` throws, such as for a row that is not
 *   the person's
 */
export async function fileAccountApproval(
  request: FastifyRequest,
  operations: ApprovableOperations,
  filed: FiledRequest
): Promise<AccountApproval> {
  const operation = operations.get(filed.operation);
  if (operation === undefined)
    throw new BadRequestError('The operation takes no approval');
  const parts = partsOf(operation, filed);

  const { server } = request;
  const person = approvalPersonOf(request);
  await assertVerifiedAccount(request, person);
  const factor = server.accountApprovalFactor;
  const passkeys =
    factor === null
      ? []
      : await factor.credentialsOf({
          realmId: person.realmId,
          accountId: person.userId,
        });
  if (passkeys.length === 0) throw new PasskeyRequiredError();

  const { version, row } = await operation.definition.loadRow(request, parts);
  const nonce = newApprovalNonce();
  let opHash: Buffer;
  try {
    opHash = opHashOf(
      accountCanonicalRequest({
        operationId: operation.operationId,
        method: operation.method,
        ...parts,
        ...person,
        version,
      }),
      nonce
    );
  } catch (error) {
    if (error instanceof CanonicalRequestError)
      throw new BadRequestError(error.message);
    throw error;
  }
  const display = displayOf(operation, parts, row);
  const now = Date.now();
  return server.db.transaction(async (tx) => {
    const approval = await server.repositories.accountApprovals.create(
      {
        ...person,
        operationId: operation.operationId,
        display,
        opHash,
        nonce,
        createdAt: now,
        expiresAt: now + ACCOUNT_APPROVAL_LIFETIME_MS,
      },
      tx
    );
    await emitUserEvent(
      request,
      'urn:qauth:event:user.approval_filed:v1-rc.0',
      { approvalId: approval.id, operation: operation.operationId },
      {
        tx,
        ...person,
        clientId: request.jwtPayload?.clientId ?? null,
        actor: 'user',
      }
    );
    return approval;
  });
}
