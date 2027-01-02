import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
  RouteOptions,
} from 'fastify';

import { env } from '../../config/env';
import type { EventTransaction } from '../helpers/user-events';
import type { AccountRequestParts } from './canonical-request';
import type { RenderedAccountOperation } from './display';
import { accountApprovalGate, usedItsApproval } from './gate';

/**
 * THE ACCOUNT OPERATIONS THAT ASK FOR A PASSKEY APPROVAL (ADR-014 Decisions 15
 * and 17, ADR-019 Decision 7, #1665).
 *
 * An operation whose contract says `x-qauth-approval: passkey` runs only with a
 * fresh approval of that exact call. Its route gives `accountOperation` the rule
 * and an {@link AccountApprovalDefinition}, and its handler does its work inside
 * `runApproved` (`./gate.ts`), which uses the approval in the transaction of the
 * change. The rest follows from the route's registration: the gate runs before
 * the handler, and `POST /approvals` can file an approval of the operation.
 *
 * ```ts
 * const raise = accountOperation(
 *   { operationId: 'account.agents.rootCeiling.update', approval: 'passkey', … },
 *   { approval: defineAccountApproval({ loadRow, render }) }
 * );
 * fastify.put('/agents/:agentId/root-ceiling', {
 *   preValidation: raise.guard,
 *   schema: { ...raise.schema, … },
 *   config: { ...ACCOUNT_ROUTE_CONFIG, ...raise.config },
 *   handler: (request) => runApproved(request, async (tx) => …),
 * });
 * ```
 */

/** The row an operation changes, as its approval is bound to it. */
export interface ApprovedRow<Row> {
  /** What says that the row is the same: its version, or a digest of what the operation reads. */
  readonly version: string;
  /** What the renderer reads of it, such as the values the operation replaces. */
  readonly row: Row;
}

/** What an operation that asks for an approval says of itself. */
export interface AccountApprovalDefinition<Row = unknown> {
  /**
   * Read the row the request changes, as the person the token names may see it:
   * one of another person is a `NotFoundError`. It is read three times: when the
   * approval is filed, when the approved call arrives, and in the transaction of
   * the change. That last read is handed `tx` and locks the row, so that nothing
   * changes it between the check and the write.
   */
  readonly loadRow: (
    request: FastifyRequest,
    parts: AccountRequestParts,
    tx?: EventTransaction
  ) => Promise<ApprovedRow<Row>>;
  /** What the person is shown: QAuth's own words for the request. */
  readonly render: (
    input: AccountRequestParts & { readonly row: Row }
  ) => RenderedAccountOperation;
  /**
   * The members of the body that are secret, such as an uploaded key. No part of
   * the request is ever stored, secret or not; this keeps the renderer from
   * showing eight characters in a row of one.
   */
  readonly secretMembers?: readonly string[];
}

/** `definition`, for a route's guard: what its row is stays between its two functions. */
export const defineAccountApproval = <Row>(
  definition: AccountApprovalDefinition<Row>
): AccountApprovalDefinition => definition as AccountApprovalDefinition;

declare module 'fastify' {
  interface FastifyContextConfig {
    /** The route runs only with a passkey approval of the call (`accountOperation`, #1665). */
    accountApproval?: AccountApprovalDefinition;
  }
}

/** A route's schema of one part of its request, as Zod gives it. */
interface SchemaPart {
  safeParse(
    value: unknown
  ):
    | { readonly success: true; readonly data: unknown }
    | { readonly success: false };
}

const isSchemaPart = (value: unknown): value is SchemaPart =>
  typeof (value as { safeParse?: unknown } | undefined)?.safeParse ===
  'function';

/** An operation an approval can be filed for, as its route registered it. */
export interface ApprovableOperation {
  readonly operationId: string;
  readonly method: string;
  readonly definition: AccountApprovalDefinition;
  readonly params: SchemaPart | undefined;
  readonly query: SchemaPart | undefined;
  readonly body: SchemaPart | undefined;
}

/** The operations an approval can be filed for, by their id. */
export type ApprovableOperations = ReadonlyMap<string, ApprovableOperation>;

type Handler = (
  this: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply
) => unknown;

/** The route of an operation that asks for an approval, checked. */
function approvableOf(
  route: RouteOptions,
  definition: AccountApprovalDefinition
): ApprovableOperation {
  const schema = (route.schema ?? {}) as Record<string, unknown>;
  const { operationId } = schema;
  const refuse = (why: string) =>
    new Error(
      `${String(route.method)} ${route.url} asks for an approval: ${why}`
    );
  if (!env.AUTHORITY_TREE_ENABLED)
    throw refuse(
      'an approval is filed only while AUTHORITY_TREE_ENABLED is on'
    );
  if (typeof operationId !== 'string')
    throw refuse('it spreads the schema of its operation guard');
  // A read changes nothing to approve, and Fastify answers a GET's HEAD too.
  if (typeof route.method !== 'string' || /^(?:GET|HEAD)$/i.test(route.method))
    throw refuse('it is one route of one method that changes something');
  const part = (name: string) => {
    const value = schema[name];
    if (value === undefined) return undefined;
    if (!isSchemaPart(value)) throw refuse(`its ${name} schema is a Zod one`);
    return value;
  };
  return {
    operationId,
    method: route.method.toUpperCase(),
    definition,
    params: part('params'),
    query: part('querystring'),
    body: part('body'),
  };
}

/**
 * Hold every route registered on `fastify` after this call to its approval rule,
 * and answer the operations an approval can be filed for. A route whose schema
 * asks for an approval gets the gate as its last `preHandler`, and one that
 * answers without having used the approval fails: its handler forgot
 * `runApproved`.
 *
 * @throws at registration, for a route whose schema and configuration disagree,
 *   or that asks for an approval nobody can file
 */
export function registerAccountApprovals(
  fastify: FastifyInstance
): ApprovableOperations {
  const operations = new Map<string, ApprovableOperation>();
  fastify.addHook('onRoute', (route) => {
    const asks =
      (route.schema as Record<string, unknown> | undefined)?.[
        'x-qauth-approval'
      ] === 'passkey';
    const definition = route.config?.accountApproval;
    if (asks !== (definition !== undefined))
      throw new Error(
        `${String(route.method)} ${route.url} takes its approval rule and its configuration from one operation guard`
      );
    if (definition === undefined) return;
    const operation = approvableOf(route, definition);
    if (operations.has(operation.operationId))
      throw new Error(`two routes perform ${operation.operationId}`);
    operations.set(operation.operationId, operation);

    const before = route.preHandler;
    route.preHandler = [
      ...(before === undefined ? [] : [before].flat()),
      accountApprovalGate(operation),
    ] as NonNullable<RouteOptions['preHandler']>;
    const handler = route.handler as Handler;
    route.handler = async function approvedHandler(request, reply) {
      const answer = await handler.call(this, request, reply);
      if (!usedItsApproval(request))
        throw new Error(
          `${operation.operationId} answered without using its approval: it does its work in runApproved`
        );
      return answer;
    };
  });
  return operations;
}
