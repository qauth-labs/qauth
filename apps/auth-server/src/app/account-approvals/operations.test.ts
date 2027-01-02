import Fastify, { type FastifyInstance, type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

const { env } = vi.hoisted(() => ({
  env: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));
vi.mock('../../config/env', () => ({ env }));

import {
  accountOperation,
  type ApprovalRule,
} from '../helpers/account-operation-guard';
import { runApproved } from './gate';
import {
  type ApprovableOperations,
  defineAccountApproval,
  registerAccountApprovals,
} from './operations';

/**
 * How a route that asks for an approval is registered (#1665). What its gate lets
 * through is in `routes/account/approvals.test.ts`.
 */

const APPROVAL = defineAccountApproval({
  loadRow: async () => ({ version: '1', row: null }),
  render: () => ({ title: 'Change something' }),
});

const operation = (
  operationId = 'account.fixture.change',
  approval: ApprovalRule = 'passkey'
) =>
  accountOperation(
    {
      operationId,
      operationClass: 'write',
      permission: 'agents.write',
      freshAuthentication: 'none',
      actChain: 'refused',
      approval,
    },
    approval === 'passkey' ? { approval: APPROVAL } : {}
  );

let app: FastifyInstance | undefined;

afterEach(async () => {
  env.AUTHORITY_TREE_ENABLED = true;
  await app?.close();
  app = undefined;
});

/** A route of `built`, as a module of the account API registers one. */
const routeOf = (
  change: Partial<RouteOptions> = {},
  built = operation()
): RouteOptions => ({
  method: 'PUT',
  url: '/things/:id',
  schema: { ...built.schema, params: z.object({ id: z.string() }) },
  config: built.config,
  handler: async () => null,
  ...change,
});

function register(...routes: RouteOptions[]): ApprovableOperations {
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  const operations = registerAccountApprovals(app);
  for (const route of routes) app.route(route);
  return operations;
}

describe('a route that asks for an approval (#1665)', () => {
  it('can have one filed for it, and keeps the hooks of its own', () => {
    const own = vi.fn();
    const plain = operation('account.fixture.read', 'none');
    const operations = register(
      routeOf({ preHandler: own }),
      routeOf({ url: '/plain' }, plain)
    );
    expect([...operations.keys()]).toEqual(['account.fixture.change']);
    expect(operations.get('account.fixture.change')).toMatchObject({
      method: 'PUT',
      definition: APPROVAL,
      body: undefined,
    });
  });

  it('is refused when it could run without one', () => {
    const built = operation();
    for (const [change, why] of [
      [{ config: {} }, /from one operation guard/],
      [
        { schema: { ...operation('account.fixture.change', 'none').schema } },
        /from one operation guard/,
      ],
      [{ method: 'GET' }, /one method that changes something/],
      [{ method: ['PUT', 'POST'] }, /one method that changes something/],
      [
        {
          schema: { ...built.schema, body: { type: 'object' } },
        },
        /its body schema is a Zod one/,
      ],
      [
        { schema: { 'x-qauth-approval': 'passkey' } as never },
        /spreads the schema of its operation guard/,
      ],
    ] as const)
      expect(() => register(routeOf(change as Partial<RouteOptions>))).toThrow(
        why
      );
    expect(() => register(routeOf(), routeOf({ url: '/other' }))).toThrow(
      /two routes perform account\.fixture\.change/
    );
    env.AUTHORITY_TREE_ENABLED = false;
    expect(() => register(routeOf())).toThrow(/AUTHORITY_TREE_ENABLED is on/);
  });

  it('runs its work nowhere else', async () => {
    await expect(
      runApproved({} as never, async () => undefined)
    ).rejects.toThrow(/handler of an operation that asks for an approval/);
  });
});
