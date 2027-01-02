import { ACCOUNT_APPROVAL_PAGE_PATH_PREFIX } from '@qauth-labs/shared-interaction-contract';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { answerRouteNotFound } from '../helpers/request-bounds';

/**
 * WHICH ROUTE ANSWERS AN APPROVAL LINK (#1665). The rules of the two pages are
 * tested with their helpers; here they only say which of them was asked.
 */

const { env, startApprovalPage, startAccountApprovalPage } = vi.hoisted(() => ({
  env: {
    NODE_ENV: 'test',
    AUTHORITY_TREE_ENABLED: false,
    AUTHORIZE_RATE_LIMIT: 1000,
    AUTHORIZE_RATE_LIMIT_LENIENT: 1000,
    AUTHORIZE_RATE_WINDOW: 60,
  },
  startApprovalPage: vi.fn(async () => ({
    kind: 'started',
    id: 'a'.repeat(43),
  })),
  startAccountApprovalPage: vi.fn(async () => ({
    kind: 'started',
    id: 'b'.repeat(43),
  })),
}));
vi.mock('../../config/env', () => ({ env }));
vi.mock('../helpers/approval-page', async (original) => ({
  ...(await original<typeof import('../helpers/approval-page')>()),
  startApprovalPage,
}));
vi.mock('../helpers/account-approval-page', () => ({
  startAccountApprovalPage,
}));

import approvalRoutes from './approvals';

const ID = '5f0d3c1a-7b2e-4d69-8c14-9a6e2b7f3d05';
const ACCOUNT_LINK = `${ACCOUNT_APPROVAL_PAGE_PATH_PREFIX}${ID}`;
const ADMIN_LINK = `/approvals/8d8ac610-566d-4ef0-9c22-186b2a5ed793/${ID}`;

let server: FastifyInstance;

async function serve(authorityTree: boolean): Promise<void> {
  env.AUTHORITY_TREE_ENABLED = authorityTree;
  server = Fastify({ logger: false });
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  server.setNotFoundHandler(answerRouteNotFound);
  await server.register(approvalRoutes);
}

/** The answer at `url`, with the path and what names the request taken out. */
async function answerAt(url: string) {
  const { statusCode, headers, body } = await server.inject(url);
  const problem = JSON.parse(body) as object;
  return {
    statusCode,
    type: headers['content-type'],
    cache: headers['cache-control'],
    body: JSON.stringify({ ...problem, trace_id: undefined }).replaceAll(
      url,
      '<path>'
    ),
  };
}

beforeEach(() => {
  startApprovalPage.mockClear();
  startAccountApprovalPage.mockClear();
});

afterEach(() => server.close());

describe('the link of an approval of a person’s own operation', () => {
  it.each([
    ['a link', ACCOUNT_LINK],
    ['an id that is none', `${ACCOUNT_APPROVAL_PAGE_PATH_PREFIX}no-id`],
    [
      'an id past the schema’s length',
      `${ACCOUNT_APPROVAL_PAGE_PATH_PREFIX}${'a'.repeat(80)}`,
    ],
    ['an escaped path', `/approvals/acc%6Funt/${ID}`],
  ])(
    'is a route that does not exist while AUTHORITY_TREE_ENABLED is off: %s',
    async (_what, url) => {
      await serve(false);
      const answer = await answerAt(url);
      expect(answer.statusCode).toBe(404);
      expect(answer).toEqual(await answerAt(`${url}/no-such-route`));
      const head = await server.inject({ method: 'HEAD', url });
      expect(head.statusCode).toBe(404);
      expect(startApprovalPage).not.toHaveBeenCalled();
      expect(startAccountApprovalPage).not.toHaveBeenCalled();
    }
  );

  it('opens the page of the person while it is on', async () => {
    await serve(true);
    const { statusCode } = await server.inject(ACCOUNT_LINK);
    expect(statusCode).toBe(303);
    expect(startAccountApprovalPage).toHaveBeenCalledTimes(1);
    expect(startApprovalPage).not.toHaveBeenCalled();
  });
});

describe('the link of an admin’s approval', () => {
  it.each([false, true])(
    'opens the admin’s page with AUTHORITY_TREE_ENABLED %s',
    async (authorityTree) => {
      await serve(authorityTree);
      const { statusCode } = await server.inject(ADMIN_LINK);
      expect(statusCode).toBe(303);
      expect(startApprovalPage).toHaveBeenCalledTimes(1);
      expect(startAccountApprovalPage).not.toHaveBeenCalled();
    }
  );
});
