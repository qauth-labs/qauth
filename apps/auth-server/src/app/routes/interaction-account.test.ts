import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    NODE_ENV: 'test',
    INTERACTION_TTL: 1800,
    AUTHORIZE_RATE_LIMIT: 60,
    AUTHORIZE_RATE_LIMIT_LENIENT: 600,
    AUTHORIZE_RATE_WINDOW: 60,
  },
}));

import { ACCOUNT_STATUS_PATH } from '@qauth-labs/shared-interaction-contract';

import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import { ACCOUNT_RESULTS } from '../helpers/account-status';
import { UI_STYLESHEET_URL } from '../helpers/ui-assets';
import accountStatusRoute from './interaction-account';

/**
 * GET /interaction/v1-rc.0/account/status (#709): the page an account
 * ceremony with no app to go back to ends on. The route alone is registered:
 * it reads no session, no database and no Redis.
 */

const REALM = testRealm({ id: 'realm-1' });

let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

/** The route on a realm that names `errorPage` as its ceremony error page. */
async function buildApp(
  errorPage: string | null = null
): Promise<FastifyInstance> {
  app = Fastify({ logger: false, genReqId: () => 'req-709' });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate(
    'policyStore',
    testPolicyStore({}, { ceremonyApp: { errorPage } }) as never
  );
  supplyRequestRealm(app, REALM);
  await app.register(accountStatusRoute);
  await app.ready();
  return app;
}

const HEADINGS: Readonly<Record<(typeof ACCOUNT_RESULTS)[number], string>> = {
  signed_in: 'You are signed in',
  closed: 'You are done here',
  cancelled: 'Nothing was changed',
  refused: 'This link can no longer be used',
};

describe('GET /interaction/v1-rc.0/account/status (#709)', () => {
  it('is served under the Interaction API’s prefix', () => {
    expect(ACCOUNT_STATUS_PATH).toBe('/interaction/v1-rc.0/account/status');
  });

  it.each(ACCOUNT_RESULTS)(
    'says how the ceremony ended for result=%s',
    async (result) => {
      const server = await buildApp();
      const response = await server.inject({
        method: 'GET',
        url: `${ACCOUNT_STATUS_PATH}?result=${result}`,
      });

      expect(response.statusCode).toBe(200);
      expect(response.headers['content-type']).toBe('text/html; charset=utf-8');
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['referrer-policy']).toBe('no-referrer');
      expect(response.headers['set-cookie']).toBeUndefined();
      expect(response.body).toContain(`<h1>${HEADINGS[result]}</h1>`);
      expect(response.body).toContain(
        `<title>${HEADINGS[result]} — QAuth</title>`
      );
      // One stylesheet of its own origin, and nothing to follow, submit or run.
      expect(
        [...response.body.matchAll(/<link [^>]*>/g)].map(([tag]) => tag)
      ).toEqual([`<link rel="stylesheet" href="${UI_STYLESHEET_URL}" />`]);
      expect(response.body).not.toMatch(/<script|<style|<form|<a |http-equiv/i);
    }
  );

  it.each([
    ['no result', ''],
    ['an unknown result', '?result=approved'],
    ['an empty one', '?result='],
    ['one in another case', '?result=SIGNED_IN'],
    ['the name of an object’s own member', '?result=constructor'],
    ['markup', '?result=%3Cscript%3Ealert(1)%3C%2Fscript%3E'],
  ])(
    'reads %s as closed, and shows nothing of the query',
    async (_label, query) => {
      const server = await buildApp();
      const response = await server.inject({
        method: 'GET',
        url: `${ACCOUNT_STATUS_PATH}${query}`,
      });

      expect(response.statusCode).toBe(200);
      expect(response.body).toContain(`<h1>${HEADINGS.closed}</h1>`);
      expect(response.body).not.toMatch(/approved|SIGNED_IN|constructor|alert/);
    }
  );

  it.each([
    ['signed_in', 'signed_in'],
    ['refused', 'refused'],
    ['anything-else', 'closed'],
  ])(
    'sends result=%s to the ceremony error page the realm names, with result=%s',
    async (given, sent) => {
      const server = await buildApp('/ui/error');
      const response = await server.inject({
        method: 'GET',
        url: `${ACCOUNT_STATUS_PATH}?result=${given}`,
      });

      expect(response.statusCode).toBe(303);
      expect(response.headers.location).toBe(
        `${REALM.issuer}/ui/error?code=account_finished&trace_id=req-709&result=${sent}`
      );
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['referrer-policy']).toBe('no-referrer');
      expect(response.body).not.toContain('<h1>');
    }
  );
});
