import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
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

import { httpAnswer } from '../../testing/http-answer';
import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import accountStatusRoute from './interaction-account';

/**
 * The walks of `core.account-end` (graphs/flows/core/account-end, #568) on the route itself, which reads
 * no session, no database and no Redis: how the ceremony ended, by whether the realm names its ceremony
 * error page. That page is replayed in a browser (binding.yaml).
 */

const { id, walk } = flowWalks('core/account-end');

const REALM = testRealm({ id: 'realm-1' });
const RESULTS = {
  signedIn: {
    sent: 'signed_in',
    end: 'signed_in',
    heading: 'You are signed in',
  },
  closed: { sent: 'closed', end: 'closed', heading: 'You are done here' },
  cancelled: {
    sent: 'cancelled',
    end: 'cancelled',
    heading: 'Nothing was changed',
  },
  refused: {
    sent: 'refused',
    end: 'refused',
    heading: 'This link can no longer be used',
  },
  other: { sent: '<b>else</b>', end: 'closed', heading: 'You are done here' },
} as const;
const CASES = Object.entries(RESULTS);

let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

/** The page's answer on a realm that names `errorPage`. */
async function end(errorPage: string | null, result: string) {
  app = Fastify({ logger: false, genReqId: () => 'req-568' });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate(
    'policyStore',
    testPolicyStore({}, { ceremonyApp: { errorPage } }) as never
  );
  supplyRequestRealm(app, REALM);
  await app.register(accountStatusRoute);
  await app.ready();
  return app.inject({
    method: 'GET',
    url: ACCOUNT_STATUS_PATH,
    query: { result },
  });
}

// outside replay: a realm that names no ceremony error page, and the redirect to one that is named
describe(`${id}, on the route`, () => {
  it.each(CASES)(
    'sends %s to the page the realm names',
    async (result, { sent, end: ending }) => {
      await walk(
        {
          given: { result, errorPage: 'named' },
          events: ['END'],
          ends: `error_page.${ending}`,
        },
        async () => {
          const response = await end('/ui/error', sent);
          expect(response.headers.location).toBe(
            `${REALM.issuer}/ui/error?code=account_finished&trace_id=req-568&result=${ending}`
          );
          return httpAnswer(response);
        }
      );
    }
  );

  it.each(CASES)(
    "says %s on the server's own page",
    async (result, { sent, end: ending, heading }) => {
      await walk(
        {
          given: { result, errorPage: 'none' },
          events: ['END'],
          ends: `status.${ending}`,
        },
        async () => {
          const response = await end(null, sent);
          expect(response.body).toContain(`<h1>${heading}</h1>`);
          expect(response.body).not.toContain('else');
          return httpAnswer(response);
        }
      );
    }
  );
});
