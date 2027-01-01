import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it } from 'vitest';

import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import agentsRoutes from '../routes/auth/agents';
import securityLogRoutes from '../routes/auth/security-log';

/** Where the links of the security notices lead (#693, #1688). */
describe.each([
  {
    url: '/auth/security-log',
    routes: securityLogRoutes,
    page: '/security-log',
    shows: 'your security log',
  },
  {
    url: '/auth/agents',
    routes: agentsRoutes,
    page: '/connected-apps',
    shows: 'the agents with access to your account',
  },
])(
  'GET $url (the link of a security notice)',
  ({ url, routes, page, shows }) => {
    let app: FastifyInstance | undefined;

    afterEach(async () => {
      await app?.close();
      app = undefined;
    });

    async function serve(consoleUrl: string | null): Promise<FastifyInstance> {
      app = Fastify();
      app.setValidatorCompiler(validatorCompiler);
      app.setSerializerCompiler(serializerCompiler);
      app.decorate(
        'policyStore',
        testPolicyStore({}, { accounts: { consoleUrl } }) as never
      );
      supplyRequestRealm(
        app,
        testRealm({ id: '9a1f6a1e-5a5b-4c1a-9a7e-3d1c1c2b0a01' })
      );
      await app.register(routes, { prefix: '/auth' });
      await app.ready();
      return app;
    }

    it('redirects to the page of the console the realm names, whatever the request says', async () => {
      const server = await serve('https://account.example.com');

      for (const request of [
        { url },
        {
          url: `${url}?consoleUrl=https://evil.example&next=//evil.example`,
          headers: { host: 'evil.example', 'x-forwarded-host': 'evil.example' },
        },
      ]) {
        const response = await server.inject({ method: 'GET', ...request });
        expect(response.statusCode).toBe(303);
        expect(response.headers.location).toBe(
          `https://account.example.com${page}`
        );
        expect(response.headers['cache-control']).toBe('no-store');
        expect(response.headers['referrer-policy']).toBe('no-referrer');
      }
    });

    it('answers a realm that names no console with a page, and redirects nowhere', async () => {
      const response = await (await serve(null)).inject({ method: 'GET', url });

      expect(response.statusCode).toBe(404);
      expect(response.headers.location).toBeUndefined();
      expect(response.headers['content-type']).toBe('text/html; charset=utf-8');
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.body).toContain('There is no account page here');
      expect(response.body).toContain(shows);
    });
  }
);
