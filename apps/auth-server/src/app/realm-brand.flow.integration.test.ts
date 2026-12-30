import {
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';

/**
 * The step read of `core.realm-brand` (graphs/flows/core/realm-brand, #1599) whose settings cannot be
 * read. What a page shows of a read that answers is walked in the ceremony app
 * (apps/ceremony-app/src/realm-brand.flow.test.ts); what the read carries is
 * realm-brand.integration.test.ts.
 */

const { id: flowId, walk } = flowWalks('core/realm-brand');

/** An interaction at the identifier step, as the authorization endpoint starts one. */
function startRoute(server: FastifyInstance): void {
  server.post(
    '/test/interactions',
    { config: { surface: 'browser' } },
    async (request, reply) => {
      // Imported here, after the boot reset the module registry: the instance the app loaded.
      const { startInteraction } = await import('./helpers/interaction');
      return startInteraction(request, reply, {
        request: {
          response_type: 'code' as const,
          client_id: 'realm-brand-client',
          redirect_uri: 'https://client.example.com/callback',
          code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
          code_challenge_method: 'S256' as const,
          state: 'af0ifjsldkj',
          scope: 'openid',
          resource: undefined,
        },
        step: { name: stepUrn('identifier'), params: {}, alternatives: [] },
      });
    }
  );
}

// outside replay: a store that fails
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem()),
      {
        routes: startRoute,
      }
    );
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (server === undefined) context.skip();
    else await resetE2eState(server.app);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each([
    [
      'its policies',
      (app: FastifyInstance) => failOnce(app.repositories.realms, 'findById'),
    ],
    [
      'its logos',
      (app: FastifyInstance) =>
        failOnce(app.repositories.realmBrandLogos, 'listByRealm'),
    ],
  ])(
    'answers an error when the realm’s settings cannot be read: %s',
    async (_store, fail) => {
      const app = (server as BootedAuthServer).app;
      const started = await app.inject({
        method: 'POST',
        url: '/test/interactions',
      });
      const url = `${INTERACTION_API_PREFIX}/${started.json<{ id: string }>().id}`;
      await walk(
        {
          events: ['LOAD_PAGE', 'FAIL.server'],
          ends: 'server_error.settings_read',
        },
        async () => {
          const { failed } = fail(app);
          const read = await app.inject({ method: 'GET', url });
          expect(failed()).toBe(true);
          return httpAnswer(read);
        }
      );
    }
  );
});
