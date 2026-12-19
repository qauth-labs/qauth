import { createServer } from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE ADD-APP WIZARD'S CLIENTS, CREATED BY THE DEVELOPER PORTAL (#603), against
 * a real Postgres and Redis: for each answer to "What are you building?", the
 * wizard's plan (`libs/ui/src/client-wizard/plan.ts`) with that answer's
 * defaults, mapped to the developer API's create as the portal maps it
 * (`apps/developer-portal/src/components/add-app.ts`), and sent by the portal's
 * own server-side client (`apps/developer-portal/src/server/auth-server-client.ts`)
 * to the listening server. The client the API stores is the one the answer
 * describes, and an MCP server's answer makes none.
 *
 * The three modules are loaded by computed paths, so no project imports
 * another: the portal is an application, and the plan is plain data with no
 * React. Locally the suite skips when no Docker daemon is reachable; on CI it
 * fails (`requireDockerOrSkip`).
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');

/** A free TCP port on this host, for the issuer the server listens under. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string') throw new Error('no port');
  return address.port;
}

async function load<T>(...segments: string[]): Promise<T> {
  return (await import(/* @vite-ignore */ pathToFileURL(join(REPO_ROOT, ...segments)).href)) as T;
}

type AppType = 'web' | 'spa' | 'native' | 'mcp-server' | 'agent' | 'machine';

interface Plan {
  readonly tokenEndpointAuthMethod: string;
  readonly grantTypes: readonly string[];
  readonly redirectUris: readonly string[];
}

interface WizardPlan {
  APP_TYPES: readonly AppType[];
  detailsFor(type: AppType, host: unknown): Record<string, unknown>;
  detailsProblems(type: AppType, details: unknown, host: unknown): unknown[];
  planOf(type: AppType, details: unknown, host: unknown): Plan | undefined;
  showsSecret(plan: Plan): boolean;
}

interface PortalWizard {
  PORTAL_HOST: unknown;
  createInputOf(plan: Plan): Record<string, unknown>;
}

interface PortalResult<T> {
  ok: boolean;
  data?: T;
  error?: { code: string; status: number; message: string };
}

interface PortalClient {
  createClient(token: string, input: Record<string, unknown>): Promise<PortalResult<Created>>;
  getClient(token: string, id: string): Promise<PortalResult<Created>>;
}

interface Created {
  id: string;
  clientId: string;
  name: string;
  redirectUris: string[];
  scopes: string[];
  grantTypes: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: string;
  requirePkce: boolean;
  environment: string;
  clientSecret?: string;
}

/** A redirect URI of each form, as a developer types it. */
const REDIRECT: Record<AppType, string> = {
  web: 'https://notes.example.com/callback',
  spa: 'https://notes.example.com/app/callback',
  native: 'com.example.notes:/callback',
  'mcp-server': '',
  agent: 'https://agent.example.com/callback',
  machine: '',
};

describe('the add-app wizard’s clients, created by the developer portal (#603, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let origin = '';
  let dockerUp = false;
  let accounts = 0;
  let savedAuthServerUrl: string | undefined;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    const port = await freePort();
    origin = `http://localhost:${port}`;
    booted = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      JWT_ISSUER: origin,
      REGISTRATION_RATE_LIMIT: '10000',
      REGISTER_CLIENT_RATE_LIMIT: '10000',
    });
    await booted.app.listen({ host: 'localhost', port });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    savedAuthServerUrl = process.env['AUTH_SERVER_URL'];
    process.env['AUTH_SERVER_URL'] = origin;
  });

  afterEach(() => {
    if (savedAuthServerUrl === undefined) delete process.env['AUTH_SERVER_URL'];
    else process.env['AUTH_SERVER_URL'] = savedAuthServerUrl;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** A verified developer's token, as `/auth/login` gives it. */
  async function developerToken(): Promise<string> {
    const email = `wizard-${++accounts}-${Date.now()}@example.com`;
    await registerPasswordAccount(app(), email);
    const login = await app().inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password: E2E_PASSWORD },
    });
    expect(login.statusCode, login.body).toBe(200);
    return login.json<{ access_token: string }>().access_token;
  }

  it('creates the client each answer describes, through the developer API', async () => {
    const wizard = await load<WizardPlan>('libs', 'ui', 'src', 'client-wizard', 'plan.ts');
    const { APP_TYPES } = await load<WizardPlan>(
      'libs',
      'ui',
      'src',
      'client-wizard',
      'app-types.ts'
    );
    const portal = await load<PortalWizard>(
      'apps',
      'developer-portal',
      'src',
      'components',
      'add-app.ts'
    );
    const { authServerClient } = await load<{ authServerClient: PortalClient }>(
      'apps',
      'developer-portal',
      'src',
      'server',
      'auth-server-client.ts'
    );
    const token = await developerToken();

    const created: Partial<Record<AppType, Created>> = {};
    for (const type of APP_TYPES) {
      const details = {
        ...wizard.detailsFor(type, portal.PORTAL_HOST),
        name: `Notes ${type}`,
        redirectUris: REDIRECT[type],
      };
      expect(wizard.detailsProblems(type, details, portal.PORTAL_HOST), type).toEqual([]);
      const plan = wizard.planOf(type, details, portal.PORTAL_HOST);
      if (type === 'mcp-server') {
        // Registered as a resource server, not a client: the wizard sends nothing.
        expect(plan).toBeUndefined();
        continue;
      }
      if (plan === undefined) throw new Error(`${type} made no plan`);
      const result = await authServerClient.createClient(token, portal.createInputOf(plan));
      expect(result.ok, `${type}: ${JSON.stringify(result.error)}`).toBe(true);
      const client = result.data as Created;
      created[type] = client;

      // What the server stored is what the plan asked for, PKCE and production included.
      const stored = await authServerClient.getClient(token, client.id);
      expect(stored.data, type).toMatchObject({
        name: `Notes ${type}`,
        redirectUris: [...plan.redirectUris],
        grantTypes: [...plan.grantTypes],
        tokenEndpointAuthMethod: plan.tokenEndpointAuthMethod,
        requirePkce: true,
        environment: 'production',
      });
      // The last step shows a secret only when the client authenticates with it.
      if (wizard.showsSecret(plan)) expect(client.clientSecret, type).toMatch(/^[0-9a-f]{64}$/);
      // A public or a key client gets none at all: no credential it never uses (#603).
      else expect(client.clientSecret, type).toBeUndefined();
    }

    expect(created.web).toMatchObject({
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
    });
    expect(created.spa).toMatchObject({ tokenEndpointAuthMethod: 'none' });
    expect(created.native).toMatchObject({
      tokenEndpointAuthMethod: 'none',
      redirectUris: ['com.example.notes:/callback'],
    });
    expect(created.agent).toMatchObject({
      tokenEndpointAuthMethod: 'private_key_jwt',
      grantTypes: [
        'authorization_code',
        'refresh_token',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
    });
    expect(created.machine).toMatchObject({
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['client_credentials'],
      responseTypes: [],
      redirectUris: [],
    });
  });

  it('keeps a production browser-based app’s loopback redirect URI from reaching the API', async () => {
    const wizard = await load<WizardPlan>('libs', 'ui', 'src', 'client-wizard', 'plan.ts');
    const portal = await load<PortalWizard>(
      'apps',
      'developer-portal',
      'src',
      'components',
      'add-app.ts'
    );
    const details = {
      ...wizard.detailsFor('spa', portal.PORTAL_HOST),
      name: 'Notes',
      redirectUris: 'http://localhost:3000/callback',
    };
    expect(wizard.detailsProblems('spa', details, portal.PORTAL_HOST)).toEqual([
      { field: 'redirectUris', code: 'redirect-loopback', uri: 'http://localhost:3000/callback' },
    ]);
  });
});
