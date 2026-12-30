import { randomUUID } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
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

import { signTestAccessToken } from '../testing/access-tokens';
import {
  CIMD_DOCUMENT_REDIRECT_URI,
  type CimdDocumentServer,
  createCimdDocumentCertificates,
  startCimdDocumentServer,
} from '../testing/cimd-document-server';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';

/**
 * The walks of `core.registration-dcr` and `core.registration-cimd` (graphs/flows/core) that their
 * bindings cannot make, each by a real request to the real server on Postgres and Redis: a store that
 * fails, a realm that is deleted while the server still knows its host, and a management token that
 * acts for an agent, which QAuth issues to nobody.
 */

const dynamic = flowWalks('core/registration-dcr');
const document = flowWalks('core/registration-cimd');
const REALM_HOST = 'auth.example.com';
const DEVELOPER_API = 'urn:qauth:aud:developer:v1-rc.1';
const MANAGEMENT_CLIENT = 'registration-flow-cli';

let infra: E2eInfrastructure | undefined;
let server: BootedAuthServer | undefined;
let documents: CimdDocumentServer | undefined;
let app: FastifyInstance;
let realmId: string;
let userId: string;
const trusted = getCACertificates('default');

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  const certificates = createCimdDocumentCertificates('localhost');
  setDefaultCACertificates([...trusted, certificates.ca]);
  documents = await startCimdDocumentServer({
    address: '127.0.0.1',
    port: 0,
    certificates,
  });
  infra = await startE2eInfrastructure();
  server = await bootAuthServer(
    {
      ...baseEnvironment(infra, await generateJwtPem()),
      REGISTER_CLIENT_RATE_LIMIT: '1000',
      AUTHORIZE_RATE_LIMIT: '1000',
      CIMD_ENABLED: 'true',
    },
    { egressClientFactory: createTestEgressClient }
  );
  app = server.app;
  realmId = defined(
    await app.repositories.realms.findByName(E2E_REALM_NAME)
  ).id;
  userId = await registerPasswordAccount(app, 'registration-flow@example.test');
}, 240_000);

afterAll(async () => {
  setDefaultCACertificates(trusted);
  await server?.close();
  await infra?.teardown();
  await documents?.close();
});

beforeEach((context) => {
  if (server === undefined) context.skip();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const sql = (text: string, values: unknown[] = []) =>
  app.dbPool.query(text, values);

// outside replay: a database that fails, a realm deleted under its host, and a token QAuth issues to nobody
describe(`${dynamic.id}, what no request brings about`, () => {
  /** A client registers itself, as an agent of the developer when a token comes with it. */
  async function register(token?: string, host = REALM_HOST) {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/register',
      headers: {
        host,
        ...(token === undefined ? {} : { authorization: `Bearer ${token}` }),
      },
      payload: {
        redirect_uris: ['https://registration-flow.example/callback'],
        token_endpoint_auth_method: 'none',
        ...(token === undefined ? {} : { is_agent: true }),
      },
    });
    return httpAnswer(response);
  }

  /** A management token of the developer, from a client the operator lets use the management API. */
  async function managementToken(
    claims: { readonly act?: { readonly sub: string } } = {}
  ) {
    const token = await signTestAccessToken(
      app,
      { id: realmId },
      {
        sub: userId,
        clientId: MANAGEMENT_CLIENT,
        aud: DEVELOPER_API,
        scope: 'qauth:developer:write',
        ...claims,
      }
    );
    await sql(
      'UPDATE oauth_clients SET management_api_access = true WHERE client_id = $1',
      [MANAGEMENT_CLIENT]
    );
    return token;
  }

  const clientCount = async (): Promise<unknown> =>
    (await sql('SELECT count(*) FROM oauth_clients')).rows[0]?.count;

  it('refuses a host whose realm was just deleted', async () => {
    await dynamic.walk(
      {
        given: { gate: 'realmDeleted' },
        events: ['REGISTER'],
        ends: 'misdirected_request.realm_deleted',
      },
      async () => {
        const host = 'deleted-realm.example.com';
        const { realm } = await app.repositories.realms.createWithPrimaryHost(
          { name: 'deleted-realm', issuer: `https://${host}`, enabled: true },
          host
        );
        // The server reads the host's realm, and keeps it for a while.
        expect((await register(undefined, host)).status).toBe(201);
        await sql('DELETE FROM oauth_clients WHERE realm_id = $1', [realm.id]);
        await sql('DELETE FROM realms WHERE id = $1', [realm.id]);
        return register(undefined, host);
      }
    );
  });

  it('refuses a management token that acts for an agent', async () => {
    await dynamic.walk(
      {
        given: { caller: 'delegatedToken' },
        events: ['REGISTER'],
        ends: 'invalid_token.delegated',
      },
      async () => register(await managementToken({ act: { sub: 'an-agent' } }))
    );
  });

  it('stores no client while its owner cannot be checked', async () => {
    const owned = { caller: 'developer', client: 'agent' };
    await dynamic.walk(
      {
        given: { ...owned, primary: 'confirmedPassword' },
        events: ['REGISTER', 'FAIL.server'],
        ends: 'server_error.primary',
      },
      async () => {
        const token = await managementToken();
        const clients = await clientCount();
        const fault = failOnce(
          app.repositories.userCredentials,
          'findPrimaryByUserId'
        );
        const answer = await register(token);
        expect(fault.failed()).toBe(true);
        expect(await clientCount()).toBe(clients);
        return answer;
      }
    );
    await dynamic.walk(
      {
        given: { ...owned, primary: 'vouchedUpstream' },
        events: ['REGISTER', 'DONE', 'FAIL.server'],
        ends: 'server_error.provider',
      },
      async () => {
        const token = await managementToken();
        const clients = await clientCount();
        // The credential that created the account, as an upstream sign-in leaves it.
        await sql(
          `UPDATE user_credentials SET provider_type = 'oidc_flow',
             credential_data = credential_data || '{"kind": "upstream", "verified": true}'
           WHERE user_id = $1`,
          [userId]
        );
        const fault = failOnce(
          app.repositories.realmUpstreamProviders,
          'findSummary'
        );
        const answer = await register(token);
        expect(fault.failed()).toBe(true);
        expect(await clientCount()).toBe(clients);
        return answer;
      }
    );
  });

  it('answers no client it could not store or record', async () => {
    await dynamic.walk(
      {
        events: ['REGISTER', 'FAIL.server'],
        ends: 'server_error.client_store',
      },
      async () => {
        const fault = failOnce(app.repositories.oauthClients, 'create');
        const answer = await register();
        expect(fault.failed()).toBe(true);
        return answer;
      }
    );
    await dynamic.walk(
      {
        events: ['REGISTER', 'DONE', 'FAIL.server'],
        ends: 'server_error.event',
      },
      async () => {
        const fault = failOnce(app.repositories.events, 'emitInOwnTransaction');
        const answer = await register();
        expect(fault.failed()).toBe(true);
        return answer;
      }
    );
  });
});

// outside replay: a database that fails
describe(`${document.id}, while the database fails`, () => {
  /** The `client_id` of a client whose document is of a kind {@link startCimdDocumentServer} serves. */
  const documentUrl = (kind: string) =>
    `https://localhost:${defined(documents).port}/${kind}/${randomUUID()}.json`;

  async function authorize(clientId: string) {
    const response = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: CIMD_DOCUMENT_REDIRECT_URI,
        scope: 'openid',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      headers: { host: REALM_HOST },
    });
    return httpAnswer(response);
  }

  /** The row of the client an earlier request made from its document. */
  async function storedClient(clientId: string): Promise<string> {
    expect((await authorize(clientId)).status).toBe(302);
    return defined(
      await app.repositories.oauthClients.findByClientId(realmId, clientId)
    ).id;
  }

  const owedKey = (rowId: string) => `cimd:revoke-owed:${rowId}`;

  it('refuses a client it cannot store', async () => {
    await document.walk(
      {
        events: ['AUTHORIZE', 'FAIL.server'],
        ends: 'invalid_client.store_failed',
      },
      async () => {
        const fault = failOnce(
          app.repositories.oauthClients,
          'upsertCimdClient'
        );
        const answer = await authorize(documentUrl('valid'));
        expect(fault.failed()).toBe(true);
        return answer;
      }
    );
  });

  it('still owes a revocation it could not make, and serves the client only after it', async () => {
    const clientId = documentUrl('then/other-client-id');
    let rowId = '';
    await document.walk(
      {
        given: { stored: 'document', answer: 'otherClientId' },
        events: ['AUTHORIZE', 'FAIL.server'],
        ends: 'server_error.revocation',
      },
      async () => {
        rowId = await storedClient(clientId);
        await app.redis.del(...(await app.redis.keys('cimd:*:*')));
        const fault = failOnce(
          app.repositories.refreshTokens,
          'revokeAllForClient'
        );
        const answer = await authorize(clientId);
        expect(fault.failed()).toBe(true);
        expect(await app.redis.get(owedKey(rowId))).toBe('owed');
        return answer;
      }
    );
    await document.walk(
      {
        given: { stored: 'document', owed: true },
        events: ['AUTHORIZE', 'FAIL.server'],
        ends: 'invalid_client.revocation_owed',
      },
      async () => {
        // The mark the walk above saw, on a client whose document is right again.
        const righted = documentUrl('uncached');
        const row = await storedClient(righted);
        await app.redis.set(owedKey(row), 'owed');
        const fault = failOnce(
          app.repositories.refreshTokens,
          'revokeAllForClient'
        );
        const answer = await authorize(righted);
        expect(fault.failed()).toBe(true);
        expect(await app.redis.get(owedKey(row))).toBe('owed');
        return answer;
      }
    );
  });
});
