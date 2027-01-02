import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { httpAnswer } from '../testing/http-answer';

/**
 * WITH `AUTHORITY_TREE_ENABLED` ON, A DELEGATED TOKEN HOLDS ONLY SCOPES ITS
 * AGENT IS REGISTERED FOR (GATE 4d, ADR-014 §4(d), #753), against a real
 * Postgres and Redis. The unit tests of the token route have every case; this
 * suite has those that a store decides: a registered resource's own rule, and
 * an agent that registered itself as the Agent Authorization guide says. It also
 * walks the one other exit of the flow that needs the switch on, a subject token
 * whose tree has ended (#1686, #1694).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const { id, walk } = flowWalks('core/token-exchange');
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const APP = 'registered-scopes-app';
const AGENT = {
  id: 'registered-scopes-agent',
  secret: 'registered-scopes-secret-of-sufficient-length',
};
const RESOURCE = 'https://files.example.com/mcp';

/** The settings of this suite that the harness does not clear between boots. */
const SETTINGS = {
  AUTHORITY_TREE_ENABLED: 'true',
  DPOP_ENABLED: 'true',
  TOKEN_RATE_LIMIT: '10000',
  // For the guide's agent to register with its scope, which the default drops.
  DEFAULT_DYNAMIC_REGISTRATION_SCOPES:
    'openid profile email offline_access read:docs',
};

/**
 * The registration of the guide's example with the delegation grant
 * (apps/docs-site/src/content/docs/integrate/agent-authorization.md, §1). Keep
 * the two alike.
 */
const GUIDE_REGISTRATION = {
  client_name: 'My Agent',
  grant_types: ['client_credentials', TOKEN_EXCHANGE],
  response_types: [],
  token_endpoint_auth_method: 'client_secret_basic',
  scope: 'read:docs',
  is_agent: true,
};

// outside replay: the server a replay runs against has the Authority Tree off, its default
describe(`${id}, with the Authority Tree on`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let userId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      ...SETTINGS,
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
    for (const name of Object.keys(SETTINGS)) delete process.env[name];
  });

  beforeEach(async (context) => {
    if (server === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    userId = await registerPasswordAccount(
      app,
      'registered-scopes@example.test'
    );
    await app.repositories.oauthClients.create({
      realmId,
      clientId: AGENT.id,
      clientSecretHash: await app.passwordHasher.hashPassword(AGENT.secret),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Agent',
      redirectUris: [],
      scopes: ['read:notes'],
      grantTypes: [TOKEN_EXCHANGE],
      isAgent: true,
      enabled: true,
      provisionedByOperator: true,
    });
  });

  /** An access token of the user for `aud`, signed as the server signs them. */
  function subjectToken(
    scope: string,
    aud: string | string[],
    claims: { readonly treeId?: string } = {}
  ) {
    return signTestAccessToken(
      app,
      { id: realmId },
      { sub: userId, clientId: APP, aud, scope, ...claims }
    );
  }

  /** `agent` exchanges a subject token, with what else the request names. */
  function exchange(
    agent: { readonly id: string; readonly secret: string },
    subject: string,
    more: Readonly<Record<string, string>> = {}
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${Buffer.from(`${agent.id}:${agent.secret}`).toString('base64')}`,
      },
      payload: new URLSearchParams({
        grant_type: TOKEN_EXCHANGE,
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN,
        ...more,
      }).toString(),
    });
  }

  /** The claims of the token an exchange that succeeded gave. */
  function delegated(response: LightMyRequestResponse) {
    expect(response.statusCode, response.body).toBe(200);
    return decodeJwtClaims(
      response.json<{ access_token: string }>().access_token
    );
  }

  /** Why the server refused each exchange so far, as it recorded them. */
  async function recordedReasons(): Promise<unknown[]> {
    const { rows } = await app.dbPool.query<{ reason: string }>(
      `SELECT data->>'reason' AS reason FROM events
        WHERE type = 'urn:qauth:event:token.request_failed:v1-rc.0' ORDER BY seq`
    );
    return rows.map(({ reason }) => reason);
  }

  it('refuses a scope the agent is not registered for, until the agent asks for less', async () => {
    const subject = await subjectToken('read:notes write:notes', AGENT.id);
    await walk(
      {
        given: { issuance: 'scopeNotRegistered' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_scope.scope_not_registered',
      },
      async () => {
        const answer = httpAnswer(await exchange(AGENT, subject));
        expect(answer.body).toEqual({
          error: 'invalid_scope',
          error_description: 'write:notes not permitted for this client',
        });
        expect(await recordedReasons()).toEqual([
          'scope_not_allowed_for_client',
        ]);
        return answer;
      }
    );
    expect(
      delegated(await exchange(AGENT, subject, { scope: 'read:notes' }))
    ).toMatchObject({
      sub: userId,
      scope: 'read:notes',
      act: { sub: AGENT.id },
    });
  });

  it('refuses a subject token of an Authority Tree that has ended', async () => {
    // The ledger has no row of this tree, which to an exchange is the same.
    const subject = await subjectToken('read:notes', AGENT.id, {
      treeId: '3b1f0c52-8d1e-4a7c-9f24-6c5d7e8f9a01',
    });
    await walk(
      {
        given: { subject: 'treeEnded' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_token_authority_tree_ended',
      },
      async () => {
        const answer = httpAnswer(await exchange(AGENT, subject));
        expect(await recordedReasons()).toEqual([
          'subject_token_authority_tree_ended',
        ]);
        return answer;
      }
    );
  });

  it('hands out no token of a tree that ended since it was read, though it was signed', async () => {
    const ledger = app.repositories.agentTokenLedger;
    const treeId = '3b1f0c52-8d1e-4a7c-9f24-6c5d7e8f9a01';
    const subject = await subjectToken('read:notes', AGENT.id, { treeId });
    const { jti, iat, exp } = decodeJwtClaims(subject);
    await ledger.insert({
      jti: String(jti),
      treeId,
      nodeId: randomUUID(),
      realmId,
      userId,
      kind: 'root',
      clientId: APP,
      scope: ['read:notes'],
      aud: [AGENT.id],
      depth: 0,
      issuedAt: Number(iat) * 1000,
      expiresAt: Number(exp) * 1000,
    });
    // What a revocation between the two reads leaves for the second.
    const locked = vi
      .spyOn(ledger, 'lockRoot')
      .mockResolvedValueOnce(undefined);

    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE', 'FAIL.treeEnded'],
        ends: 'invalid_request.subject_token_authority_tree_ended',
      },
      async () => httpAnswer(await exchange(AGENT, subject))
    );

    expect(locked).toHaveBeenCalledOnce();
    locked.mockRestore();
    delegated(await exchange(AGENT, subject));
  });

  it('refuses a token in no tree from before its user ended every agent session, also when they end them meanwhile', async () => {
    const subject = await subjectToken('read:notes', AGENT.id);
    const endEverything = () =>
      app.dbPool.query(
        'UPDATE users SET agent_sessions_revoked_at = $1 WHERE id = $2',
        [Date.now(), userId]
      );
    const ends = 'invalid_request.subject_before_agent_sessions_ended';
    // What an end between the two looks leaves for the second.
    const locked = vi
      .spyOn(app.repositories.refreshTokens, 'lockForIssue')
      .mockImplementationOnce(async () => void (await endEverything()));

    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE', 'FAIL.agentsEnded'],
        ends,
      },
      async () => httpAnswer(await exchange(AGENT, subject))
    );
    expect(locked).toHaveBeenCalledOnce();
    locked.mockRestore();

    await walk(
      {
        given: { subject: 'beforeAgentsEnded' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends,
      },
      async () => httpAnswer(await exchange(AGENT, subject))
    );
    expect(await recordedReasons()).toEqual([
      'issued_before_agent_sessions_ended',
      'issued_before_agent_sessions_ended',
    ]);
  });

  it("delegates a registered resource's scope only while the resource is open to the agent", async () => {
    const resource = defined(
      await app.repositories.protectedResources.create(realmId, RESOURCE, {
        scopes: [
          {
            scope: 'files:read',
            text: { en: 'Read your files' },
            sensitive: false,
          },
        ],
        anyClient: false,
        clientIds: [AGENT.id],
        accessTokenSigningAlg: null,
      })
    );
    const subject = await subjectToken('files:read', [AGENT.id, RESOURCE]);

    // The agent's own list does not name files:read.
    expect(
      delegated(await exchange(AGENT, subject, { resource: RESOURCE }))
    ).toMatchObject({ aud: RESOURCE, scope: 'files:read' });
    // Nor does the agent's own client_id, kept in the audience, take it away.
    expect(delegated(await exchange(AGENT, subject))).toMatchObject({
      aud: [AGENT.id, RESOURCE],
      scope: 'files:read',
    });
    // A token that is not for the resource gets none of its scopes.
    expect(
      (await exchange(AGENT, subject, { audience: AGENT.id })).json()
    ).toMatchObject({ error: 'invalid_scope' });

    await app.repositories.protectedResources.update(
      realmId,
      resource.id,
      {
        scopes: resource.scopes,
        anyClient: false,
        clientIds: ['someone-else'],
        accessTokenSigningAlg: null,
      },
      resource.version
    );
    const closed = await exchange(AGENT, subject, { resource: RESOURCE });
    expect(closed.statusCode, closed.body).toBe(400);
    expect(closed.json()).toMatchObject({ error: 'invalid_scope' });
    expect(await recordedReasons()).toEqual([
      'scope_not_allowed_for_client',
      'scope_not_allowed_for_client',
    ]);
  });

  it("delegates for an agent registered as the guide's example says", async () => {
    const registered = await app.inject({
      method: 'POST',
      url: '/oauth/register',
      headers: { 'content-type': 'application/json' },
      payload: GUIDE_REGISTRATION,
    });
    expect(registered.statusCode, registered.body).toBe(201);
    const { client_id, client_secret, scope } = registered.json<{
      client_id: string;
      client_secret: string;
      scope?: string;
    }>();
    expect(scope).toBe('read:docs');
    const agent = { id: client_id, secret: client_secret };

    // A person's token holds more than the agent delegates, so it sends `scope`.
    const subject = await subjectToken('openid email read:docs', client_id);
    expect(
      delegated(await exchange(agent, subject, { scope: 'read:docs' }))
    ).toMatchObject({
      sub: userId,
      scope: 'read:docs',
      act: { sub: client_id },
    });
    expect((await exchange(agent, subject)).json()).toMatchObject({
      error: 'invalid_scope',
    });
  });
});
