import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  allowConsentStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  leadsToCeremonyPage,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * AN OPERATOR-LISTED PUBLIC CLI CLIENT GIVES SCRIPTS THEIR MANAGEMENT TOKENS
 * (ADR-017 Decision 12 and question 8, issue #656), end to end against real
 * Postgres and Redis.
 *
 * The operator lists the CLI client in the seed manifest, as an operator
 * runs it: a public client (`token_endpoint_auth_method` `none`) with the
 * `authorization_code` grant, a loopback redirect URI, the developer API's
 * audience and scopes, no first-party profile, and `management_api_access`.
 *
 * - The code flow with PKCE on a random loopback port (RFC 8252 §7.3), with
 *   the developer API's audience as its `resource`, shows the consent screen
 *   on first use, as for any third-party client, and at every sign-in after
 *   it: a remembered decision never gives a public loopback client a
 *   management token unasked (draft-ietf-oauth-v2-1@17 §7.3.1). It yields a
 *   token the management API takes: `/api/clients`, the developer API and a
 *   dynamic registration's attribution.
 * - The same client without the flag gets a token `assertManagementToken`
 *   refuses, and so does the listed one once the operator takes it off. The
 *   developer API's own guard reads the audience, which only an operator
 *   lists on a client, not the flag: it takes both.
 * - Dynamic registration, CIMD and the developer API cannot set the flag:
 *   whatever the request or the document says, the row holds NULL, and the
 *   database refuses the flag on such a row.
 *
 * The CIMD document is served by a fixture server on a public address of the
 * fixture network, which replaces only the production egress client's two
 * network edges, as the MCP quickstart suite does. Locally the suite skips
 * when no Docker daemon is reachable; on CI it fails (`requireDockerOrSkip`).
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

// The production client's network edges: the fixture network while a test
// sets one, the real ones otherwise.
vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const real = actual['NODE_TRANSPORT'] as EgressTransport;
    const current = (): EgressTransport => network.current ?? real;
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

/** Keys this suite sets that the harness does not clear between boots. */
const SUITE_KEYS = [
  'CIMD_ENABLED',
  'AUTHORIZE_RATE_LIMIT',
  'AUTHORIZE_RATE_LIMIT_LENIENT',
  'REGISTRATION_RATE_LIMIT',
  'REGISTER_CLIENT_RATE_LIMIT',
  'LOGIN_RATE_LIMIT',
  'TOKEN_RATE_LIMIT',
] as const;

const AUTH_SERVER = path.resolve(__dirname, '../..');
const TSX_CLI = createRequire(path.join(AUTH_SERVER, 'package.json')).resolve(
  'tsx/cli'
);

const EMAIL = 'cli-developer@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';
const SCOPE = 'openid qauth:developer:read qauth:developer:write';

/** The operator-listed CLI client, and its twin the operator did not list. */
const CLI_ID = 'qauth-cli';
const UNLISTED_ID = 'other-cli';
/** Registered with no port: the client listens on whatever port it gets. */
const LOOPBACK_CALLBACK = 'http://127.0.0.1/callback';

/** The CLI client's seed-manifest entry, as the operator docs write it. */
function cliEntry(clientId: string, listed: boolean): Record<string, unknown> {
  return {
    client_id: clientId,
    name: listed ? 'QAuth CLI' : 'Another CLI',
    grant_types: ['authorization_code'],
    token_endpoint_auth_method: 'none',
    redirect_uris: [LOOPBACK_CALLBACK],
    scopes: ['openid', 'qauth:developer:read', 'qauth:developer:write'],
    audience: [DEVELOPER_AUDIENCE],
    ...(listed ? { management_api_access: true } : {}),
  };
}

/** What a request or a document might try to set: both spellings of the flag. */
const LISTING_MEMBERS = {
  management_api_access: true,
  managementApiAccess: true,
};

/** A CIMD client: an HTTPS URL that serves its metadata document. */
const CIMD_HOST = 'cli.egress.test';
const CIMD_CLIENT_ID = `https://${CIMD_HOST}/oauth/client.json`;
/** A public address, as the CIMD fetch (`source: client`) requires. */
const CIMD_ADDRESS = '93.184.215.45';
const CIMD_CALLBACK = 'https://cli.example.com/oauth/callback';

/** A port the client might be given: the dynamic range (RFC 6335 §6). */
function randomLoopbackPort(): number {
  return 49152 + Math.floor(Math.random() * (65535 - 49152));
}

describe('an operator-listed public CLI client for scripted management tokens (#656, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let net: FixtureNetwork | undefined;
  let documentHost: FixtureServer;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    net = await createFixtureNetwork();
    documentHost = await net.serve(CIMD_ADDRESS, () => undefined);
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      CIMD_ENABLED: 'true',
      // Several sign-ins, authorizations, registrations and token requests
      // from one address.
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      REGISTRATION_RATE_LIMIT: '100',
      REGISTER_CLIENT_RATE_LIMIT: '100',
      LOGIN_RATE_LIMIT: '100',
      TOKEN_RATE_LIMIT: '1000',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await net?.close();
    await infra?.teardown();
    for (const key of SUITE_KEYS) delete process.env[key];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  afterEach(() => {
    network.current = undefined;
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** Run the seed script as an operator runs it, against the suite's database. */
  async function runSeed(
    manifest: Record<string, unknown>,
    args: readonly string[] = []
  ): Promise<{ code: number | null; stdout: string; stderr: string }> {
    if (!infra) throw new Error('infrastructure not started');
    const dir = mkdtempSync(path.join(tmpdir(), 'qauth-seed-'));
    const file = path.join(dir, 'manifest.json');
    writeFileSync(file, JSON.stringify(manifest));
    try {
      const child = spawn(
        process.execPath,
        [TSX_CLI, 'src/seed-oauth-clients.ts', `--manifest=${file}`, ...args],
        {
          cwd: AUTH_SERVER,
          env: {
            PATH: process.env['PATH'] ?? '',
            DATABASE_URL: infra.postgres.connectionString,
          },
          stdio: ['ignore', 'pipe', 'pipe'],
        }
      );
      let stdout = '';
      let stderr = '';
      child.stdout.on(
        'data',
        (chunk: Buffer) => (stdout += chunk.toString('utf8'))
      );
      child.stderr.on(
        'data',
        (chunk: Buffer) => (stderr += chunk.toString('utf8'))
      );
      const code = await new Promise<number | null>((resolve, reject) => {
        child.on('error', reject);
        child.on('close', resolve);
      });
      return { code, stdout, stderr };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  /** The operator lists the CLI client and its unlisted twin. */
  async function seedCliClients(): Promise<void> {
    const seeded = await runSeed({
      realm: E2E_REALM_NAME,
      clients: [cliEntry(CLI_ID, true), cliEntry(UNLISTED_ID, false)],
    });
    expect(seeded.code, `${seeded.stdout}\n${seeded.stderr}`).toBe(0);
  }

  async function listingOf(
    clientId: string
  ): Promise<boolean | null | undefined> {
    const { rows } = await app().dbPool.query<{
      management_api_access: boolean | null;
    }>('SELECT management_api_access FROM oauth_clients WHERE client_id = $1', [
      clientId,
    ]);
    return rows[0]?.management_api_access;
  }

  /** List a client by hand, as if a write path had let the flag through. */
  async function listByHand(
    clientId: string
  ): Promise<{ code?: string; constraint?: string }> {
    return app()
      .dbPool.query(
        'UPDATE oauth_clients SET management_api_access = true WHERE client_id = $1',
        [clientId]
      )
      .then(
        () => ({}),
        (error: { code?: string; constraint?: string }) => error
      );
  }

  const REFUSED_BY_THE_CHECK = {
    code: '23514',
    constraint: 'oauth_clients_management_api_access_operator_only',
  };

  /** A signed-in developer: the account's id and the browser session's cookie. */
  async function signedInDeveloper(): Promise<{
    userId: string;
    cookie: string;
  }> {
    const userId = await registerPasswordAccount(app(), EMAIL);
    const jar = await signInWithPassword(app(), EMAIL);
    return { userId, cookie: jar.header() as string };
  }

  function authorizeRequest(
    cookie: string,
    clientId: string,
    redirectUri: string,
    challenge: string,
    extra: Readonly<Record<string, string>> = {}
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirectUri,
        scope: SCOPE,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'cli-state',
        ...extra,
      }).toString()}`,
      headers: { cookie },
    });
  }

  /**
   * The CLI's sign-in as a script runs it: a loopback listener on a random
   * port, the browser through `/oauth/authorize` with the developer API's
   * audience as the `resource` (a client's default audience never names
   * one of QAuth's own APIs) and the consent screen when it shows, and the
   * code redeemed with the verifier, no secret.
   */
  async function cliSignIn(
    cookie: string,
    clientId: string
  ): Promise<{ consentShown: boolean; accessToken: string; port: number }> {
    const port = randomLoopbackPort();
    const redirectUri = `http://127.0.0.1:${port}/callback`;
    const pkce = pkcePair();
    const response = await authorizeRequest(
      cookie,
      clientId,
      redirectUri,
      pkce.challenge,
      {
        resource: DEVELOPER_AUDIENCE,
      }
    );
    expect(response.statusCode, response.body).toBe(302);
    let location = response.headers['location'] as string;
    const consentShown = leadsToCeremonyPage(response);
    if (consentShown)
      location = await allowConsentStep(app(), cookie, response);

    // The browser lands on the client's own listener, port included.
    const callback = new URL(location);
    expect(`${callback.origin}${callback.pathname}`).toBe(
      `http://127.0.0.1:${port}/callback`
    );
    expect(callback.searchParams.get('state')).toBe('cli-state');
    const code = callback.searchParams.get('code');
    expect(code, location).toMatch(/.+/);

    const token = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code: code as string,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(token.statusCode, token.body).toBe(200);
    return {
      consentShown,
      accessToken: token.json<{ access_token: string }>().access_token,
      port,
    };
  }

  function bearer(token: string): Record<string, string> {
    return { authorization: `Bearer ${token}` };
  }

  it('lists the CLI client as the operator seeds it: public, loopback, not first party', async () => {
    await seedCliClients();
    const { rows } = await app().dbPool.query<Record<string, unknown>>(
      `SELECT client_id, token_endpoint_auth_method, grant_types, redirect_uris, audience,
              first_party_profile, management_api_access
         FROM oauth_clients WHERE client_id = ANY($1) ORDER BY client_id`,
      [[CLI_ID, UNLISTED_ID]]
    );
    const row = (clientId: string, listed: boolean | null) => ({
      client_id: clientId,
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code'],
      redirect_uris: [LOOPBACK_CALLBACK],
      audience: [DEVELOPER_AUDIENCE],
      first_party_profile: null,
      management_api_access: listed,
    });
    expect(rows).toEqual([row(UNLISTED_ID, null), row(CLI_ID, true)]);
  });

  it('gives a script a management token through the code flow with PKCE on a random loopback port, after the consent screen', async () => {
    await seedCliClients();
    const { userId, cookie } = await signedInDeveloper();

    // First use: the consent screen, as for any third-party client.
    const first = await cliSignIn(cookie, CLI_ID);
    expect(first.consentShown).toBe(true);
    const claims = decodeJwtClaims(first.accessToken);
    expect(claims).toMatchObject({
      client_id: CLI_ID,
      aud: DEVELOPER_AUDIENCE,
      sub: userId,
    });
    expect(String(claims['scope']).split(' ')).toEqual(
      expect.arrayContaining(['qauth:developer:read', 'qauth:developer:write'])
    );
    expect(claims['act']).toBeUndefined();

    // The management API takes it: the deprecated `/api/*` routes, the
    // developer API, and a dynamic registration's attribution.
    const listed = await app().inject({
      method: 'GET',
      url: '/api/clients',
      headers: bearer(first.accessToken),
    });
    expect(listed.statusCode, listed.body).toBe(200);
    const developerApi = await app().inject({
      method: 'GET',
      url: '/developer/v1-rc.1/clients',
      headers: bearer(first.accessToken),
    });
    expect(developerApi.statusCode, developerApi.body).toBe(200);
    const registered = await app().inject({
      method: 'POST',
      url: '/oauth/register',
      headers: bearer(first.accessToken),
      payload: {
        client_name: 'From a script',
        redirect_uris: ['https://app.example.com/cb'],
      },
    });
    expect(registered.statusCode, registered.body).toBe(201);
    const { rows } = await app().dbPool.query<{ developer_id: string | null }>(
      'SELECT developer_id FROM oauth_clients WHERE client_id = $1',
      [registered.json<{ client_id: string }>().client_id]
    );
    expect(rows).toEqual([{ developer_id: userId }]);

    // The decision was remembered, and still the next sign-in, on a port of
    // its own, shows the screen: any program on the machine can name the
    // client and a loopback port (draft-ietf-oauth-v2-1@17 §7.3.1).
    const second = await cliSignIn(cookie, CLI_ID);
    expect(second.consentShown).toBe(true);
    const { rows: remembered } = await app().dbPool.query(
      `SELECT 1 FROM oauth_consents c JOIN oauth_clients o ON o.id = c.oauth_client_id
        WHERE o.client_id = $1 AND c.user_id = $2 AND c.revoked_at IS NULL`,
      [CLI_ID, userId]
    );
    expect(remembered).toHaveLength(1);
    // So `prompt=none` cannot get a code without the user either.
    const silent = await authorizeRequest(
      cookie,
      CLI_ID,
      `http://127.0.0.1:${randomLoopbackPort()}/callback`,
      pkcePair().challenge,
      { resource: DEVELOPER_AUDIENCE, prompt: 'none' }
    );
    expect(silent.statusCode, silent.body).toBe(302);
    const silentCallback = new URL(silent.headers['location'] as string);
    expect(silentCallback.searchParams.get('error')).toBe('consent_required');
    expect(silentCallback.searchParams.get('code')).toBeNull();
    const again = await app().inject({
      method: 'GET',
      url: '/api/clients',
      headers: bearer(second.accessToken),
    });
    expect(again.statusCode, again.body).toBe(200);
  });

  it('refuses the token of a public client the operator did not list', async () => {
    await seedCliClients();
    const { cookie } = await signedInDeveloper();

    const { consentShown, accessToken } = await cliSignIn(cookie, UNLISTED_ID);
    expect(consentShown).toBe(true);
    expect(decodeJwtClaims(accessToken)).toMatchObject({
      client_id: UNLISTED_ID,
      aud: DEVELOPER_AUDIENCE,
    });

    const listed = await app().inject({
      method: 'GET',
      url: '/api/clients',
      headers: bearer(accessToken),
    });
    expect(listed.statusCode, listed.body).toBe(401);
    expect(listed.json<{ code: string; detail: string }>()).toMatchObject({
      code: 'invalid_access_token',
    });
    expect(String(listed.headers['www-authenticate'])).toContain(
      'error="invalid_token"'
    );
    const registered = await app().inject({
      method: 'POST',
      url: '/oauth/register',
      headers: bearer(accessToken),
      payload: {
        client_name: 'Not attributed',
        redirect_uris: ['https://app.example.com/cb'],
      },
    });
    expect(registered.statusCode, registered.body).toBe(401);

    // The developer API's guard reads the audience, which only an operator
    // lists on a client, not the flag (the docs say so).
    const developerApi = await app().inject({
      method: 'GET',
      url: '/developer/v1-rc.1/clients',
      headers: bearer(accessToken),
    });
    expect(developerApi.statusCode, developerApi.body).toBe(200);

    // It is a public client on a loopback redirect too, so its next sign-in
    // asks again as well (draft-ietf-oauth-v2-1@17 §7.3.1), listed or not.
    expect((await cliSignIn(cookie, UNLISTED_ID)).consentShown).toBe(true);
  });

  it('refuses the listed client’s tokens once the operator takes it off the list', async () => {
    await seedCliClients();
    const { cookie } = await signedInDeveloper();
    const { accessToken } = await cliSignIn(cookie, CLI_ID);

    const unlisted = await runSeed(
      { realm: E2E_REALM_NAME, clients: [cliEntry(CLI_ID, false)] },
      ['--sync']
    );
    expect(unlisted.code, `${unlisted.stdout}\n${unlisted.stderr}`).toBe(0);
    expect(await listingOf(CLI_ID)).toBeNull();

    const listed = await app().inject({
      method: 'GET',
      url: '/api/clients',
      headers: bearer(accessToken),
    });
    expect(listed.statusCode, listed.body).toBe(401);
  });

  it('dynamic registration writes no listing, and the database refuses one on its row', async () => {
    const registered = await app().inject({
      method: 'POST',
      url: '/oauth/register',
      payload: {
        client_name: 'Claims to be a CLI',
        redirect_uris: ['https://app.example.com/callback'],
        ...LISTING_MEMBERS,
      },
    });
    expect(registered.statusCode, registered.body).toBe(201);
    const clientId = registered.json<{ client_id: string }>().client_id;

    expect(await listingOf(clientId)).toBeNull();
    expect(await listByHand(clientId)).toMatchObject(REFUSED_BY_THE_CHECK);
  });

  it('the developer API cannot set the listing, on create or on update', async () => {
    await seedCliClients();
    const { cookie } = await signedInDeveloper();
    const { accessToken } = await cliSignIn(cookie, CLI_ID);

    // The developer API refuses a member it does not name.
    const refusedCreate = await app().inject({
      method: 'POST',
      url: '/developer/v1-rc.1/clients',
      headers: bearer(accessToken),
      payload: {
        client_name: 'Mine',
        redirect_uris: ['https://app.example.com/callback'],
        ...LISTING_MEMBERS,
      },
    });
    expect(refusedCreate.statusCode, refusedCreate.body).toBe(400);

    // Its deprecated alias drops it.
    const created = await app().inject({
      method: 'POST',
      url: '/api/clients',
      headers: bearer(accessToken),
      payload: {
        name: 'Mine',
        redirectUris: ['https://app.example.com/callback'],
        ...LISTING_MEMBERS,
      },
    });
    expect(created.statusCode, created.body).toBe(201);
    const { id, clientId } = created.json<{ id: string; clientId: string }>();
    expect(await listingOf(clientId)).toBeNull();

    const renamed = await app().inject({
      method: 'PATCH',
      url: `/api/clients/${id}`,
      headers: bearer(accessToken),
      payload: { name: 'Renamed', ...LISTING_MEMBERS },
    });
    expect(renamed.statusCode, renamed.body).toBe(200);
    const read = await app().inject({
      method: 'GET',
      url: `/developer/v1-rc.1/clients/${id}`,
      headers: bearer(accessToken),
    });
    expect(read.statusCode, read.body).toBe(200);
    const patched = await app().inject({
      method: 'PATCH',
      url: `/developer/v1-rc.1/clients/${id}`,
      headers: {
        ...bearer(accessToken),
        'content-type': 'application/merge-patch+json',
        'if-match': read.headers['etag'] as string,
      },
      payload: { client_name: 'Renamed again', ...LISTING_MEMBERS },
    });
    expect(patched.statusCode, patched.body).toBe(400);
    expect(await listingOf(clientId)).toBeNull();

    // And the database refuses the flag on a developer's row, whatever path
    // tried to write it.
    expect(await listByHand(clientId)).toMatchObject(REFUSED_BY_THE_CHECK);
  });

  it('a CIMD document cannot list its client, and the database refuses the flag on a CIMD row', async () => {
    if (net === undefined) throw new Error('fixture network not started');
    net.dns.clear();
    net.dns.set(CIMD_HOST, [CIMD_ADDRESS]);
    documentHost.handler = (_req, _body, res) => {
      res.writeHead(200, {
        'content-type': 'application/json',
        'cache-control': 'max-age=600',
      });
      res.end(
        JSON.stringify({
          client_id: CIMD_CLIENT_ID,
          client_name: 'A CLI by its document',
          redirect_uris: [CIMD_CALLBACK],
          grant_types: ['authorization_code'],
          token_endpoint_auth_method: 'none',
          ...LISTING_MEMBERS,
        })
      );
    };
    network.current = net.transport;
    const { cookie } = await signedInDeveloper();

    // The authorization request resolves the document and stores the client.
    const response = await authorizeRequest(
      cookie,
      CIMD_CLIENT_ID,
      CIMD_CALLBACK,
      pkcePair().challenge
    );
    expect(response.statusCode, response.body).toBe(302);
    const { rows } = await app().dbPool.query<{
      registration_type: string | null;
    }>(
      `SELECT metadata->>'registrationType' AS registration_type
         FROM oauth_clients WHERE client_id = $1`,
      [CIMD_CLIENT_ID]
    );
    expect(rows).toEqual([{ registration_type: 'cimd' }]);

    expect(await listingOf(CIMD_CLIENT_ID)).toBeNull();
    expect(await listByHand(CIMD_CLIENT_ID)).toMatchObject(
      REFUSED_BY_THE_CHECK
    );
  });

  it('the database keeps the flag on the CLI client of ADR-017 question 8: no first-party profile, only the browser’s grants', async () => {
    await seedCliClients();
    const byHand = (
      sql: string
    ): Promise<{ code?: string; constraint?: string }> =>
      app()
        .dbPool.query(sql, [CLI_ID])
        .then(
          () => ({}),
          (error: { code?: string; constraint?: string }) => error
        );

    // A grant that mints its tokens without the user at the browser.
    expect(
      await byHand(
        `UPDATE oauth_clients SET grant_types = '["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]'::jsonb WHERE client_id = $1`
      )
    ).toMatchObject(REFUSED_BY_THE_CHECK);
    // A first-party profile, whose waiver would stand for the user's consent.
    expect(
      await byHand(
        `UPDATE oauth_clients SET first_party_profile = 'web_redirect', first_party_reason = 'Our own CLI.',
                token_endpoint_auth_method = 'private_key_jwt' WHERE client_id = $1`
      )
    ).toMatchObject(REFUSED_BY_THE_CHECK);
    // Without the code grant, which a realm file's entry needs with the flag,
    // so the realm's export would refuse the row.
    expect(
      await byHand(
        `UPDATE oauth_clients SET grant_types = '["refresh_token"]'::jsonb, response_types = '[]'::jsonb WHERE client_id = $1`
      )
    ).toMatchObject(REFUSED_BY_THE_CHECK);
    // The refresh grant is the browser sign-in's own.
    expect(
      await byHand(
        `UPDATE oauth_clients SET grant_types = '["authorization_code", "refresh_token"]'::jsonb WHERE client_id = $1`
      )
    ).toEqual({});
    expect(await listingOf(CLI_ID)).toBe(true);
  });

  it('the database refuses the flag on an agent', async () => {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    await app().repositories.oauthClients.create({
      realmId: realm.id,
      clientId: 'an-agent',
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'none',
      name: 'An agent',
      redirectUris: [LOOPBACK_CALLBACK],
      scopes: [],
      grantTypes: ['authorization_code'],
      requirePkce: true,
      isAgent: true,
      provisionedByOperator: true,
    });
    expect(await listByHand('an-agent')).toMatchObject(REFUSED_BY_THE_CHECK);
  });
});
