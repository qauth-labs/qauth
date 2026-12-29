import '../config';

import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  inject,
  it,
} from 'vitest';

import { CookieJar } from '../helpers/browser';
import { Deployment, ISSUER } from '../helpers/compose';
import {
  type Account,
  type Authorization,
  authorize,
  type AuthorizeOptions,
  type Client,
  createClient,
  discovery,
  exchangeCode,
  managementToken,
  newVerifiedAccount,
  pathOf,
  registerClient,
  SCOPE,
  tokenRequest,
  tokensOf,
} from '../helpers/flow';
import { call, excerpt, header } from '../helpers/http';
import { asJwks, type Jwks, verifyWithJwks } from '../helpers/jwt';

/**
 * The authorization code flow as people and clients run it on the reference
 * distributed deployment (#709; ADR-019 Decisions 5 and 6): every request goes
 * through the proxy, the sign-in and the consent are the ceremony app's pages,
 * and the browser runs no JavaScript.
 *
 * - a person signs in, consents, and the client exchanges the code;
 * - a person the browser already knows sees no page, unless the client is an
 *   agent, or the request asks for a fresh sign-in or a wider grant;
 * - an MCP client registers itself, names its resource and gets a token for it;
 * - no variant of a `/ui/` path reaches the auth server.
 */

const context = inject('distributedE2e');

/**
 * A scope that changes something: dangerous to the server's step-up gate.
 * `compose.e2e.yml` puts it on the realm's list of scopes a client may ask for.
 */
const DANGEROUS_SCOPE = 'write:notes';

/**
 * How long a sign-in counts as fresh for `prompt=login` and a dangerous scope
 * (the realm's `signIn.stepUp.freshSignInSeconds`, two minutes by default), with a margin.
 */
const STALE_AFTER_MS = 2 * 60_000 + 5_000;

describe.skipIf(context.skip !== null)(
  'the authorization code flow through the proxy',
  () => {
    let running: Deployment | undefined;
    const deployment = (): Deployment => {
      if (running === undefined)
        throw new Error('The deployment did not start');
      return running;
    };

    let account: Account;
    let developerToken: string;
    let client: Client;
    let jwks: Jwks;

    beforeAll(async () => {
      running = await Deployment.start({
        project: `qauth-e2e-sign-in-${randomBytes(3).toString('hex')}`,
        overlays: ['compose.e2e.yml'],
        networkPrefix:
          process.env['QAUTH_E2E_SIGN_IN_NETWORK_PREFIX'] ?? '10.231.92',
        images: context.images,
      });
      const proxy = running.proxy();
      account = await newVerifiedAccount(proxy, running.mailUrl());
      developerToken = await managementToken(proxy, account);
      client = await createClient(proxy, developerToken, [
        ...SCOPE.split(' '),
        DANGEROUS_SCOPE,
      ]);
      const { document } = await discovery(proxy);
      const published = await call(proxy, pathOf(document, 'jwks_uri'));
      jwks = asJwks('the JWKS at the proxy', JSON.parse(published.text));
    }, 30 * 60_000);

    afterEach(async ({ task }) => {
      if (task.result?.state === 'fail' && running !== undefined) {
        console.error(
          `The deployment's logs after "${task.name}":\n${await running.logs()}`
        );
      }
    }, 120_000);

    afterAll(async () => {
      await running?.remove();
    }, 5 * 60_000);

    /** The flow with every request through the proxy. */
    function throughProxy(
      options: Omit<AuthorizeOptions, 'web' | 'proxy' | 'client'> & {
        readonly client?: Client;
      }
    ): Promise<Authorization> {
      const proxy = deployment().proxy();
      return authorize({ client, ...options, web: proxy, proxy });
    }

    /** The ID token's and the access token's claims, for a code of {@link client}. */
    async function claimsOf(authorization: Authorization, of: Client = client) {
      const tokens = tokensOf(
        'the code exchange',
        await exchangeCode(deployment().proxy(), of, authorization)
      );
      return {
        tokens,
        idToken: verifyWithJwks(tokens.idToken, jwks).claims,
        accessToken: verifyWithJwks(tokens.accessToken, jwks).claims,
      };
    }

    /** A browser signed in as {@link account} that allowed {@link client}, and when it signed in. */
    async function signedInBrowser(): Promise<{
      readonly jar: CookieJar;
      readonly at: number;
    }> {
      const jar = new CookieJar();
      const first = await throughProxy({ jar, account });
      expect(first.signedIn, first.trail.join(' → ')).toBe(true);
      return { jar, at: Date.now() };
    }

    const scopesOf = (claims: Readonly<Record<string, unknown>>) =>
      String(claims['scope']).split(' ');

    it('signs a person in and asks for their consent on the ceremony app’s pages, and the client gets its tokens', async () => {
      const authorization = await throughProxy({
        jar: new CookieJar(),
        account,
      });

      expect(authorization.pages).toEqual([
        'identifier',
        'password',
        'consent',
      ]);
      expect(authorization.iss).toBe(ISSUER);
      // The browser saw the ceremony app's pages, and posted to the auth server alone.
      const posts = authorization.trail.filter((request) =>
        request.startsWith('POST ')
      );
      expect(posts).toHaveLength(3);
      for (const post of posts) {
        expect(post).toMatch(
          /^POST \/interaction\/v1-rc\.0\/[A-Za-z0-9_-]+\/answer$/
        );
      }

      const { tokens, idToken, accessToken } = await claimsOf(authorization);
      expect(idToken['iss']).toBe(ISSUER);
      expect(idToken['aud']).toBe(client.clientId);
      expect(idToken['amr']).toEqual(['pwd']);
      expect(accessToken['sub']).toBe(idToken['sub']);
      expect(scopesOf(accessToken).sort()).toEqual(SCOPE.split(' ').sort());

      const refreshed = await tokenRequest(deployment().proxy(), client, {
        grant_type: 'refresh_token',
        refresh_token: tokens.refreshToken,
      });
      expect(refreshed.status, excerpt(refreshed.text)).toBe(200);
    });

    it('shows no page to a returning person: the session and the remembered consent answer', async () => {
      const { jar } = await signedInBrowser();
      const again = await throughProxy({ jar });
      expect(again.pages).toEqual([]);
      expect(again.trail).toEqual(['GET /oauth/authorize']);
      await claimsOf(again);
    });

    it('asks again for the consent the person did not remember, and not for the password', async () => {
      const jar = new CookieJar();
      const other = await createClient(deployment().proxy(), developerToken);
      const first = await throughProxy({
        jar,
        account,
        client: other,
        remember: false,
      });
      expect(first.pages).toEqual(['identifier', 'password', 'consent']);
      const again = await throughProxy({ jar, client: other });
      expect(again.pages).toEqual(['consent']);
    });

    it('asks a returning person about an agent every time, remembered or not (ADR-015 Decision 11)', async () => {
      const agent = await registerClient(
        deployment().proxy(),
        {
          client_name: 'Distributed test agent',
          scope: 'openid email',
          is_agent: true,
        },
        developerToken
      );
      const jar = new CookieJar();
      const parameters = { scope: 'openid email' };
      const first = await throughProxy({
        jar,
        account,
        client: agent,
        parameters,
      });
      expect(first.pages).toEqual(['identifier', 'password', 'consent']);
      expect(first.consentPage).toContain('data-agent');

      const again = await throughProxy({ jar, client: agent, parameters });
      expect(again.pages).toEqual(['consent']);
      await claimsOf(again, agent);
    });

    describe('step-up', () => {
      it('signs a person in again once their sign-in is older than max_age, and the new one is in the ID token', async () => {
        const { jar } = await signedInBrowser();
        const before = (await claimsOf(await throughProxy({ jar }))).idToken;

        await delay(3_000);
        const stepUp = await throughProxy({
          jar,
          account,
          parameters: { max_age: '1' },
        });
        expect(stepUp.signedIn, stepUp.trail.join(' → ')).toBe(true);
        // The consent they remembered still stands.
        expect(stepUp.consented).toBe(false);

        const after = (await claimsOf(stepUp)).idToken;
        expect(Number(after['auth_time'])).toBeGreaterThan(
          Number(before['auth_time'])
        );
        expect(after['sub']).toBe(before['sub']);
      });

      it('asks for consent to a dangerous scope, marked as one, and on an older sign-in for the password first; prompt=login asks for it too', async () => {
        const { jar, at } = await signedInBrowser();
        const other = await signedInBrowser();
        const parameters = { scope: `${SCOPE} ${DANGEROUS_SCOPE}` };

        // A wider grant than the remembered one, on a fresh sign-in.
        const wider = await throughProxy({ jar, parameters });
        expect(wider.pages).toEqual(['consent']);
        expect(wider.consentPage).toMatch(
          new RegExp(
            `<li[^>]*data-scope="${DANGEROUS_SCOPE}"[^>]*data-dangerous`
          )
        );
        expect(scopesOf((await claimsOf(wider)).accessToken)).toContain(
          DANGEROUS_SCOPE
        );

        await delay(
          Math.max(0, Math.max(at, other.at) + STALE_AFTER_MS - Date.now())
        );
        const stale = await throughProxy({ jar, account, parameters });
        expect(stale.signedIn, stale.trail.join(' → ')).toBe(true);
        expect(scopesOf((await claimsOf(stale)).accessToken)).toContain(
          DANGEROUS_SCOPE
        );

        // The remembered scopes alone need no page on that same old sign-in.
        expect((await throughProxy({ jar: other.jar })).pages).toEqual([]);
        const login = await throughProxy({
          jar: other.jar,
          account,
          parameters: { prompt: 'login' },
        });
        expect(login.signedIn, login.trail.join(' → ')).toBe(true);
      }, 300_000);
    });

    it('lets an MCP client register itself, name its resource and get a token for that resource alone', async () => {
      const proxy = deployment().proxy();
      // The client starts at the authorization server's metadata (RFC 8414).
      const metadata = await call(
        proxy,
        '/.well-known/oauth-authorization-server'
      );
      expect(metadata.status, excerpt(metadata.text)).toBe(200);
      const document = JSON.parse(metadata.text) as Record<string, unknown>;
      expect(pathOf(document, 'registration_endpoint')).toBe('/oauth/register');
      expect(document['code_challenge_methods_supported']).toContain('S256');

      const mcp = await registerClient(proxy, {
        client_name: 'Distributed test MCP client',
        scope: 'openid email',
      });
      const resource = 'https://mcp.example.com/mcp';
      const authorization = await throughProxy({
        jar: new CookieJar(),
        account,
        client: mcp,
        parameters: { scope: 'openid email', resource },
      });
      expect(authorization.pages).toEqual([
        'identifier',
        'password',
        'consent',
      ]);
      expect(authorization.consentPage).toContain(resource);

      const reply = await exchangeCode(proxy, mcp, authorization, { resource });
      const tokens = tokensOf('the MCP client’s code exchange', reply);
      const { claims } = verifyWithJwks(tokens.accessToken, jwks);
      expect([claims['aud']].flat()).toEqual([resource]);
      expect(claims['client_id']).toBe(mcp.clientId);

      // PKCE (S256) binds the code: the same request with another verifier is refused.
      const second = await throughProxy({
        jar: new CookieJar(),
        account,
        client: mcp,
        parameters: { scope: 'openid email', resource },
      });
      const refused = await exchangeCode(proxy, mcp, second, {
        resource,
        code_verifier: randomBytes(32).toString('base64url'),
      });
      expect(refused.status, excerpt(refused.text)).toBe(400);
    });

    /**
     * ADR-019 Decision 5: the proxy routes `/ui/*` on the normalised path, and
     * the auth server answers no `/ui/*` path itself. A variant that normalises
     * to `/ui/login` goes to the ceremony app, which has no such page; the
     * others are refused by the proxy.
     */
    it('answers every variant of a /ui/ path with 404, and none reaches the auth server', async () => {
      const proxy = deployment().proxy();
      const marker = randomBytes(8).toString('hex');
      const jar = (await signedInBrowser()).jar;
      const variants = [
        // The ceremony app's: `/ui/login` once normalised.
        '/ui/login',
        '//ui/login',
        '/ui/../ui/login',
        '/ui//login',
        '/oauth/../ui/login',
        '/%75i/login',
        '/%2E/ui/login',
        // The proxy's own refusals.
        '/UI/login',
        '/Ui/login',
        '/%55I/login',
        '/ui%2flogin',
        '/ui%2Flogin',
        '/ui%5Clogin',
        '/ui\\login',
        '/ui;x/login',
        '/ui',
        '/UI',
        // Pages the auth server once served itself.
        '/ui/consent',
        '/ui/resume/x',
      ];
      for (const [index, path] of variants.entries()) {
        for (const method of ['GET', 'POST']) {
          const reply = await call(
            proxy,
            `${path}?probe=${marker}-variant-${index}`,
            {
              method,
              headers: {
                cookie: jar.header() ?? '',
                ...(method === 'POST'
                  ? {
                      origin: ISSUER,
                      'content-type': 'application/x-www-form-urlencoded',
                    }
                  : {}),
              },
              ...(method === 'POST'
                ? { body: 'email=a%40example.com&password=x' }
                : {}),
            }
          );
          const label = `${method} ${path}`;
          // The ceremony app answers a page's address to GET alone.
          expect(method === 'GET' ? [404] : [404, 405], label).toContain(
            reply.status
          );
          expect(reply.headers['set-cookie'], label).toBeUndefined();
          // The auth server's own 404 is JSON; the proxy's and the app's are not.
          expect(header(reply, 'content-type') ?? '', label).not.toMatch(
            /json/
          );
        }
      }

      // The nodes log each request they get, its query with it. The controls,
      // sent after the variants to a web and to an api path, show that they do.
      await call(proxy, `/oauth/authorize?probe=${marker}-control-web`);
      await call(
        proxy,
        `/.well-known/openid-configuration?probe=${marker}-control-api`
      );
      const nodeLogs = () =>
        deployment().logs(['web-1', 'web-2', 'api-1', 'api-2'], 5_000);
      let logs = '';
      await deployment().waitFor(
        'the control requests in the nodes’ logs',
        async () => {
          logs = await nodeLogs();
          return (
            logs.includes(`${marker}-control-web`) &&
            logs.includes(`${marker}-control-api`)
          );
        },
        30_000
      );
      expect(logs).not.toContain(`${marker}-variant-`);
    });
  }
);
