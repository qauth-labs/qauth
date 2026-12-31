import '../config';

import { generateKeyPairSync, randomBytes } from 'node:crypto';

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
  authorize,
  type Client,
  createClient,
  discovery,
  exchangeCode,
  managementToken,
  newVerifiedAccount,
  pathOf,
  tokenRequest,
  type Tokens,
  tokensOf,
} from '../helpers/flow';
import { call, type Endpoint, excerpt, jsonObject } from '../helpers/http';
import { asJwks, type Jwks, verifyWithJwks } from '../helpers/jwt';

/**
 * The reference distributed deployment end to end (#543, ADR-019 Decisions 8
 * and 9): deploy/reference/distributed/docker-compose.yml as operators run
 * it, with one signer, two web and two api nodes behind the reference proxy,
 * and each claim the deployment makes checked from outside, through the
 * proxy, the nodes' published ports, the database and Docker.
 *
 * The tests run in order and share the deployment, the account and the
 * browser: the boot refusals run while every node is up, and the signer
 * outage runs last.
 */

const context = inject('distributedE2e');

/** The QAuth nodes, and the role each runs. */
const NODES = {
  signer: 'signer',
  'web-1': 'web',
  'web-2': 'web',
  'api-1': 'api',
  'api-2': 'api',
} as const;

/** The readiness checks each role registers (`registerRoleReadinessChecks`). */
const ROLE_CHECKS = {
  signer: ['database', 'config_digest', 'kek'],
  web: ['database', 'config_digest', 'redis'],
  api: ['database', 'config_digest', 'redis'],
} as const;

/** The signer service's routes (`SIGNER_SERVICE_PATH`). */
const SIGNER_SERVICE = '/internal/signer/v1-rc.0';

describe.skipIf(context.skip !== null)(
  'the reference distributed deployment',
  () => {
    let running: Deployment | undefined;
    const deployment = (): Deployment => {
      if (running === undefined)
        throw new Error('The deployment did not start');
      return running;
    };

    beforeAll(async () => {
      running = await Deployment.start({
        project: `qauth-e2e-deployment-${randomBytes(3).toString('hex')}`,
        overlays: ['compose.e2e.yml'],
        networkPrefix: process.env['QAUTH_E2E_NETWORK_PREFIX'] ?? '10.231.90',
        images: context.images,
      });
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

    /** The realm's id, read as the owner of the tables. */
    async function realmId(): Promise<string> {
      const result = await deployment().psql(
        'qauth',
        "SELECT id FROM realms WHERE name = 'master'"
      );
      const id = result.stdout.trim();
      expect(result.code, result.stderr).toBe(0);
      expect(id).toMatch(/^[0-9a-f-]{36}$/);
      return id;
    }

    /** The JWKS an endpoint publishes at discovery's `jwks_uri`. */
    async function publishedJwks(
      endpoint: Endpoint
    ): Promise<{ readonly body: Buffer; readonly jwks: Jwks }> {
      const { document } = await discovery(endpoint);
      const reply = await call(endpoint, pathOf(document, 'jwks_uri'));
      expect(
        reply.status,
        `the JWKS at ${endpoint.name}: ${excerpt(reply.text)}`
      ).toBe(200);
      return {
        body: reply.body,
        jwks: asJwks(`the JWKS at ${endpoint.name}`, JSON.parse(reply.text)),
      };
    }

    /** The signer's token-signing JWKS, through its internal listener, as a web node calls it. */
    async function signerJwks(): Promise<Jwks> {
      const reply = await call(
        deployment().internal('signer', 'web'),
        `${SIGNER_SERVICE}/jwks`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            realmId: await realmId(),
            purpose: 'token_signing',
          }),
        }
      );
      expect(reply.status, `the signer's getJwks: ${excerpt(reply.text)}`).toBe(
        200
      );
      return asJwks(
        "the signer's getJwks",
        jsonObject('getJwks', reply)['result']
      );
    }

    describe('readiness', () => {
      it('every node answers /ready with the checks of its role, each passing', async () => {
        for (const [service, role] of Object.entries(NODES)) {
          const reply = await call(
            deployment().node(service as keyof typeof NODES),
            '/ready'
          );
          expect(reply.status, `${service}: ${excerpt(reply.text)}`).toBe(200);
          const body = jsonObject(`/ready at ${service}`, reply);
          expect(body['status'], service).toBe('ok');
          expect(body['roles'], service).toEqual([role]);
          const checks = body['checks'] as Record<string, { status?: unknown }>;
          for (const check of ROLE_CHECKS[role]) {
            expect(checks[check]?.status, `${service}'s ${check} check`).toBe(
              'ok'
            );
          }
        }
      });

      it('the proxy passes /ready to an api node', async () => {
        const reply = await call(deployment().proxy(), '/ready');
        expect(reply.status, excerpt(reply.text)).toBe(200);
        expect(jsonObject('/ready at the proxy', reply)['roles']).toEqual([
          'api',
        ]);
      });
    });

    describe('the proxy', () => {
      it('answers 421 to a host it does not serve', async () => {
        const unknown = deployment().proxy('unknown.example.net', {
          anyName: true,
        });
        for (const path of [
          '/',
          '/oauth/authorize',
          '/.well-known/openid-configuration',
        ]) {
          expect((await call(unknown, path)).status, path).toBe(421);
        }
      });

      it("serves the interaction API's document, which only the api nodes serve", async () => {
        // Every other path under /interaction/ goes to the web nodes.
        const path = '/interaction/v1-rc.0/openapi.json';
        const reply = await call(deployment().proxy(), path);
        expect(
          reply.status,
          `${path} at the proxy: ${excerpt(reply.text)}`
        ).toBe(200);
        expect(
          jsonObject(`${path} at the proxy`, reply)['openapi'],
          path
        ).toMatch(/^3\./);
      });

      it('does not serve metrics, which a scraper reads on the internal listener', async () => {
        for (const path of ['/metrics', '/internal/metrics']) {
          expect(
            (await call(deployment().proxy(), path)).status,
            `${path} at the proxy`
          ).toBe(404);
        }
        expect(
          (await call(deployment().node('api-1'), '/metrics')).status,
          'api-1'
        ).toBe(404);

        for (const service of ['web-1', 'signer'] as const) {
          const reply = await call(
            deployment().internal(service, 'scraper'),
            '/internal/metrics'
          );
          expect(reply.status, `${service}: ${excerpt(reply.text)}`).toBe(200);
          expect(reply.text, service).toMatch(/^# (HELP|TYPE) /m);
        }
      });
    });

    describe('the networks', () => {
      it('the ceremony app reaches the web and api nodes, and not Postgres, Redis or the signer', async () => {
        // The probe works: the nodes the proxy forwards to share its network.
        for (const service of ['web-1', 'api-1']) {
          expect(
            await deployment().probe('ceremony-app', service, 3000),
            service
          ).toBe('connected');
        }
        // Neither by name nor by address, as a QAuth process on both networks
        // resolves it.
        for (const [service, port] of [
          ['postgres', 5432],
          ['redis', 6379],
          ['signer', 3443],
        ] as const) {
          expect(
            await deployment().probe('ceremony-app', service, port),
            service
          ).not.toBe('connected');
          const address = await deployment().addressOf('web-1', service);
          expect(
            await deployment().probe('ceremony-app', address, port),
            `${service} at ${address}`
          ).not.toBe('connected');
        }
      });
    });

    describe('what a container may do', () => {
      it('each QAuth process writes to /tmp alone, and has no capability and no way to gain one', async () => {
        const script = `
          const { readFileSync, writeFileSync } = require('node:fs');
          const attempt = (path) => {
            try { writeFileSync(path, ''); return 'written'; } catch (error) { return error.code; }
          };
          // The service's own process.
          const status = Object.fromEntries(
            readFileSync('/proc/1/status', 'utf8').split('\\n').map((line) => line.split(':\\t'))
          );
          console.log(JSON.stringify({
            app: attempt('/app/written-by-the-suite'),
            tmp: attempt('/tmp/written-by-the-suite'),
            capabilities: [status.CapEff, status.CapPrm, status.CapBnd].map((set) => parseInt(set, 16)),
            noNewPrivileges: status.NoNewPrivs,
          }));`;
        for (const service of [...Object.keys(NODES), 'ceremony-app']) {
          const result = await deployment().exec(service, [
            'node',
            '-e',
            script,
          ]);
          expect(result.code, `${service}: ${excerpt(result.stderr)}`).toBe(0);
          expect(JSON.parse(result.stdout), service).toEqual({
            app: 'EROFS',
            tmp: 'written',
            capabilities: [0, 0, 0],
            noNewPrivileges: '1',
          });
        }
      });
    });

    describe('keys and secrets', () => {
      it("only the signer's database user reads realm_keys", async () => {
        for (const user of ['qauth_web', 'qauth_api']) {
          const denied = await deployment().psql(
            user,
            'SELECT count(*) FROM realm_keys'
          );
          expect(denied.code, `${user}: ${denied.stdout}`).not.toBe(0);
          expect(denied.stderr, user).toMatch(/permission denied/i);
          // The same user reads the public keys: the refusal is the grant's, not a failed login.
          const published = await deployment().psql(
            user,
            'SELECT count(*) FROM realm_public_keys'
          );
          expect(published.code, `${user}: ${published.stderr}`).toBe(0);
        }
        const signer = await deployment().psql(
          'qauth_signer',
          'SELECT count(*) FROM realm_keys'
        );
        expect(signer.code, signer.stderr).toBe(0);
        expect(
          Number(signer.stdout.trim()),
          'the keys the signer created at its first boot'
        ).toBeGreaterThan(0);
      });

      it('the signer gives the cookie keys to a web certificate and refuses an api one', async () => {
        const body = JSON.stringify({ realmId: await realmId() });
        const ask = (as: 'web' | 'api') =>
          call(
            deployment().internal('signer', as),
            `${SIGNER_SERVICE}/cookie-secrets`,
            {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body,
            }
          );

        const refused = await ask('api');
        expect(refused.status, excerpt(refused.text)).toBe(403);

        const granted = await ask('web');
        // The answer holds the secrets: only its status and shape are reported.
        expect(granted.status).toBe(200);
        const result = jsonObject('getCookieSecrets', granted)['result'] as
          | { current?: { kid?: unknown } }
          | undefined;
        expect(
          typeof result?.current?.kid,
          'the current cookie key names its kid'
        ).toBe('string');
      });

      it('api refuses to boot with the KEK or a private key in its environment', async () => {
        const privateKey = generateKeyPairSync('ed25519')
          .privateKey.export({ format: 'pem', type: 'pkcs8' })
          .toString();
        for (const [variable, value] of [
          ['KEK', randomBytes(32).toString('base64')],
          ['JWT_PRIVATE_KEY', privateKey],
        ] as const) {
          const result = await deployment().runOnce('api-1', {
            [variable]: value,
          });
          const output = `${result.stdout}${result.stderr}`;
          expect(result.timedOut, `api booted with ${variable} set`).toBe(
            false
          );
          expect(result.code, `${variable}: ${excerpt(output)}`).not.toBe(0);
          expect(output, variable).toContain(
            `${variable} is set, but SERVICE_ROLES=api does not hold the signer role`
          );
        }
      });
    });

    describe('a sign-in, an authorization and the tokens, across the roles', () => {
      let account: Account;
      let client: Client;
      /**
       * The browser that signs in at web-1: it authorizes and answers each step
       * there, and reads the ceremony app's pages through the proxy.
       */
      const jar = new CookieJar();
      let tokens: Tokens;

      beforeAll(async () => {
        // The sign-up, the developer's sign-in and the client all go through the
        // proxy, which picks the web and api nodes.
        const proxy = deployment().proxy();
        account = await newVerifiedAccount(proxy, deployment().mailUrl());
        client = await createClient(
          proxy,
          await managementToken(proxy, account)
        );
      }, 120_000);

      it('a password sign-in at web-1 gives a code that api exchanges, and the tokens verify against the JWKS of every node', async () => {
        const authorization = await authorize({
          web: deployment().node('web-1'),
          proxy: deployment().proxy(),
          jar,
          client,
          account,
        });
        expect(authorization.signedIn, authorization.trail.join(' → ')).toBe(
          true
        );

        tokens = tokensOf(
          'the code exchange through the proxy',
          await exchangeCode(deployment().proxy(), client, authorization)
        );

        const sets: [string, Jwks][] = [];
        for (const endpoint of [
          deployment().node('api-1'),
          deployment().node('api-2'),
          deployment().proxy(),
        ]) {
          sets.push([endpoint.name, (await publishedJwks(endpoint)).jwks]);
        }
        sets.push(['the signer', await signerJwks()]);
        for (const [name, jwks] of sets) {
          for (const [kind, token] of [
            ['access token', tokens.accessToken],
            ['ID token', tokens.idToken],
          ] as const) {
            const { claims } = verifyWithJwks(token, jwks);
            expect(
              claims['iss'],
              `the ${kind}, verified with the JWKS of ${name}`
            ).toBe(ISSUER);
          }
        }

        const { document } = await discovery(deployment().proxy());
        const userinfo = await call(
          deployment().proxy(),
          pathOf(document, 'userinfo_endpoint'),
          {
            headers: { authorization: `Bearer ${tokens.accessToken}` },
          }
        );
        expect(userinfo.status, excerpt(userinfo.text)).toBe(200);
        expect(jsonObject('userinfo', userinfo)['email']).toBe(account.email);
      });

      it("web-2 finds the session web-1 started, from the browser's cookie", async () => {
        expect(
          jar.names().length,
          'web-1 set the session cookie'
        ).toBeGreaterThan(0);
        const authorization = await authorize({
          web: deployment().node('web-2'),
          proxy: deployment().proxy(),
          jar,
          client,
        });
        expect(authorization.signedIn).toBe(false);
        tokensOf(
          "the exchange of web-2's code",
          await exchangeCode(deployment().proxy(), client, authorization)
        );
      });

      it('discovery and the JWKS are byte-identical on every node, and through the proxy', async () => {
        const served = [
          deployment().node('api-1'),
          deployment().node('api-2'),
          deployment().proxy(),
        ];
        const documents = await Promise.all(
          served.map((endpoint) => discovery(endpoint))
        );
        const jwksBodies = await Promise.all(
          served.map((endpoint) => publishedJwks(endpoint))
        );
        const [first] = documents;
        const [firstJwks] = jwksBodies;
        expect(first?.document['issuer']).toBe(ISSUER);
        for (const [index, endpoint] of served.entries()) {
          expect(
            documents[index]?.reply.body.equals(
              first?.reply.body ?? Buffer.alloc(0)
            ),
            `discovery at ${endpoint.name}`
          ).toBe(true);
          expect(
            jwksBodies[index]?.body.equals(firstJwks?.body ?? Buffer.alloc(0)),
            `the JWKS at ${endpoint.name}`
          ).toBe(true);
        }
        // Every token-signing key the signer holds is the one the api nodes publish.
        const published = new Set(
          (firstJwks?.jwks.keys ?? []).map((key) => key.kid)
        );
        for (const key of (await signerJwks()).keys) {
          expect(
            published.has(key.kid),
            `the signer's key ${key.kid} is published`
          ).toBe(true);
        }
        // Only the api role serves them (operate/service-roles): a web node answers 404.
        for (const service of ['web-1', 'web-2'] as const) {
          for (const path of [
            '/.well-known/openid-configuration',
            pathOf(first?.document ?? {}, 'jwks_uri'),
          ]) {
            expect(
              (await call(deployment().node(service), path)).status,
              `${path} at ${service}`
            ).toBe(404);
          }
        }
      });

      it('a node started with another HYBRID_SIGNING_ENABLED refuses to boot', async () => {
        // The deployment signs hybrid tokens, as the reference compose file does
        // by default (#1195). The mode follows the switch, and both are settings
        // every node shares, so the node names both.
        const result = await deployment().runOnce('web-2', {
          HYBRID_SIGNING_ENABLED: 'false',
          SIGNING_ALGORITHM_MODE: 'ecdsa-p384',
        });
        const output = `${result.stdout}${result.stderr}`;
        expect(result.timedOut, 'the node booted').toBe(false);
        expect(result.code, excerpt(output)).not.toBe(0);
        expect(output).toMatch(
          /The configuration of this node differs from .* in [A-Z_, ]*HYBRID_SIGNING_ENABLED/
        );
      });

      it('with the signer stopped, issuance answers 503 while JWKS and userinfo work, and it recovers once the signer is back', async () => {
        const web = deployment().node('web-1');
        const proxy = deployment().proxy();
        const pending = await authorize({ web, proxy, jar, client });

        await deployment().stop('signer');
        try {
          const refused = await exchangeCode(proxy, client, pending);
          expect(refused.status, excerpt(refused.text)).toBe(503);
          expect(jsonObject('the refused exchange', refused)['error']).toBe(
            'temporarily_unavailable'
          );

          expect((await publishedJwks(proxy)).jwks.keys.length).toBeGreaterThan(
            0
          );
          const { document } = await discovery(proxy);
          const userinfo = await call(
            proxy,
            pathOf(document, 'userinfo_endpoint'),
            {
              headers: { authorization: `Bearer ${tokens.accessToken}` },
            }
          );
          expect(userinfo.status, excerpt(userinfo.text)).toBe(200);
        } finally {
          await deployment().start('signer');
        }

        // The callers' circuit breakers probe again within seconds: issue
        // until a code is exchanged, each time with a new one.
        let recovered: Tokens | undefined;
        const deadline = Date.now() + 120_000;
        let last = '';
        while (recovered === undefined && Date.now() < deadline) {
          const reply = await exchangeCode(
            proxy,
            client,
            await authorize({ web, proxy, jar, client })
          );
          if (reply.status === 200) {
            recovered = tokensOf('the exchange after the restart', reply);
          } else {
            last = `${reply.status}: ${excerpt(reply.text)}`;
            expect(reply.status, last).toBe(503);
            await new Promise((resolve) => setTimeout(resolve, 2_000));
          }
        }
        expect(
          recovered,
          `issuance did not recover; last answer ${last}`
        ).toBeDefined();
        const refreshed = await tokenRequest(proxy, client, {
          grant_type: 'refresh_token',
          refresh_token: recovered?.refreshToken ?? '',
        });
        expect(refreshed.status, excerpt(refreshed.text)).toBe(200);
      }, 600_000);
    });
  }
);
