import '../config';

import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import { afterAll, afterEach, beforeAll, describe, expect, inject, it } from 'vitest';

import { CookieJar } from '../helpers/browser';
import { Deployment, ISSUER } from '../helpers/compose';
import {
  authorize,
  createClient,
  discovery,
  exchangeCode,
  managementToken,
  newVerifiedAccount,
  pathOf,
  type Tokens,
  tokensOf,
} from '../helpers/flow';
import { call, type Endpoint, excerpt } from '../helpers/http';
import { asJwks, decodeJws, verifyWithJwks } from '../helpers/jwt';

/**
 * A key rotation in the distributed deployment (#543): with rotation windows
 * of seconds (compose.rotation.yml), the signer's rotation job replaces the
 * realm's token-signing and cookie keys while the deployment serves, and
 *
 * - a token signed before the rotation still verifies against the JWKS of
 *   every node after it, and is still accepted at userinfo;
 * - a browser that signed in before the rotation is not asked to sign in
 *   again, at either web node, with the cookie it had then.
 */

const context = inject('distributedE2e');

/** How long the rotation may take: two short days, the activation delay and the job's slots. */
const ROTATION_TIMEOUT_MS = 10 * 60_000;

/**
 * How long a web node may serve the cookie keys it read before the switch:
 * the refresh interval of its key cache (60 s), with a margin.
 */
const KEY_CACHE_MS = 75_000;

describe.skipIf(context.skip !== null)('a key rotation in the distributed deployment', () => {
  let running: Deployment | undefined;
  const deployment = (): Deployment => {
    if (running === undefined) throw new Error('The deployment did not start');
    return running;
  };

  beforeAll(async () => {
    running = await Deployment.start({
      project: `qauth-e2e-rotation-${randomBytes(3).toString('hex')}`,
      overlays: ['compose.e2e.yml', 'compose.rotation.yml'],
      networkPrefix: process.env['QAUTH_E2E_ROTATION_NETWORK_PREFIX'] ?? '10.231.91',
      images: context.images,
    });
  }, 30 * 60_000);

  afterEach(async ({ task }) => {
    if (task.result?.state === 'fail' && running !== undefined) {
      console.error(`The deployment's logs after "${task.name}":\n${await running.logs()}`);
    }
  }, 120_000);

  afterAll(async () => {
    await running?.remove();
  }, 5 * 60_000);

  type Purpose = 'token_signing' | 'cookie_hmac';

  /** Run a query as the owner of the tables: the key rows are the signer's alone. */
  async function ownerQuery(sql: string): Promise<string[]> {
    const result = await deployment().psql('qauth', sql);
    expect(result.code, result.stderr).toBe(0);
    return result.stdout.split('\n').filter((line) => line.trim() !== '');
  }

  /** The kids of the realm's active `purpose` keys. */
  function activeKids(purpose: Purpose): Promise<string[]> {
    return ownerQuery(
      `SELECT kid FROM realm_keys WHERE purpose = '${purpose}' AND status = 'active' ORDER BY kid`
    );
  }

  /**
   * Whether a `purpose` key other than those of `before` is in effect: active,
   * with an `activate_at` now past. A rotation's switch names one moment for
   * the new key's `activate_at` and the old one's `retire_at`, so the old keys
   * no longer sign or sign cookies then.
   */
  async function replaced(purpose: Purpose, before: readonly string[]): Promise<boolean> {
    const excluded = before.map((kid) => `'${kid.replaceAll("'", "''")}'`).join(', ');
    const [count] = await ownerQuery(
      `SELECT count(*) FROM realm_keys WHERE purpose = '${purpose}' AND status = 'active' ` +
        `AND kid NOT IN (${excluded}) AND activate_at IS NOT NULL ` +
        `AND activate_at <= (extract(epoch FROM clock_timestamp()) * 1000)::bigint`
    );
    return Number(count) > 0;
  }

  /** The JWKS an endpoint publishes at discovery's `jwks_uri`. */
  async function publishedJwks(endpoint: Endpoint) {
    const { document } = await discovery(endpoint);
    const reply = await call(endpoint, pathOf(document, 'jwks_uri'));
    expect(reply.status, `the JWKS at ${endpoint.name}: ${excerpt(reply.text)}`).toBe(200);
    return asJwks(`the JWKS at ${endpoint.name}`, JSON.parse(reply.text));
  }

  it(
    'keeps a token signed before the rotation valid, and the browser signed in, after it',
    async () => {
      const proxy = deployment().proxy();
      const account = await newVerifiedAccount(proxy, deployment().mailUrl());
      const client = await createClient(proxy, await managementToken(proxy, account));

      // Before the rotation: a sign-in at web-1, and the tokens of its code.
      const jar = new CookieJar();
      const first = await authorize({ web: deployment().node('web-1'), jar, client, account });
      expect(first.signedIn).toBe(true);
      const before: Tokens = tokensOf(
        'the exchange before the rotation',
        await exchangeCode(proxy, client, first)
      );
      const oldKid = decodeJws(before.accessToken).header['kid'];
      // The keys in effect before the rotation, which the browser's cookie
      // and these tokens were made with.
      const tokenKidsBefore = await activeKids('token_signing');
      const cookieKidsBefore = await activeKids('cookie_hmac');
      expect(tokenKidsBefore, 'the token-signing keys before the rotation').toContain(oldKid);
      expect(cookieKidsBefore, 'the cookie keys before the rotation').not.toHaveLength(0);
      // The browser as it was: the cookie the sign-in set.
      const browserBefore = jar.clone();

      // The rotation: wait until both keys were replaced, and a new token
      // carries the new signing key. The browser keeps signing in meanwhile,
      // without a password.
      const deadline = Date.now() + ROTATION_TIMEOUT_MS;
      let after: Tokens | undefined;
      while (Date.now() < deadline) {
        if (
          (await replaced('token_signing', tokenKidsBefore)) &&
          (await replaced('cookie_hmac', cookieKidsBefore))
        ) {
          const authorization = await authorize({ web: deployment().node('web-1'), jar, client });
          const tokens = tokensOf(
            'an exchange after the switch',
            await exchangeCode(proxy, client, authorization)
          );
          if (decodeJws(tokens.accessToken).header['kid'] !== oldKid) {
            after = tokens;
            break;
          }
        }
        await delay(5_000);
      }
      expect(after, `the keys were not replaced within ${ROTATION_TIMEOUT_MS} ms`).toBeDefined();

      // Every web node reads the new cookie keys within its cache interval.
      await delay(KEY_CACHE_MS);

      // The token signed before the rotation still verifies, with the JWKS of
      // every node that serves one, beside the new one.
      for (const endpoint of [deployment().node('api-1'), deployment().node('api-2'), proxy]) {
        const jwks = await publishedJwks(endpoint);
        for (const [when, tokens] of [
          ['before', before],
          ['after', after as Tokens],
        ] as const) {
          expect(
            verifyWithJwks(tokens.accessToken, jwks).claims['iss'],
            `the access token from ${when} the rotation, at ${endpoint.name}`
          ).toBe(ISSUER);
          expect(
            verifyWithJwks(tokens.idToken, jwks).claims['iss'],
            `the ID token from ${when} the rotation, at ${endpoint.name}`
          ).toBe(ISSUER);
        }
      }
      const { document } = await discovery(proxy);
      const userinfo = await call(proxy, pathOf(document, 'userinfo_endpoint'), {
        headers: { authorization: `Bearer ${before.accessToken}` },
      });
      expect(
        userinfo.status,
        `userinfo with the token from before the rotation: ${excerpt(userinfo.text)}`
      ).toBe(200);

      // The browser, with the cookie it had before the rotation, is not asked
      // to sign in again at either web node (authorize fails on a sign-in page).
      for (const service of ['web-1', 'web-2'] as const) {
        const authorization = await authorize({
          web: deployment().node(service),
          jar: browserBefore.clone(),
          client,
        });
        expect(authorization.signedIn, service).toBe(false);
        tokensOf(
          `the exchange of ${service}'s code`,
          await exchangeCode(proxy, client, authorization)
        );
      }
    },
    ROTATION_TIMEOUT_MS + 5 * 60_000
  );
});
