import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A REFUSED SIGN-IN DOES NOT REVEAL WHETHER AN ADDRESS HAS AN ACCOUNT
 * (ANT-2026-SPEMY9GU, `docs/security/threat-model.md`).
 *
 * On the hosted pages of a deployment with no setting changed, against a real
 * Postgres and Redis: a password that is not the account's is answered alike
 * for a verified account, an account whose address nobody proved and an
 * address with no account. What a registration reveals is the subject of
 * `registration.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const VERIFIED = 'verified@example.test';
const UNVERIFIED = 'unverified@example.test';
const UNKNOWN = 'nobody-here@example.test';
const OWN_PASSWORD = 'Purple-Otter-Ladder-42!';
/** The password of no account here. */
const NOBODYS_PASSWORD = 'Walnut-Harbor-Signal-63!';

/**
 * Response headers that differ between ANY two requests: the request id, the
 * date, and the per-address rate-limit counters. Everything else must match,
 * except the CSP nonces, which are fresh on every response and are masked.
 */
const PER_REQUEST_HEADERS = new Set([
  'date',
  'x-request-id',
  'x-ratelimit-remaining',
  'x-ratelimit-reset',
  'retry-after',
]);

function stableHeaders(
  response: LightMyRequestResponse
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(response.headers)
      .filter(([name]) => !PER_REQUEST_HEADERS.has(name))
      .map(([name, value]) =>
        name === 'content-security-policy' && typeof value === 'string'
          ? [name, value.replace(/'nonce-[^']+'/g, "'nonce-*'")]
          : [name, value]
      )
  );
}

describe('a refused sign-in does not reveal whether an address is registered (real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      // Blank is unset (as docker-compose.yml forwards it): the DEFAULT gate,
      // whatever the shell running the suite exports.
      REQUIRE_VERIFIED_ACCOUNT: '',
      REQUIRE_EMAIL_VERIFIED: '',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** What a browser is shown after a password at a sign-in of its own; the CSRF value is left out. */
  async function refusedSignIn(email: string) {
    const app = server();
    const jar = new CookieJar();
    const opened = await app.inject({ method: 'GET', url: '/device' });
    jar.absorb(opened.headers['set-cookie']);
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the device page'),
    };
    const answered = await answerPasswordSignIn(
      app,
      browser,
      email,
      NOBODYS_PASSWORD
    );
    const { step, params, alternatives, error } = await readInteractionStep(
      app,
      browser.interactionId
    );
    return {
      status: answered.statusCode,
      headers: stableHeaders(answered),
      shown: { step, params, alternatives, error },
    };
  }

  it('answers a verified, an unverified and an unknown address identically', async () => {
    await registerPasswordAccount(server(), VERIFIED, OWN_PASSWORD);
    await registerPasswordAccount(server(), UNVERIFIED, OWN_PASSWORD, {
      emailVerified: false,
    });

    const verified = await refusedSignIn(VERIFIED);
    const unverified = await refusedSignIn(UNVERIFIED);
    const unknown = await refusedSignIn(UNKNOWN);

    expect(unknown.shown).toMatchObject({
      step: stepUrn('password'),
      error: 'invalid_credentials',
    });
    expect(verified).toEqual(unknown);
    expect(unverified).toEqual(unknown);
    // The owner is unharmed.
    await signInWithPassword(server(), VERIFIED, OWN_PASSWORD);
  }, 60_000);
});
