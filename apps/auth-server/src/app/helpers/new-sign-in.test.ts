import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

// The helpers' modules read the environment at import; these rules read none of it.
vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import type { InteractionState } from './interaction';
import {
  needsNewSignIn,
  PROVIDER_CLOCK_SKEW_MS,
  signedInSince,
} from './new-sign-in';
import type { RealmRow } from './request-realm';

/** Which sign-ins must be new ones, and what shows that one is (ADR-007 §2). */

type SignInState = Extract<
  InteractionState,
  { readonly purpose: 'authorization' | 'account' }
>;

const REALM = { id: 'realm', environment: 'production' } as unknown as RealmRow;

function fastifyWith(client: object | undefined) {
  return {
    repositories: { oauthClients: { findByClientId: async () => client } },
  } as unknown as Pick<FastifyInstance, 'repositories'>;
}

const CLIENT = { clientId: 'app', environment: 'production', scopes: [] };
const authorization = (request: object) =>
  ({
    purpose: 'authorization',
    request: { client_id: 'app', ...request },
  }) as unknown as SignInState;
const account = (request: object) =>
  ({ purpose: 'account', request }) as unknown as SignInState;

describe('needsNewSignIn', () => {
  it('is false for an ordinary request, and true for one that asks for a sign-in now', async () => {
    const fastify = fastifyWith(CLIENT);
    const asked = (request: object) =>
      needsNewSignIn(fastify, REALM, authorization(request));
    expect(await asked({ scope: 'openid' })).toBe(false);
    expect(await asked({ scope: 'openid', prompt: 'login' })).toBe(true);
    expect(await asked({ scope: 'openid', max_age: 0 })).toBe(true);
    expect(await asked({ scope: 'openid', max_age: 3600 })).toBe(true);
    expect(await asked({ scope: 'openid write:files' })).toBe(true);
  });

  it('is true for a client that is gone', async () => {
    expect(
      await needsNewSignIn(fastifyWith(undefined), REALM, authorization({}))
    ).toBe(true);
  });

  it('follows what an account interaction is on the way to', async () => {
    const asked = (request: object) =>
      needsNewSignIn(fastifyWith(CLIENT), REALM, account(request));
    expect(await asked({ intent: 'sign_in' })).toBe(false);
    expect(await asked({ intent: 'sign_in', returnTo: '/wallet/link' })).toBe(
      true
    );
    // A device's first sign-in needs none; the one its consent sent back does,
    // whether or not the client has a sign-in policy of its own.
    expect(
      await asked({ intent: 'sign_in', device: { userCode: 'ABCDEFGH' } })
    ).toBe(false);
    expect(
      await asked({ intent: 'sign_in', device: { newSignIn: true } })
    ).toBe(true);
  });
});

describe('signedInSince', () => {
  const start = 1_800_000_000_000;
  const now = start + 30_000;
  it('takes a time from the start to now, within the clocks’ tolerance', () => {
    expect(signedInSince(start, start, now)).toBe(true);
    expect(signedInSince(start - PROVIDER_CLOCK_SKEW_MS, start, now)).toBe(
      true
    );
    expect(signedInSince(now + PROVIDER_CLOCK_SKEW_MS, start, now)).toBe(true);
  });
  it('takes no older or later time, and no missing one', () => {
    expect(signedInSince(start - PROVIDER_CLOCK_SKEW_MS - 1, start, now)).toBe(
      false
    );
    expect(signedInSince(now + PROVIDER_CLOCK_SKEW_MS + 1, start, now)).toBe(
      false
    );
    expect(signedInSince(undefined, start, now)).toBe(false);
    expect(signedInSince(start, undefined, now)).toBe(false);
  });
});
