import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: { NODE_ENV: 'test', INTERACTION_TTL: 1800 },
}));

const { finishHeldUpstreamLink, recordSignIn } = vi.hoisted(() => ({
  finishHeldUpstreamLink: vi.fn(),
  recordSignIn: vi.fn(),
}));
// The record of a sign-in and the link of a held identity have suites of their own.
vi.mock('./sign-in-record', () => ({ recordSignIn }));
vi.mock('./upstream-links', () => ({ finishHeldUpstreamLink }));

import { WALLET_LINK_START_PATH } from '@qauth-labs/shared-interaction-contract';

import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import {
  accountRoundOf,
  cancelAccountInteraction,
  engineClientIdOf,
  finishAccountInteraction,
} from './account-interaction';
import { ACCOUNT_RESULTS, accountEndUrl } from './account-status';
import type { EngineMailer } from './engine-mail';
import type {
  InteractionCancelResult,
  InteractionFinished,
  InteractionState,
} from './interaction';
import {
  ACCOUNT_PAGES_ENGINE_CLIENT_ID,
  eventClientIdOfEngineClient,
  IDENTIFIER_STEP,
  interactionRecordSchema,
  MAILED_PASS_ENGINE_CLIENT_ID,
} from './interaction-record';

/**
 * The interactions of an account that no app started (#844): what their
 * engine rounds are bound to and ask for, and where they end (#709).
 */

const REALM = testRealm({
  id: '0199fa20-0000-7000-8000-00000000aaaa',
  issuer: 'https://id.example.com',
});
const STATUS_PAGE = 'https://id.example.com/interaction/v1-rc.0/account/status';

/** A server whose realm names `errorPage` as its ceremony error page, and a request to it. */
function serverOf(errorPage: string | null = null) {
  const fastify = {
    policyStore: testPolicyStore({}, { ceremonyApp: { errorPage } }),
  } as unknown as FastifyInstance;
  const request = {
    id: 'req-1',
    realm: REALM,
    server: fastify,
  } as unknown as FastifyRequest;
  return { fastify, request };
}

describe('the rounds of an account interaction', () => {
  it('always ask for a fresh sign-in, and bind no factor', () => {
    expect(accountRoundOf({})).toEqual({ freshSignIn: true });
    // A wallet link follows it: a new way in rests on the strongest factor.
    expect(accountRoundOf({ returnTo: WALLET_LINK_START_PATH })).toEqual({
      freshSignIn: true,
      strongestFactor: true,
    });
  });

  it('are bound to the account interactions’ engine client, which no event names', () => {
    const state = {
      purpose: 'account',
      request: { intent: 'sign_in' },
    } as unknown as Extract<InteractionState, { purpose: 'account' }>;
    expect(engineClientIdOf(state)).toBe(ACCOUNT_PAGES_ENGINE_CLIENT_ID);
    expect(
      eventClientIdOfEngineClient(ACCOUNT_PAGES_ENGINE_CLIENT_ID)
    ).toBeNull();
    expect(eventClientIdOfEngineClient('notes-app')).toBe('notes-app');
    expect(eventClientIdOfEngineClient('x'.repeat(256))).toBeNull();
  });

  it('bind the start a mailed pass carries to its own engine client, which no event names either (#637)', () => {
    const state = {
      purpose: 'mailed_pass',
      request: {
        flow: 'reset',
        passHash: 'h'.repeat(43),
        addressHmac: 'address-hmac',
      },
    } as unknown as Extract<InteractionState, { purpose: 'mailed_pass' }>;
    expect(engineClientIdOf(state)).toBe(MAILED_PASS_ENGINE_CLIENT_ID);
    expect(MAILED_PASS_ENGINE_CLIENT_ID).not.toBe(
      ACCOUNT_PAGES_ENGINE_CLIENT_ID
    );
    expect(
      eventClientIdOfEngineClient(MAILED_PASS_ENGINE_CLIENT_ID)
    ).toBeNull();
  });
});

describe('the record of an account interaction', () => {
  const holds = (request: object) =>
    interactionRecordSchema.safeParse({
      v: 2,
      ref: '0199fa20-0000-7000-8000-000000000001',
      realmId: REALM.id,
      purpose: 'account',
      request,
      step: { name: IDENTIFIER_STEP, params: {}, alternatives: [] },
      personal: {},
      transaction: { amr: [] },
      flowBinding: 'a'.repeat(43),
      csrfKey: 'b'.repeat(43),
      signInTransaction: null,
      revision: 0,
      createdAt: 1,
      expiresAt: 2,
    }).success;

  it('goes on only to a path of the fixed list, or to none', () => {
    expect(holds({ intent: 'sign_in' })).toBe(true);
    expect(holds({ intent: 'sign_in', returnTo: WALLET_LINK_START_PATH })).toBe(
      true
    );
    for (const returnTo of [
      'https://evil.example/',
      '/ui/account',
      `${WALLET_LINK_START_PATH}/../../oauth/authorize`,
      '',
    ]) {
      expect(holds({ intent: 'sign_in', returnTo }), returnTo).toBe(false);
    }
  });

  it('is for a sign-in or a wallet link, and nothing else', () => {
    expect(holds({ intent: 'wallet' })).toBe(true);
    for (const intent of ['reauthenticate', 'passkey', 'totp', 'link']) {
      expect(holds({ intent }), intent).toBe(false);
    }
  });
});

describe('accountEndUrl (#709)', () => {
  it.each(ACCOUNT_RESULTS)(
    'ends at the auth server’s own page with result=%s while the realm names no ceremony error page',
    (result) => {
      const { fastify, request } = serverOf();
      expect(accountEndUrl(fastify, request, result)).toBe(
        `${STATUS_PAGE}?result=${result}`
      );
    }
  );

  it.each(ACCOUNT_RESULTS)(
    'ends at the ceremony error page the realm names, with result=%s',
    (result) => {
      const { fastify, request } = serverOf('/ui/error');
      expect(accountEndUrl(fastify, request, result)).toBe(
        `https://id.example.com/ui/error?code=account_finished&trace_id=req-1&result=${result}`
      );
    }
  );
});

describe('finishAccountInteraction (#709)', () => {
  afterEach(() => {
    recordSignIn.mockReset();
    finishHeldUpstreamLink.mockReset();
  });

  type Finished = Extract<InteractionFinished, { purpose: 'account' }>;

  /** Finish an interaction that asked for `request`, whose sign-in ended with `transaction`. */
  function finish(
    request: Finished['request'],
    transaction: object = { userId: 'user-1', amr: ['pwd'] },
    how: 'password' | null = 'password'
  ) {
    const server = serverOf();
    finishHeldUpstreamLink.mockResolvedValue({ kind: 'none' });
    return finishAccountInteraction(
      server.fastify,
      server.request,
      {} as FastifyReply,
      {
        kind: 'finished',
        purpose: 'account',
        request,
        transaction,
      } as unknown as Finished,
      { how: how as never, mailer: {} as EngineMailer }
    );
  }

  it('ends a sign-in with nowhere to go on to at the page that says so, recorded for no client', async () => {
    expect(await finish({ intent: 'sign_in' })).toBe(
      `${STATUS_PAGE}?result=signed_in`
    );
    expect(recordSignIn).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      expect.anything(),
      expect.anything(),
      {
        realmId: REALM.id,
        transaction: { userId: 'user-1', amr: ['pwd'] },
        clientId: null,
        how: 'password',
        mailer: expect.anything(),
      }
    );
  });

  it('goes on to the path the interaction names, on the realm’s origin', async () => {
    expect(
      await finish({ intent: 'sign_in', returnTo: WALLET_LINK_START_PATH })
    ).toBe(`https://id.example.com${WALLET_LINK_START_PATH}`);
  });

  it('ends a wallet link as closed, and records no sign-in', async () => {
    expect(await finish({ intent: 'wallet' }, undefined, null)).toBe(
      `${STATUS_PAGE}?result=closed`
    );
    expect(recordSignIn).not.toHaveBeenCalled();
  });

  it('refuses one that signed nobody in, or registered somebody', async () => {
    for (const transaction of [
      { amr: [] },
      { userId: 'user-1', amr: ['pwd'], registered: true },
    ]) {
      await expect(finish({ intent: 'sign_in' }, transaction)).rejects.toThrow(
        'an account interaction finished without a sign-in'
      );
    }
    expect(recordSignIn).not.toHaveBeenCalled();
  });
});

describe('cancelAccountInteraction (#709)', () => {
  type Cancelled = Extract<InteractionCancelResult, { purpose: 'account' }>;

  const cancel = (request: object, errorPage: string | null = null) =>
    cancelAccountInteraction(serverOf(errorPage).request, {
      kind: 'cancelled',
      purpose: 'account',
      request,
    } as unknown as Cancelled);

  it('ends where nothing was changed, for a sign-in and a wallet link', () => {
    for (const request of [
      { intent: 'sign_in' },
      // The link's start would only ask for the sign-in again.
      { intent: 'sign_in', returnTo: WALLET_LINK_START_PATH },
      { intent: 'wallet' },
    ]) {
      expect(cancel(request)).toBe(`${STATUS_PAGE}?result=cancelled`);
    }
    expect(cancel({ intent: 'sign_in' }, '/ui/error')).toBe(
      'https://id.example.com/ui/error?code=account_finished&trace_id=req-1&result=cancelled'
    );
  });

  it('ends a sign-in on the way to a device code entry at the device’s page (#660)', () => {
    expect(cancel({ intent: 'sign_in', device: {} })).toBe(
      'https://id.example.com/device/status?result=cancelled'
    );
  });
});
