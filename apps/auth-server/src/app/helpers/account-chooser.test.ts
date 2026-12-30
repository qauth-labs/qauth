import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import {
  interactionPersonalView,
  interactionStepView,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The fixture signs session cookies, which reads the cookie secret.
vi.mock('../../config/env', () => ({
  env: {
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
  },
}));

import {
  type BrowserSessionFixture,
  createBrowserSessionFixture,
} from '../../testing/browser-sessions';
import {
  ACCOUNT_UNAVAILABLE,
  accountChoicesOf,
  accountChooserPersonal,
  accountChooserStep,
  accountReference,
  namesSession,
} from './account-chooser';
import { mintCsrfKey } from './interaction-csrf';
import { interactionStepSchema } from './interaction-record';

/**
 * THE ACCOUNT CHOOSER'S LIST (#657): what the `select_account` step shows of
 * each account the browser holds, and the opaque references an answer names.
 */

const REALM_ID = '22222222-2222-4222-8222-222222222222';
const ALICE = {
  userId: '11111111-1111-4111-8111-111111111111',
  identifier: 'alice@example.com',
};
const BOB = {
  userId: '33333333-3333-4333-8333-333333333333',
  identifier: 'bob@work.example',
};

let sessions: BrowserSessionFixture;
let fastify: FastifyInstance;
let warn: ReturnType<typeof vi.fn>;

beforeEach(() => {
  sessions = createBrowserSessionFixture();
  warn = vi.fn();
  fastify = {
    redis: sessions.redis,
    log: { warn },
  } as unknown as FastifyInstance;
});

/** A live session of `account`, with its sign-in identifier in its side record unless `side` is false. */
async function signedIn(
  account: { readonly userId: string; readonly identifier: string },
  side = true
): Promise<BrowserSession> {
  const { session } = await sessions.signIn({
    realmId: REALM_ID,
    userId: account.userId,
    ...(side ? { side: { identifier: account.identifier } } : {}),
  });
  return session;
}

describe('the chooser step (#657)', () => {
  it('offers "Use another account" as its identifier alternative, and shows again with account_unavailable', () => {
    const step = accountChooserStep();
    expect(step).toEqual({
      name: stepUrn('select_account'),
      params: {},
      alternatives: [stepUrn('identifier')],
    });
    expect(() => interactionStepView(step)).not.toThrow();

    const again = accountChooserStep(ACCOUNT_UNAVAILABLE);
    expect(again.error).toBe('account_unavailable');
    expect(interactionStepSchema.safeParse(again).success).toBe(true);
  });
});

describe('the account references (#657)', () => {
  const SID = '0190a5c8-0000-7000-8000-00000000000a';

  it('is 32 bytes of base64url that hold nothing of the session id', () => {
    const key = mintCsrfKey();
    const reference = accountReference(key, SID);

    expect(reference).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(reference).not.toContain(SID);
    expect(reference).not.toContain(SID.replaceAll('-', ''));
    expect(
      Buffer.from(reference, 'base64url').toString('latin1')
    ).not.toContain(SID);
  });

  it('is the same on every read of one interaction, and another for another session or interaction', () => {
    const key = mintCsrfKey();

    expect(accountReference(key, SID)).toBe(accountReference(key, SID));
    expect(accountReference(key, `${SID.slice(0, -1)}b`)).not.toBe(
      accountReference(key, SID)
    );
    expect(accountReference(mintCsrfKey(), SID)).not.toBe(
      accountReference(key, SID)
    );
  });

  it('names its own session under its own key, and nothing else', () => {
    const key = mintCsrfKey();
    const reference = accountReference(key, SID);

    expect(namesSession(key, SID, reference)).toBe(true);
    expect(namesSession(key, `${SID.slice(0, -1)}b`, reference)).toBe(false);
    expect(namesSession(mintCsrfKey(), SID, reference)).toBe(false);
    // The session id itself names nothing: the answer must carry the reference.
    expect(namesSession(key, SID, SID)).toBe(false);
    for (const malformed of [
      undefined,
      null,
      42,
      '',
      `${reference}A`,
      reference.slice(1),
      [reference],
    ]) {
      expect(namesSession(key, SID, malformed), String(malformed)).toBe(false);
    }
  });
});

describe('the accounts the chooser lists (#657)', () => {
  it('lists every account, the one the browser acts as first, each by its sign-in identifier', async () => {
    const alice = await signedIn(ALICE);
    const bob = await signedIn(BOB);

    await expect(
      accountChoicesOf(fastify, [alice, bob], bob.sid)
    ).resolves.toEqual([
      { sid: bob.sid, identifier: BOB.identifier, current: true },
      { sid: alice.sid, identifier: ALICE.identifier, current: false },
    ]);
  });

  it('lists one account, as it lists several', async () => {
    const alice = await signedIn(ALICE);

    await expect(
      accountChoicesOf(fastify, [alice], alice.sid)
    ).resolves.toEqual([
      { sid: alice.sid, identifier: ALICE.identifier, current: true },
    ]);
  });

  it('marks none current when the browser acts as none of them', async () => {
    const alice = await signedIn(ALICE);
    const bob = await signedIn(BOB);

    const choices = await accountChoicesOf(fastify, [alice, bob], null);

    expect(choices.map((choice) => choice.current)).toEqual([false, false]);
    expect(choices.map((choice) => choice.sid)).toEqual([alice.sid, bob.sid]);
  });

  it("shows an account's sub when its session has no sign-in identifier, or its side record cannot be read", async () => {
    const alice = await signedIn(ALICE, false);
    const bob = await signedIn(BOB);
    const read = vi.spyOn(sessions.redis, 'hgetall');
    read.mockImplementation(async (key: string) => {
      if (key.endsWith(bob.sid)) throw new Error('redis down');
      return {};
    });

    await expect(
      accountChoicesOf(fastify, [alice, bob], alice.sid)
    ).resolves.toEqual([
      { sid: alice.sid, identifier: ALICE.userId, current: true },
      { sid: bob.sid, identifier: BOB.userId, current: false },
    ]);
    expect(warn).toHaveBeenCalledOnce();
    // The warning names no account.
    expect(JSON.stringify(warn.mock.calls)).not.toContain(BOB.identifier);
  });

  it('leaves out an account whose identifier and sub the step cannot show', async () => {
    const shown = await signedIn(ALICE);
    const unshowable = await signedIn({
      userId: 'not\nshowable',
      identifier: '<b>x</b>',
    });

    await expect(
      accountChoicesOf(fastify, [shown, unshowable], unshowable.sid)
    ).resolves.toEqual([
      { sid: shown.sid, identifier: ALICE.identifier, current: false },
    ]);
    expect(warn).toHaveBeenCalledOnce();
  });

  it('builds personal data the step carries: display data and references, never a session id', async () => {
    const alice = await signedIn(ALICE);
    const bob = await signedIn(BOB);
    const key = mintCsrfKey();
    const choices = await accountChoicesOf(fastify, [alice, bob], alice.sid);

    const personal = accountChooserPersonal(key, choices);

    expect(personal).toEqual({
      accounts: [
        {
          account: accountReference(key, alice.sid),
          identifier: ALICE.identifier,
          current: true,
        },
        {
          account: accountReference(key, bob.sid),
          identifier: BOB.identifier,
          current: false,
        },
      ],
    });
    expect(() =>
      interactionPersonalView(accountChooserStep(), personal)
    ).not.toThrow();
    const text = JSON.stringify(personal);
    expect(text).not.toContain(alice.sid);
    expect(text).not.toContain(bob.sid);
  });
});
