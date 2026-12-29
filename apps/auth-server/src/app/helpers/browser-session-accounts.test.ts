import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({
  env: {
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
  },
}));

import { defined } from '@qauth-labs/shared-testing/defined';

import {
  type BrowserSessionFixture,
  browserSessionsCookie,
  createBrowserSessionFixture,
} from '../../testing/browser-sessions';
import { testRealm } from '../../testing/request-realm';
import {
  addBrowserAccount,
  BrowserAccountsUnknownError,
  BrowserSignOutIncompleteError,
  endDisplacedSessions,
  forgetBrowserSessions,
  listBrowserAccounts,
  readBrowserAccounts,
  resolveBrowserSession,
  selectBrowserAccount,
  signOutAllBrowserAccounts,
  signOutBrowserAccount,
} from './browser-session';
import { readSessionCookie, SESSION_COOKIE_NAME } from './session-cookie';

/**
 * Several accounts on one browser (#548; ADR-019 Decision 3): the account
 * operations of the session layer over the session cookie's list.
 */

const REALM = testRealm({ id: '22222222-2222-4222-8222-222222222222' });
const OTHER_REALM = testRealm({ id: '33333333-3333-4333-8333-333333333333' });
const USERS = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(
  (letter) => `11111111-1111-4111-8111-${letter.repeat(12)}`
);
const MINUTE = 60_000;

const users = { findById: vi.fn() };
let sessions: BrowserSessionFixture;
let fastify: FastifyInstance;

function makeRequest(cookie?: string): FastifyRequest {
  return {
    headers: cookie ? { cookie } : {},
    ip: '203.0.113.7',
    realm: REALM,
  } as unknown as FastifyRequest;
}

function makeReply() {
  const cookies: string[] = [];
  const reply = {
    header(name: string, value: string) {
      if (name === 'Set-Cookie') cookies.push(value);
      return reply;
    },
  } as unknown as FastifyReply;
  return { reply, cookies };
}

/** What a `Set-Cookie` header of the session cookie lists, or `null` for a cleared one. */
async function listed(header: string) {
  const value = defined(header.split(';')[0]).slice(
    `${SESSION_COOKIE_NAME}=`.length
  );
  if (value === '') return null;
  return readSessionCookie(fastify, REALM.id, value);
}

/** A live session of `userId`, last used `minutesAgo` minutes ago. */
function seed(
  userId: string,
  minutesAgo = 0,
  realmId = REALM.id,
  now = Date.now()
) {
  const at = now - minutesAgo * MINUTE;
  return sessions.service.seed({
    realmId,
    userId,
    authTime: at,
    lastSeenAt: at,
  });
}

async function cookieOf(
  sids: readonly string[],
  active?: string
): Promise<string> {
  return browserSessionsCookie(fastify, REALM.id, sids, active);
}

beforeEach(() => {
  vi.clearAllMocks();
  sessions = createBrowserSessionFixture();
  fastify = {
    repositories: { users },
    sessionService: sessions.service,
    sessionEpochs: sessions.epochs,
    signer: sessions.signer,
    redis: sessions.redis,
    log: { warn: vi.fn() },
  } as unknown as FastifyInstance;
  users.findById.mockImplementation(async (_realmId: string, id: string) => ({
    id,
    enabled: true,
  }));
});

describe('listBrowserAccounts (#548)', () => {
  it("lists the cookie's live sessions in its order with the active one, and writes nothing", async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const { reply, cookies } = makeReply();

    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], b.sid)),
      reply
    );

    expect(accounts.sessions.map((session) => session.sid)).toEqual([
      a.sid,
      b.sid,
    ]);
    expect(accounts.active?.sid).toBe(b.sid);
    expect(cookies).toEqual([]);
  });

  it('reads the sessions without using them: an account it lists still goes idle', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];

    await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      makeReply().reply
    );

    expect(sessions.service.get).toHaveBeenCalledTimes(2);
    for (const [query] of sessions.service.get.mock.calls) {
      expect(query).toMatchObject({ realmId: REALM.id, touch: false });
    }
  });

  it('drops dead and foreign sessions from the cookie, and keeps the others', async () => {
    const [a, b, c] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
      seed(defined(USERS[2])),
    ];
    const foreign = seed(defined(USERS[3]), 0, OTHER_REALM.id);
    await sessions.service.revoke({
      realmId: REALM.id,
      sid: b.sid,
      reason: 'sign_out',
      actor: { type: 'system' },
    });
    const { reply, cookies } = makeReply();

    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid, foreign.sid, c.sid], a.sid)),
      reply
    );

    expect(accounts.sessions.map((session) => session.sid)).toEqual([
      a.sid,
      c.sid,
    ]);
    expect(cookies).toHaveLength(1);
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [a.sid, c.sid],
      activeSessionId: a.sid,
    });
  });

  it('drops, and ends, the session of an account disabled since', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    users.findById.mockImplementation(async (_realmId: string, id: string) =>
      id === USERS[1] ? { id, enabled: false } : { id, enabled: true }
    );
    const { reply, cookies } = makeReply();

    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      reply
    );

    expect(accounts.sessions.map((session) => session.sid)).toEqual([a.sid]);
    expect(sessions.service.sessions.has(b.sid)).toBe(false);
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [a.sid],
      activeSessionId: a.sid,
    });
  });

  it('makes the next account active when the active one ended', async () => {
    const [a, b, c] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
      seed(defined(USERS[2])),
    ];
    sessions.service.sessions.delete(a.sid);
    const { reply, cookies } = makeReply();

    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid, c.sid], a.sid)),
      reply
    );

    expect(accounts.active?.sid).toBe(b.sid);
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [b.sid, c.sid],
      activeSessionId: b.sid,
    });
  });

  it('clears a cookie whose sessions all ended, and lists none without a cookie', async () => {
    const a = seed(defined(USERS[0]));
    sessions.service.sessions.delete(a.sid);
    const { reply, cookies } = makeReply();

    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid])),
      reply
    );

    expect(accounts).toEqual({ realmId: REALM.id, sessions: [], active: null });
    expect(cookies[0]).toMatch(/^__Host-qauth_session=;.*Max-Age=0/);
    expect(
      (await listBrowserAccounts(fastify, makeRequest(), reply)).sessions
    ).toEqual([]);
  });
});

describe('a read of the accounts that fails (#658)', () => {
  /** A request whose cookie names a key this process has not read, past the first refresh. */
  async function withUnreadKey(
    sids: readonly string[]
  ): Promise<FastifyRequest> {
    const [, payload, mac] = (await cookieOf([...sids]))
      .slice(`${SESSION_COOKIE_NAME}=`.length)
      .split('.');
    const unread = `${SESSION_COOKIE_NAME}=kid-not-read-yet.${payload}.${mac}`;
    // The first read of an unknown key reads the signer again and finds it absent.
    await listBrowserAccounts(fastify, makeRequest(unread), makeReply().reply);
    return makeRequest(unread);
  }

  /** The store fails for `sid`: `null`, unless the read asks for the failure. */
  function failReadsOf(sid: string): void {
    const get = defined(sessions.service.get.getMockImplementation());
    sessions.service.get.mockImplementation(async (query) => {
      if (query.sid !== sid) return get(query);
      if (query.throwOnStoreError === true)
        throw new Error('database unavailable');
      return null;
    });
  }

  it('fails a strict listing, which writes no cookie; any other drops the session', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    failReadsOf(b.sid);
    const request = makeRequest(await cookieOf([a.sid, b.sid]));
    const strict = makeReply();

    await expect(
      listBrowserAccounts(fastify, request, strict.reply, { strict: true })
    ).rejects.toThrow('database unavailable');
    expect(strict.cookies).toEqual([]);

    const accounts = await listBrowserAccounts(
      fastify,
      request,
      makeReply().reply
    );
    expect(accounts.sessions.map((session) => session.sid)).toEqual([a.sid]);
  });

  it('fails a strict listing of a cookie whose key is not read yet; any other lists nothing', async () => {
    const request = await withUnreadKey([seed(defined(USERS[0])).sid]);
    const { reply, cookies } = makeReply();

    await expect(
      listBrowserAccounts(fastify, request, reply, { strict: true })
    ).rejects.toBeInstanceOf(BrowserAccountsUnknownError);
    expect(
      (await listBrowserAccounts(fastify, request, reply)).sessions
    ).toEqual([]);
    expect(cookies).toEqual([]);
  });

  it('fails the read of the chooser’s list, rather than answer an empty one', async () => {
    const a = seed(defined(USERS[0]));
    await expect(
      readBrowserAccounts(fastify, await withUnreadKey([a.sid]))
    ).rejects.toBeInstanceOf(BrowserAccountsUnknownError);

    failReadsOf(a.sid);
    await expect(
      readBrowserAccounts(fastify, makeRequest(await cookieOf([a.sid])))
    ).rejects.toThrow('database unavailable');
  });
});

describe('resolveBrowserSession with several accounts (#548)', () => {
  it('uses the active session and leaves the cookie alone', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const { reply, cookies } = makeReply();

    const session = await resolveBrowserSession(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], b.sid)),
      reply
    );

    expect(session?.sid).toBe(b.sid);
    expect(cookies).toEqual([]);
    // Only the active session is read, and as a use.
    expect(sessions.service.get).toHaveBeenCalledOnce();
    expect(defined(sessions.service.get.mock.calls[0])[0]).not.toHaveProperty(
      'touch'
    );
  });

  it('keeps the other accounts when the active one ended, and acts as the next one', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    sessions.service.sessions.delete(b.sid);
    const { reply, cookies } = makeReply();

    const session = await resolveBrowserSession(
      fastify,
      makeRequest(await cookieOf([b.sid, a.sid], b.sid)),
      reply
    );

    expect(session?.sid).toBe(a.sid);
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [a.sid],
      activeSessionId: a.sid,
    });
  });
});

describe('addBrowserAccount (#548)', () => {
  it('lists the new session first, active, beside the accounts the browser holds', async () => {
    const [a, b] = [seed(defined(USERS[0]), 5), seed(defined(USERS[1]), 3)];
    const fresh = seed(defined(USERS[2]));

    const addition = await addBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], a.sid)),
      fresh
    );

    expect(await listed(addition.cookie)).toEqual({
      sessionIds: [fresh.sid, a.sid, b.sid],
      activeSessionId: fresh.sid,
    });
    expect(addition.displaced).toEqual([]);
  });

  it("replaces the account's own earlier session: one session per account, a new id", async () => {
    const [a, b] = [seed(defined(USERS[0]), 5), seed(defined(USERS[1]), 3)];
    const again = seed(defined(USERS[0]));

    const addition = await addBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], a.sid)),
      again
    );

    expect(again.sid).not.toBe(a.sid);
    expect(await listed(addition.cookie)).toEqual({
      sessionIds: [again.sid, b.sid],
      activeSessionId: again.sid,
    });
    expect(addition.displaced).toEqual([{ session: a, reason: 'reset' }]);
  });

  it('pushes out the least recently used session past five accounts', async () => {
    // Used 10, 50, 20, 40 and 30 minutes ago: the second is the least recent.
    const held = [10, 50, 20, 40, 30].map((minutesAgo, i) =>
      seed(defined(USERS[i]), minutesAgo)
    );
    const sixth = seed(defined(USERS[5]));

    const addition = await addBrowserAccount(
      fastify,
      makeRequest(await cookieOf(held.map((session) => session.sid))),
      sixth
    );

    expect(addition.displaced).toEqual([
      { session: held[1], reason: 'browser_limit' },
    ]);
    expect(await listed(addition.cookie)).toEqual({
      sessionIds: [
        sixth.sid,
        defined(held[0]).sid,
        defined(held[2]).sid,
        defined(held[3]).sid,
        defined(held[4]).sid,
      ],
      activeSessionId: sixth.sid,
    });
  });

  it('pushes out the last listed of equally recent sessions', async () => {
    // One clock reading for all five: a millisecond between seeds would make the first the least recent.
    const now = Date.now();
    const held = [0, 1, 2, 3, 4].map((i) =>
      seed(defined(USERS[i]), 30, REALM.id, now)
    );
    const sixth = seed(defined(USERS[5]));

    const addition = await addBrowserAccount(
      fastify,
      makeRequest(await cookieOf(held.map((session) => session.sid))),
      sixth
    );

    expect(addition.displaced).toEqual([
      { session: held[4], reason: 'browser_limit' },
    ]);
  });

  it('lists the new session alone for a browser without a cookie, or with one of another realm', async () => {
    const fresh = seed(defined(USERS[0]));
    const foreignCookie = await browserSessionsCookie(fastify, OTHER_REALM.id, [
      fresh.sid,
    ]);

    for (const request of [makeRequest(), makeRequest(foreignCookie)]) {
      const addition = await addBrowserAccount(fastify, request, fresh);
      expect(await listed(addition.cookie)).toEqual({
        sessionIds: [fresh.sid],
        activeSessionId: fresh.sid,
      });
    }
  });

  it('makes a session the cookie lists already the active one, and ends nothing', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];

    const addition = await addBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], a.sid)),
      b
    );

    expect(await listed(addition.cookie)).toEqual({
      sessionIds: [b.sid, a.sid],
      activeSessionId: b.sid,
    });
    expect(addition.displaced).toEqual([]);
  });
});

describe('endDisplacedSessions (#548)', () => {
  it("ends a replaced session as its user's reset, and one pushed out as QAuth's browser limit", async () => {
    const [replaced, pushed] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
    ];

    await endDisplacedSessions(fastify, {
      realmId: REALM.id,
      cookie: '',
      displaced: [
        { session: replaced, reason: 'reset' },
        { session: pushed, reason: 'browser_limit' },
      ],
    });

    expect(sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid: replaced.sid,
      reason: 'reset',
      actor: { type: 'user', id: USERS[0] },
      userId: USERS[0],
    });
    expect(sessions.service.revoke).toHaveBeenCalledWith({
      realmId: REALM.id,
      sid: pushed.sid,
      reason: 'browser_limit',
      actor: { type: 'system' },
      userId: USERS[1],
    });
    expect(sessions.service.sessions.size).toBe(0);
  });

  it('logs an end that fails and goes on: the cookie no longer names the session', async () => {
    const [first, second] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    sessions.service.revoke.mockRejectedValueOnce(new Error('postgres down'));

    await endDisplacedSessions(fastify, {
      realmId: REALM.id,
      cookie: '',
      displaced: [
        { session: first, reason: 'reset' },
        { session: second, reason: 'browser_limit' },
      ],
    });

    expect(fastify.log.warn).toHaveBeenCalledOnce();
    expect(sessions.service.sessions.has(second.sid)).toBe(false);
  });
});

describe('selectBrowserAccount (#548)', () => {
  it('makes the chosen account active and first', async () => {
    const [a, b, c] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
      seed(defined(USERS[2])),
    ];
    const request = makeRequest(await cookieOf([a.sid, b.sid, c.sid], a.sid));
    const accounts = await listBrowserAccounts(
      fastify,
      request,
      makeReply().reply
    );
    const { reply, cookies } = makeReply();

    expect(
      (await selectBrowserAccount(fastify, reply, accounts, c.sid))?.sid
    ).toBe(c.sid);
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [c.sid, a.sid, b.sid],
      activeSessionId: c.sid,
    });
  });

  it('writes nothing for the active account, and chooses nothing the browser does not hold', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const accounts = await listBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid], a.sid)),
      makeReply().reply
    );
    const { reply, cookies } = makeReply();

    expect(
      (await selectBrowserAccount(fastify, reply, accounts, a.sid))?.sid
    ).toBe(a.sid);
    expect(
      await selectBrowserAccount(
        fastify,
        reply,
        accounts,
        seed(defined(USERS[2])).sid
      )
    ).toBeNull();
    expect(cookies).toEqual([]);
  });
});

describe('signOutBrowserAccount (#548)', () => {
  it('ends one session as its user’s sign-out and keeps the other accounts', async () => {
    const [a, b, c] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
      seed(defined(USERS[2])),
    ];
    const { reply, cookies } = makeReply();

    const outcome = await signOutBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid, c.sid], b.sid)),
      reply,
      { sid: b.sid, userId: defined(USERS[1]) }
    );

    expect(outcome).toBe('ended');
    expect(sessions.service.revoke).toHaveBeenCalledWith(
      expect.objectContaining({
        sid: b.sid,
        reason: 'sign_out',
        actor: { type: 'user', id: USERS[1] },
        userId: USERS[1],
      })
    );
    expect([...sessions.service.sessions.keys()].sort()).toEqual(
      [a.sid, c.sid].sort()
    );
    // The active account signed out: the next one listed becomes active.
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [a.sid, c.sid],
      activeSessionId: a.sid,
    });
  });

  it('keeps the cookie, and still answers the end, when another account cannot be read after it (#658)', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const get = defined(sessions.service.get.getMockImplementation());
    // The service answers a failed read as no session unless asked to throw it.
    sessions.service.get.mockImplementation(async (query) => {
      if (query.sid !== b.sid) return get(query);
      if (query.throwOnStoreError === true)
        throw new Error('database unavailable');
      return null;
    });
    const { reply, cookies } = makeReply();

    const outcome = await signOutBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      reply,
      { sid: a.sid, userId: defined(USERS[0]) }
    );

    expect(outcome).toBe('ended');
    // B is signed in still: the cookie that lists it is not rewritten without it.
    expect(sessions.service.sessions.has(b.sid)).toBe(true);
    expect(cookies).toEqual([]);
  });

  it('answers the end when the session’s side record cannot be dropped (#658)', async () => {
    const a = seed(defined(USERS[0]));
    vi.mocked(fastify.redis.del).mockRejectedValueOnce(
      new Error('redis unavailable')
    );

    const outcome = await signOutBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid])),
      makeReply().reply,
      { sid: a.sid, userId: defined(USERS[0]) }
    );

    expect(outcome).toBe('ended');
    expect(sessions.service.sessions.has(a.sid)).toBe(false);
  });

  it('ends nothing, and drops nothing, for a session of another user', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const { reply, cookies } = makeReply();

    const outcome = await signOutBrowserAccount(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      reply,
      { sid: b.sid, userId: defined(USERS[0]) }
    );

    expect(outcome).toBe('not_found');
    expect(sessions.service.sessions.has(b.sid)).toBe(true);
    expect(cookies).toEqual([]);
  });
});

describe('signOutAllBrowserAccounts (#548)', () => {
  it('ends every session the browser holds, each as its own sign-out, and clears the cookie', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    // The same accounts on another browser stay signed in there.
    const elsewhere = seed(defined(USERS[0]));
    const { reply, cookies } = makeReply();

    const ended = await signOutAllBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      reply
    );

    expect(ended).toEqual([
      { sid: a.sid, userId: USERS[0] },
      { sid: b.sid, userId: USERS[1] },
    ]);
    expect([...sessions.service.sessions.keys()]).toEqual([elsewhere.sid]);
    expect(cookies[0]).toMatch(/^__Host-qauth_session=;.*Max-Age=0/);
  });

  it('ends the other accounts when one cannot be signed out, keeps the cookie and says which ended', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const revoke = defined(sessions.service.revoke.getMockImplementation());
    sessions.service.revoke.mockImplementation(async (input) => {
      if (input.sid === a.sid) throw new Error('database unavailable');
      return revoke(input);
    });
    const { reply, cookies } = makeReply();

    const failure = await signOutAllBrowserAccounts(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid])),
      reply
    ).catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(BrowserSignOutIncompleteError);
    expect((failure as BrowserSignOutIncompleteError).ended).toEqual([
      { sid: b.sid, userId: USERS[1] },
    ]);
    expect(sessions.service.sessions.has(a.sid)).toBe(true);
    expect(sessions.service.sessions.has(b.sid)).toBe(false);
    // The cookie still lists A, so a sign-out tried again finds it.
    expect(cookies).toEqual([]);
  });

  it('ends nothing and keeps the cookie when a session cannot be read, rather than take it for one already ended', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const get = defined(sessions.service.get.getMockImplementation());
    // The service answers a failed read as no session unless asked to throw it.
    sessions.service.get.mockImplementation(async (query) => {
      if (query.sid !== b.sid) return get(query);
      if (query.throwOnStoreError === true)
        throw new Error('database unavailable');
      return null;
    });
    const { reply, cookies } = makeReply();

    await expect(
      signOutAllBrowserAccounts(
        fastify,
        makeRequest(await cookieOf([a.sid, b.sid])),
        reply
      )
    ).rejects.toThrow('database unavailable');

    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has(a.sid)).toBe(true);
    expect(sessions.service.sessions.has(b.sid)).toBe(true);
    expect(cookies).toEqual([]);
  });

  it('ends nothing and keeps the cookie when it names a key this process has not read yet (#708)', async () => {
    const [a, b] = [seed(defined(USERS[0])), seed(defined(USERS[1]))];
    const [kid, payload, mac] = (await cookieOf([a.sid, b.sid]))
      .slice(`${SESSION_COOKIE_NAME}=`.length)
      .split('.');
    expect(kid).not.toBe('kid-not-read-yet');
    const unread = `${SESSION_COOKIE_NAME}=kid-not-read-yet.${payload}.${mac}`;
    // The first read of an unknown key reads the signer again and finds it
    // absent; a second within the refresh interval cannot check the cookie.
    await signOutAllBrowserAccounts(
      fastify,
      makeRequest(unread),
      makeReply().reply
    );
    const { reply, cookies } = makeReply();

    const failure = await signOutAllBrowserAccounts(
      fastify,
      makeRequest(unread),
      reply
    ).catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(BrowserSignOutIncompleteError);
    expect((failure as BrowserSignOutIncompleteError).ended).toEqual([]);
    expect(sessions.service.revoke).not.toHaveBeenCalled();
    expect(sessions.service.sessions.has(a.sid)).toBe(true);
    expect(sessions.service.sessions.has(b.sid)).toBe(true);
    expect(cookies).toEqual([]);
  });
});

describe('forgetBrowserSessions (#548)', () => {
  it('drops the named sessions from the cookie and keeps the rest', async () => {
    const [a, b, c] = [
      seed(defined(USERS[0])),
      seed(defined(USERS[1])),
      seed(defined(USERS[2])),
    ];
    const { reply, cookies } = makeReply();

    const forgotten = await forgetBrowserSessions(
      fastify,
      makeRequest(await cookieOf([a.sid, b.sid, c.sid], c.sid)),
      reply,
      [b.sid, 'not-listed']
    );

    expect(forgotten).toEqual({ forgotten: [b.sid], left: 2 });
    expect(await listed(defined(cookies[0]))).toEqual({
      sessionIds: [a.sid, c.sid],
      activeSessionId: c.sid,
    });
    // Forgetting is not ending: the session itself is untouched.
    expect(sessions.service.sessions.has(b.sid)).toBe(true);
  });
});
