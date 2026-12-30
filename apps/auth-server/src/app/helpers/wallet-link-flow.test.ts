import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, type Mock, vi } from 'vitest';

/**
 * The account-linking state machine (#238), and the same-device leg it grew
 * for #405 (ADR-013).
 *
 * Driven directly — no route module in between — so each property is pinned
 * where it lives. The route suite (`routes/interaction-wallet.test.ts`)
 * proves the surfaces call this with the right `via`; this suite proves what
 * each `via` does. The presentation seam is mocked for the reason
 * `helpers/wallet-presentation.test.ts` gives: the cryptography is exercised
 * for real in `libs/server/federation`, and `scope:app` cannot mint a
 * credential.
 *
 * Titles are conformance evidence: each cites the spec alias and section the
 * matrix row pins, and the assertions are the observable form of that row.
 */

const { envMock } = vi.hoisted(() => ({
  envMock: {
    DEFAULT_REALM_NAME: 'master',
    SESSION_COOKIE_SECRET: 'test-secret-at-least-32-characters-long-padding',
    SESSION_COOKIE_TTL: 3600,
    SESSION_COOKIE_SECURE: false,
    JWT_ISSUER: 'https://auth.example.com',
    WALLET_FEDERATION_ENABLED: true,
    OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base' as string | undefined,
    OID4VP_VERIFIER_SIGNING_KEY: undefined as string | undefined,
    OID4VP_VERIFIER_SIGNING_KEY_PATH: undefined as string | undefined,
    OID4VP_VERIFIER_CERTIFICATE_CHAIN: [] as readonly string[],
    OID4VP_VERIFIER_CERTIFICATE_CHAIN_PATH: [] as readonly string[],
    OID4VP_VERIFIER_TRUST_ANCHORS: [] as readonly string[],
    OID4VP_VERIFIER_TRUST_ANCHORS_PATH: [] as readonly string[],
    OID4VP_REQUESTED_VCT: ['urn:example:pid'] as readonly string[] | undefined,
    OID4VP_WALLET_INVOCATION_ENDPOINT: 'openid4vp://',
  },
}));

vi.mock('../../config/env', () => ({ env: envMock }));

vi.mock('./wallet-presentation', () => ({
  linkWalletPresentation: vi.fn().mockResolvedValue({ status: 'rejected' }),
  previewWalletLink: vi.fn().mockResolvedValue(undefined),
  resolveWalletPresentation: vi.fn().mockResolvedValue({ status: 'rejected' }),
}));

vi.mock('./user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./user-events')>();
  const { checkedEmitUserEvent } = await import('../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});

import { defined } from '@qauth-labs/shared-testing/defined';

import { createFakeCookieSigner } from '../../testing/cookie-keys';
import { testSignInPolicy } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { WALLET_RETURN_CODE_TTL_MS } from '../constants';
import type { EngineMailer } from './engine-mail';
import type { RealmRow } from './request-realm';
import { emitUserEvent } from './user-events';
import { startWalletFlow } from './wallet-flow-start';
import { advanceWalletLinkFlow } from './wallet-link-flow';
import { resolveWalletLoginCapabilityIn } from './wallet-login-request';
import {
  linkWalletPresentation,
  type PresentedWalletLink,
  previewWalletLink,
  type WalletLinked,
  type WalletLinkInput,
  type WalletLinkTransaction,
} from './wallet-presentation';

const emitUserEventMock = vi.mocked(emitUserEvent);

const WALLET_LINKED = 'urn:qauth:event:wallet.linked:v1-rc.0';
const WALLET_LINK_FAILED = 'urn:qauth:event:wallet.link_failed:v1-rc.0';

/** The interaction the link is a step of (#620). */
const INTERACTION_ID = 'i'.repeat(43);

/** The realm the realm resolver (#486) decorated every request with. */
const REALM = testRealm({ id: 'realm-1' });

function createSessionUtils() {
  const store = new Map<string, unknown>();
  return {
    store,
    setSession: vi.fn(async (key: string, value: unknown) => {
      store.set(key, value);
    }),
    getSession: vi.fn(async (key: string) => store.get(key) ?? null),
    deleteSession: vi.fn(async (key: string) => {
      store.delete(key);
    }),
  };
}

/**
 * In-memory stand-in for the one raw Redis command the flow machines use: the
 * `SET … NX` that claims a parked presentation for exactly one validation.
 */
function createRedis() {
  const store = new Map<string, string>();
  return {
    store,
    set: vi.fn(async (key: string, value: string, ...args: unknown[]) => {
      if (args.includes('NX') && store.has(key)) return null;
      store.set(key, value);
      return 'OK';
    }),
  };
}

function makeFastify() {
  const sessionUtils = createSessionUtils();
  const fastify = {
    repositories: {
      oid4vpRequestStates: { create: vi.fn(async (row: unknown) => row) },
      // The account's contact address, where its owner is told of a link.
      users: { ownContactAddress: vi.fn(async () => ADDRESS) },
    },
    sessionUtils,
    redis: createRedis(),
    // The wallet-flow cookie is signed with the realm's cookie key (#493).
    signer: createFakeCookieSigner(),
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  };
  return { fastify: fastify as unknown as FastifyInstance, sessionUtils };
}

/**
 * A request as the state machine sees it: a cookie header, an address and the
 * realm of its host.
 */
function makeRequest(cookie?: string, realm: RealmRow = REALM): FastifyRequest {
  const headers = cookie === undefined ? {} : { cookie };
  return { headers, ip: '127.0.0.1', realm } as unknown as FastifyRequest;
}

/** A reply that records only what the state machine touches: Set-Cookie. */
function makeReply() {
  const setCookies: string[] = [];
  const reply: FastifyReply = {
    header(k: string, v: string) {
      if (k.toLowerCase() === 'set-cookie') setCookies.push(v);
      return reply;
    },
  } as unknown as FastifyReply;
  return { reply, setCookies };
}

function cookieValue(setCookies: string[], name: string): string {
  const cookie = setCookies.find((c) => c.startsWith(`${name}=`));
  if (!cookie) throw new Error(`${name} was not set`);
  return defined(cookie.split('=').slice(1).join('=').split(';')[0]);
}

/**
 * Start a linking flow for `userId` and return everything about it. Every
 * link is same-device (ADR-013 as amended 2026-11-07).
 */
async function startLink(opts: { userId?: string } = {}) {
  const context = makeFastify();
  const userId = opts.userId ?? 'user-1';
  const { reply, setCookies } = makeReply();

  const capability = await resolveWalletLoginCapabilityIn(
    context.fastify,
    REALM
  );
  if (capability === undefined)
    throw new Error('this deployment serves no wallet flows');
  const started = await startWalletFlow(
    context.fastify,
    makeRequest(),
    reply,
    capability,
    {
      mode: 'link',
      linkUserId: userId,
      interactionId: INTERACTION_ID,
    }
  );

  const flow = context.sessionUtils.store.get(
    `wallet-login:${started.handle}`
  ) as Record<string, unknown> & { stateHash: string };
  const row = defined(
    (context.fastify.repositories.oid4vpRequestStates.create as unknown as Mock)
      .mock.calls[0]
  )[0] as Record<string, unknown>;

  return {
    ...context,
    userId,
    started,
    handle: started.handle,
    flow,
    row,
    binderCookie: cookieValue(setCookies, '__Host-qauth_wallet_flow'),
  };
}

/**
 * Rewrite a started flow into the record a CROSS-device link left before
 * linking became same-device only (ADR-013 as amended 2026-11-07): the
 * record carried no `sameDevice` at all. This is the shape a flow still
 * pending across the upgrade has, and the only way one can exist now.
 */
function makeCrossDeviceFlow(
  sessionUtils: ReturnType<typeof createSessionUtils>,
  handle: string
) {
  const key = `wallet-login:${handle}`;
  const { sameDevice: _sameDevice, ...legacy } = sessionUtils.store.get(
    key
  ) as Record<string, unknown>;
  sessionUtils.store.set(key, legacy);
}

function publishSignal(
  sessionUtils: ReturnType<typeof createSessionUtils>,
  stateHash: string,
  signal: string,
  at: number = Date.now()
) {
  sessionUtils.store.set(`wallet-login-signal:${stateHash}`, { signal, at });
}

const sendUncounted = vi.fn();
/** The account's contact address. */
const ADDRESS = 'alice@example.com';
const MAILER = { sendUncounted } as unknown as EngineMailer;

/** What the confirmation page shows of the presented credential. */
const PRESENTED: PresentedWalletLink = {
  issuer: 'https://issuer.example',
  credentialType: 'urn:example:pid',
  claims: [['given_name', 'Alice']],
  accountIdentifier: 'alice@example.com',
};

type Confirmation = NonNullable<
  Parameters<typeof advanceWalletLinkFlow>[4]['confirmation']
>;

/** Advance as one of the two surfaces would, with the given cookie jar. */
async function advance(
  fastify: FastifyInstance,
  handle: string,
  userId: string,
  opts: {
    cookie?: string;
    via?: 'poll' | 'return';
    realm?: RealmRow;
    confirmation?: Confirmation;
  } = {}
) {
  const { cookie, realm, ...options } = opts;
  const outcome = await advanceWalletLinkFlow(
    fastify,
    makeRequest(cookie, realm),
    handle,
    userId,
    {
      mailer: MAILER,
      ...options,
    }
  );
  return { outcome };
}

/** The return leg and then the person's answer to the page it shows. */
async function returnAndAnswer(
  fastify: FastifyInstance,
  handle: string,
  userId: string,
  cookie: string,
  decision: Confirmation['decision'] = 'link'
) {
  const { outcome } = await advance(fastify, handle, userId, {
    cookie,
    via: 'return',
  });
  if (outcome.status !== 'confirm')
    throw new Error(`the return leg answered ${outcome.status}`);
  return advance(fastify, handle, userId, {
    cookie,
    via: 'return',
    confirmation: { token: outcome.token, decision },
  });
}

const LINKED: WalletLinked = {
  status: 'linked',
  credentialId: 'cred-1',
  externalSub: 'alice@example.com',
  subjectSource: 'asserted-lookup',
  rebound: false,
};

/** The transaction the stubbed link runs its `onLinked` hook in. */
const LINK_TX = {
  name: 'link-transaction',
} as unknown as WalletLinkTransaction;

/**
 * Stub the link as `linkWalletPresentation` completes one: the caller's
 * `onLinked` hook runs in the link's transaction, then the result returns.
 */
function linkAs(resolution: WalletLinked) {
  (linkWalletPresentation as unknown as Mock).mockImplementation(
    async (_fastify: FastifyInstance, input: WalletLinkInput) => {
      await input.onLinked?.(LINK_TX, resolution);
      return resolution;
    }
  );
}

/** The `wallet.linked` / `wallet.link_failed` events written so far. */
function eventsOf(type: string) {
  return emitUserEventMock.mock.calls.filter((call) => call[1] === type);
}

beforeEach(() => {
  vi.clearAllMocks();
  (linkWalletPresentation as unknown as Mock).mockResolvedValue({
    status: 'rejected',
  });
  vi.mocked(previewWalletLink).mockResolvedValue(PRESENTED);
});

describe('starting a wallet link — same-device only (ADR-013 as amended 2026-11-07)', () => {
  it('(HAIP 1.0 §5.1) records the link as same-device on the link row and flow', async () => {
    const { row, flow } = await startLink();

    expect(row['sameDevice']).toBe(true);
    expect(flow['sameDevice']).toBe(true);
    // Written together, from one constant: neither side can be cross-device alone.
    expect(row['stateHash']).toBe(flow['stateHash']);
    expect(flow['mode']).toBe('link');
  });

  it('binds the flow to the user and the interaction, and asserts no identifier', async () => {
    const { flow, userId } = await startLink();

    expect(flow['linkUserId']).toBe(userId);
    expect(flow['interactionId']).toBe(INTERACTION_ID);
    // The account is the session's: a second answer to "which account?" is
    // the ambiguity session-binding removes.
    expect(flow['assertedIdentifier']).toBe('');
  });
});

describe('advanceWalletLinkFlow — same-device links never complete by polling (#405)', () => {
  it('(OID4VP 1.0 §14.2) the link poll never completes a same-device link — pending until the return leg', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);
    const cookie = `__Host-qauth_wallet_flow=${binderCookie}`;

    // Explicit `poll` and the default alike.
    const polled = await advance(fastify, handle, userId, {
      cookie,
      via: 'poll',
    });
    expect(polled.outcome.status).toBe('pending');
    const defaulted = await advance(fastify, handle, userId, { cookie });
    expect(defaulted.outcome.status).toBe('pending');

    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
    // Nothing was terminated: the flow and its signal are still there.
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(true);
    expect(
      sessionUtils.store.has(`wallet-login-signal:${flow['stateHash']}`)
    ).toBe(true);

    // The return leg, and the answer to its page, are what complete it.
    const returned = await returnAndAnswer(fastify, handle, userId, cookie);
    expect(returned.outcome).toEqual({ status: 'linked', rebound: false });
    expect(linkWalletPresentation).toHaveBeenCalledTimes(1);
    expect(linkWalletPresentation).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({
        authenticatedUserId: userId,
        stateHash: flow['stateHash'],
      })
    );
  });

  it('(HAIP 1.0 §5.1) rejects a same-device link whose redirect was never followed after the deadline', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    linkAs(LINKED);
    const cookie = `__Host-qauth_wallet_flow=${binderCookie}`;

    // Inside the window: still waiting for the wallet to bring the browser back.
    publishSignal(
      sessionUtils,
      flow['stateHash'],
      'received',
      Date.now() - WALLET_RETURN_CODE_TTL_MS + 1000
    );
    expect(
      (await advance(fastify, handle, userId, { cookie })).outcome.status
    ).toBe('pending');

    // Past it: the code the wallet was handed can no longer be redeemed, so
    // the presentation is rejected — actively, with a reason in the log.
    publishSignal(
      sessionUtils,
      flow['stateHash'],
      'received',
      Date.now() - WALLET_RETURN_CODE_TTL_MS - 1
    );
    const rejected = await advance(fastify, handle, userId, { cookie });
    expect(rejected.outcome).toEqual({ status: 'rejected' });
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.anything(),
      'same-device presentation rejected: redirect not followed'
    );

    expect(linkWalletPresentation).not.toHaveBeenCalled();
    // Terminal: flow, signal and stash are gone, and a later poll is expired.
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
    expect(
      sessionUtils.store.has(`wallet-login-signal:${flow['stateHash']}`)
    ).toBe(false);
    expect(
      (await advance(fastify, handle, userId, { cookie })).outcome.status
    ).toBe('expired');
  });

  it('surfaces a wallet error on a same-device link via the poll', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'wallet_error');

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });

  it('(HAIP 1.0 §5.1) ends a same-device link as rejected when its redirect landed in a foreign session', async () => {
    // The return route writes `return_rejected` where the wallet's `received`
    // was; the original tab's next poll must say so, not wait for the deadline.
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'return_rejected');

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.anything(),
      'same-device presentation rejected: redirect landed in a foreign session'
    );
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });
});

/**
 * Linking is same-device only (ADR-013 as amended 2026-11-07). A cross-device
 * flow can now exist only as one still pending from before the upgrade, and it
 * must bind nothing, by either surface, whoever's wallet answered it.
 */
describe('advanceWalletLinkFlow — a cross-device link binds nothing (ADR-013 as amended 2026-11-07)', () => {
  it('refuses a cross-device link another wallet answered, on the starter’s poll: no link, no event, the flow ended', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink({
        userId: 'starter',
      });
    makeCrossDeviceFlow(sessionUtils, handle);
    // A wallet answered the request: any wallet, on any device.
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    sessionUtils.store.set(`wallet-presentation:${flow['stateHash']}`, {
      presentations: [
        { queryId: 'q', format: 'dc+sd-jwt', presentation: 'someone-else' },
      ],
    });
    linkAs(LINKED);

    // The starter's browser holds the binder and the session: every gate but
    // the device one passes.
    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.anything(),
      'cross-device wallet link refused: linking is same-device only'
    );
    // Terminal: the flow, its signal and the parked presentation are gone, and
    // a later poll is expired.
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
    expect(
      sessionUtils.store.has(`wallet-login-signal:${flow['stateHash']}`)
    ).toBe(false);
    expect(
      sessionUtils.store.has(`wallet-presentation:${flow['stateHash']}`)
    ).toBe(false);
    expect(
      (
        await advance(fastify, handle, userId, {
          cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
        })
      ).outcome.status
    ).toBe('expired');
  });

  it('refuses a pending cross-device link on its first poll, before any wallet answered', async () => {
    const { fastify, sessionUtils, handle, userId, binderCookie } =
      await startLink();
    makeCrossDeviceFlow(sessionUtils, handle);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });

  it('refuses a cross-device link on the return leg too', async () => {
    // Unreachable through the routes — a cross-device row's Response Code is
    // never handed out or redeemed — and refused here all the same.
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    makeCrossDeviceFlow(sessionUtils, handle);
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });

  it('hands the writer the recorded device mode, so it can refuse on its own', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);

    await returnAndAnswer(
      fastify,
      handle,
      userId,
      `__Host-qauth_wallet_flow=${binderCookie}`
    );

    expect(linkWalletPresentation).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ sameDevice: true })
    );
  });
});

describe('advanceWalletLinkFlow — a flow of another realm (#489)', () => {
  it('answers it exactly as an unknown flow, and leaves it to its own realm', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);
    const cookie = `__Host-qauth_wallet_flow=${binderCookie}`;

    // At a host of another realm, with the browser's own binder: the answer
    // of an unknown handle, and the presentation is not looked at.
    const unknown = await advance(fastify, 'A'.repeat(43), userId, { cookie });
    const foreign = await advance(fastify, handle, userId, {
      cookie,
      realm: testRealm({ id: 'realm-2' }),
    });
    expect(foreign.outcome).toEqual(unknown.outcome);
    expect(linkWalletPresentation).not.toHaveBeenCalled();

    // The flow is untouched: at its own realm's host it still links.
    const own = await returnAndAnswer(fastify, handle, userId, cookie);
    expect(own.outcome).toEqual({ status: 'linked', rebound: false });
  });
});

describe('advanceWalletLinkFlow — concurrent polls validate a presentation once (ANT-2026-IOU62CQU)', () => {
  it('links a parked presentation ONCE however many completions are in flight', async () => {
    // A link completes only with the answer to the return leg's page (ADR-013
    // as amended 2026-12-26), so the concurrent callers are such answers.
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');

    const held: Array<(value: unknown) => void> = [];
    (linkWalletPresentation as unknown as Mock).mockImplementation(
      () => new Promise((resolve) => held.push(resolve))
    );

    const cookie = `__Host-qauth_wallet_flow=${binderCookie}`;
    const asked = (
      await advance(fastify, handle, userId, { cookie, via: 'return' })
    ).outcome;
    if (asked.status !== 'confirm')
      throw new Error('the return leg asked nothing');
    const polls = Array.from({ length: 3 }, () =>
      advance(fastify, handle, userId, {
        cookie,
        via: 'return',
        confirmation: { token: asked.token, decision: 'link' },
      })
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    for (const release of held) release(LINKED);
    const results = await Promise.all(polls);

    expect(linkWalletPresentation).toHaveBeenCalledTimes(1);
    const statuses = results.map((r) => r.outcome.status).sort();
    expect(statuses).toEqual(['linked', 'pending', 'pending']);
  });
});

describe('advanceWalletLinkFlow — a realm that turned wallet sign-in off (#1504)', () => {
  it('ends the link as rejected on the return leg, validating nothing', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    fastify.signInPolicy = testSignInPolicy({
      methods: ['password', 'passkey', 'upstream'],
    });
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(eventsOf(WALLET_LINKED)).toEqual([]);
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });
});

describe('advanceWalletLinkFlow — the return leg (#405)', () => {
  it('links, records it, tells the owner, and ends the flow', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs({ ...LINKED, rebound: true });
    const cookie = `__Host-qauth_wallet_flow=${binderCookie}`;

    const { outcome } = await returnAndAnswer(fastify, handle, userId, cookie);

    expect(outcome).toEqual({ status: 'linked', rebound: true });
    expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
      expect.anything(),
      WALLET_LINKED,
      expect.objectContaining({ rebound: true }),
      expect.objectContaining({ tx: LINK_TX, userId, actor: 'user' })
    );
    expect(sendUncounted).toHaveBeenCalledExactlyOnceWith(REALM, ADDRESS, {
      template: 'wallet_linked',
    });

    // The flow is terminal and leaves nothing behind: no second write, event
    // or notice, on either surface.
    expect([...sessionUtils.store.keys()]).toEqual([]);
    for (const via of ['poll', 'return'] as const) {
      expect(
        (await advance(fastify, handle, userId, { cookie, via })).outcome
      ).toEqual({
        status: 'expired',
      });
    }
    expect(linkWalletPresentation).toHaveBeenCalledTimes(1);
    expect(eventsOf(WALLET_LINKED)).toHaveLength(1);
    expect(sendUncounted).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['another user’s session', 'user-2', true],
    ['no binder cookie', 'user-1', false],
  ])(
    'answers %s as an unknown flow, without touching the flow',
    async (_label, user, bound) => {
      const { fastify, sessionUtils, handle, flow, binderCookie } =
        await startLink({
          userId: 'user-1',
        });
      publishSignal(sessionUtils, flow['stateHash'], 'received');
      linkAs(LINKED);

      for (const via of ['poll', 'return'] as const) {
        const { outcome } = await advance(fastify, handle, user, {
          ...(bound
            ? { cookie: `__Host-qauth_wallet_flow=${binderCookie}` }
            : {}),
          via,
        });
        expect(outcome).toEqual({ status: 'expired' });
      }

      expect(linkWalletPresentation).not.toHaveBeenCalled();
      expect(emitUserEventMock).not.toHaveBeenCalled();
      expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(true);
    }
  );

  it('refuses a LOGIN flow, which no link may complete', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    sessionUtils.store.set(`wallet-login:${handle}`, {
      ...flow,
      mode: 'login',
    });
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
    });

    expect(outcome).toEqual({ status: 'expired' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it.each(['conflict', 'rejected'] as const)(
    'ends a %s with its own event, changing nothing',
    async (status) => {
      const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
        await startLink();
      publishSignal(sessionUtils, flow['stateHash'], 'received');
      (linkWalletPresentation as unknown as Mock).mockResolvedValue({ status });

      const { outcome } = await returnAndAnswer(
        fastify,
        handle,
        userId,
        `__Host-qauth_wallet_flow=${binderCookie}`
      );

      expect(outcome).toEqual({ status });
      expect(emitUserEventMock).toHaveBeenCalledExactlyOnceWith(
        expect.anything(),
        WALLET_LINK_FAILED,
        { reason: status, verifierProfile: 'oid4vp-1.0-base' },
        { realmId: 'realm-1', userId, actor: 'user' }
      );
      expect(sendUncounted).not.toHaveBeenCalled();
      expect([...sessionUtils.store.keys()]).toEqual([]);
    }
  );

  it('reports a wallet error on the return leg as rejected', async () => {
    // The Response Endpoint hands out a redirect_uri on its wallet-error path
    // too (OID4VP 1.0 §8.2 "or for Error Responses").
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'wallet_error');

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(false);
  });
});

describe('advanceWalletLinkFlow — the person confirms the presented credential (ADR-013 as amended 2026-12-26)', () => {
  async function returned() {
    const link = await startLink();
    publishSignal(link.sessionUtils, link.flow['stateHash'], 'received');
    linkAs(LINKED);
    const cookie = `__Host-qauth_wallet_flow=${link.binderCookie}`;
    const { outcome } = await advance(link.fastify, link.handle, link.userId, {
      cookie,
      via: 'return',
    });
    if (outcome.status !== 'confirm')
      throw new Error(`the return leg answered ${outcome.status}`);
    return { ...link, cookie, asked: outcome };
  }

  it('asks on the return leg, with what was presented, and links nothing', async () => {
    const { sessionUtils, handle, flow, asked } = await returned();

    expect(asked.presented).toEqual(PRESENTED);
    expect(asked.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(emitUserEventMock).not.toHaveBeenCalled();
    expect(sessionUtils.store.get(`wallet-login:${handle}`)).toEqual({
      ...flow,
      linkConfirmToken: asked.token,
    });
    // For the time the record had left, never longer.
    const [, , ttl] = defined(
      sessionUtils.setSession.mock.calls.at(-1)
    ) as unknown[];
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(360);
  });

  it('links nothing for an answer without the token of the page', async () => {
    const { fastify, sessionUtils, handle, userId, cookie } = await returned();

    const { outcome } = await advance(fastify, handle, userId, {
      cookie,
      via: 'return',
      confirmation: { token: 'A'.repeat(43), decision: 'link' },
    });

    expect(outcome).toEqual({ status: 'expired' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect(sessionUtils.store.has(`wallet-login:${handle}`)).toBe(true);
  });

  it('links nothing for an answer before any page was shown', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    linkAs(LINKED);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
      confirmation: { token: 'A'.repeat(43), decision: 'link' },
    });

    expect(outcome).toEqual({ status: 'expired' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
  });

  it('ends the flow as rejected when the person declines', async () => {
    const { fastify, sessionUtils, handle, userId, cookie, asked } =
      await returned();

    const { outcome } = await advance(fastify, handle, userId, {
      cookie,
      via: 'return',
      confirmation: { token: asked.token, decision: 'cancel' },
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(linkWalletPresentation).not.toHaveBeenCalled();
    expect([...sessionUtils.store.keys()]).toEqual([]);
  });

  it('ends the flow as rejected, with its event, when the presentation does not validate', async () => {
    const { fastify, sessionUtils, handle, flow, userId, binderCookie } =
      await startLink();
    publishSignal(sessionUtils, flow['stateHash'], 'received');
    vi.mocked(previewWalletLink).mockResolvedValue(undefined);

    const { outcome } = await advance(fastify, handle, userId, {
      cookie: `__Host-qauth_wallet_flow=${binderCookie}`,
      via: 'return',
    });

    expect(outcome).toEqual({ status: 'rejected' });
    expect(eventsOf(WALLET_LINK_FAILED)).toHaveLength(1);
    expect([...sessionUtils.store.keys()]).toEqual([]);
  });
});
