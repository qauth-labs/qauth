import { createHash } from 'node:crypto';

import {
  stepUrn,
  WALLET_LINK_START_PATH,
} from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect } from 'vitest';

import { REDIS_KEYS } from '../app/constants/redis-keys';
import {
  CookieJar,
  decodeHtmlEntities,
  pkcePair,
  readWalletFlowRecord,
} from './e2e-harness';
import type { AtPage, FlowBrowser } from './flow-browser';
import { type MockWallet, parseOid4vpResponseAck } from './mock-wallet';

/**
 * TEST SUPPORT — a wallet of a flow test: the pages that ask for its credential, what it answers, and what
 * no request brings about, such as a request that ran out, done to the records the server keeps.
 */

export const REDIRECT_URI = 'https://client.example.com/callback';
export const STATE = 'wallet-walk';

const WALLET = stepUrn('wallet');
const PRESENTATION = stepUrn('wallet_presentation');

/** A page that waits for a wallet, and the presentation it waits for. */
export interface Waiting extends AtPage {
  readonly handle: string;
  readonly stateHash: string;
  readonly invocationUri: string;
}

export function walletWalks(
  app: FastifyInstance,
  browser: FlowBrowser,
  realmId: string
) {
  const idHash = (id: string) => createHash('sha256').update(id).digest('hex');
  const recordKey = (id: string) => REDIS_KEYS.INTERACTION(realmId, idHash(id));

  const flowKey = (handle: string) => `wallet-login:${handle}`;
  const flowOf = async (handle: string) =>
    defined(
      (await app.sessionUtils.getSession<Record<string, unknown>>(
        flowKey(handle)
      )) ?? undefined
    );

  /** What the page that waits holds. */
  async function waitingAt(at: AtPage): Promise<Waiting> {
    const { step } = await browser.stepOf(at);
    expect(step).toBe(PRESENTATION);
    const record = JSON.parse(
      defined((await app.redis.get(recordKey(at.id))) ?? undefined)
    );
    const { handle } = record.walletFlow as { handle: string };
    return { ...at, handle, ...(await readWalletFlowRecord(app, handle)) };
  }

  /** The wallet posts its response; on this device it gets the address that brings the browser back. */
  async function posts(
    formBody: Record<string, string>
  ): Promise<string | undefined> {
    const posted = await app.inject({
      method: 'POST',
      url: '/oid4vp/response',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(formBody).toString(),
    });
    expect(posted.statusCode, posted.body).toBe(200);
    return parseOid4vpResponseAck(posted.json()).redirectUri;
  }

  return {
    waitingAt,

    /** The step the person is at, in the tab that started. */
    async expectResult(at: AtPage, outcome: string) {
      const shown = await browser.stepOf(at);
      expect(shown.step).toBe(stepUrn('wallet_result'));
      expect(shown.params?.[shown.step]?.['outcome']).toBe(outcome);
    },

    /** The first page of a sign-in an app asked for. */
    async atSignIn(clientId: string): Promise<AtPage> {
      const jar = new CookieJar();
      const asked = await browser.get(
        jar,
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: REDIRECT_URI,
          scope: 'openid email',
          state: STATE,
          code_challenge: pkcePair().challenge,
          code_challenge_method: 'S256',
        })}`
      );
      return browser.expectAt(jar, asked, 'identifier');
    },
    /** Presses "Sign in with your wallet". */
    async picks(at: AtPage): Promise<AtPage> {
      const picked = await browser.answerAs(at, WALLET, {}, { json: true });
      expect(picked.statusCode, picked.body).toBe(200);
      expect((await browser.stepOf(at)).step).toBe(WALLET);
      return at;
    },
    startLink: (jar: CookieJar) => browser.get(jar, WALLET_LINK_START_PATH),

    presents: async (at: Waiting, wallet: MockWallet) =>
      posts((await wallet.buildResponse(at.invocationUri)).formBody),
    declines: async (at: Waiting, wallet: MockWallet) =>
      posts((await wallet.buildErrorResponse(at.invocationUri)).formBody),
    /** Follows the address the wallet was given, in `jar`'s browser. */
    comesBack: (jar: CookieJar, redirectUri: string | undefined) => {
      const { pathname, search } = new URL(defined(redirectUri));
      return browser.get(jar, `${pathname}${search}`);
    },

    /** Answers the page that shows the credential. */
    async answersPage(
      jar: CookieJar,
      page: LightMyRequestResponse,
      decision: 'link' | 'cancel',
      {
        meanwhile,
        site = 'same-origin',
      }: { meanwhile?: () => unknown; site?: string } = {}
    ): Promise<LightMyRequestResponse> {
      const html = decodeHtmlEntities(page.body);
      const action = defined(
        /<form method="post" action="([^"]+)"/.exec(html)?.[1]
      );
      const token = defined(/name="token" value="([^"]+)"/.exec(html)?.[1]);
      await meanwhile?.();
      const answered = await app.inject({
        method: 'POST',
        url: action,
        headers: {
          'sec-fetch-site': site,
          'content-type': 'application/x-www-form-urlencoded',
          cookie: jar.header() ?? '',
        },
        payload: new URLSearchParams({ token, decision }).toString(),
      });
      jar.absorb(answered.headers['set-cookie']);
      return answered;
    },

    // --- What no request brings about ----------------------------------------------------------------

    /** The presentation request reaches its end. */
    runsOut: async ({ handle }: Waiting) => {
      const flow = await flowOf(handle);
      await app.sessionUtils.setSession(
        flowKey(handle),
        { ...flow, expiresAt: Date.now() - 1 },
        60
      );
    },
    /** The tab starts again just as the wallet returns: the presentation's record is still there. */
    async leaves(at: Waiting, step: string): Promise<void> {
      const kept = await flowOf(at.handle);
      await browser.answerAs(at, step, {}, { json: true });
      await app.sessionUtils.setSession(flowKey(at.handle), kept, 60);
    },
    /** The wallet's response is acknowledged and never reaches the store. */
    losesResponse: ({ stateHash }: Waiting) =>
      app.sessionUtils.deleteSession(`wallet-login-signal:${stateHash}`),
    /** What the wallet presented is gone when it is checked, and proves nothing. */
    losesPresentation: ({ stateHash }: Waiting) =>
      app.sessionUtils.deleteSession(`wallet-presentation:${stateHash}`),
    /** An attempt that failed half-way took the presentation. */
    claims: ({ stateHash }: Waiting) =>
      app.redis.set(`wallet-presentation-claim:${stateHash}`, '1', 'EX', 60),
    /** Another answer holds the interaction's turn. */
    keepsBusy: ({ id }: AtPage) =>
      app.redis.del(REDIS_KEYS.INTERACTION_TURN(realmId, idHash(id))),
    /** The person's sign-in is older than a link takes. */
    async agesSignIn({ id }: AtPage) {
      const record = JSON.parse(
        defined((await app.redis.get(recordKey(id))) ?? undefined)
      );
      record.transaction.authTime -= 10 * 60_000;
      await app.redis.set(recordKey(id), JSON.stringify(record), 'KEEPTTL');
    },

    /** The person never comes back: the store keeps the interaction for a while, and then no page has it. */
    async expires({ id }: AtPage): Promise<void> {
      expect(await app.redis.pttl(recordKey(id))).toBeGreaterThan(0);
      await app.redis.pexpire(recordKey(id), 1);
      await expect
        .poll(() => app.redis.exists(recordKey(id)), {
          interval: 5,
          timeout: 2_000,
        })
        .toBe(0);
      const { statusCode } = await browser.get(
        new CookieJar(),
        `/interaction/v1-rc.0/${id}`
      );
      expect(statusCode).toBe(410);
    },
  };
}
