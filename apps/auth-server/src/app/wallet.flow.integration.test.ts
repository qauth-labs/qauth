import { randomUUID } from 'node:crypto';

import { sessionCacheKey } from '@qauth-labs/fastify-plugin-sessions';
import { ACCOUNT_API_AUDIENCE } from '@qauth-labs/shared-account-contract';
import type * as SharedErrors from '@qauth-labs/shared-errors';
import {
  ACCOUNT_STATUS_PATH,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  flowWalks,
  type WalkEvent,
} from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  backdateWalletPresentationSignal,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeHtmlEntities,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  linkWalletToNewAccount,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
  WALLET_LINK_CONFIRM_TITLE,
  withoutNonces,
  withoutProfileFields,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import { failOnce, failTransactionWith } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { leavePageTarget } from '../testing/leave-page';
import {
  createMockIssuer,
  createMockWallet,
  DEFAULT_VCT,
  issuerJwksConfig,
  type MockCredentialIssuer,
  type MockWallet,
} from '../testing/mock-wallet';
import { SESSION_COOKIE } from '../testing/session-cookie-value';
import {
  REDIRECT_URI,
  STATE,
  type Waiting,
  walletWalks,
} from '../testing/wallet-walks';
import { WALLET_RETURN_CODE_TTL_MS } from './constants';

/**
 * The walks of `federation.wallet-sign-in` and `federation.wallet-link` (#620), and of the link an app asks
 * for, `account.wallet-set-up` (#1507), on the real server, with Postgres and Redis, and a mock wallet that speaks OpenID4VP. What no request brings about, such as a
 * request that ran out or a store that fails, is done where it would happen. The pages are replayed in a
 * browser (each flow's binding.yaml). wallet-federation.integration.test.ts checks what is stored.
 */

const signIn = flowWalks('federation/wallet-sign-in');
const link = flowWalks('federation/wallet-link');
const setUp = flowWalks('account/wallet-set-up');

const ORIGIN = 'https://auth.example.com';
const TRUSTED_ISSUER = 'https://issuer.example.com';
const RETURN_PATH = '/interaction/v1-rc.0/wallet/return';
const REFUSAL_TITLE = 'Finish signing in where you started';
const SIGN_IN = stepUrn('sign_in');
const WALLET = stepUrn('wallet');
const WALLET_LINK = stepUrn('wallet_link');
const INTERACTION_INDEX = 'interaction-expiry';
/** `WALLET_FLOW_COOKIE_NAME`, whose module reads the environment at import. */
const WALLET_FLOW_COOKIE = '__Host-qauth_wallet_flow';

type Given = Readonly<Record<string, string>>;
type Walks = typeof signIn;
type Device = 'this' | 'other';
type Fault = { readonly failed: () => boolean };

/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');

/** A link up to the page that waits, the wallet's return, the question, the answer to it and the link. */
const LINK_STARTED: WalkEvent[] = ['OPEN', 'OPEN_HERE', 'DONE'];
const LINK_BACK: WalkEvent[] = [...LINK_STARTED, 'WALLET_RETURNS'];
const LINK_ASKED: WalkEvent[] = [...LINK_BACK, ...done(2)];
const LINK_CONFIRMED: WalkEvent[] = [...LINK_ASKED, 'LINK_IT'];
const LINK_MADE: WalkEvent[] = [...LINK_CONFIRMED, ...done(3)];
const HELD: Given = { holder: 'otherAccount' };

/** One walk, whose `run` answers with a response of the server. */
const ends =
  ({ walk }: Walks) =>
  (
    given: Given,
    state: string,
    events: readonly WalkEvent[],
    run: () => Promise<LightMyRequestResponse>
  ) =>
    walk({ given, events, ends: state }, async () => httpAnswer(await run()));

/** Holds that a store failed under `run`. */
async function under<T>(fault: Fault, run: () => Promise<T>): Promise<T> {
  const result = await run();
  expect(fault.failed()).toBe(true);
  return result;
}

// outside replay: what a wallet, a store or another browser does at one moment; the stub of the pages has one of each
describe('the wallet, on the real server', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair;
  let issuer: MockCredentialIssuer;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (infra === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** A wallet with a credential of someone no walk had before. */
  const walletOf = async (from = issuer, name: string = randomUUID()) =>
    createMockWallet([
      await from.issue({ claims: { given_name: name, family_name: 'Doe' } }),
    ]);

  /** An app of the realm that needs no consent. */
  async function newClient(
    app: FastifyInstance,
    realmId: string
  ): Promise<string> {
    const clientId = `wallet-walk-${randomUUID()}`;
    await app.repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: {
        keys: [
          {
            kty: 'OKP',
            crv: 'Ed25519',
            x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
          },
        ],
      },
      name: 'Wallet walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app.dbPool.query(
      `UPDATE oauth_clients SET first_party_profile = 'web_redirect', first_party_reason = 'The portal.'
        WHERE client_id = $1`,
      [clientId]
    );
    return clientId;
  }

  /** A server for the walks of one `describe`. */
  function deployed(overrides: Readonly<Record<string, string>> = {}) {
    const on = {} as {
      app: FastifyInstance;
      browser: FlowBrowser;
      wallets: ReturnType<typeof walletWalks>;
      realmId: string;
      clientId: string;
    };
    let server: BootedAuthServer | undefined;

    beforeAll(async () => {
      if (infra === undefined) return;
      server = await bootAuthServer({
        ...baseEnvironment(infra, jwt),
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
        WALLET_FEDERATION_ENABLED: 'true',
        OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
        OID4VP_REQUESTED_VCT: DEFAULT_VCT,
        OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
        OID4VP_SUBJECT_BINDING_CLAIMS: 'given_name,family_name',
        OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
        OID4VP_TRUSTED_ISSUERS: JSON.stringify({
          [E2E_REALM_NAME]: [TRUSTED_ISSUER],
        }),
        ...overrides,
      });
      const { app } = server;
      await withoutProfileFields(app);
      const realmId = defined(
        await app.repositories.realms.findByName(E2E_REALM_NAME)
      ).id;
      const clientId = await newClient(app, realmId);
      const browser = flowBrowser(app, ORIGIN);
      Object.assign(on, {
        app,
        browser,
        realmId,
        clientId,
        wallets: walletWalks(app, browser, realmId),
      });
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });
    return on;
  }

  /** What both flows do to a realm, in one deployment. */
  function realmOf(on: ReturnType<typeof deployed>) {
    const set = async (signInPolicy: Record<string, unknown>) => {
      const { version } = defined(await on.app.policyStore.get(on.realmId));
      await on.app.policyStore.update(
        on.realmId,
        { signIn: signInPolicy } as Parameters<
          typeof on.app.policyStore.update
        >[1],
        { expectedVersion: version }
      );
      on.app.realmHostCache.clear();
    };
    const under = async <T>(
      policy: Record<string, unknown>,
      after: Record<string, unknown>,
      run: (change: () => Promise<void>) => Promise<T>
    ): Promise<T> => {
      try {
        return await run(() => set(policy));
      } finally {
        await set(after);
      }
    };
    return {
      /** Runs `run`, which turns the realm's wallet off when it says so. */
      withWalletOff: <T>(run: (turnOff: () => Promise<void>) => Promise<T>) =>
        under(
          { methods: ['password', 'passkey'] },
          { methods: ['password', 'passkey', 'wallet', 'upstream'] },
          run
        ),
      withMfa: <T>(run: () => Promise<T>) =>
        under({ mfa: 'required' }, { mfa: 'optional' }, async (require) => {
          await require();
          return run();
        }),
    };
  }

  const eventsFail = (app: FastifyInstance, type: string) =>
    failOnce(app.repositories.events, 'emitInOwnTransaction', {
      when: (event) =>
        (event as { type: string }).type === `urn:qauth:event:${type}:v1-rc.0`,
    });
  const requestFails = (app: FastifyInstance) =>
    failOnce(app.repositories.oid4vpRequestStates, 'create');
  /** What the client of the signer service throws, where the request it signs is made. */
  async function signerIsAway(app: FastifyInstance) {
    // The class of the booted server, whose modules the boot loaded anew.
    const errors = await vi.importActual<typeof SharedErrors>(
      '@qauth-labs/shared-errors'
    );
    return vi
      .spyOn(app.repositories.oid4vpRequestStates, 'create')
      .mockRejectedValueOnce(
        new errors.TemporarilyUnavailableError(3, {
          reason: 'signer_unreachable',
        })
      );
  }

  /** The one page of every refused return, which names nothing. */
  let refusalPage: string | undefined;
  function expectRefusal(
    response: LightMyRequestResponse
  ): LightMyRequestResponse {
    const page = withoutNonces(response.body);
    expect(decodeHtmlEntities(page)).toContain(REFUSAL_TITLE);
    refusalPage ??= page;
    expect(page).toBe(refusalPage);
    return response;
  }
  const pageSays = (response: LightMyRequestResponse, words: string) => {
    expect(decodeHtmlEntities(response.body)).toContain(words);
    return response;
  };
  const wellFormedCode = () =>
    Buffer.from(randomUUID().replaceAll('-', '')).toString('base64url');

  /** The way to a link, and what came of it, in one deployment. */
  function linker(on: ReturnType<typeof deployed>) {
    /** The browser of someone who just signed in with their password. */
    async function person() {
      const email = `linker-${randomUUID()}@example.test`;
      const userId = await registerPasswordAccount(on.app, email);
      return { email, userId, jar: await signInWithPassword(on.app, email) };
    }
    let someone: ReturnType<typeof person> | undefined;
    /** The browser of the same person, for one walk. */
    const signedIn = async () =>
      on.browser.copyOf((await (someone ??= person())).jar);

    const atLink = async (mine?: CookieJar) => {
      const jar = mine ?? (await signedIn());
      return on.browser.expectAt(
        jar,
        await on.wallets.startLink(jar),
        'wallet_link'
      );
    };
    const open = (at: AtPage, meanwhile?: () => unknown) =>
      on.browser.answer(
        at,
        { device: 'this' },
        { json: true, ...(meanwhile === undefined ? {} : { meanwhile }) }
      );
    async function waits(jar?: CookieJar): Promise<Waiting> {
      const at = await atLink(jar);
      const started = await open(at);
      expect(started.statusCode, started.body).toBe(200);
      return on.wallets.waitingAt(at);
    }
    const check = (at: AtPage) => on.browser.answer(at, {}, { json: true });
    async function answered(from?: MockWallet, jar?: CookieJar) {
      const wallet = from ?? (await walletOf());
      const at = await waits(jar);
      return { at, wallet, back: await on.wallets.presents(at, wallet) };
    }
    /** The page the return shows, which asks before anything is linked. */
    async function asked(from?: MockWallet, jar?: CookieJar) {
      const presented = await answered(from, jar);
      const page = await on.wallets.comesBack(presented.at.jar, presented.back);
      pageSays(page, WALLET_LINK_CONFIRM_TITLE);
      return { ...presented, page };
    }
    const credentials = async (userId: string) =>
      (
        await on.app.dbPool.query(
          `SELECT id FROM user_credentials WHERE user_id = $1 AND provider_type = 'wallet'`,
          [userId]
        )
      ).rowCount;
    const linkFailures = async () =>
      (
        await on.app.dbPool.query<{ reason: string }>(
          `SELECT data->>'reason' AS reason FROM events WHERE type = $1 ORDER BY seq`,
          ['urn:qauth:event:wallet.link_failed:v1-rc.0']
        )
      ).rows.map(({ reason }) => reason);
    async function notLinkedFor<T>(
      reason: string,
      run: () => Promise<T>
    ): Promise<T> {
      const { length } = await linkFailures();
      const result = await run();
      expect((await linkFailures()).slice(length)).toEqual([reason]);
      return result;
    }
    /** The browser goes to the page an account ceremony ends on. */
    function closes(response: LightMyRequestResponse, result: string) {
      const target =
        response.statusCode === 303
          ? String(response.headers['location'])
          : response.json<{ location: string }>().location;
      const { pathname, searchParams } = new URL(target, ORIGIN);
      expect(pathname).toBe(ACCOUNT_STATUS_PATH);
      expect(searchParams.get('result')).toBe(result);
      return response;
    }

    async function linked(): Promise<AtPage> {
      const mine = await person();
      const { at, page } = await asked(undefined, mine.jar);
      expect(await credentials(mine.userId)).toBe(0);
      const finished = await on.wallets.answersPage(at.jar, page, 'link');
      pageSays(finished, 'Wallet credential linked');
      expect(await credentials(mine.userId)).toBe(1);
      await on.wallets.expectResult(at, 'linked');
      return at;
    }
    async function expired(): Promise<AtPage> {
      const at = await waits();
      await on.wallets.runsOut(at);
      await check(at);
      await on.wallets.expectResult(at, 'expired');
      return at;
    }
    async function rejected(): Promise<AtPage> {
      const at = await waits();
      await on.wallets.declines(at, await walletOf());
      await check(at);
      await on.wallets.expectResult(at, 'rejected');
      return at;
    }
    return {
      person,
      signedIn,
      atLink,
      open,
      waits,
      check,
      answered,
      asked,
      credentials,
      notLinkedFor,
      closes,
      linked,
      expired,
      rejected,
    };
  }

  // ---------------------------------------------------------------------------------------------------

  describe('where a wallet is taken', () => {
    const on = deployed();
    const realm = realmOf(on);

    describe(signIn.id, () => {
      const reaches = ends(signIn);
      const HERE: WalkEvent[] = ['PICK', 'OPEN_HERE', 'DONE'];
      const SCAN: WalkEvent[] = ['PICK', 'SCAN', 'DONE'];
      const BACK: WalkEvent[] = [...HERE, 'WALLET_RETURNS'];
      const CHECKED: WalkEvent[] = [...SCAN, 'CHECK'];
      const JSON_ANSWER = { json: true } as const;

      let email: string;
      let userId: string;
      let wallet: MockWallet;

      beforeAll(async () => {
        if (infra === undefined) return;
        ({ email, userId, wallet } = await holder());
      });

      /** Someone whose account holds the credential of their wallet. */
      async function holder() {
        const theirs = await walletOf();
        const address = `wallet-${randomUUID()}@example.test`;
        const { userId: id } = await linkWalletToNewAccount(
          on.app,
          address,
          async (uri) => (await theirs.buildResponse(uri)).formBody
        );
        return { email: address, userId: id, wallet: theirs };
      }

      const atWallet = async () =>
        on.wallets.picks(await on.wallets.atSignIn(on.clientId));
      const choose = (
        at: AtPage,
        device: Device,
        {
          as = email,
          meanwhile,
        }: { as?: string; meanwhile?: () => unknown } = {}
      ) =>
        on.browser.answer(
          at,
          { login_hint: as, device },
          { json: true, ...(meanwhile === undefined ? {} : { meanwhile }) }
        );
      /** A page that waits for a wallet. */
      async function waits(device: Device, as = email): Promise<Waiting> {
        const at = await atWallet();
        const started = await choose(at, device, { as });
        expect(started.statusCode, started.body).toBe(200);
        return on.wallets.waitingAt(at);
      }
      const check = (at: AtPage) => on.browser.answer(at, {}, JSON_ANSWER);
      /** A wallet on this device answered, and the browser is about to come back. */
      async function answeredHere(from = wallet, as = email) {
        const at = await waits('this', as);
        return { at, back: await on.wallets.presents(at, from) };
      }
      async function answeredThere(from = wallet, as = email) {
        const at = await waits('other', as);
        expect(await on.wallets.presents(at, from)).toBeUndefined();
        return at;
      }
      const events = async (type: string) => {
        const { rows } = await on.app.dbPool.query<{
          reason: string | null;
          subject: string;
        }>(
          `SELECT data->>'reason' AS reason, subject_id AS subject FROM events WHERE type = $1 ORDER BY seq`,
          [`urn:qauth:event:user.${type}:v1-rc.0`]
        );
        return rows;
      };
      /** Holds that `run` records one refused sign-in for the reason. */
      async function refusedFor<T>(
        reason: string,
        run: () => Promise<T>
      ): Promise<T> {
        const { length } = await events('sign_in_failed');
        const result = await run();
        expect((await events('sign_in_failed')).slice(length)).toMatchObject([
          { reason },
        ]);
        return result;
      }
      const expectSignedIn = ({ jar }: AtPage, signedIn: boolean) =>
        expect(jar.get(SESSION_COOKIE) !== undefined).toBe(signedIn);
      function expectCode(response: LightMyRequestResponse): void {
        const url = new URL(response.json<{ location: string }>().location);
        expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
        expect(Object.fromEntries(url.searchParams)).toMatchObject({
          code: expect.stringMatching(/.+/),
          state: STATE,
          iss: ORIGIN,
        });
      }

      it('signs a person in by a wallet on this device, in the tab that started', async () => {
        await reaches(
          {},
          'signed_in.after_return',
          [...BACK, ...done(5), 'TAB_GOES_ON', 'CONTINUE'],
          async () => {
            const { length } = await events('signed_in');
            const { at, back } = await answeredHere();
            pageSays(
              await on.wallets.comesBack(at.jar, back),
              "You're signed in"
            );
            expectSignedIn(at, true);
            await on.wallets.expectResult(at, 'signed_in');
            const finished = await check(at);
            expectCode(finished);
            expect((await events('signed_in')).slice(length)).toMatchObject([
              { subject: userId },
            ]);
            return finished;
          }
        );
        await signIn.walk(
          { events: [...BACK, ...done(5)], ends: 'signedInOnReturn' },
          async () => {
            const { at, back } = await answeredHere();
            return httpAnswer(await on.wallets.comesBack(at.jar, back));
          }
        );
      });

      it('signs a person in by a wallet on another device, on the page that waited', async () => {
        await reaches(
          {},
          'signed_in.after_scan',
          [...CHECKED, ...done(4)],
          async () => {
            const at = await answeredThere();
            const finished = await check(at);
            expectCode(finished);
            expectSignedIn(at, true);
            return finished;
          }
        );
        await reaches(
          {},
          'server_error.store',
          [...CHECKED, ...done(3), 'FAIL.server'],
          async () => {
            const at = await answeredThere();
            const fault = failOnce(on.app.repositories.sessions, 'create');
            const failed = await under(fault, () => check(at));
            expectSignedIn(at, false);
            return failed;
          }
        );
      });

      it('waits until the wallet has answered', async () => {
        await signIn.walk(
          {
            given: { walletAnswer: 'none' },
            events: CHECKED,
            ends: 'waitingForScan',
          },
          async () => {
            const at = await waits('other');
            expect((await check(at)).statusCode).toBe(200);
            expect((await on.wallets.waitingAt(at)).handle).toBe(at.handle);
          }
        );
        await signIn.walk(
          { events: [...HERE, 'CHECK'], ends: 'waitingForReturn' },
          async () => {
            const { at } = await answeredHere();
            expect((await check(at)).statusCode).toBe(200);
            expectSignedIn(at, false);
            expect((await on.wallets.waitingAt(at)).handle).toBe(at.handle);
          }
        );
      });

      it('goes back to the first step from every page that offers another way', async () => {
        const first = async (at: AtPage) => {
          const response = await on.browser.answerAs(
            at,
            SIGN_IN,
            {},
            JSON_ANSWER
          );
          expect((await on.browser.stepOf(at)).step).toBe(
            stepUrn('identifier')
          );
          return response;
        };
        const goesBack = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>,
          answer = first
        ) =>
          reaches(given, 'step_continues.first_step', events, async () =>
            answer(await at())
          );

        await goesBack({}, ['PICK', 'PASSWORD'], atWallet);
        await goesBack({}, [...SCAN, 'PASSWORD'], () => waits('other'));
        await goesBack({}, [...HERE, 'PASSWORD'], () => waits('this'));
        await goesBack({}, [...HERE, 'EXPIRE', 'PASSWORD'], () =>
          expired('this')
        );
        await goesBack(
          { walletAnswer: 'failed' },
          [...CHECKED, 'PASSWORD'],
          () => rejected('other')
        );
        await goesBack(
          { offerAtStart: 'gone' },
          ['PICK', 'SCAN', 'PASSWORD'],
          unavailable
        );
        await goesBack(
          { offerAtStart: 'gone' },
          ['PICK', 'SCAN', 'CONTINUE'],
          unavailable,
          check
        );
      });

      /** The page that says the request expired. */
      async function expired(device: Device): Promise<AtPage> {
        const at = await waits(device);
        await on.wallets.runsOut(at);
        expect((await check(at)).statusCode).toBe(200);
        await on.wallets.expectResult(at, 'expired');
        return at;
      }
      /** The page that says the wallet did not present anything. */
      async function rejected(device: Device): Promise<AtPage> {
        const at = await waits(device);
        await on.wallets.declines(at, wallet);
        expect((await check(at)).statusCode).toBe(200);
        await on.wallets.expectResult(at, 'rejected');
        return at;
      }
      /** The page that says the realm stopped taking wallets. */
      async function unavailable(): Promise<AtPage> {
        return realm.withWalletOff(async (turnOff) => {
          const at = await atWallet();
          await choose(at, 'other', { meanwhile: turnOff });
          await on.wallets.expectResult(at, 'unavailable');
          return at;
        });
      }

      it('starts again from every page that offers it', async () => {
        const again = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>
        ) =>
          signIn.walk({ given, events, ends: 'choosingDevice' }, async () => {
            const page = await at();
            const { statusCode } = await on.browser.answerAs(
              page,
              WALLET,
              {},
              JSON_ANSWER
            );
            expect(statusCode).toBe(200);
            expect((await on.browser.stepOf(page)).step).toBe(WALLET);
          });
        // A result's own answer starts again: "Try again".
        const tries = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>
        ) =>
          signIn.walk({ given, events, ends: 'choosingDevice' }, async () => {
            const page = await at();
            expect((await check(page)).statusCode).toBe(200);
            expect((await on.browser.stepOf(page)).step).toBe(WALLET);
          });
        await again({}, [...SCAN, 'START_AGAIN'], () => waits('other'));
        await again({}, [...HERE, 'START_AGAIN'], () => waits('this'));
        await tries({}, [...SCAN, 'EXPIRE', 'TRY_AGAIN'], () =>
          expired('other')
        );
        await tries(
          { walletAnswer: 'failed' },
          [...HERE, 'CHECK', 'TRY_AGAIN'],
          () => rejected('this')
        );
      });

      it('leaves a sign-in nobody goes on with', async () => {
        const leaves = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>
        ) =>
          signIn.walk(
            { given, events: [...events, 'ABANDON'], ends: 'abandoned' },
            async () => on.wallets.expires(await at())
          );
        await leaves({}, ['PICK'], atWallet);
        await leaves({}, SCAN, () => waits('other'));
        await leaves({}, HERE, () => waits('this'));
        await leaves({}, [...SCAN, 'EXPIRE'], () => expired('other'));
        await leaves({ walletAnswer: 'failed' }, CHECKED, () =>
          rejected('other')
        );
        await leaves({ offerAtStart: 'gone' }, ['PICK', 'SCAN'], unavailable);
        await leaves({}, [...BACK, ...done(5), 'TAB_GOES_ON'], signedInHere);
      });

      /** The tab that started, once the return leg signed the browser in. */
      async function signedInHere(): Promise<AtPage> {
        const { at, back } = await answeredHere();
        await on.wallets.comesBack(at.jar, back);
        await on.wallets.expectResult(at, 'signed_in');
        return at;
      }

      it('goes on only under the session the return leg started, or tells the client of a cancel', async () => {
        const AT_RESULT: WalkEvent[] = [...BACK, ...done(5), 'TAB_GOES_ON'];
        await signIn.walk(
          {
            given: { newSession: 'ended' },
            events: [...AT_RESULT, 'CONTINUE'],
            ends: 'sayingSignedIn',
          },
          async () => {
            const at = await signedInHere();
            await on.app.sessionService.revokeAllForUser({
              realmId: on.realmId,
              userId,
              reason: 'sign_out',
              actor: { type: 'user', id: userId },
            });
            const refused = await check(at);
            expect(refused.statusCode).toBe(410);
            expect(refused.json()).toMatchObject({
              code: 'interaction_expired',
            });
            await on.wallets.expectResult(at, 'signed_in');
          }
        );
        await reaches(
          {},
          'access_denied.cancelled',
          [...AT_RESULT, 'CANCEL'],
          async () => {
            const cancelled = await on.browser.cancel(await signedInHere());
            const { searchParams } = new URL(leavePageTarget(cancelled));
            expect(Object.fromEntries(searchParams)).toMatchObject({
              error: 'access_denied',
              state: STATE,
            });
            return cancelled;
          }
        );
      });

      it('starts nothing the realm does not take, or that cannot be made', async () => {
        await reaches(
          { offer: 'off' },
          'invalid_answer.not_offered',
          ['PICK'],
          () =>
            realm.withWalletOff(async (turnOff) => {
              await turnOff();
              const at = await on.wallets.atSignIn(on.clientId);
              return on.browser.answerAs(at, WALLET, {}, JSON_ANSWER);
            })
        );
        await reaches(
          {},
          'service_unavailable.signer',
          ['PICK', 'SCAN', 'FAIL.signer'],
          async () => {
            const at = await atWallet();
            await signerIsAway(on.app);
            const refused = await choose(at, 'other');
            expect((await on.browser.stepOf(at)).step).toBe(WALLET);
            return refused;
          }
        );
        await signIn.walk(
          { events: ['PICK', 'SCAN', 'FAIL.build'], ends: 'sayingUnavailable' },
          async () => {
            const at = await atWallet();
            await under(requestFails(on.app), () => choose(at, 'other'));
            await on.wallets.expectResult(at, 'unavailable');
          }
        );
      });

      it('refuses a return this browser may not finish', async () => {
        const refuses = (
          given: Given,
          state: string,
          events: readonly WalkEvent[],
          run: () => Promise<LightMyRequestResponse>
        ) =>
          reaches(given, `return_refused.${state}`, events, async () =>
            expectRefusal(await run())
          );
        const SPENT: WalkEvent[] = [...BACK, 'DONE'];

        await refuses(
          { code: 'malformed' },
          'malformed_code',
          BACK,
          async () => {
            const { at } = await answeredHere();
            return on.browser.get(at.jar, `${RETURN_PATH}?response_code=short`);
          }
        );
        await refuses({}, 'spent_code', [...BACK, 'FAIL.spent'], async () => {
          const { at, back } = await answeredHere();
          await on.wallets.comesBack(at.jar, back);
          return on.wallets.comesBack(at.jar, back);
        });
        await refuses(
          { landing: 'otherBrowser' },
          'other_browser',
          SPENT,
          async () => {
            const { at, back } = await answeredHere();
            const refused = await on.wallets.comesBack(new CookieJar(), back);
            // The tab that started is told at once.
            await check(at);
            await on.wallets.expectResult(at, 'rejected');
            return refused;
          }
        );
        // A wallet cookie that is not percent-encoding binds no presentation (#1847).
        await refuses(
          { landing: 'otherBrowser' },
          'other_browser',
          SPENT,
          async () => {
            const { back } = await answeredHere();
            const jar = new CookieJar();
            jar.absorb(`${WALLET_FLOW_COOKIE}=%zz`);
            return on.wallets.comesBack(jar, back);
          }
        );
        await refuses(
          { interaction: 'left' },
          'interaction_left',
          SPENT,
          async () => {
            const { at, back } = await answeredHere();
            await on.wallets.leaves(at, WALLET);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await refuses(
          { interaction: 'busy' },
          'interaction_busy',
          SPENT,
          async () => {
            const { at, back } = await answeredHere();
            await on.wallets.keepsBusy(at);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await refuses(
          { walletAnswer: 'none' },
          'no_response',
          SPENT,
          async () => {
            const { at, back } = await answeredHere();
            await on.wallets.losesResponse(at);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await reaches(
          {},
          'server_error.store',
          [...BACK, 'FAIL.server'],
          async () => {
            const { at, back } = await answeredHere();
            const fault = failOnce(
              on.app.repositories.oid4vpRequestStates,
              'redeemResponseCode'
            );
            return under(fault, () => on.wallets.comesBack(at.jar, back));
          }
        );
      });

      it('says the sign-in was not completed, wherever the person is', async () => {
        const notBack = async () => {
          const { at } = await answeredHere();
          await backdateWalletPresentationSignal(
            on.app,
            at.handle,
            WALLET_RETURN_CODE_TTL_MS + 1_000
          );
          return at;
        };
        await signIn.walk(
          {
            given: { returnTime: 'over' },
            events: [...HERE, 'CHECK'],
            ends: 'sayingRejected',
          },
          async () => {
            const at = await notBack();
            await check(at);
            await on.wallets.expectResult(at, 'rejected');
          }
        );
        await signIn.walk(
          { events: [...CHECKED, 'FAIL.taken'], ends: 'sayingRejected' },
          async () => {
            const at = await answeredThere();
            await on.wallets.claims(at);
            await check(at);
            await on.wallets.expectResult(at, 'rejected');
          }
        );
        const backWithNothing = (
          given: Given,
          events: readonly WalkEvent[],
          answered: () => Promise<{ at: Waiting; back: string | undefined }>,
          reason?: string
        ) =>
          signIn.walk(
            {
              given,
              events: [...BACK, 'DONE', ...events],
              ends: 'backWithNothing',
            },
            async () => {
              const { at, back } = await answered();
              const returns = () => on.wallets.comesBack(at.jar, back);
              const response = await (reason === undefined
                ? returns()
                : refusedFor(reason, returns));
              expect(on.browser.pageOf(at.jar, response).id).toBe(at.id);
              expectSignedIn(at, false);
              await on.wallets.expectResult(at, 'rejected');
              return httpAnswer(response);
            }
          );
        const rogue = await walletOf(
          await createMockIssuer('https://rogue.example.net', 'k1')
        );
        const gone = await holder();
        await on.app.dbPool.query(
          'UPDATE users SET enabled = false WHERE id = $1',
          [gone.userId]
        );

        await backWithNothing({ walletAnswer: 'failed' }, [], async () => {
          const at = await waits('this');
          return { at, back: await on.wallets.declines(at, wallet) };
        });
        await backWithNothing({}, ['FAIL.taken'], async () => {
          const answered = await answeredHere();
          await on.wallets.claims(answered.at);
          return answered;
        });
        await backWithNothing(
          {},
          ['DONE', 'FAIL.refused', 'DONE'],
          () => answeredHere(rogue),
          'not_resolved'
        );
        await backWithNothing(
          { account: 'none' },
          done(4),
          () => answeredHere(wallet, 'nobody@example.test'),
          'not_resolved'
        );
        await backWithNothing(
          { account: 'disabled' },
          done(4),
          () => answeredHere(gone.wallet, gone.email),
          'user_unavailable'
        );
        await signIn.walk(
          {
            given: { walletAnswer: 'failed' },
            events: [...BACK, 'DONE', 'TAB_GOES_ON'],
            ends: 'sayingRejected',
          },
          async () => {
            const at = await waits('this');
            await on.wallets.comesBack(
              at.jar,
              await on.wallets.declines(at, wallet)
            );
            await on.wallets.expectResult(at, 'rejected');
          }
        );
        await signIn.walk(
          {
            given: { account: 'none' },
            events: [...CHECKED, ...done(4)],
            ends: 'sayingRejected',
          },
          async () => {
            const at = await answeredThere(wallet, 'nobody@example.test');
            await refusedFor('not_resolved', () => check(at));
            await on.wallets.expectResult(at, 'rejected');
          }
        );
      });

      it('signs nobody in while a store fails', async () => {
        const fails = (
          events: readonly WalkEvent[],
          answered: () => Promise<{ at: Waiting; back: string | undefined }>,
          fault: () => Fault
        ) =>
          reaches({}, 'server_error.store', [...BACK, ...events], async () => {
            const { at, back } = await answered();
            const failed = await under(fault(), () =>
              on.wallets.comesBack(at.jar, back)
            );
            expectSignedIn(at, false);
            return failed;
          });
        const rogue = await walletOf(
          await createMockIssuer('https://rogue.example.net', 'k1')
        );
        await fails([...done(3), 'FAIL.server'], answeredHere, () =>
          failOnce(on.app.repositories.users, 'findById')
        );
        await fails(
          [...done(2), 'FAIL.refused', 'FAIL.server'],
          () => answeredHere(rogue),
          () => eventsFail(on.app, 'user.sign_in_failed')
        );
        await fails([...done(4), 'FAIL.server'], answeredHere, () =>
          failOnce(on.app.repositories.sessions, 'create')
        );
      });

      it('asks for the further step the account owes, in the tab that started', async () => {
        const owed = { furtherStep: 'owed' };
        const expectFurther = async (at: AtPage) => {
          expectSignedIn(at, false);
          expect((await on.browser.stepOf(at)).step).toBe(stepUrn('password'));
        };
        await realm.withMfa(async () => {
          await reaches(
            owed,
            'step_continues.further_step',
            [...CHECKED, ...done(3)],
            async () => {
              const at = await answeredThere();
              const further = await check(at);
              expect(further.json()).toMatchObject({
                result: 'step',
                interaction: { step: stepUrn('password') },
              });
              await expectFurther(at);
              return further;
            }
          );
          await signIn.walk(
            {
              given: owed,
              events: [...BACK, ...done(4)],
              ends: 'moreOnReturn',
            },
            async () => {
              const { at, back } = await answeredHere();
              const page = pageSays(
                await on.wallets.comesBack(at.jar, back),
                'One more step'
              );
              expect(page.headers['set-cookie']).toBeUndefined();
              return httpAnswer(page);
            }
          );
          await reaches(
            owed,
            'step_continues.further_step',
            [...BACK, ...done(4), 'TAB_GOES_ON'],
            async () => {
              const { at, back } = await answeredHere();
              await on.wallets.comesBack(at.jar, back);
              await expectFurther(at);
              // The tab draws its page again, at the step the sign-in stands at now.
              return on.browser.get(
                new CookieJar(),
                `/interaction/v1-rc.0/${at.id}`
              );
            }
          );
        });
      });
    });

    // -------------------------------------------------------------------------------------------------

    describe(link.id, () => {
      const reaches = ends(link);
      const {
        person,
        signedIn,
        atLink,
        open,
        waits,
        check,
        answered,
        asked,
        credentials,
        notLinkedFor,
        closes,
        linked,
        expired,
        rejected,
      } = linker(on);
      async function unavailable(): Promise<AtPage> {
        return realm.withWalletOff(async (turnOff) => {
          const at = await atLink();
          await open(at, turnOff);
          await on.wallets.expectResult(at, 'unavailable');
          return at;
        });
      }

      it('links the credential a wallet on this device presents, once the person confirms it', async () => {
        await reaches(
          {},
          'account_finished.linked',
          [...LINK_MADE, 'TAB_GOES_ON', 'CONTINUE'],
          async () => closes(await check(await linked()), 'closed')
        );
        await reaches(
          {},
          'askingPerson',
          LINK_ASKED,
          async () => (await asked()).page
        );
        const renews = await person();
        const wallet = await walletOf();
        for (const holder of ['nobody', 'thisAccount']) {
          await reaches({ holder }, 'linkedOnReturn', LINK_MADE, async () => {
            const { at, page } = await asked(
              wallet,
              on.browser.copyOf(renews.jar)
            );
            const response = await on.wallets.answersPage(at.jar, page, 'link');
            expect(await credentials(renews.userId)).toBe(1);
            await on.wallets.expectResult(
              at,
              holder === 'nobody' ? 'linked' : 'rebound'
            );
            return response;
          });
        }
      });

      it('asks who is there before the link page', async () => {
        await reaches(
          { session: 'none' },
          'sign_in_started.no_session',
          ['OPEN'],
          async () => {
            const jar = new CookieJar();
            const response = await on.wallets.startLink(jar);
            await on.browser.expectAt(jar, response, 'identifier');
            return response;
          }
        );
        // A session cookie that is not percent-encoding is no session, and goes (#1847).
        await reaches(
          { session: 'none' },
          'sign_in_started.no_session',
          ['OPEN'],
          async () => {
            const jar = new CookieJar();
            jar.absorb(`${SESSION_COOKIE}=%zz`);
            const response = await on.wallets.startLink(jar);
            await on.browser.expectAt(jar, response, 'identifier');
            expect(jar.get(SESSION_COOKIE)).toBeUndefined();
            return response;
          }
        );
        await reaches(
          { session: 'old' },
          'sign_in_started.old_sign_in',
          ['OPEN'],
          async () => {
            const { jar, userId } = await person();
            await on.app.dbPool.query(
              'UPDATE sessions SET auth_time = auth_time - 600000 WHERE user_id = $1',
              [userId]
            );
            const { rows } = await on.app.dbPool.query<{ id: string }>(
              'SELECT id FROM sessions WHERE user_id = $1',
              [userId]
            );
            await on.app.redis.del(
              rows.map(({ id }) => sessionCacheKey(on.realmId, id))
            );
            const response = await on.wallets.startLink(jar);
            expect(
              (await on.browser.stepOf(on.browser.pageOf(jar, response))).step
            ).not.toBe(WALLET_LINK);
            return response;
          }
        );
        await reaches(
          { offer: 'notConfigured' },
          'account_finished.unavailable',
          ['OPEN', 'CONTINUE'],
          () =>
            realm.withWalletOff(async (turnOff) => {
              await turnOff();
              const jar = await signedIn();
              const at = on.browser.pageOf(
                jar,
                await on.wallets.startLink(jar)
              );
              await on.wallets.expectResult(at, 'unavailable');
              return closes(await check(at), 'closed');
            })
        );
      });

      it('starts a presentation only for the person who asked, now', async () => {
        await reaches(
          { sessionNow: 'gone' },
          'interaction_expired.session_ended',
          ['OPEN', { event: 'OPEN_HERE', then: { sessionNow: 'gone' } }],
          async () => {
            const at = await atLink();
            at.jar.drop(SESSION_COOKIE);
            const refused = await open(at);
            expect((await on.browser.stepOf(at)).step).toBe(WALLET_LINK);
            return refused;
          }
        );
        await link.walk(
          {
            given: { signInAtConfirm: 'old' },
            events: ['OPEN', 'OPEN_HERE'],
            ends: 'sayingExpired',
          },
          async () => {
            const at = await atLink();
            await on.wallets.agesSignIn(at);
            await open(at);
            await on.wallets.expectResult(at, 'expired');
          }
        );
        await link.walk(
          {
            given: { offerAtStart: 'gone' },
            events: ['OPEN', 'OPEN_HERE'],
            ends: 'sayingUnavailable',
          },
          async () => {
            await unavailable();
          }
        );
        await reaches(
          {},
          'service_unavailable.signer',
          ['OPEN', 'OPEN_HERE', 'FAIL.signer'],
          async () => {
            const at = await atLink();
            await signerIsAway(on.app);
            const refused = await open(at);
            expect((await on.browser.stepOf(at)).step).toBe(WALLET_LINK);
            return refused;
          }
        );
        await link.walk(
          {
            events: ['OPEN', 'OPEN_HERE', 'FAIL.build'],
            ends: 'sayingUnavailable',
          },
          async () => {
            const at = await atLink();
            await under(requestFails(on.app), () => open(at));
            await on.wallets.expectResult(at, 'unavailable');
          }
        );
      });

      it('says how the wallet stands in the tab that waits, and links nothing there', async () => {
        await link.walk(
          { events: [...LINK_STARTED, 'CHECK'], ends: 'waitingForReturn' },
          async () => {
            const { at } = await answered();
            expect((await check(at)).statusCode).toBe(200);
            expect((await on.wallets.waitingAt(at)).handle).toBe(at.handle);
          }
        );
        await link.walk(
          {
            events: [
              ...LINK_STARTED,
              { event: 'CHECK', then: { sessionNow: 'gone' } },
            ],
            ends: 'sayingExpired',
          },
          async () => {
            const at = await waits();
            at.jar.drop(SESSION_COOKIE);
            await check(at);
            await on.wallets.expectResult(at, 'expired');
          }
        );
        await link.walk(
          {
            given: { returnTime: 'over' },
            events: [...LINK_STARTED, 'CHECK'],
            ends: 'sayingRejected',
          },
          async () => {
            const { at } = await answered();
            await backdateWalletPresentationSignal(
              on.app,
              at.handle,
              WALLET_RETURN_CODE_TTL_MS + 1_000
            );
            await check(at);
            await on.wallets.expectResult(at, 'rejected');
          }
        );
      });

      it('starts again, or ends with nothing changed', async () => {
        const again = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>,
          answer: (at: AtPage) => Promise<LightMyRequestResponse>
        ) =>
          link.walk({ given, events, ends: 'confirming' }, async () => {
            const page = await at();
            expect((await answer(page)).statusCode).toBe(200);
            expect((await on.browser.stepOf(page)).step).toBe(WALLET_LINK);
          });
        await again({}, [...LINK_STARTED, 'START_AGAIN'], waits, (at) =>
          on.browser.answerAs(at, WALLET_LINK, {}, { json: true })
        );
        await again(
          {},
          [...LINK_STARTED, 'EXPIRE', 'TRY_AGAIN'],
          expired,
          check
        );
        await again(
          { walletAnswer: 'failed' },
          [...LINK_STARTED, 'CHECK', 'TRY_AGAIN'],
          rejected,
          check
        );
        const cancels = (
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>
        ) =>
          reaches(
            {},
            'account_finished.cancelled',
            [...events, 'CANCEL'],
            async () => closes(await on.browser.cancel(await at()), 'cancelled')
          );
        await cancels(['OPEN'], atLink);
        await cancels(LINK_STARTED, waits);
      });

      it('leaves a link nobody goes on with', async () => {
        const leaves = (
          given: Given,
          events: readonly WalkEvent[],
          at: () => Promise<AtPage>
        ) =>
          link.walk(
            { given, events: [...events, 'ABANDON'], ends: 'abandoned' },
            async () => on.wallets.expires(await at())
          );
        await leaves({}, ['OPEN'], atLink);
        await leaves({}, LINK_STARTED, waits);
        await leaves({}, LINK_ASKED, async () => (await asked()).at);
        await leaves({}, [...LINK_MADE, 'TAB_GOES_ON'], linked);
        await leaves({}, [...LINK_STARTED, 'EXPIRE'], expired);
        await leaves(
          { walletAnswer: 'failed' },
          [...LINK_STARTED, 'CHECK'],
          rejected
        );
        await leaves(
          { offerAtStart: 'gone' },
          ['OPEN', 'OPEN_HERE'],
          unavailable
        );
      });

      it('refuses a return this browser may not finish', async () => {
        const refuses = (
          given: Given,
          state: string,
          events: readonly WalkEvent[],
          run: () => Promise<LightMyRequestResponse>
        ) =>
          reaches(given, `return_refused.${state}`, events, async () =>
            expectRefusal(await run())
          );
        const SPENT: WalkEvent[] = [...LINK_BACK, 'DONE'];

        await refuses({ code: 'malformed' }, 'malformed_code', LINK_BACK, () =>
          on.browser.get(new CookieJar(), RETURN_PATH)
        );
        await refuses(
          {},
          'spent_code',
          [...LINK_BACK, 'FAIL.spent'],
          async () => {
            const at = await waits();
            return on.browser.get(
              at.jar,
              `${RETURN_PATH}?response_code=${wellFormedCode()}`
            );
          }
        );
        await refuses(
          { landing: 'otherBrowser' },
          'other_browser',
          SPENT,
          async () => {
            const { at, back } = await answered();
            const refused = await on.wallets.comesBack(new CookieJar(), back);
            await check(at);
            await on.wallets.expectResult(at, 'rejected');
            return refused;
          }
        );
        await refuses(
          { interaction: 'left' },
          'interaction_left',
          SPENT,
          async () => {
            const { at, back } = await answered();
            await on.wallets.leaves(at, WALLET_LINK);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await refuses(
          { interaction: 'busy' },
          'interaction_busy',
          SPENT,
          async () => {
            const { at, back } = await answered();
            await on.wallets.keepsBusy(at);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await refuses(
          {},
          'other_session',
          [
            ...LINK_STARTED,
            { event: 'WALLET_RETURNS', then: { sessionNow: 'gone' } },
            'DONE',
          ],
          async () => {
            const { at, back } = await answered();
            at.jar.drop(SESSION_COOKIE);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await refuses(
          { walletAnswer: 'none' },
          'no_response',
          SPENT,
          async () => {
            const { at, back } = await answered();
            await on.wallets.losesResponse(at);
            return on.wallets.comesBack(at.jar, back);
          }
        );
        await reaches(
          {},
          'server_error.store',
          [...LINK_BACK, 'FAIL.server'],
          async () => {
            const { at, back } = await answered();
            const fault = failOnce(
              on.app.repositories.oid4vpRequestStates,
              'redeemResponseCode'
            );
            return under(fault, () => on.wallets.comesBack(at.jar, back));
          }
        );
      });

      it('takes the answer only from the page it showed, while everything still holds', async () => {
        const refuses = (
          given: Given,
          state: string,
          events: readonly WalkEvent[],
          answer: (
            page: Awaited<ReturnType<typeof asked>>
          ) => Promise<LightMyRequestResponse>
        ) =>
          reaches(
            given,
            `return_refused.${state}`,
            [...LINK_ASKED, ...events],
            async () => expectRefusal(await answer(await asked()))
          );
        const whileAsked =
          (meanwhile: (at: Waiting) => unknown) =>
          ({ at, page }: Awaited<ReturnType<typeof asked>>) =>
            on.wallets.answersPage(at.jar, page, 'link', {
              meanwhile: () => meanwhile(at),
            });

        await refuses(
          { formOrigin: 'elsewhere' },
          'not_the_page',
          ['LINK_IT'],
          async (shown) => {
            const { at, page } = shown;
            const refused = await on.wallets.answersPage(at.jar, page, 'link', {
              site: 'cross-site',
            });
            // The page still works.
            pageSays(
              await on.wallets.answersPage(at.jar, page, 'link'),
              'Wallet credential'
            );
            return refused;
          }
        );
        await refuses(
          {},
          'interaction_left',
          [{ event: 'LINK_IT', then: { interaction: 'left' } }],
          whileAsked((at) => on.wallets.leaves(at, WALLET_LINK))
        );
        await refuses(
          {},
          'interaction_busy',
          [{ event: 'LINK_IT', then: { interaction: 'busy' } }],
          whileAsked((at) => on.wallets.keepsBusy(at))
        );
        await refuses(
          {},
          'other_session',
          [{ event: 'LINK_IT', then: { sessionNow: 'gone' } }],
          whileAsked((at) => at.jar.drop(SESSION_COOKIE))
        );
        await refuses(
          {},
          'already_claimed',
          ['LINK_IT', 'FAIL.taken'],
          whileAsked((at) => on.wallets.claims(at))
        );
      });

      it('links nothing the person declines, or whose credential does not hold', async () => {
        const backRejected = (
          given: Given,
          events: readonly WalkEvent[],
          run: () => Promise<{ at: Waiting; response: LightMyRequestResponse }>
        ) =>
          reaches(given, 'backRejected', events, async () => {
            const { at, response } = await run();
            expect(on.browser.pageOf(at.jar, response).id).toBe(at.id);
            await on.wallets.expectResult(at, 'rejected');
            return response;
          });
        const rogue = await walletOf(
          await createMockIssuer('https://rogue.example.net', 'k1')
        );
        const returns = async (from?: MockWallet) => {
          const { at, back } = await answered(from);
          return { at, response: await on.wallets.comesBack(at.jar, back) };
        };

        await backRejected(
          { walletAnswer: 'failed' },
          [...LINK_BACK, 'DONE'],
          async () => {
            const at = await waits();
            const back = await on.wallets.declines(at, await walletOf());
            return { at, response: await on.wallets.comesBack(at.jar, back) };
          }
        );
        await backRejected({}, [...LINK_ASKED, 'DECLINE'], async () => {
          const { at, page } = await asked();
          return {
            at,
            response: await on.wallets.answersPage(at.jar, page, 'cancel'),
          };
        });
        await backRejected(
          {},
          [...LINK_BACK, 'DONE', 'FAIL.refused', 'DONE'],
          () => notLinkedFor('rejected', () => returns(rogue))
        );
        await backRejected(
          {},
          [...LINK_CONFIRMED, 'DONE', 'FAIL.refused', 'DONE'],
          async () => {
            const { at, page } = await asked();
            // What the wallet presented no longer checks out, as a credential revoked in between.
            const meanwhile = () => on.wallets.losesPresentation(at);
            return notLinkedFor('rejected', async () => ({
              at,
              response: await on.wallets.answersPage(at.jar, page, 'link', {
                meanwhile,
              }),
            }));
          }
        );
        await link.walk(
          {
            events: [...LINK_ASKED, 'DECLINE', 'TAB_GOES_ON'],
            ends: 'sayingRejected',
          },
          async () => {
            const { at, page } = await asked();
            await on.wallets.answersPage(at.jar, page, 'cancel');
            await on.wallets.expectResult(at, 'rejected');
          }
        );
        await reaches(
          {},
          'server_error.store',
          [...LINK_BACK, 'DONE', 'FAIL.refused', 'FAIL.server'],
          async () => {
            const { at, back } = await answered(rogue);
            return under(eventsFail(on.app, 'wallet.link_failed'), () =>
              on.wallets.comesBack(at.jar, back)
            );
          }
        );
        await reaches(
          {},
          'server_error.store',
          [...LINK_CONFIRMED, ...done(2), 'FAIL.server'],
          async () => {
            const mine = await person();
            const { at, page } = await asked(undefined, mine.jar);
            const failed = await under(
              failOnce(on.app.repositories.userCredentials, 'create'),
              () => on.wallets.answersPage(at.jar, page, 'link')
            );
            expect(await credentials(mine.userId)).toBe(0);
            return failed;
          }
        );
      });
    });
  });

  // ---------------------------------------------------------------------------------------------------

  // The one subject resolution under which a credential itself says whose it is.
  describe('where the issuer names the holder', () => {
    const on = deployed({
      OID4VP_SUBJECT_RESOLUTION: 'issuer-scoped-claim',
      OID4VP_SUBJECT_CLAIM: 'given_name',
      OID4VP_SUBJECT_CLAIM_ISSUERS: TRUSTED_ISSUER,
    });
    const { person, check, asked, credentials, notLinkedFor, closes } =
      linker(on);
    const reaches = ends(link);

    /** A credential another account linked first, presented for this one. */
    async function heldElsewhere() {
      const wallet = await walletOf();
      const other = await person();
      const theirs = await asked(wallet, other.jar);
      await on.wallets.answersPage(theirs.at.jar, theirs.page, 'link');
      expect(await credentials(other.userId)).toBe(1);
      return asked(wallet);
    }
    async function conflict(): Promise<AtPage> {
      const { at, page } = await heldElsewhere();
      await on.wallets.answersPage(at.jar, page, 'link');
      await on.wallets.expectResult(at, 'conflict');
      return at;
    }

    it(`${link.id} leaves a credential with the account that holds it`, async () => {
      await reaches(HELD, 'backInConflict', LINK_MADE, async () => {
        const { at, page } = await heldElsewhere();
        const response = await notLinkedFor('conflict', () =>
          on.wallets.answersPage(at.jar, page, 'link')
        );
        expect(on.browser.pageOf(at.jar, response).id).toBe(at.id);
        return response;
      });
      await reaches(
        HELD,
        'account_finished.conflict',
        [...LINK_MADE, 'TAB_GOES_ON', 'CONTINUE'],
        async () => closes(await check(await conflict()), 'closed')
      );
      await reaches(
        HELD,
        'server_error.store',
        [...LINK_CONFIRMED, ...done(2), 'FAIL.server'],
        async () => {
          const { at, page } = await heldElsewhere();
          return under(eventsFail(on.app, 'wallet.link_failed'), () =>
            on.wallets.answersPage(at.jar, page, 'link')
          );
        }
      );
      await link.walk(
        {
          given: HELD,
          events: [...LINK_MADE, 'TAB_GOES_ON', 'ABANDON'],
          ends: 'abandoned',
        },
        async () => on.wallets.expires(await conflict())
      );
    });

    describe(setUp.id, () => {
      const realm = realmOf(on);
      const { open } = linker(on);
      const reachesSetUp = ends(setUp);
      const ASKED: WalkEvent[] = ['AUTHORIZE', ...done(1)];
      const SIGNED_IN: WalkEvent[] = [...ASKED, ...done(1)];
      let consoleApp: string;

      beforeAll(async () => {
        if (infra === undefined) return;
        consoleApp = await newClient(on.app, on.realmId);
        await on.app.dbPool.query(
          'UPDATE oauth_clients SET audience = $2::jsonb WHERE client_id = $1',
          [consoleApp, JSON.stringify([ACCOUNT_API_AUDIENCE])]
        );
      });

      const authorize = (
        jar: CookieJar,
        query: Readonly<Record<string, string>> = {}
      ) =>
        on.browser.get(
          jar,
          `/oauth/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: consoleApp,
            redirect_uri: REDIRECT_URI,
            scope: 'openid email',
            state: STATE,
            code_challenge: pkcePair().challenge,
            code_challenge_method: 'S256',
            qauth_action: 'link_wallet',
            ...query,
          })}`
        );
      const start = async () => {
        const jar = new CookieJar();
        return on.browser.expectAt(jar, await authorize(jar), 'identifier');
      };
      /** Signs somebody new in at the request's page: what the last answer leads to. */
      async function signsIn(at: AtPage, meanwhile?: () => unknown) {
        const { email, userId } = await person();
        const named = await on.browser.answer(at, { login_hint: email });
        expect(named.statusCode, named.body).toBe(303);
        const response = await on.browser.answer(
          at,
          { password: E2E_PASSWORD },
          meanwhile === undefined ? {} : { meanwhile }
        );
        return { response, userId };
      }
      /** The link page the sign-in goes on to. */
      async function atLinkPage() {
        const at = await start();
        const { response, userId } = await signsIn(at);
        return {
          at: await on.browser.expectAt(at.jar, response, 'wallet_link'),
          userId,
        };
      }
      /** The person links what `wallet` presents, back on the page that says how it ended. */
      async function links(wallet: MockWallet, outcome: string) {
        const { at, userId } = await atLinkPage();
        await open(at);
        const waiting = await on.wallets.waitingAt(at);
        const page = await on.wallets.comesBack(
          at.jar,
          await on.wallets.presents(waiting, wallet)
        );
        await on.wallets.answersPage(at.jar, page, 'link');
        await on.wallets.expectResult(at, outcome);
        return { at, userId };
      }
      /** "Continue": the client gets its code. */
      async function goesOn(at: AtPage) {
        const response = await check(at);
        expectAtClient(response.json<{ location: string }>().location, {
          code: expect.stringMatching(/.+/),
        });
        return response;
      }
      function expectAtClient(
        target: unknown,
        holds: Readonly<Record<string, unknown>>
      ): void {
        const url = new URL(String(target));
        expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
        expect(Object.fromEntries(url.searchParams)).toMatchObject({
          state: STATE,
          iss: ORIGIN,
          ...holds,
        });
      }

      it('links a wallet after a fresh sign-in, and goes on with the request', async () => {
        const wallet = await walletOf();
        await reachesSetUp(
          {},
          'code_issued.linked',
          ['AUTHORIZE'],
          async () => {
            const { at, userId } = await links(wallet, 'linked');
            expect(await credentials(userId)).toBe(1);
            return goesOn(at);
          }
        );
        await reachesSetUp(
          { presented: 'heldElsewhere' },
          'code_issued.held_elsewhere',
          ['AUTHORIZE'],
          async () => {
            const { at, userId } = await links(wallet, 'conflict');
            expect(await credentials(userId)).toBe(0);
            return goesOn(at);
          }
        );
        await reachesSetUp(
          { offeredAfterSignIn: 'gone' },
          'code_issued.unavailable',
          ['AUTHORIZE'],
          () =>
            realm.withWalletOff(async (turnOff) => {
              const at = await start();
              const { response } = await signsIn(at, turnOff);
              const next = on.browser.pageOf(at.jar, response);
              await on.wallets.expectResult(next, 'unavailable');
              return goesOn(next);
            })
        );
      });

      it('refuses a link the request cannot ask for, before any page', async () => {
        const refuses = (
          given: Given,
          state: string,
          query: Readonly<Record<string, string>> = {}
        ) =>
          reachesSetUp(given, state, ['AUTHORIZE'], async () => {
            const response = await authorize(new CookieJar(), query);
            expectAtClient(response.headers['location'], {
              error: state.split('.')[0],
            });
            return response;
          });
        await refuses(
          { prompt: 'create' },
          'invalid_request.action_with_prompt_create',
          { prompt: 'create' }
        );
        await refuses({ link: 'present' }, 'invalid_request.action_with_link', {
          qauth_link: 'oidc_acme',
        });
        await refuses(
          { audience: 'other' },
          'unauthorized_client.action_not_allowed_for_client',
          { client_id: on.clientId }
        );
        await refuses({ prompt: 'none' }, 'login_required.set_up', {
          prompt: 'none',
        });
        await realm.withWalletOff(async (turnOff) => {
          await turnOff();
          await refuses(
            { offered: 'no' },
            'invalid_request.action_not_offered'
          );
        });
      });

      it('tells the client that the person cancelled the sign-in, or the link', async () => {
        await reachesSetUp(
          {},
          'access_denied.cancelled',
          [...ASKED, 'FAIL.cancelled'],
          async () => on.browser.cancel(await start())
        );
        await reachesSetUp(
          {},
          'access_denied.cancelled',
          [...SIGNED_IN, 'DONE', 'FAIL.cancelled'],
          async () => on.browser.cancel((await atLinkPage()).at)
        );
      });

      it('fails while an interaction cannot be kept', async () => {
        const fails = () =>
          failTransactionWith(on.app.redis, 'zadd', INTERACTION_INDEX);
        await reachesSetUp(
          {},
          'server_error.interaction_store',
          ['AUTHORIZE', 'FAIL.server'],
          () => under(fails(), () => authorize(new CookieJar()))
        );
        await reachesSetUp(
          {},
          'server_error.interaction_store',
          [...SIGNED_IN, 'FAIL.server'],
          async () => {
            const at = await start();
            let fault: Fault | undefined;
            const { response } = await signsIn(at, () => {
              fault = fails();
            });
            expect(fault?.failed()).toBe(true);
            return response;
          }
        );
      });
    });
  });

  describe('where the request is too large to show', () => {
    // Credential types that take 9 characters each in a link: past what a QR code or a link may hold.
    const on = deployed({
      OID4VP_REQUESTED_VCT: `${DEFAULT_VCT},urn:${'漢'.repeat(1500)}`,
    });
    const CANNOT = { request: 'cannotShow' };

    const expectCannotShow = async (at: AtPage) => {
      const { step, params } = await on.browser.stepOf(at);
      expect(params?.[step]).toMatchObject({ presentable: false });
      return at;
    };

    it(`${signIn.id} offers to start again, or another way`, async () => {
      const EVENTS: WalkEvent[] = ['PICK', 'SCAN', 'DONE'];
      const at = async () => {
        const page = await on.wallets.picks(
          await on.wallets.atSignIn(on.clientId)
        );
        const fields = { login_hint: 'someone@example.test', device: 'other' };
        await on.browser.answer(page, fields, { json: true });
        return expectCannotShow(page);
      };
      await signIn.walk(
        {
          given: CANNOT,
          events: [...EVENTS, 'START_AGAIN'],
          ends: 'choosingDevice',
        },
        async () => {
          const page = await at();
          await on.browser.answerAs(page, WALLET, {}, { json: true });
          expect((await on.browser.stepOf(page)).step).toBe(WALLET);
        }
      );
      await ends(signIn)(
        CANNOT,
        'step_continues.first_step',
        [...EVENTS, 'PASSWORD'],
        async () => on.browser.answerAs(await at(), SIGN_IN, {}, { json: true })
      );
      await signIn.walk(
        { given: CANNOT, events: [...EVENTS, 'ABANDON'], ends: 'abandoned' },
        async () => on.wallets.expires(await at())
      );
    });

    it(`${link.id} offers to start again, or to cancel`, async () => {
      const EVENTS: WalkEvent[] = ['OPEN', 'OPEN_HERE', 'DONE'];
      const { atLink, open } = linker(on);
      const at = async () => {
        const page = await atLink();
        await open(page);
        return expectCannotShow(page);
      };
      await link.walk(
        {
          given: CANNOT,
          events: [...EVENTS, 'START_AGAIN'],
          ends: 'confirming',
        },
        async () => {
          const page = await at();
          await on.browser.answerAs(page, WALLET_LINK, {}, { json: true });
          expect((await on.browser.stepOf(page)).step).toBe(WALLET_LINK);
        }
      );
      await ends(link)(
        CANNOT,
        'account_finished.cancelled',
        [...EVENTS, 'CANCEL'],
        async () => on.browser.cancel(await at())
      );
      await link.walk(
        { given: CANNOT, events: [...EVENTS, 'ABANDON'], ends: 'abandoned' },
        async () => on.wallets.expires(await at())
      );
    });
  });

  describe('where wallet federation is off', () => {
    const on = deployed({ WALLET_FEDERATION_ENABLED: 'false' });

    it(`${link.id} serves no page`, async () => {
      await ends(link)({ offer: 'off' }, 'not_found.not_served', ['OPEN'], () =>
        on.wallets.startLink(new CookieJar())
      );
    });
  });
});
