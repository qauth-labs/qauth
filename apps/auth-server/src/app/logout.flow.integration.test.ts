import { randomUUID } from 'node:crypto';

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

import { signInInBrowser } from '../testing/browser-sign-in';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import { failOnce, failTransactionOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import {
  SESSION_COOKIE,
  sessionIdOfCookie,
} from '../testing/session-cookie-value';

/**
 * The walks of `core.logout` (graphs/flows/core/logout, #675) on the real server, with Postgres and Redis:
 * what a browser is answered at `/oauth/end-session`, at the confirm step and at the status page. What a
 * request cannot bring about is done at the store that fails. The pages of the ceremony app are replayed
 * in a browser (binding.yaml). end-session.integration.test.ts checks what is stored, with the ID tokens of
 * a code flow.
 */

const { id: flowId, walk } = flowWalks('core/logout');

const ORIGIN = 'https://auth.example.com';
const STATUS_PAGE = `${ORIGIN}/oauth/end-session/status`;
/** On the realm's origin, where a form post is sent on by a redirect and not by the leave page. */
const RETURN_URI = `${ORIGIN}/signed-out-app`;
const STATE = 'logout-walk';
const RATE_LIMIT = 400;
/** The interaction's own event, which an answer records before the sign-out's. */
const EVENTS_OF_AN_ANSWER = 1;

type Given = Readonly<Record<string, string | boolean>>;
type Fault = () => { readonly failed: () => boolean };

const NAMED: Given = { errorPage: 'named' };
const NOWHERE: Given = { returnTo: 'none' };
const UNVETTED: Given = { returnTo: 'registeredUnvetted' };
const NOBODY: Given = { account: 'none' };
/** A request with no hint, from a signed-in browser: the person is asked. */
const ASKED: Given = { hint: 'absent', account: 'other' };
const LOGOUT_ONLY: Given = { account: 'none', logoutOnly: 'named' };

const AT_STEP: WalkEvent[] = ['END_SESSION', 'READ'];
const ANSWERED: WalkEvent[] = [...AT_STEP, 'ANSWER'];

interface Person {
  readonly email: string;
  readonly userId: string;
}
interface Client {
  readonly clientId: string;
  readonly rowId: string;
}
type Params = Readonly<Record<string, string>>;

// outside replay: what the server answers an app's request, and the pages of its own; the stub of the ceremony app's
// pages has no end-session route
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let browser: FlowBrowser;
  let realmId: string;
  let vetted: Client;
  let unvetted: Client;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      // Every browser here has one address. One test goes past this limit, from another.
      AUTHORIZE_RATE_LIMIT: String(RATE_LIMIT),
      AUTHORIZE_RATE_LIMIT_LENIENT: String(RATE_LIMIT),
    });
    app = server.app;
    browser = flowBrowser(app, ORIGIN);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    vetted = await newClient(true);
    unvetted = await newClient(false);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  // --- The app, its ID tokens, and the browser -----------------------------------------------------

  async function newClient(provisionedByOperator: boolean): Promise<Client> {
    const { clientId, id } = await app.repositories.oauthClients.create({
      realmId,
      clientId: `logout-walk-${randomUUID()}`,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Logout walks app',
      redirectUris: ['https://client.example.com/callback'],
      postLogoutRedirectUris: [RETURN_URI],
      scopes: ['openid'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator,
    });
    return { clientId, rowId: id };
  }
  const change = ({ rowId }: Client, set: string) =>
    app.dbPool.query(`UPDATE oauth_clients SET ${set} WHERE id = $1`, [rowId]);

  async function newPerson(): Promise<Person> {
    const email = `logout-walk-${randomUUID()}@example.test`;
    return { email, userId: await registerPasswordAccount(app, email) };
  }

  /** A browser signed in to `accounts` new accounts, the last one active. */
  async function signedIn(
    accounts = 1
  ): Promise<{ jar: CookieJar; people: Person[] }> {
    const jar = new CookieJar();
    const people: Person[] = [];
    for (let n = 0; n < accounts; n += 1) {
      const person = await newPerson();
      await signInInBrowser(app, jar, person.email);
      people.push(person);
    }
    return { jar, people };
  }
  const sidOf = (jar: CookieJar) =>
    sessionIdOfCookie(defined(jar.get(SESSION_COOKIE)));

  /** An ID token the app holds of `userId`, for the session `sid`. */
  const idToken = (userId: string, sid: string, { clientId } = vetted) =>
    app.jwtUtils.signIdToken(
      { id: realmId },
      { sub: userId, audience: clientId, sid }
    );
  const hintFor = async (
    jar: CookieJar,
    person: Person | undefined,
    client = vetted
  ) => ({
    id_token_hint: await idToken(defined(person).userId, sidOf(jar), client),
  });

  /** A session a sign-up left, which no browser holds. */
  async function logoutOnlySession({ userId }: Person): Promise<string> {
    const at = Date.now();
    const { id } = await app.repositories.sessions.create({
      realmId,
      userId,
      kind: 'registration',
      authTime: at,
      amr: [],
      upstream: null,
      silentSignIn: null,
      recoveryCodeUsed: false,
      newCredentialIds: [],
      assuranceLevel: null,
      ipAddress: null,
      userAgent: null,
      createdAt: at,
      lastSeenAt: at,
      expiresAt: at + 3_600_000,
    });
    return id;
  }

  /** The sessions of these people that are live. */
  async function liveOf(people: readonly Person[]): Promise<number> {
    const { rows } = await app.dbPool.query<{ live: number }>(
      `SELECT count(*)::int AS live FROM sessions WHERE revoked_at IS NULL AND user_id = ANY($1)`,
      [people.map(({ userId }) => userId)]
    );
    return defined(rows[0]).live;
  }
  /** The account signs out of this session in another tab. */
  async function endElsewhere({ userId }: Person): Promise<void> {
    const { rows } = await app.dbPool.query<{ id: string }>(
      'SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
      [userId]
    );
    const actor = { type: 'user', id: userId } as const;
    for (const { id: sid } of rows) {
      await app.sessionService.revoke({
        realmId,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
    }
  }

  const back = (client = vetted): Params => ({
    client_id: client.clientId,
    post_logout_redirect_uri: RETURN_URI,
    state: STATE,
  });
  const BACK_WITH_STATE = `${RETURN_URI}?state=${STATE}`;
  const endSession = (jar: CookieJar, params: Params = {}) =>
    browser.get(
      jar,
      `/oauth/end-session?${new URLSearchParams(params).toString()}`
    );
  const status = (jar: CookieJar) =>
    browser.get(jar, '/oauth/end-session/status');

  /** One walk, whose `run` answers with a response of the server. */
  const answers = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    run: () => Promise<LightMyRequestResponse>
  ) =>
    walk(
      { given: { method: 'get', logoutOnly: 'none', ...given }, events, ends },
      async () => httpAnswer(await run())
    );
  const ends = (
    given: Given,
    state: string,
    run: () => Promise<LightMyRequestResponse>,
    events: readonly WalkEvent[] = ['END_SESSION']
  ) => answers(given, events, state, run);

  /** One walk to a store that fails: `run` is given what makes it fail, to do when the walk is there. */
  const breaks = (
    given: Given,
    events: readonly WalkEvent[],
    state: string,
    fault: Fault,
    run: (fail: () => void) => Promise<LightMyRequestResponse>
  ) =>
    answers(given, events, `server_error.${state}`, async () => {
      let failed = () => false;
      const response = await run(() => {
        ({ failed } = fault());
      });
      expect(failed(), 'the store failed').toBe(true);
      vi.restoreAllMocks();
      return response;
    });
  const eventStore: Fault = () =>
    failOnce(app.repositories.events, 'emitInOwnTransaction');
  const sessionStore: Fault = () => failOnce(app.sessionService, 'revoke');
  const interactionStore: Fault = () => failTransactionOnce(app.redis);

  const withErrorPage = <T>(run: () => Promise<T>) =>
    browser.withErrorPage(realmId, run);
  /** One walk in a realm that names its error page, which says `says`. */
  const endsOnErrorPage = (
    given: Given,
    state: string,
    says: Readonly<Record<string, string>>,
    run: () => Promise<LightMyRequestResponse>,
    events?: readonly WalkEvent[]
  ) =>
    ends(
      { ...NAMED, ...given },
      state,
      async () => {
        const response = await run();
        browser.expectErrorPage(response, says);
        return response;
      },
      events
    );
  const finished = (signedOut: boolean, accounts?: string) => ({
    code: 'logout_finished',
    signed_out: String(signedOut),
    ...(accounts === undefined ? {} : { accounts }),
  });
  const says = async (run: Promise<LightMyRequestResponse>, words: string) => {
    const page = await run;
    expect(page.body).toContain(words);
    return page;
  };

  describe('an app asks for a sign-out', () => {
    it('is refused before the request is read', async () => {
      await ends({ host: 'unknown' }, 'misdirected_request.host', () =>
        app.inject({
          url: '/oauth/end-session',
          headers: { host: 'elsewhere.example.net' },
        })
      );
      await ends(
        { overLimit: true },
        'too_many_requests.end_session_limit',
        async () => {
          const tooMany = () =>
            app.inject({
              url: '/oauth/end-session',
              remoteAddress: '203.0.113.92',
            });
          for (let n = 0; n < RATE_LIMIT; n += 50) {
            await Promise.all(Array.from({ length: 50 }, tooMany));
          }
          return app.inject({
            url: '/oauth/end-session',
            remoteAddress: '203.0.113.92',
          });
        }
      );
      await ends({ params: 'malformed' }, 'validation_error.params', () =>
        app.inject({ url: '/oauth/end-session?state=one&state=two' })
      );
    });

    it('is sent again as a GET when a POST came without the session cookie', async () => {
      await ends({ method: 'postWithoutCookie' }, 'resent.as_get', async () => {
        const resent = await app.inject({
          method: 'POST',
          url: '/oauth/end-session',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          payload: new URLSearchParams(back()).toString(),
        });
        expect(resent.headers['location']).toBe(
          `${ORIGIN}/oauth/end-session?${new URLSearchParams(back()).toString()}`
        );
        return resent;
      });
    });

    it('is refused a client or a return URI that does not hold, and nothing ends', async () => {
      const { jar, people } = await signedIn();
      const hint = await hintFor(jar, people[0]);
      const disabled = await newClient(true);
      await change(disabled, 'enabled = false');
      const uri = { post_logout_redirect_uri: RETURN_URI };
      const elsewhere = {
        post_logout_redirect_uri: 'https://client.example.com/other',
      };
      const refusals: readonly (readonly [Given, string, Params])[] = [
        [
          { clientGate: 'mismatch' },
          'client_mismatch',
          { ...hint, client_id: unvetted.clientId },
        ],
        [{ ...ASKED, returnTo: 'noClient' }, 'return_without_client', uri],
        [
          { returnTo: 'unregistered' },
          'return_not_registered',
          { ...back(), ...hint, ...elsewhere },
        ],
        [
          { ...ASKED, returnTo: 'clientUnusable' },
          'return_client_unusable',
          back(disabled),
        ],
      ];
      for (const [given, state, params] of refusals) {
        await ends(given, `invalid_request.${state}`, () =>
          says(endSession(jar, params), 'This sign-out request is not valid')
        );
      }
      await withErrorPage(async () => {
        for (const [given, , params] of refusals) {
          await endsOnErrorPage(
            given,
            'invalid_request.error_page',
            { code: 'logout_refused' },
            () => endSession(jar, params)
          );
        }
      });
      expect(await liveOf(people)).toBe(1);
    });
  });

  describe("the app's ID token names an account of the browser", () => {
    /** A request with the hint of the account that signed in last. */
    async function hinted(
      accounts: number,
      params: (client: Client) => Params,
      client = vetted
    ) {
      const { jar, people } = await signedIn(accounts);
      const hint = await hintFor(jar, people.at(-1), client);
      const response = await endSession(jar, { ...hint, ...params(client) });
      expect(await liveOf(people)).toBe(accounts - 1);
      return response;
    }
    const nowhere = (): Params => ({});

    it('signs it out at once, and goes back to the app or to a page', async () => {
      await ends({}, 'signed_out.returned', async () => {
        const returned = await hinted(1, back);
        expect(returned.headers['location']).toBe(BACK_WITH_STATE);
        return returned;
      });
      await ends(NOWHERE, 'signed_out.page', () =>
        says(hinted(1, nowhere), 'You are signed out')
      );
      await ends(UNVETTED, 'signed_out.offered', () =>
        says(hinted(1, back, unvetted), 'Continue to auth.example.com')
      );
    });

    it('says that the other accounts stay', async () => {
      const others = { otherAccounts: 'some' };
      await ends({ ...NOWHERE, ...others }, 'signed_out.one_page', () =>
        says(hinted(2, nowhere), 'This account is signed out')
      );
      await ends({ ...UNVETTED, ...others }, 'signed_out.one_offered', () =>
        says(hinted(2, back, unvetted), 'This account is signed out')
      );
    });

    it("goes to the realm's error page where it names one", async () => {
      await withErrorPage(async () => {
        await endsOnErrorPage(
          NOWHERE,
          'signed_out.error_page',
          finished(true),
          () => hinted(1, nowhere)
        );
        await endsOnErrorPage(
          { ...NOWHERE, otherAccounts: 'some' },
          'signed_out.one_error_page',
          finished(false, 'one'),
          () => hinted(2, nowhere)
        );
      });
    });

    it('is answered an error while a store fails', async () => {
      const fails = (
        outcome: readonly WalkEvent[],
        state: string,
        fault: Fault,
        left: number
      ) =>
        breaks({}, ['END_SESSION', ...outcome], state, fault, async (fail) => {
          const { jar, people } = await signedIn();
          const params = { ...back(), ...(await hintFor(jar, people[0])) };
          fail();
          const response = await endSession(jar, params);
          expect(await liveOf(people)).toBe(left);
          return response;
        });
      await fails(['FAIL.server'], 'session_store', sessionStore, 1);
      await fails(['DONE', 'FAIL.server'], 'event_store', eventStore, 0);
    });
  });

  describe('nobody is signed in', () => {
    const nobody = (params: Params = {}) => endSession(new CookieJar(), params);

    it('has nothing to end, and goes back to the app or to a page', async () => {
      await ends(
        { ...NOBODY, hint: 'absent' },
        'nothing_to_end.returned',
        async () => {
          const returned = await nobody(back());
          expect(returned.headers['location']).toBe(BACK_WITH_STATE);
          return returned;
        }
      );
      await ends({ ...NOBODY, ...NOWHERE }, 'nothing_to_end.page', () =>
        says(nobody(), 'You are signed out')
      );
      await ends({ ...NOBODY, ...UNVETTED }, 'nothing_to_end.offered', () =>
        says(nobody(back(unvetted)), 'Continue to auth.example.com')
      );
      await withErrorPage(() =>
        endsOnErrorPage(
          { ...NOBODY, ...NOWHERE },
          'nothing_to_end.error_page',
          finished(true),
          () => nobody()
        )
      );
    });

    it('is answered an error while the event store fails', async () => {
      await breaks(
        NOBODY,
        ['END_SESSION', 'FAIL.server'],
        'event_store',
        eventStore,
        (fail) => {
          fail();
          return nobody(back());
        }
      );
    });

    describe('and the ID token names the session a sign-up left', () => {
      const leaves = async (
        params: Params,
        client = vetted,
        fail: () => void = () => undefined
      ) => {
        // A browser whose own session of the account ended elsewhere: its cookie goes too.
        const { jar, people } = await signedIn();
        const person = defined(people[0]);
        await endElsewhere(person);
        const sid = await logoutOnlySession(person);
        const hint = {
          id_token_hint: await idToken(person.userId, sid, client),
        };
        fail();
        return {
          response: await endSession(jar, { ...params, ...hint }),
          left: await liveOf([person]),
        };
      };
      const ended = async (params: Params, client = vetted) => {
        const { response, left } = await leaves(params, client);
        expect(left).toBe(0);
        return response;
      };

      it('ends it, and goes where a sign-out goes', async () => {
        await ends(LOGOUT_ONLY, 'signed_out.returned', () => ended(back()));
        await ends({ ...LOGOUT_ONLY, ...NOWHERE }, 'signed_out.page', () =>
          says(ended({}), 'You are signed out')
        );
        await ends({ ...LOGOUT_ONLY, ...UNVETTED }, 'signed_out.offered', () =>
          ended(back(unvetted), unvetted)
        );
        await withErrorPage(() =>
          endsOnErrorPage(
            { ...LOGOUT_ONLY, ...NOWHERE },
            'signed_out.error_page',
            finished(true),
            () => ended({})
          )
        );
      });

      it('is answered an error while a store fails', async () => {
        const fails = (
          outcome: readonly WalkEvent[],
          state: string,
          fault: Fault,
          live: number
        ) =>
          breaks(
            LOGOUT_ONLY,
            ['END_SESSION', ...outcome],
            state,
            fault,
            async (fail) => {
              const { response, left } = await leaves(back(), vetted, fail);
              expect(left).toBe(live);
              return response;
            }
          );
        await fails(['FAIL.server'], 'session_store', sessionStore, 1);
        await fails(['DONE', 'FAIL.server'], 'event_store', eventStore, 0);
      });
    });
  });

  describe('the person is asked', () => {
    interface Asked {
      readonly at: AtPage;
      readonly people: readonly Person[];
    }
    /** The confirm step, for a browser signed in to `accounts` accounts. */
    async function ask(params: Params = {}, accounts = 1): Promise<Asked> {
      const { jar, people } = await signedIn(accounts);
      const at = await browser.expectAt(
        jar,
        await endSession(jar, params),
        'logout_confirm'
      );
      return { at, people };
    }
    const SIGN_OUT = { decision: 'logout' };
    const SIGN_OUT_OF_ALL = { decision: 'logout_all' };
    const STAY = { decision: 'stay' };
    /** Whether a response touches the session cookie. */
    const goesTo = (response: LightMyRequestResponse, location: string) => {
      expect(response.headers['location'], response.body).toBe(location);
      return response;
    };

    it('reads the step, and who is signed in', async () => {
      const { at, people } = await ask(back());
      await ends(ASKED, 'atConfirmCeremony', async () => at.response);
      const step = () => browser.stepAnswer(at);
      const given = { method: 'get', logoutOnly: 'none', ...ASKED };
      await walk({ given, events: AT_STEP, ends: 'showingStep' }, step);
      await ends(
        ASKED,
        'showingPersonal',
        async () => {
          const personal = await browser.personalOf(at);
          expect(personal.body).toContain(defined(people[0]).email);
          return personal;
        },
        [...AT_STEP, 'READ_PERSONAL']
      );
      await walk(
        {
          given,
          events: [...AT_STEP, 'READ_PERSONAL', 'READ'],
          ends: 'showingStep',
        },
        step
      );
      expect(await liveOf(people)).toBe(1);
    });

    it('signs out, and goes back to the app or to the status page', async () => {
      for (const personal of [false, true]) {
        await ends(
          ASKED,
          'signed_out.confirmed_returned',
          async () => {
            const { at, people } = await ask(back());
            if (personal) await browser.personalOf(at);
            const response = await browser.answer(at, SIGN_OUT);
            expect(await liveOf(people)).toBe(0);
            return goesTo(response, BACK_WITH_STATE);
          },
          personal ? [...AT_STEP, 'READ_PERSONAL', 'ANSWER'] : ANSWERED
        );
      }
      await ends(
        { ...ASKED, ...NOWHERE },
        'signed_out.confirmed_page',
        async () =>
          goesTo(await browser.answer((await ask()).at, SIGN_OUT), STATUS_PAGE),
        ANSWERED
      );
      // The app dropped its return URI while the page was open.
      await ends(
        { ...ASKED, recheck: 'lost' },
        'signed_out.confirmed_page',
        async () => {
          const client = await newClient(true);
          const { at } = await ask(back(client));
          await change(client, `post_logout_redirect_uris = '[]'`);
          return goesTo(await browser.answer(at, SIGN_OUT), STATUS_PAGE);
        },
        ANSWERED
      );
    });

    it('signs out of every account', async () => {
      await ends(
        { ...ASKED, otherAccounts: 'some', decision: 'logoutAll' },
        'signed_out.confirmed_returned',
        async () => {
          const { at, people } = await ask(back(), 2);
          const response = await browser.answer(at, SIGN_OUT_OF_ALL);
          expect(await liveOf(people)).toBe(0);
          return goesTo(response, BACK_WITH_STATE);
        },
        ANSWERED
      );
    });

    it('stays signed in, by the answer or by a cancel', async () => {
      const stays = (
        given: Given,
        state: string,
        params: Params,
        location: string,
        events: readonly WalkEvent[],
        run: (at: AtPage) => Promise<LightMyRequestResponse>
      ) =>
        ends(
          { ...ASKED, ...given },
          state,
          async () => {
            const { at, people } = await ask(params);
            const response = await run(at);
            expect(await liveOf(people)).toBe(1);
            return goesTo(response, location);
          },
          events
        );
      const declines = { decision: 'stay' };
      const answersStay = (at: AtPage) => browser.answer(at, STAY);
      await stays(
        declines,
        'stayed.returned',
        back(),
        BACK_WITH_STATE,
        ANSWERED,
        answersStay
      );
      await stays(
        { ...declines, ...NOWHERE },
        'stayed.page',
        {},
        STATUS_PAGE,
        ANSWERED,
        answersStay
      );
      const cancel = (at: AtPage) => browser.cancel(at);
      const cancelled: WalkEvent[] = [...AT_STEP, 'CANCEL'];
      await stays(
        {},
        'stayed.returned',
        back(),
        BACK_WITH_STATE,
        cancelled,
        cancel
      );
      await stays(
        {},
        'stayed.returned',
        back(),
        BACK_WITH_STATE,
        [...AT_STEP, 'READ_PERSONAL', 'CANCEL'],
        async (at) => {
          await browser.personalOf(at);
          return browser.cancel(at);
        }
      );
    });

    it('finds the session ended elsewhere', async () => {
      const gone = { ...ASKED, sessionAtFinish: 'ended' };
      const late = async (params: Params, fields: Params) => {
        const { at, people } = await ask(params);
        return browser.answer(at, fields, {
          meanwhile: () => endElsewhere(defined(people[0])),
        });
      };
      await ends(
        gone,
        'nothing_to_end.finish_returned',
        async () => goesTo(await late(back(), SIGN_OUT), BACK_WITH_STATE),
        ANSWERED
      );
      await ends(
        { ...gone, ...NOWHERE },
        'nothing_to_end.finish_page',
        async () => goesTo(await late({}, SIGN_OUT), STATUS_PAGE),
        ANSWERED
      );
      await ends(
        { ...gone, ...NOWHERE, decision: 'logoutAll' },
        'nothing_to_end.finish_page',
        async () => goesTo(await late({}, SIGN_OUT_OF_ALL), STATUS_PAGE),
        ANSWERED
      );
      await withErrorPage(() =>
        endsOnErrorPage(
          { ...gone, ...NOWHERE, decision: 'logoutAll' },
          'nothing_to_end.finish_all_error_page',
          finished(true, 'all'),
          () => late({}, SIGN_OUT_OF_ALL),
          ANSWERED
        )
      );
    });

    it("goes to the realm's error page where it names one", async () => {
      await withErrorPage(async () => {
        const others = { ...ASKED, ...NOWHERE, otherAccounts: 'some' };
        await endsOnErrorPage(
          others,
          'signed_out.confirmed_one_error_page',
          finished(false, 'one'),
          async () => browser.answer((await ask({}, 2)).at, SIGN_OUT),
          ANSWERED
        );
        await endsOnErrorPage(
          { ...others, decision: 'logoutAll' },
          'signed_out.confirmed_all_error_page',
          finished(true, 'all'),
          async () => browser.answer((await ask({}, 2)).at, SIGN_OUT_OF_ALL),
          ANSWERED
        );
      });
    });

    it('is refused an answer outside the grammar, and one that comes too late', async () => {
      await ends(
        { ...ASKED, decision: 'malformed' },
        'invalid_answer.grammar',
        async () => {
          const { at, people } = await ask();
          const refused = await browser.answer(
            at,
            { decision: 'later' },
            { json: true }
          );
          expect(await liveOf(people)).toBe(1);
          return refused;
        },
        ANSWERED
      );
      const later = () =>
        vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60 * 60_000 });
      await ends(
        ASKED,
        'interaction_expired.finished_late',
        async () =>
          browser.answer((await ask()).at, SIGN_OUT, { meanwhile: later }),
        [...ANSWERED, 'FAIL.expired']
      );
      vi.useRealTimers();
      await ends(
        ASKED,
        'interaction_expired.cancelled_late',
        async () => browser.cancel((await ask()).at, later),
        [...AT_STEP, 'CANCEL', 'FAIL.expired']
      );
    });

    it('is answered an error while a store fails', async () => {
      await breaks(
        ASKED,
        ['END_SESSION', 'FAIL.server'],
        'interaction_store',
        interactionStore,
        async (fail) => {
          const { jar } = await signedIn();
          fail();
          return endSession(jar, back());
        }
      );
      const fails = (
        given: Given,
        fields: Params,
        outcome: readonly WalkEvent[],
        state: string,
        fault: Fault,
        meanwhile: (people: readonly Person[]) => unknown = () => undefined
      ) =>
        breaks(
          { ...ASKED, ...given },
          [...ANSWERED, ...outcome],
          `${state}_at_finish`,
          fault,
          async (fail) => {
            const { at, people } = await ask(back());
            return browser.answer(at, fields, {
              meanwhile: async () => {
                await meanwhile(people);
                fail();
              },
            });
          }
        );
      const all = { decision: 'logoutAll' };
      const FIRST: WalkEvent[] = ['FAIL.server'];
      const SECOND: WalkEvent[] = ['DONE', 'FAIL.server'];
      const THIRD: WalkEvent[] = ['DONE', 'DONE', 'FAIL.server'];
      await fails({}, SIGN_OUT, FIRST, 'interaction_store', interactionStore);
      await fails({}, SIGN_OUT, SECOND, 'session_store', sessionStore);
      await fails(all, SIGN_OUT_OF_ALL, SECOND, 'session_store', sessionStore);
      const signOutEvent: Fault = () =>
        failOnce(app.repositories.events, 'emitInOwnTransaction', {
          after: EVENTS_OF_AN_ANSWER,
        });
      await fails({}, SIGN_OUT, THIRD, 'event_store', signOutEvent);
      await fails(
        { decision: 'stay' },
        STAY,
        SECOND,
        'event_store',
        signOutEvent
      );
      await fails(
        { sessionAtFinish: 'ended' },
        SIGN_OUT,
        SECOND,
        'event_store',
        signOutEvent,
        (people) => endElsewhere(defined(people[0]))
      );
      await breaks(
        ASKED,
        [...AT_STEP, 'CANCEL', 'FAIL.server'],
        'interaction_store_at_finish',
        interactionStore,
        async (fail) => browser.cancel((await ask()).at, fail)
      );
    });
  });

  describe('the sign-out status page', () => {
    it('says whether the browser is signed in', async () => {
      const { jar } = await signedIn();
      const none = () => status(new CookieJar());
      const some = () => status(browser.copyOf(jar));
      await ends(
        NOBODY,
        'status.signed_out',
        () => says(none(), 'You are signed out'),
        ['STATUS']
      );
      await ends(
        {},
        'status.signed_in',
        () => says(some(), 'You are still signed in'),
        ['STATUS']
      );
      await withErrorPage(async () => {
        await endsOnErrorPage(
          NOBODY,
          'status.error_page_signed_out',
          finished(true),
          none,
          ['STATUS']
        );
        await endsOnErrorPage(
          {},
          'status.error_page_signed_in',
          finished(false),
          some,
          ['STATUS']
        );
      });
    });
  });
});
