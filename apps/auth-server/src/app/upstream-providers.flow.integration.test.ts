import { createHash, randomUUID } from 'node:crypto';

import { stepUrn } from '@qauth-labs/shared-interaction-contract';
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
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  registerPasswordAccount,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import {
  type AtPage,
  type FlowBrowser,
  flowBrowser,
} from '../testing/flow-browser';
import { before, failOnce, keyHolds } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { leavePageTarget } from '../testing/leave-page';
import {
  type AtProvider,
  fakeUpstream,
  GONE,
  newPerson,
  REDIRECT_URI,
  STATE,
  upstreamWalks,
} from '../testing/upstream-walks';
import { REDIS_KEYS } from './constants/redis-keys';

/**
 * The walks of `federation.upstream-sign-in` (#639) and `federation.upstream-link` (#670) on the real
 * server, with Postgres and Redis, and a fake OpenID Provider its egress client reaches. What no request
 * brings about, such as a store that fails or an account another person changes between two reads, is done
 * where it would happen. The pages are replayed in a browser (each flow's binding.yaml).
 * upstream-sign-in.integration.test.ts and upstream-link.integration.test.ts check what is stored.
 */

const signIn = flowWalks('federation/upstream-sign-in');
const link = flowWalks('federation/upstream-link');

const ORIGIN = 'https://auth.example.com';
const UPSTREAM = stepUrn('upstream');
const LINK_STEP = stepUrn('upstream_link');

type Given = Readonly<Record<string, string>>;
type Walks = typeof signIn;
type Fault = { readonly failed: () => boolean };

/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');
/** Picked, started and kept: the person is at the provider. */
const PICKED: WalkEvent[] = ['PICK', ...done(2)];
const RETURNED: WalkEvent[] = [...PICKED, 'BROWSER_RETURNS'];
const ROUTED: Given = { start: 'picked' };
/** A link the request asks for, and the person back from the provider. */
const ASKED: Given = { entry: 'qauthLink' };
const LINK_RETURNED: WalkEvent[] = ['LINK_REQUEST', 'DONE', 'BROWSER_RETURNS'];
const CHOSEN: WalkEvent[] = ['UNKNOWN_IDENTITY', 'LINK'];
const SIGNED_IN: WalkEvent[] = [...CHOSEN, 'DONE', 'SIGNED_IN'];
const ERROR_PAGE: Given = { errorPage: 'named' };
const HELD: Given = { signInWay: 'heldProvider', heldBy: 'anAccount' };

// outside replay: what a provider, a store or another request answers at one moment; the stub of the pages has one of each
describe('the upstream providers, on the real server', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let browser: FlowBrowser;
  let upstream: ReturnType<typeof upstreamWalks>;
  let provider: Awaited<ReturnType<typeof fakeUpstream>>['provider'];
  let realmId: string;
  /** An app an operator flagged first-party, which may ask for a link, and one that asks for consent. */
  let portal: string;
  let notes: string;
  /** A provider on the sign-in's page. */
  let listed: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    const fake = await fakeUpstream();
    provider = fake.provider;
    server = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        AUTHORIZE_RATE_LIMIT: '10000',
        AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      },
      { egressClientFactory: fake.egressClientFactory }
    );
    app = server.app;
    browser = flowBrowser(app, ORIGIN);
    await withoutProfileFields(app);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    upstream = upstreamWalks(app, browser, provider, {
      origin: ORIGIN,
      realmId,
    });
    portal = await newClient();
    await sql(
      `UPDATE oauth_clients SET first_party_profile = 'web_redirect', first_party_reason = 'The portal.'
        WHERE client_id = $1`,
      [portal]
    );
    notes = await newClient();
    listed = await upstream.newProvider({ listed: true });
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    provider.tamper = {};
    vi.restoreAllMocks();
  });

  const sql = <Row extends object>(text: string, values: unknown[] = []) =>
    app.dbPool.query<Row>(text, values);

  async function newClient(): Promise<string> {
    const clientId = `upstream-walk-${randomUUID()}`;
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
      name: 'Upstream walks app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    return clientId;
  }

  // --- The person's way there and back ---------------------------------------------------------------

  /** The sign-in's first page, for an app's request. */
  async function atSignIn(): Promise<AtPage> {
    const jar = new CookieJar();
    return browser.expectAt(
      jar,
      await upstream.authorize(jar, portal),
      'identifier'
    );
  }
  /** At a provider picked on that page. */
  const picked = async (type = listed) => upstream.pick(await atSignIn(), type);

  /** At a provider the request itself names: to sign in, or to link an account there. */
  async function routed(
    type: string,
    by: 'qauth_upstream' | 'qauth_link' = 'qauth_upstream',
    extra: Readonly<Record<string, string>> = {}
  ): Promise<AtProvider> {
    const jar = new CookieJar();
    const response = await upstream.authorize(jar, portal, {
      [by]: type,
      ...extra,
    });
    return upstream.startRouted(jar, type, response);
  }
  /** Where a routed request starts the provider. */
  async function startOf(type: string, by: 'qauth_upstream' | 'qauth_link') {
    const jar = new CookieJar();
    const { headers } = await upstream.authorize(jar, portal, { [by]: type });
    const { pathname, search } = new URL(String(headers['location']), ORIGIN);
    return { jar, url: `${pathname}${search}` };
  }

  /** The ceremony page a sign-in at a provider came back to. */
  const pageOf = (
    { jar, id }: AtProvider,
    response: LightMyRequestResponse
  ): AtPage => {
    const at = browser.pageOf(jar, response);
    expect(at.id).toBe(id);
    return at;
  };

  // --- What came of it -------------------------------------------------------------------------------

  /** Holds that the last event of the type `run` records is for the reason. */
  async function recorded<T>(
    type: string,
    reason: string,
    run: () => Promise<T>
  ): Promise<T> {
    const read = async () =>
      (
        await sql<{ reason: string }>(
          `SELECT data->>'reason' AS reason FROM events WHERE type = $1 ORDER BY seq`,
          [`urn:qauth:event:user.${type}:v1-rc.0`]
        )
      ).rows.map((row) => row.reason);
    const earlier = (await read()).length;
    const result = await run();
    expect((await read()).slice(earlier).at(-1)).toBe(reason);
    return result;
  }
  const refusedFor = <T>(reason: string, run: () => Promise<T>) =>
    recorded('sign_in_failed', reason, run);
  const notLinkedFor = <T>(reason: string, run: () => Promise<T>) =>
    recorded('upstream_link_failed', reason, run);

  /** Holds that a store failed under `run`. */
  async function under<T>(fault: Fault, run: () => Promise<T>): Promise<T> {
    const result = await run();
    expect(fault.failed()).toBe(true);
    return result;
  }
  const limitsFail = () =>
    failOnce(app.redis, 'evalsha', { when: anyKey('round-limits:') });
  /** Whether a script's arguments name a key that holds `part`. */
  const anyKey =
    (part: string) =>
    (...args: unknown[]) =>
      args.flat().some(keyHolds(part));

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

  /** The person signed in, and the browser goes to the client with a code. */
  function expectCode(target: string): void {
    const url = new URL(target);
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      code: expect.stringMatching(/.+/),
      state: STATE,
      iss: ORIGIN,
    });
  }

  /** The step the callback came back to says what went wrong, and offers the other ways in. */
  async function expectRefused(
    at: AtProvider,
    response: LightMyRequestResponse,
    error: string
  ) {
    const step = await browser.stepOf(pageOf(at, response));
    expect(step).toMatchObject({ step: UPSTREAM, error });
    return response;
  }

  const recordKey = (id: string) =>
    REDIS_KEYS.INTERACTION(
      realmId,
      createHash('sha256').update(id).digest('hex')
    );

  /** The person never comes back: the store keeps the interaction for a while, and then no page has it. */
  async function expires(id: string): Promise<void> {
    const left = await app.redis.pttl(recordKey(id));
    expect(left).toBeGreaterThan(0);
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
  }

  // ---------------------------------------------------------------------------------------------------

  describe(signIn.id, () => {
    const reaches = ends(signIn);

    /** Someone whose account holds their identity at the provider. */
    async function known(
      type = listed,
      held?: Parameters<typeof upstream.hold>[2]
    ) {
      const person = newPerson();
      return { person, userId: await upstream.hold(type, person, held) };
    }

    it('signs a person in through a provider they pick, or the request names', async () => {
      const { person } = await known();
      await reaches({}, 'code_issued', [...RETURNED, ...done(3)], async () => {
        const back = await upstream.returnsAs(await picked(), person);
        expect(back.statusCode).toBe(303);
        expectCode(String(back.headers['location']));
        return back;
      });
      const hidden = await upstream.newProvider();
      const partner = await known(hidden);
      await reaches(
        ROUTED,
        'code_issued',
        ['ROUTE', ...RETURNED.slice(1), ...done(3)],
        async () => {
          const back = await upstream.returnsAs(
            await routed(hidden),
            partner.person
          );
          expect(back.statusCode).toBe(303);
          expectCode(String(back.headers['location']));
          return back;
        }
      );
    });

    it('starts no provider that is off, or that cannot start', async () => {
      const off = async (by: 'pick' | 'route') => {
        const type = await upstream.newProvider({ listed: by === 'pick' });
        return { type, turnOff: () => upstream.turnOff(type) };
      };
      await reaches(
        { provider: 'off' },
        'bad_request.upstream_unavailable',
        ['ROUTE'],
        () =>
          refusedFor('upstream_unavailable', async () => {
            const { type, turnOff } = await off('route');
            const { jar, url } = await startOf(type, 'qauth_upstream');
            await turnOff();
            return browser.get(jar, url);
          })
      );
      await reaches(
        { provider: 'off' },
        'invalid_answer.provider_off',
        ['PICK'],
        async () => {
          const { type, turnOff } = await off('pick');
          return browser.answerAs(
            await atSignIn(),
            UPSTREAM,
            { provider: type },
            { meanwhile: turnOff }
          );
        }
      );

      const unreachable = { startAnswer: 'unavailable' };
      await reaches(
        unreachable,
        'bad_request.upstream_unavailable',
        ['ROUTE', 'FAIL.rejected'],
        async () => {
          const { jar, url } = await startOf(
            await upstream.newProvider({ issuer: GONE }),
            'qauth_upstream'
          );
          return browser.get(jar, url);
        }
      );
      const gone = await upstream.newProvider({ issuer: GONE, listed: true });
      await reaches(
        unreachable,
        'step_continues.provider_unavailable',
        ['PICK', 'FAIL.rejected'],
        async () => {
          const at = await atSignIn();
          const response = await browser.answerAs(at, UPSTREAM, {
            provider: gone,
          });
          expect(await browser.stepOf(at)).toMatchObject({
            error: 'provider_unavailable',
          });
          return response;
        }
      );
      await upstream.turnOff(gone);
    });

    it('starts nothing the store cannot keep', async () => {
      const pendingFails = () =>
        failOnce(app.redis, 'set', { when: keyHolds('upstream-sign-in:') });
      await reaches(
        {},
        'bad_request.upstream_unavailable',
        ['ROUTE', 'DONE', 'FAIL.store'],
        async () => {
          const { jar, url } = await startOf(listed, 'qauth_upstream');
          return under(pendingFails(), () => browser.get(jar, url));
        }
      );
      await reaches(
        {},
        'temporarily_unavailable.start',
        ['PICK', 'DONE', 'FAIL.store'],
        async () => {
          const at = await atSignIn();
          return under(pendingFails(), () =>
            browser.answerAs(at, UPSTREAM, { provider: listed }, { json: true })
          );
        }
      );
    });

    it('leaves a sign-in nobody comes back to', async () => {
      await signIn.walk(
        { events: [...PICKED, 'ABANDON'], ends: 'abandoned' },
        async () => {
          const at = await picked();
          await expires(at.id);
        }
      );
    });

    it('refuses a callback in another browser, and spends nothing', async () => {
      const elsewhere = (given: Given, state: string) =>
        reaches(
          { arrival: 'otherBrowser', ...given },
          state,
          RETURNED,
          async () => {
            const { person } = await known();
            const at = await picked();
            const answered = upstream.signedInAt(at, person);
            const foreign = await refusedFor('transaction_mismatch', () =>
              upstream.comesBack(at, new CookieJar(), answered)
            );
            // The browser that started it still can.
            expectCode(
              String(
                (await upstream.comesBack(at, at.jar, answered)).headers[
                  'location'
                ]
              )
            );
            return foreign;
          }
        );
      await elsewhere({}, 'bad_request.transaction_mismatch');
      await browser.withErrorPage(realmId, () =>
        elsewhere(ERROR_PAGE, 'error_page.transaction_mismatch')
      );
    });

    it('goes back to the page when the provider proves nobody', async () => {
      const says = (
        completion: string,
        reason: string,
        error: string,
        back: (at: AtProvider) => Promise<LightMyRequestResponse>
      ) =>
        reaches(
          { completion },
          `step_continues.${error}`,
          RETURNED,
          async () => {
            const at = await picked();
            return expectRefused(
              at,
              await refusedFor(reason, () => back(at)),
              error
            );
          }
        );
      await says('declined', 'declined', 'provider_declined', (at) =>
        upstream.returnsWith(at, 'access_denied')
      );
      await says('providerError', 'provider_error', 'provider_error', (at) =>
        upstream.returnsWith(at, 'server_error')
      );
      await says('failed', 'invalid_response', 'provider_error', (at) => {
        provider.tamper.idTokenClaims = { aud: 'another-client' };
        return upstream.returnsAs(at, newPerson());
      });
      await says(
        'unreachable',
        'upstream_unavailable',
        'provider_unavailable',
        (at) => {
          provider.tamper.tokenAnswer = () =>
            Promise.reject(new Error('no route to the provider'));
          return upstream.returnsAs(at, newPerson());
        }
      );
    });

    it('finds the account by the identity alone', async () => {
      await reaches(
        {},
        'server_error.store',
        [...RETURNED, 'FAIL.server'],
        async () => {
          const at = await picked();
          const fault = failOnce(
            app.repositories.userCredentials,
            'findByRealmProviderSub'
          );
          return under(fault, () => upstream.returnsAs(at, newPerson()));
        }
      );
      const refused = (
        given: Given,
        reason: string,
        person: () => Promise<{ person: ReturnType<typeof newPerson> }>
      ) =>
        reaches(
          given,
          'step_continues.unknown_identity',
          [...RETURNED, 'DONE'],
          async () => {
            const { person: somebody } = await person();
            const at = await picked();
            const back = await refusedFor(reason, () =>
              upstream.returnsAs(at, somebody)
            );
            return expectRefused(at, back, 'unknown_identity');
          }
        );
      await refused({ issuer: 'differs' }, 'issuer_mismatch', () =>
        known(listed, { iss: 'https://earlier.example.org' })
      );
      await refused(
        { credentialState: 'disabled' },
        'credential_disabled',
        async () => {
          const somebody = await known();
          await sql(
            'UPDATE user_credentials SET disabled_at = $1 WHERE user_id = $2',
            [Date.now(), somebody.userId]
          );
          return somebody;
        }
      );
      await reaches(
        { credential: 'unknown' },
        'step_continues.upstream_link',
        [...RETURNED, 'DONE'],
        async () => {
          const person = newPerson();
          // Another account holds the address the provider vouches for, which decides nothing.
          await registerPasswordAccount(app, String(person.claims?.['email']));
          const at = await picked();
          const back = await upstream.returnsAs(at, person);
          expect((await browser.stepOf(pageOf(at, back))).step).toBe(LINK_STEP);
          expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          return back;
        }
      );
    });

    describe('the round of the engine', () => {
      const LOOKED_UP: WalkEvent[] = [...RETURNED, 'DONE'];

      it('goes back to the page while its stores cannot answer', async () => {
        await reaches(
          {},
          'step_continues.service_unavailable',
          [...LOOKED_UP, 'FAIL.unavailable'],
          async () => {
            const { person } = await known();
            const at = await picked();
            const back = await refusedFor('unavailable', () =>
              under(limitsFail(), () => upstream.returnsAs(at, person))
            );
            return expectRefused(at, back, 'service_unavailable');
          }
        );
      });

      it('ends without an interaction to go back to', async () => {
        const gone = (given: Given, state: string) =>
          reaches(
            { engineAnswer: 'movedOn', ...given },
            state,
            [...LOOKED_UP, 'DONE'],
            async () => {
              const { person } = await known();
              const at = await picked();
              await app.redis.del(recordKey(at.id));
              return refusedFor('interaction_expired', () =>
                upstream.returnsAs(at, person)
              );
            }
          );
        await gone({}, 'bad_request.interaction_expired');
        await browser.withErrorPage(realmId, () =>
          gone(ERROR_PAGE, 'error_page.interaction_expired')
        );
      });

      it('holds the sign-in back, starts it again, or refuses it', async () => {
        const answers = (
          given: Given,
          state: string,
          reason: string,
          run: (
            person: ReturnType<typeof newPerson>,
            userId: string
          ) => Promise<{
            at: AtProvider;
            meanwhile?: () => Promise<unknown>;
          }>,
          check: (
            at: AtProvider,
            back: LightMyRequestResponse
          ) => Promise<unknown>
        ) =>
          reaches(given, state, [...LOOKED_UP, 'DONE'], async () => {
            const { person, userId } = await known();
            const { at, meanwhile } = await run(person, userId);
            await meanwhile?.();
            const back = await refusedFor(reason, () =>
              upstream.returnsAs(at, person)
            );
            await check(at, back);
            return back;
          });
        const says =
          (error: string) => (at: AtProvider, back: LightMyRequestResponse) =>
            expectRefused(at, back, error);

        try {
          await answers(
            { engineAnswer: 'throttled' },
            'step_continues.too_many_requests',
            'throttled',
            async () => ({ at: await picked(), meanwhile: () => holdBack() }),
            says('too_many_requests')
          );
        } finally {
          await letGo();
        }
        await answers(
          { engineAnswer: 'ended' },
          'step_continues.transaction_ended',
          'transaction_expired',
          async () => {
            const at = await picked();
            return { at, meanwhile: () => ageTransaction(at.id) };
          },
          async (at, back) => {
            const step = await browser.stepOf(pageOf(at, back));
            expect(step).toMatchObject({
              step: stepUrn('identifier'),
              notice: 'expired',
            });
          }
        );
        await answers(
          { presence: 'notShown' },
          'step_continues.provider_error',
          'sign_in_not_fresh',
          async () => {
            provider.tamper.idTokenClaims = { auth_time: undefined };
            return {
              at: await routed(listed, 'qauth_upstream', { prompt: 'login' }),
            };
          },
          says('provider_error')
        );
        await answers(
          { engineAnswer: 'refuses' },
          'step_continues.unknown_identity',
          'account_disabled',
          async (_, userId) => {
            await sql('UPDATE users SET enabled = false WHERE id = $1', [
              userId,
            ]);
            return { at: await picked() };
          },
          says('unknown_identity')
        );
      });

      /** The realm's limits hold this address back, as many failed rounds do. */
      const blocked = async () => {
        const { createServerDigests } =
          await import('./helpers/password-attempts');
        const { clientAddressKey } = await import('./helpers/client-address');
        const hmac = await createServerDigests(app).ipDigest({
          realmId,
          identifier: clientAddressKey({ ip: '127.0.0.1' } as Parameters<
            typeof clientAddressKey
          >[0]),
        });
        return `round-limits:{${realmId}}:ip:${hmac}:block`;
      };
      const holdBack = async () =>
        app.redis.set(
          await blocked(),
          String(Date.now() + 600_000),
          'PX',
          600_000
        );
      const letGo = async () => app.redis.del(await blocked());
      /** The sign-in began longer ago than one may last. */
      async function ageTransaction(id: string): Promise<void> {
        const record = JSON.parse(
          defined((await app.redis.get(recordKey(id))) ?? undefined)
        ) as {
          signInTransaction: { createdAt: number };
        };
        record.signInTransaction.createdAt -= 3 * 60 * 60_000;
        await app.redis.set(recordKey(id), JSON.stringify(record), 'KEEPTTL');
      }
    });

    it('goes on once the engine took the proof, whether or not the claims could be mapped', async () => {
      const unproved = await upstream.newProvider({
        listed: true,
        marksVerified: false,
      });
      const mapped = (events: WalkEvent[], fault: () => Fault | undefined) => {
        const AT_MAPPERS: WalkEvent[] = [...RETURNED, ...done(2), ...events];
        const comesBack = async (
          at: AtProvider,
          person: ReturnType<typeof newPerson>
        ) => {
          const failing = fault();
          const back = await upstream.returnsAs(at, person);
          expect(failing?.failed() ?? true).toBe(true);
          return back;
        };
        return { AT_MAPPERS, comesBack };
      };
      for (const { AT_MAPPERS, comesBack } of [
        mapped(['DONE'], () => undefined),
        mapped(['FAIL.server'], () =>
          failOnce(app.repositories.upstreamProviderMappers, 'listByProvider')
        ),
      ]) {
        await reaches({}, 'code_issued', AT_MAPPERS, async () => {
          const back = await comesBack(await picked(), (await known()).person);
          expect(back.statusCode).toBe(303);
          expectCode(String(back.headers['location']));
          return back;
        });
        await reaches(
          { furtherStep: 'verification' },
          'step_continues.ceremony_page',
          AT_MAPPERS,
          async () => {
            const { person, userId } = await known(unproved, {
              verified: false,
            });
            await app.repositories.userAttributes.upsertMany(userId, [
              {
                source: unproved,
                attrKey: 'email',
                attrValue: String(person.claims?.['email']),
                verified: false,
                expiresAt: null,
              },
            ]);
            const at = await picked(unproved);
            const back = await comesBack(at, person);
            expect((await browser.stepOf(pageOf(at, back))).step).toBe(
              stepUrn('email_code')
            );
            return back;
          }
        );
        await reaches(
          { purpose: 'account' },
          'signed_in.account',
          AT_MAPPERS,
          async () => {
            const jar = new CookieJar();
            const device = await browser.expectAt(
              jar,
              await browser.get(jar, '/device'),
              'identifier'
            );
            const back = await comesBack(
              await upstream.pick(device, listed),
              (await known()).person
            );
            await browser.expectAt(jar, back, 'device_code');
            return back;
          }
        );
      }
    });
  });

  // ---------------------------------------------------------------------------------------------------

  describe(link.id, () => {
    const reaches = ends(link);

    /** Someone with an account here, and one at the provider that nobody here holds. */
    async function owner() {
      const person = newPerson();
      const email = `owner-${randomUUID()}@example.test`;
      return {
        person,
        email,
        userId: await registerPasswordAccount(app, email),
      };
    }
    type Owner = Awaited<ReturnType<typeof owner>>;

    /** The page that asks which account the identity goes to. */
    async function atChoice(
      person = newPerson(),
      type = listed
    ): Promise<AtPage> {
      const at = await routed(type);
      const page = pageOf(at, await upstream.returnsAs(at, person));
      expect((await browser.stepOf(page)).step).toBe(LINK_STEP);
      return page;
    }
    const choose = (
      at: AtPage,
      decision: 'link' | 'create',
      options?: Parameters<FlowBrowser['answer']>[2]
    ) => browser.answer(at, { decision }, options);

    /** The first page of the sign-in to the account. */
    async function atOwnersSignIn(at: AtPage): Promise<AtPage> {
      const page = browser.pageOf(at.jar, await choose(at, 'link'));
      expect(page.id).toBe(at.id);
      expect((await browser.stepOf(page)).step).toBe(stepUrn('identifier'));
      return page;
    }
    async function signsIn(
      at: AtPage,
      { email }: Owner,
      password = E2E_PASSWORD
    ) {
      await browser.answer(at, { login_hint: email });
      return browser.answer(at, { password });
    }

    it('links the identity to the account the person signs in to', async () => {
      await reaches({}, 'linked', [...SIGNED_IN, 'DONE'], async () => {
        const somebody = await owner();
        const at = await atOwnersSignIn(await atChoice(somebody.person));
        expect(
          await upstream.credentialOf(listed, somebody.person)
        ).toBeUndefined();
        const finished = await signsIn(at, somebody);
        expectCode(leavePageTarget(finished));
        const held = await upstream.credentialOf(listed, somebody.person);
        expect(held?.userId).toBe(somebody.userId);
        return finished;
      });
      await reaches(
        { ...ASKED, newAccount: 'notOffered' },
        'linked',
        [...LINK_RETURNED, 'DONE', 'LINK', 'DONE', 'SIGNED_IN', 'DONE'],
        async () => {
          const somebody = await owner();
          const asked = await routed(listed, 'qauth_link');
          const at = pageOf(
            asked,
            await upstream.returnsAs(asked, somebody.person)
          );
          const finished = await signsIn(await atOwnersSignIn(at), somebody);
          expectCode(leavePageTarget(finished));
          const held = await upstream.credentialOf(listed, somebody.person);
          expect(held?.userId).toBe(somebody.userId);
          return finished;
        }
      );
    });

    it('takes a link only from an app that may ask for one, and a provider that can start', async () => {
      await reaches(
        { ...ASKED, linkRequest: 'ignored' },
        'link_ignored.authorization_request',
        ['LINK_REQUEST'],
        async () => {
          const jar = new CookieJar();
          const response = await upstream.authorize(jar, notes, {
            qauth_link: listed,
          });
          await browser.expectAt(jar, response, 'identifier');
          return response;
        }
      );
      await reaches(
        ASKED,
        'bad_request.upstream_unavailable',
        ['LINK_REQUEST', 'FAIL.unavailable'],
        async () => {
          const { jar, url } = await startOf(
            await upstream.newProvider({ issuer: GONE }),
            'qauth_link'
          );
          return browser.get(jar, url);
        }
      );
    });

    it('links nothing the provider did not prove to this browser', async () => {
      const elsewhere = (given: Given, state: string) =>
        reaches(
          { ...ASKED, arrival: 'otherBrowser', ...given },
          state,
          LINK_RETURNED,
          async () => {
            const at = await routed(listed, 'qauth_link');
            const answered = upstream.signedInAt(at, newPerson());
            return refusedFor('transaction_mismatch', () =>
              upstream.comesBack(at, new CookieJar(), answered)
            );
          }
        );
      await elsewhere({}, 'bad_request.transaction_mismatch');
      await browser.withErrorPage(realmId, () =>
        elsewhere(ERROR_PAGE, 'error_page.transaction_mismatch')
      );
      await reaches(
        { ...ASKED, completion: 'declined' },
        'step_continues.provider_declined',
        LINK_RETURNED,
        async () => {
          const at = await routed(listed, 'qauth_link');
          return expectRefused(
            at,
            await upstream.returnsWith(at, 'access_denied'),
            'provider_declined'
          );
        }
      );
      await reaches(
        { ...ASKED, completion: 'failed' },
        'step_continues.provider_error',
        LINK_RETURNED,
        async () => {
          const at = await routed(listed, 'qauth_link');
          provider.tamper.idTokenClaims = { aud: 'another-client' };
          return expectRefused(
            at,
            await upstream.returnsAs(at, newPerson()),
            'provider_error'
          );
        }
      );
    });

    it('leaves an identity with the account that holds it', async () => {
      await reaches(
        ASKED,
        'server_error.store',
        [...LINK_RETURNED, 'FAIL.server'],
        async () => {
          const at = await routed(listed, 'qauth_link');
          const fault = failOnce(
            app.repositories.userCredentials,
            'findByRealmProviderSub'
          );
          return under(fault, () => upstream.returnsAs(at, newPerson()));
        }
      );
      await reaches(
        { ...ASKED, holder: 'otherAccount' },
        'link_refused.held_at_callback',
        [...LINK_RETURNED, 'DONE'],
        async () => {
          const person = newPerson();
          const holder = await upstream.hold(listed, person);
          const at = await routed(listed, 'qauth_link');
          const back = await notLinkedFor('already_linked', () =>
            upstream.returnsAs(at, person)
          );
          expect(await browser.stepOf(pageOf(at, back))).toMatchObject({
            step: LINK_STEP,
            error: 'already_linked',
          });
          expect((await upstream.credentialOf(listed, person))?.userId).toBe(
            holder
          );
          return back;
        }
      );
    });

    it('takes the choice only from its own browser, and only as it was offered', async () => {
      const expired = async (at: AtPage, decision: 'link' | 'create') => {
        const response = await choose(
          { ...at, jar: new CookieJar() },
          decision
        );
        // It goes on where it began.
        expect((await browser.stepOf(at)).step).toBe(LINK_STEP);
        return response;
      };
      const other = { answerFrom: 'otherBrowser' };
      await reaches(
        other,
        'interaction_expired.other_browser',
        CHOSEN,
        async () => expired(await atChoice(), 'link')
      );
      await reaches(
        other,
        'interaction_expired.other_browser',
        ['UNKNOWN_IDENTITY', 'CREATE'],
        async () => expired(await atChoice(), 'create')
      );
      await reaches(
        { ...ASKED, newAccount: 'notOffered' },
        'invalid_answer.no_new_account',
        [...LINK_RETURNED, 'DONE', 'CREATE'],
        async () => {
          const person = newPerson();
          const asked = await routed(listed, 'qauth_link');
          const at = pageOf(asked, await upstream.returnsAs(asked, person));
          const refused = await choose(at, 'create');
          expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          return refused;
        }
      );
    });

    it('makes a new account where the realm still allows one', async () => {
      const CREATES: WalkEvent[] = ['UNKNOWN_IDENTITY', 'CREATE'];
      await reaches(
        {},
        'account_created.upstream_sign_in',
        [...CREATES, 'DONE'],
        async () => {
          const person = newPerson();
          const created = await choose(await atChoice(person), 'create');
          expectCode(leavePageTarget(created));
          expect(await upstream.credentialOf(listed, person)).toBeDefined();
          return created;
        }
      );
      await reaches(
        { atCreation: 'refused' },
        'interaction_expired.no_new_account',
        CREATES,
        async () => {
          const person = newPerson();
          const type = await upstream.newProvider();
          const at = await atChoice(person, type);
          const refused = await refusedFor('upstream_unavailable', () =>
            choose(at, 'create', { meanwhile: () => upstream.turnOff(type) })
          );
          expect(await upstream.credentialOf(type, person)).toBeUndefined();
          return refused;
        }
      );
      await reaches(
        {},
        'server_error.store',
        [...CREATES, 'FAIL.server'],
        async () => {
          const person = newPerson();
          const at = await atChoice(person);
          const failed = await under(
            failOnce(app.repositories.users, 'create'),
            () => choose(at, 'create')
          );
          expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          return failed;
        }
      );
    });

    it('ends with nothing made when the person cancels, or leaves', async () => {
      await reaches(
        {},
        'cancelled',
        ['UNKNOWN_IDENTITY', 'CANCEL'],
        async () => {
          const person = newPerson();
          const cancelled = await browser.cancel(await atChoice(person));
          const { searchParams } = new URL(leavePageTarget(cancelled));
          expect(Object.fromEntries(searchParams)).toMatchObject({
            error: 'access_denied',
            state: STATE,
          });
          expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          return cancelled;
        }
      );
      const leaves = (
        given: Given,
        events: readonly WalkEvent[],
        at: (
          person: ReturnType<typeof newPerson>
        ) => Promise<{ readonly id: string }>
      ) =>
        link.walk(
          { given, events: [...events, 'ABANDON'], ends: 'abandoned' },
          async () => {
            const person = newPerson();
            await expires((await at(person)).id);
            expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          }
        );
      await leaves(ASKED, ['LINK_REQUEST', 'DONE'], () =>
        routed(listed, 'qauth_link')
      );
      await leaves({}, ['UNKNOWN_IDENTITY'], (person) => atChoice(person));
      await leaves({}, [...CHOSEN, 'DONE'], async (person) =>
        atOwnersSignIn(await atChoice(person))
      );
    });

    it('starts no sign-in to the account while the engine cannot answer', async () => {
      await reaches(
        {},
        'temporarily_unavailable.engine',
        [...CHOSEN, 'FAIL.unavailable'],
        async () => {
          const at = await atChoice();
          return under(limitsFail(), () => choose(at, 'link', { json: true }));
        }
      );
    });

    it('signs in through another provider only an account that holds its identity', async () => {
      const home = await upstream.newProvider({ listed: true });
      const HOME: WalkEvent[] = [...CHOSEN, 'DONE', 'PROVIDER_RETURNS'];
      await reaches(HELD, 'linked', [...HOME, 'DONE'], async () => {
        const [person, atHome] = [newPerson(), newPerson()];
        const userId = await upstream.hold(home, atHome);
        const at = await atOwnersSignIn(await atChoice(person));
        const back = await upstream.returnsAs(
          await upstream.pick(at, home),
          atHome
        );
        expect(back.statusCode).toBe(303);
        expectCode(String(back.headers['location']));
        expect((await upstream.credentialOf(listed, person))?.userId).toBe(
          userId
        );
        return back;
      });
      await reaches(
        { ...HELD, heldBy: 'nobody' },
        'step_continues.unknown_identity',
        HOME,
        async () => {
          const person = newPerson();
          const at = await upstream.pick(
            await atOwnersSignIn(await atChoice(person)),
            home
          );
          const back = await refusedFor('unknown_identity', () =>
            upstream.returnsAs(at, newPerson())
          );
          expect(await upstream.credentialOf(listed, person)).toBeUndefined();
          return expectRefused(at, back, 'unknown_identity');
        }
      );
      await upstream.turnOff(home);
    });

    it('links nothing when the sign-in fails, or the write does', async () => {
      await reaches(
        { signInOutcome: 'refused' },
        'step_continues.ceremony_page',
        SIGNED_IN,
        async () => {
          const somebody = await owner();
          const at = await atOwnersSignIn(await atChoice(somebody.person));
          const wrong = await signsIn(at, somebody, 'not the password at all');
          expect(browser.pageOf(at.jar, wrong).id).toBe(at.id);
          expect((await browser.stepOf(at)).error).toBe('invalid_credentials');
          expect(
            await upstream.credentialOf(listed, somebody.person)
          ).toBeUndefined();
          return wrong;
        }
      );
      await reaches(
        {},
        'server_error.store',
        [...SIGNED_IN, 'FAIL.server'],
        async () => {
          const somebody = await owner();
          const at = await atOwnersSignIn(await atChoice(somebody.person));
          const fault = failOnce(app.repositories.userCredentials, 'create');
          const failed = await under(fault, () => signsIn(at, somebody));
          expect(
            await upstream.credentialOf(listed, somebody.person)
          ).toBeUndefined();
          return failed;
        }
      );
    });

    it('checks again, once the person signed in, that the account can take the identity', async () => {
      const refused = (
        linkCheck: string,
        reason: string,
        meanwhile: (somebody: Owner) => Promise<unknown>
      ) =>
        reaches(
          { linkCheck },
          `link_refused.${reason}`,
          [...SIGNED_IN, 'DONE'],
          async () => {
            const somebody = await owner();
            const at = await atOwnersSignIn(await atChoice(somebody.person));
            before(app.repositories.userCredentials, 'lockUser', () =>
              meanwhile(somebody)
            );
            const finished = await notLinkedFor(reason, () =>
              signsIn(at, somebody)
            );
            const next = browser.pageOf(at.jar, finished);
            expect(next.id).not.toBe(at.id);
            expect(await browser.stepOf(next)).toMatchObject({
              step: LINK_STEP,
              error: reason,
            });
            const held = await upstream.credentialOf(listed, somebody.person);
            expect(held?.userId).not.toBe(somebody.userId);
            return finished;
          }
        );
      await refused('takenMeanwhile', 'already_linked', ({ person }) =>
        upstream.hold(listed, person)
      );
      await refused('providerHeld', 'provider_linked', ({ userId }) =>
        upstream.hold(listed, newPerson(), { userId })
      );
      await refused('accountGone', 'account_unavailable', ({ userId }) =>
        sql('UPDATE users SET enabled = false WHERE id = $1', [userId])
      );
    });
  });
});
