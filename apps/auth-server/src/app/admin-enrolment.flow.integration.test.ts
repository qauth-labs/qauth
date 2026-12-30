import { randomBytes } from 'node:crypto';

import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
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
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  before,
  failOnce,
  failTransactionOnce,
  keyHolds,
} from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';

/**
 * The walks of `core.admin-enrolment` (graphs/flows/core/admin-enrolment, #621) on the real server, with
 * Postgres and Redis: the post of a one-time token, the Interaction API's `admin_enrolment` step with a
 * software authenticator, and the status page. What a request cannot bring about is done at the store: a
 * read or a write that fails, and a change another request makes between two reads of one request. The
 * pages are replayed in a browser (binding.yaml). admin-enrolment.integration.test.ts starts from the
 * command that prints the link, and checks what is stored.
 */

const { id: flowId, walk } = flowWalks('core/admin-enrolment');

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const FROM_THE_PAGE = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const ERROR_PAGE = '/ui/error';
const MINUTE = 60_000;

type Given = Readonly<Record<string, string>>;
type Respond = () => Promise<LightMyRequestResponse>;
type Fault = () => { readonly failed: () => boolean };

/** An enrolment that waits for its passkey. */
interface Enrolment {
  readonly token: string;
  readonly accountId: string;
}
/** A browser at the enrolment's step. */
interface AtStep extends Enrolment {
  readonly jar: CookieJar;
  readonly id: string;
  readonly response: LightMyRequestResponse;
}
interface Step {
  readonly csrf: string;
  readonly error?: string;
  readonly params: Record<
    string,
    { options: { challenge: string; rp: { id: string } } }
  >;
}

type Answers = (at: AtStep) => Promise<LightMyRequestResponse>;

/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');
const failsAfter = (count: number, event = 'FAIL.server') => [
  ...done(count),
  event,
];

const AT_STEP: WalkEvent[] = ['START', 'READ'];

// outside replay: delurio replays a flow with screens in a browser alone, and these are the server's own answers
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      AUTHORIZE_RATE_LIMIT: '10000',
      LOGIN_RATE_LIMIT: '10000',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach(async (context) => {
    if (server === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  const setRealm = (column: 'enabled' | 'webauthn_rp_id', value: unknown) =>
    app.dbPool.query(`UPDATE realms SET ${column} = $2 WHERE id = $1`, [
      realmId,
      value,
    ]);

  /** Changes the realm's policies, as an admin does. */
  async function setPolicies(patch: Record<string, unknown>): Promise<void> {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(realmId, patch, { expectedVersion: version });
    app.realmHostCache.clear();
  }
  /** Passkey sign-in of the whole server, as a deployment sets it: the operator realm's own policy cannot drop passkeys. */
  const switchPasskeys = (passkeySignIn: boolean) =>
    Object.assign(app, { passkeySignIn });
  const nameErrorPage = (errorPage: string | null) =>
    setPolicies({ ceremonyApp: { errorPage } });

  const disable = ({ accountId }: Enrolment) =>
    app.db.transaction((tx) =>
      app.repositories.users.setEnabled(realmId, accountId, false, tx)
    );
  const later = (by: number) =>
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + by });

  /** An admin account with no credential, and its one-time token, which lasts an hour. */
  async function enrol(): Promise<Enrolment> {
    const now = Date.now();
    const { token, account } = await app.repositories.adminEnrolments.issue({
      realmId,
      createdAt: now,
      expiresAt: now + 60 * MINUTE,
    });
    return { token, accountId: account.id };
  }

  /** The page's post of its token, or of a form with none. */
  async function post(
    token: string | undefined,
    {
      jar = new CookieJar(),
      headers = FROM_THE_PAGE as Record<string, string>,
    } = {}
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: '/auth/admin-enrolment',
      headers: { ...FORM, ...headers },
      payload: new URLSearchParams(
        token === undefined ? {} : { token }
      ).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A browser that opened the link and pressed its button. */
  async function start(enrolment?: Enrolment): Promise<AtStep> {
    const enrolled = enrolment ?? (await enrol());
    const jar = new CookieJar();
    const response = await post(enrolled.token, { jar });
    const { pathname } = new URL(String(response.headers['location']), ORIGIN);
    expect(
      pathname.startsWith(CEREMONY_PAGE_PREFIX),
      response.body || pathname
    ).toBe(true);
    return {
      ...enrolled,
      jar,
      id: pathname.slice(CEREMONY_PAGE_PREFIX.length),
      response,
    };
  }

  const read = ({ id }: AtStep) =>
    app.inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });
  const personalOf = ({ jar, id }: AtStep) =>
    app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: { cookie: jar.header() ?? '' },
    });

  async function send(
    { jar, id }: AtStep,
    to: 'answer' | 'cancel',
    fields: Readonly<Record<string, string>>
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/${to}`,
      headers: { ...FORM, ...FROM_THE_PAGE, cookie: jar.header() ?? '' },
      payload: new URLSearchParams({ ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Answers the step with a passkey the browser made; `meanwhile` happens before the server reads the answer. */
  async function answer(
    at: AtStep,
    {
      passkey = softPasskey(RP_ID, randomBytes(32).toString('base64url')),
      userVerified = true,
      meanwhile = () => undefined as unknown,
    }: {
      passkey?: SoftPasskey;
      userVerified?: boolean;
      meanwhile?: () => unknown;
    } = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf, params } = (await read(at)).json<Step>();
    const type = stepUrn('admin_enrolment');
    const webauthn_response = passkey.create(defined(params[type]).options, {
      userVerified,
    });
    await meanwhile();
    return send(at, 'answer', { type, csrf, webauthn_response });
  }
  async function cancel(
    at: AtStep,
    meanwhile: () => unknown = () => undefined
  ): Promise<LightMyRequestResponse> {
    const { csrf } = (await read(at)).json<Step>();
    await meanwhile();
    return send(at, 'cancel', { csrf });
  }

  /** The step as it is read. The graph's `error` is there only after a refused passkey. */
  async function stepAnswer(at: AtStep) {
    const shown = httpAnswer(await read(at));
    return { ...shown, body: { error: 'none', ...shown.body } };
  }

  async function passkeysOf({ accountId }: Enrolment): Promise<number> {
    const { rows } = await app.dbPool.query(
      `SELECT 1 FROM user_credentials WHERE user_id = $1 AND provider_type = 'webauthn'`,
      [accountId]
    );
    return rows.length;
  }

  const answers = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    run: Respond
  ) => walk({ given, events, ends }, async () => httpAnswer(await run()));

  /** One walk to a store that fails: `run` is given what makes it fail, to do when the walk is there. */
  const breaks = (
    events: readonly WalkEvent[],
    ends: string,
    fault: Fault,
    run: (fail: () => void) => Promise<LightMyRequestResponse>
  ) =>
    answers({}, events, `server_error.${ends}`, async () => {
      let failed = () => false;
      const response = await run(() => {
        ({ failed } = fault());
      });
      expect(failed(), 'the store failed').toBe(true);
      vi.restoreAllMocks();
      return response;
    });

  /** Every way a start is refused, each with the same page, or the realm's error page. */
  async function refusedStarts(
    refused: (given: Given, cause: string, run: Respond) => Promise<void>
  ): Promise<void> {
    await refused({ token: 'absent' }, 'no_token', () => post(undefined));
    await refused({ token: 'damaged' }, 'damaged_token', async () =>
      post((await enrol()).token.slice(1))
    );
    await refused({ token: 'unknown' }, 'unknown_token', () =>
      post(randomBytes(32).toString('base64url'))
    );
    await refused({ token: 'used' }, 'used_token', async () => {
      const at = await start();
      await answer(at);
      expect(await passkeysOf(at)).toBe(1);
      return post(at.token);
    });
    await refused({ token: 'expired' }, 'expired_token', async () => {
      const { token } = await enrol();
      later(61 * MINUTE);
      const late = await post(token);
      vi.useRealTimers();
      return late;
    });
    await refused({ account: 'unusable' }, 'account_unusable', async () => {
      const enrolment = await enrol();
      await disable(enrolment);
      return post(enrolment.token);
    });
    await refused({ realm: 'unusable' }, 'realm_unusable', async () => {
      const { token } = await enrol();
      // The resolver has read the realm by then.
      before(app.repositories.adminEnrolments, 'findRedeemable', () =>
        setRealm('enabled', false)
      );
      try {
        return await post(token);
      } finally {
        await setRealm('enabled', true);
      }
    });
    switchPasskeys(false);
    try {
      await refused({ passkeys: 'off' }, 'passkeys_off', async () =>
        post((await enrol()).token)
      );
    } finally {
      switchPasskeys(true);
    }
  }

  describe('the page posts the token of the link', () => {
    it('leads to the step', async () => {
      await answers(
        {},
        ['START'],
        'atCeremonyPage',
        async () => (await start()).response
      );
    });

    it('is refused from another site', async () => {
      await answers(
        { origin: 'other' },
        ['START'],
        'forbidden.other_origin',
        async () =>
          post((await enrol()).token, {
            headers: {
              origin: 'https://evil.example',
              'sec-fetch-site': 'cross-site',
            },
          })
      );
    });

    it('is refused with one page, whatever is wrong', async () => {
      const pages = new Set<string>();
      await refusedStarts((given, cause, run) =>
        answers(given, ['START'], `bad_request.${cause}`, async () => {
          const refused = await run();
          expect(refused.headers['set-cookie']).toBeUndefined();
          pages.add(refused.body);
          return refused;
        })
      );
      expect(pages.size).toBe(1);
    });

    it('is answered an error while a store fails', async () => {
      const { adminEnrolments, realms, users } = app.repositories;
      const fails = (outcome: number, ends: string, fault: Fault) =>
        breaks(['START', ...failsAfter(outcome)], ends, fault, async (fail) => {
          const { token } = await enrol();
          fail();
          return post(token);
        });
      await fails(0, 'enrolment_store', () =>
        failOnce(adminEnrolments, 'findRedeemable')
      );
      await fails(1, 'account_store', () => failOnce(users, 'findById'));
      await fails(2, 'realm_store', () => failOnce(realms, 'findById'));
      await fails(3, 'challenge_store', () =>
        failOnce(app.redis, 'set', { when: keyHolds('webauthn-ceremony:') })
      );
      await fails(4, 'interaction_store', () => failTransactionOnce(app.redis));
    });
  });

  describe('the person registers a passkey', () => {
    const ANSWERS: WalkEvent[] = [...AT_STEP, 'ANSWER'];
    const answering = (
      then: Given,
      ends: string,
      run: Answers,
      outcome: readonly WalkEvent[] = []
    ) =>
      answers(
        {},
        [...AT_STEP, { event: 'ANSWER', then }, ...outcome],
        ends,
        async () => run(await start())
      );

    it('reads the step and its user', async () => {
      const at = await start();
      await walk({ events: AT_STEP, ends: 'showingStep' }, () =>
        stepAnswer(at)
      );
      await walk(
        { events: [...AT_STEP, 'READ_PERSONAL'], ends: 'showingPersonal' },
        async () => httpAnswer(await personalOf(at))
      );
      await walk(
        { events: [...AT_STEP, 'READ_PERSONAL', 'READ'], ends: 'showingStep' },
        () => stepAnswer(at)
      );
    });

    it('enrols it', async () => {
      for (const events of [AT_STEP, [...AT_STEP, 'READ_PERSONAL']]) {
        await answers({}, [...events, 'ANSWER'], 'enrolled', async () => {
          const at = await start();
          await personalOf(at);
          const enrolled = await answer(at);
          expect(await passkeysOf(at)).toBe(1);
          return enrolled;
        });
      }
    });

    /** An answer that stored nothing asks again, and the step says so. */
    const again = async (
      then: Given,
      outcome: readonly WalkEvent[],
      ends: string,
      run: Answers
    ) => {
      let at: AtStep | undefined;
      await answering(
        then,
        ends,
        async (started) => {
          at = started;
          const asked = await run(started);
          expect(await passkeysOf(started)).toBe(0);
          return asked;
        },
        outcome
      );
      await walk(
        {
          events: [...AT_STEP, { event: 'ANSWER', then }, ...outcome, 'READ'],
          ends: 'showingStep',
        },
        async () => {
          expect((await read(defined(at))).json<Step>().error).toBe(
            'invalid_credentials'
          );
          return stepAnswer(defined(at));
        }
      );
    };

    it('is asked again after a passkey that was refused', async () => {
      await again({ ceremony: 'refused' }, [], 'askingAfterRefusal', (at) =>
        answer(at, { userVerified: false })
      );
      await again(
        { storing: 'held' },
        failsAfter(2, 'FAIL.held'),
        'askingAfterHeldCredential',
        async (at) => {
          const passkey = softPasskey(
            RP_ID,
            randomBytes(32).toString('base64url')
          );
          await answer(await start(), { passkey });
          return answer(at, { passkey });
        }
      );
    });

    it('is asked again under a new RP ID', async () => {
      // Only before a realm's first passkey, which fixes its RP ID.
      await again(
        { storing: 'rpIdChanged' },
        failsAfter(2, 'FAIL.rpIdChanged'),
        'askingUnderNewRpId',
        (at) => {
          before(app.repositories.realms, 'lockRpIdForEnrolment', () =>
            setRealm('webauthn_rp_id', 'example.com')
          );
          return answer(at);
        }
      );
    });

    it('stores nothing once the enrolment is spent, or passkeys are turned off', async () => {
      await answering(
        { storing: 'spent' },
        'refused.spent',
        async (at) => {
          await answer(await start(at));
          const refused = await answer(at);
          expect(await passkeysOf(at)).toBe(1);
          return refused;
        },
        failsAfter(2, 'FAIL.spent')
      );
      await answers(
        { passkeysSince: 'turnedOff' },
        ANSWERS,
        'refused.spent',
        async () => {
          const at = await start();
          try {
            const refused = await answer(at, {
              meanwhile: () => switchPasskeys(false),
            });
            expect(await passkeysOf(at)).toBe(0);
            return refused;
          } finally {
            switchPasskeys(true);
          }
        }
      );
    });

    it('is refused an answer of another form', async () => {
      await answering(
        { answer: 'malformed' },
        'invalid_answer.grammar',
        async (at) => {
          const { csrf } = (await read(at)).json<Step>();
          return send(at, 'answer', { type: stepUrn('admin_enrolment'), csrf });
        }
      );
    });

    it('cancels, and the link works on', async () => {
      for (const events of [AT_STEP, [...AT_STEP, 'READ_PERSONAL']]) {
        await answers({}, [...events, 'CANCEL'], 'cancelled', async () => {
          const at = await start();
          const cancelled = await cancel(at);
          await start(at);
          return cancelled;
        });
      }
    });

    it('comes too late', async () => {
      // Past the interaction's ten minutes, and within the enrolment's hour.
      const late = () => later(15 * MINUTE);
      await answering(
        {},
        'interaction_expired.answered_late',
        (at) => answer(at, { meanwhile: late }),
        ['FAIL.expired']
      );
      vi.useRealTimers();
      await answering(
        {},
        'interaction_expired.finished_late',
        async (at) => {
          before(
            app.repositories.adminEnrolments,
            'redeemEnrolment',
            async () => late()
          );
          const refused = await answer(at);
          expect(await passkeysOf(at)).toBe(1);
          return refused;
        },
        failsAfter(3, 'FAIL.expired')
      );
      vi.useRealTimers();
      await answers(
        {},
        [...AT_STEP, 'CANCEL', 'FAIL.expired'],
        'interaction_expired.cancelled_late',
        async () => cancel(await start(), late)
      );
    });

    it('is answered an error while a store fails', async () => {
      const fails = (outcome: number, ends: string, fault: Fault) =>
        breaks(
          [...ANSWERS, ...failsAfter(outcome)],
          ends,
          fault,
          async (fail) => answer(await start(), { meanwhile: fail })
        );
      await fails(0, 'interaction_store_at_answer', () =>
        failOnce(app.redis, 'getdel')
      );
      await fails(1, 'challenge_store_at_answer', () =>
        failOnce(app.redis, 'getdel', { when: keyHolds('webauthn-ceremony:') })
      );
      await fails(2, 'credential_store', () =>
        failOnce(app.repositories.adminEnrolments, 'redeemEnrolment')
      );
      await fails(3, 'interaction_store_at_finish', () =>
        failTransactionOnce(app.redis)
      );
      await breaks(
        [...AT_STEP, 'CANCEL', 'FAIL.server'],
        'interaction_store_at_cancel',
        () => failTransactionOnce(app.redis),
        async (fail) => cancel(await start(), fail)
      );
    });
  });

  describe('the status page', () => {
    const status = (result?: string) =>
      app.inject({
        method: 'GET',
        url: `/auth/admin-enrolment/status${result === undefined ? '' : `?result=${result}`}`,
      });

    it('says what its result names, and claims no enrolment for another', async () => {
      for (const [result, says] of [
        ['enrolled', 'Your passkey is registered'],
        ['cancelled', 'The enrolment was cancelled'],
        ['refused', 'This enrolment link is no longer valid'],
      ] as const) {
        await answers({ result }, ['STATUS'], `status.${result}`, async () => {
          const page = await status(result);
          expect(page.body).toContain(`<h1>${says}</h1>`);
          return page;
        });
      }
      await answers(
        { result: 'other' },
        ['STATUS'],
        'status.not_a_result',
        async () => {
          const page = await status('anything');
          expect(page.body).toContain(
            '<h1>This enrolment link is no longer valid</h1>'
          );
          return page;
        }
      );
    });
  });

  describe('in a realm that names its error page', () => {
    const NAMED: Given = { errorPage: 'named' };
    const FINISHED = 'admin_enrolment_finished';
    const REFUSED = 'admin_enrolment_refused';

    beforeEach(() => nameErrorPage(ERROR_PAGE));
    afterEach(() => nameErrorPage(null));

    /** The browser is sent to the error page with `query`. */
    async function sentTo(
      query: Given,
      run: Respond
    ): Promise<LightMyRequestResponse> {
      const sent = await run();
      const { pathname, searchParams } = new URL(
        String(sent.headers['location']),
        ORIGIN
      );
      expect(pathname).toBe(ERROR_PAGE);
      const { trace_id, ...rest } = Object.fromEntries(searchParams);
      expect(trace_id).toBeDefined();
      expect(rest).toEqual(query);
      return sent;
    }

    it('sends every refused start there', async () => {
      await refusedStarts((given, _cause, run) =>
        answers({ ...NAMED, ...given }, ['START'], `${REFUSED}.at_start`, () =>
          sentTo({ code: REFUSED }, run)
        )
      );
    });

    it('sends an enrolment that ended there', async () => {
      await answers(NAMED, [...AT_STEP, 'ANSWER'], `${FINISHED}.enrolled`, () =>
        sentTo({ code: FINISHED, enrolled: 'true' }, async () =>
          answer(await start())
        )
      );
      await answers(
        NAMED,
        [...AT_STEP, 'CANCEL'],
        `${FINISHED}.cancelled`,
        () =>
          sentTo({ code: FINISHED, enrolled: 'false' }, async () =>
            cancel(await start())
          )
      );
      await answers(
        NAMED,
        [
          ...AT_STEP,
          { event: 'ANSWER', then: { storing: 'spent' } },
          ...failsAfter(2, 'FAIL.spent'),
        ],
        `${REFUSED}.spent`,
        () =>
          sentTo({ code: REFUSED }, async () => {
            const at = await start();
            await answer(await start(at));
            return answer(at);
          })
      );
    });

    it('sends the status page there', async () => {
      for (const [result, query] of [
        ['enrolled', { code: FINISHED, enrolled: 'true' }],
        ['cancelled', { code: FINISHED, enrolled: 'false' }],
        ['refused', { code: REFUSED }],
      ] as const) {
        await answers(
          { ...NAMED, result },
          ['STATUS'],
          `status.error_page_${result}`,
          () =>
            sentTo(query, () =>
              app.inject({
                method: 'GET',
                url: `/auth/admin-enrolment/status?result=${result}`,
              })
            )
        );
      }
    });
  });
});
