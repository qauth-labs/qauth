import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { createRedisSendCaps } from '@qauth-labs/fastify-plugin-sign-in-engine';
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
  E2E_PASSWORD,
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
import { softPasskey } from '../testing/soft-passkey';

/**
 * The walks of `core.account-setup` (graphs/flows/core/account-setup, #1388) on the real server, with
 * Postgres and Redis. The links are made as the admin operations make them, and what a request cannot
 * bring about is done at the store: a read or a write that fails, a change between the open and the
 * answer. account-setup.integration.test.ts checks what the set-up stores and what it keeps to itself.
 */

const { id: flowId, walk } = flowWalks('core/account-setup');

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const SETUP = stepUrn('account_setup');
const NEW_PASSWORD = stepUrn('new_password');
const DAY = 24 * 60 * 60 * 1000;
/** On the breach list of the server, and good enough for the realm's policy. */
const LISTED = 'Listed-Horse-Battery-Staple-42!';
const RESET = 'Another-Long-Passphrase-For-Ada-7!';
/** Longer than the sign-in's identifier step takes, and an address still. */
const LONG_ADDRESS = `${'a'.repeat(60)}@${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}.${'e'.repeat(20)}.test`;
const FROM_THE_PAGE = {
  origin: ORIGIN,
  'sec-fetch-site': 'same-origin',
  'content-type': 'application/x-www-form-urlencoded',
};

type Delivery = 'mail' | 'copy';
type Given = Readonly<Record<string, string>>;

/** A link that may be used, as the graph's main story has it; each walk says what differs. */
const RESETS: Given = { credentials: 'passwordHeld', beyondPassword: 'none' };
const PASSKEY: Given = { answer: 'passkey' };

/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');

/** The effects of an open, in order, for a set-up and for a mailed reset. */
const OPENS = [
  'caps',
  'link',
  'account',
  'credentials',
  'address',
  'step',
  'interaction',
];
const RESET_OPENS = [
  'caps',
  'link',
  'account',
  'credentials',
  'factors',
  'step',
  'interaction',
];
const openFailsAt = (effect: string, effects = OPENS): WalkEvent[] => [
  'START',
  ...done(effects.indexOf(effect)),
  'FAIL.server',
];

/** An open link, its browser and its account. */
interface Opened {
  readonly jar: CookieJar;
  readonly id: string;
  readonly userId: string;
  readonly opened: LightMyRequestResponse;
}

// outside replay: links an admin makes, stores that fail, and changes between an open and its answer
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let lists: string;
  let environment: Record<string, string>;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    lists = await mkdtemp(join(tmpdir(), 'account-setup-flow-'));
    const list = join(lists, 'breached.txt');
    await writeFile(
      list,
      `${createHash('sha1').update(LISTED).digest('hex').toUpperCase()}\n`
    );
    infra = await startE2eInfrastructure();
    environment = {
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      BREACHED_PASSWORD_LIST_PATH: list,
      AUTHORIZE_RATE_LIMIT: '1000',
      LOGIN_RATE_LIMIT: '1000',
    };
    server = await bootAuthServer(environment);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
    if (lists !== undefined) await rm(lists, { recursive: true, force: true });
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

  /** Changes the realm's policies, as an admin does. */
  async function setPolicies(patch: Record<string, unknown>): Promise<void> {
    const { version } = defined(await app.policyStore.get(realmId));
    await app.policyStore.update(realmId, patch, { expectedVersion: version });
    app.realmHostCache.clear();
  }
  const allow = (...methods: string[]) => setPolicies({ signIn: { methods } });

  const newAddress = () => `setup-${randomUUID()}@example.test`;

  /** An account an admin created, and the token of the link it was given. */
  async function invite(
    address: string | null = newAddress(),
    delivery: Delivery = 'mail'
  ): Promise<{ readonly userId: string; readonly token: string }> {
    const bytes = randomBytes(32);
    const now = Date.now();
    const created = await app.db.transaction((tx) =>
      app.repositories.users.invite(
        realmId,
        {
          firstName: 'Grace',
          lastName: 'Hopper',
          createdAt: now,
          invitation:
            address === null
              ? null
              : {
                  address,
                  tokenHash: createHash('sha256').update(bytes).digest(),
                  expiresAt: now + 3 * DAY,
                },
        },
        tx
      )
    );
    const token =
      address === null || delivery === 'copy'
        ? await linkFor(created.id, 'copy')
        : bytes.toString('base64url');
    return { userId: created.id, token };
  }

  /** Another link for an account, as `users.links.send` and `users.links.copy` make one. */
  async function linkFor(userId: string, delivery: Delivery): Promise<string> {
    const bytes = randomBytes(32);
    const now = Date.now();
    await app.db.transaction((tx) =>
      app.repositories.users.issueSetupLink(
        realmId,
        userId,
        {
          address: null,
          delivery,
          tokenHash: createHash('sha256').update(bytes).digest(),
          createdAt: now,
          expiresAt: now + DAY,
        },
        tx
      )
    );
    return bytes.toString('base64url');
  }

  /** An account that set its password through a link, and the token of a reset link. */
  async function withPassword(
    delivery: Delivery = 'copy'
  ): Promise<{ readonly userId: string; readonly token: string }> {
    const { userId, token } = await invite();
    const saved = await answer(await start(token, userId), {
      new_password: E2E_PASSWORD,
    });
    expect(saved.statusCode, saved.body).toBe(303);
    return { userId, token: await linkFor(userId, delivery) };
  }

  /** The account binds an authenticator app; `newUntil` keeps it new. */
  async function bindApp(userId: string, newUntil?: number): Promise<void> {
    await app.repositories.userCredentials.create({
      realmId,
      userId,
      providerType: 'totp',
      externalSub: `totp-${randomUUID()}`,
      credentialData: { secret: randomBytes(20).toString('base64url') },
      ...(newUntil === undefined ? {} : { newUntil }),
    });
  }

  const open = (pass?: string) =>
    app.inject({
      method: 'GET',
      url:
        pass === undefined
          ? '/auth/pass'
          : `/auth/pass?pass=${encodeURIComponent(pass)}`,
    });

  /** Opens a link that leads to its step. */
  async function start(token: string, userId: string): Promise<Opened> {
    const opened = await open(token);
    const location = String(opened.headers['location']);
    expect(location.startsWith(CEREMONY_PAGE_PREFIX), opened.body).toBe(true);
    const jar = new CookieJar();
    jar.absorb(opened.headers['set-cookie']);
    return {
      jar,
      id: location.slice(CEREMONY_PAGE_PREFIX.length),
      userId,
      opened,
    };
  }
  const startInvited = async (address?: string | null, delivery?: Delivery) => {
    const { userId, token } = await invite(address, delivery);
    return start(token, userId);
  };
  const startReset = async (delivery?: Delivery) => {
    const { userId, token } = await withPassword(delivery);
    return start(token, userId);
  };

  const readStep = (id: string) =>
    app.inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });
  const readPersonal = ({ id, jar }: Opened) =>
    app.inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: { cookie: defined(jar.header()) },
    });

  interface Step {
    readonly step: string;
    readonly csrf: string;
    readonly error?: string;
    readonly params: Record<
      string,
      {
        options?: { challenge: string; rp: { id: string } };
        password?: { reasons?: string[] };
      }
    >;
  }
  const stepOf = async (id: string) => (await readStep(id)).json<Step>();

  /** What the step offers, by name. */
  const offered = async (id: string) =>
    Object.keys((await stepOf(id)).params[SETUP] ?? {}).sort();

  async function post(
    at: Opened,
    to: 'answer' | 'cancel',
    fields: Readonly<Record<string, string>>
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${at.id}/${to}`,
      headers: { ...FROM_THE_PAGE, cookie: defined(at.jar.header()) },
      payload: new URLSearchParams({ ...fields }).toString(),
    });
    at.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Answers the step the interaction shows; `meanwhile` happens before the server reads the answer. */
  async function answer(
    at: Opened,
    fields: Readonly<Record<string, string>>,
    meanwhile: () => unknown = () => undefined
  ): Promise<LightMyRequestResponse> {
    const { step, csrf } = await stepOf(at.id);
    await meanwhile();
    return post(at, 'answer', { type: step, csrf, ...fields });
  }

  async function cancel(
    at: Opened,
    meanwhile: () => unknown = () => undefined
  ) {
    const { csrf } = await stepOf(at.id);
    await meanwhile();
    return post(at, 'cancel', { csrf });
  }

  /** What the browser answers once it created a passkey for the step. */
  async function passkeyFor(at: Opened, how: { userVerified?: boolean } = {}) {
    const { options } = defined((await stepOf(at.id)).params[SETUP]);
    const personal = (await readPersonal(at)).json<{
      data: Record<string, { user: { id: string } }>;
    }>();
    const passkey = softPasskey(RP_ID, defined(personal.data[SETUP]).user.id);
    return {
      id: passkey.credentialId,
      fields: { webauthn_response: passkey.create(defined(options), how) },
    };
  }

  /** The kinds of credential an account holds, and whether its address is proved. */
  async function credentialsOf(userId: string): Promise<string[]> {
    const { rows } = await app.dbPool.query<{ kind: string }>(
      `SELECT provider_type || coalesce(':' || (credential_data->>'email_verified'), '') AS kind
         FROM user_credentials WHERE user_id = $1 ORDER BY 1`,
      [userId]
    );
    return rows.map(({ kind }) => kind);
  }
  async function linkIsSpent(userId: string): Promise<boolean> {
    const { rows } = await app.dbPool.query<{ used: boolean }>(
      'SELECT used_at IS NOT NULL AS used FROM user_invitations WHERE user_id = $1',
      [userId]
    );
    return rows.some(({ used }) => used);
  }
  async function expectNothingStored({ userId }: Opened): Promise<void> {
    expect(await credentialsOf(userId)).toEqual([]);
    expect(await linkIsSpent(userId)).toBe(false);
  }
  const passwordOf = async (userId: string) =>
    (
      await app.dbPool.query<{ hash: string }>(
        `SELECT credential_data->>'password_hash' AS hash FROM user_credentials
          WHERE user_id = $1 AND provider_type = 'password'`,
        [userId]
      )
    ).rows[0]?.hash;

  /** Both links the realm origin writes: a path at the open, a whole address after an answer. */
  const interactionPage = (id: string) =>
    `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`;

  /** The step again, in the same interaction, with why. */
  async function expectAskedAgain(
    at: Opened,
    response: LightMyRequestResponse,
    error: string
  ) {
    expect(response.headers['location']).toBe(interactionPage(at.id));
    expect((await stepOf(at.id)).error).toBe(error);
  }
  /** Where the browser goes on to sign in: another interaction. */
  function expectSignInStarted(
    at: Opened,
    response: LightMyRequestResponse
  ): void {
    const location = String(response.headers['location']);
    expect(location.startsWith(interactionPage(''))).toBe(true);
    expect(location).not.toBe(interactionPage(at.id));
  }

  describe('a link that is opened', () => {
    it('starts the set-up, and spends nothing', async () => {
      const { userId, token } = await invite();
      await walk({ events: ['START'], ends: 'atCeremonyPage' }, async () => {
        const at = await start(token, userId);
        expect(await offered(at.id)).toEqual(['options', 'password']);
        await expectNothingStored(at);
        return httpAnswer(at.opened);
      });
    });

    it('starts what a pass of the send caps is for, which no set-up link is', async () => {
      const pass = await createRedisSendCaps(app.redis).mintPass({
        realmId,
        addressHmac: 'a'.repeat(43),
        flow: 'reset',
      });
      await walk(
        {
          given: { pass: 'mailedPass' },
          events: ['START'],
          ends: 'mailed_pass_started',
        },
        async () => httpAnswer(await open(pass))
      );
      await allow('passkey');
      await walk(
        {
          given: { pass: 'mailedPass', passwords: 'off' },
          events: ['START'],
          ends: 'bad_request.password_not_allowed',
        },
        async () => httpAnswer(await open(pass))
      );
    });

    it('is refused alike, whatever is wrong with its pass', async () => {
      const refused = (
        pass: string,
        ends: string,
        value: () => Promise<string | undefined>
      ) =>
        walk(
          { given: { pass }, events: ['START'], ends: `bad_request.${ends}` },
          async () => httpAnswer(await open(await value()))
        );
      await refused('absent', 'no_pass', async () => undefined);
      await refused('damaged', 'damaged_pass', async () => 'short');
      await refused('unknown', 'unknown_pass', async () =>
        randomBytes(32).toString('base64url')
      );
      await refused('used', 'used_pass', async () => {
        const { userId, token } = await invite();
        await answer(await start(token, userId), {
          new_password: E2E_PASSWORD,
        });
        expect(await linkIsSpent(userId)).toBe(true);
        return token;
      });
      await refused('expired', 'expired_pass', async () => {
        const { token } = await invite();
        vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 4 * DAY });
        return token;
      });
    });

    it('is refused for an account it may not set up', async () => {
      await walk(
        {
          given: { account: 'unusable' },
          events: ['START'],
          ends: 'bad_request.account_unusable',
        },
        async () => {
          const { userId, token } = await invite();
          // A link of a disabled account is not found at all, so it is disabled once the link was read.
          let disabled = false;
          before(app.repositories.users, 'findById', async () => {
            await app.db.transaction((tx) =>
              app.repositories.users.setEnabled(realmId, userId, false, tx)
            );
            disabled = true;
          });
          const refused = await open(token);
          expect(disabled).toBe(true);
          return httpAnswer(refused);
        }
      );
      await walk(
        {
          given: { credentials: 'otherHeld' },
          events: ['START'],
          ends: 'bad_request.credential_held',
        },
        async () => {
          const { userId, token } = await invite();
          await bindApp(userId);
          return httpAnswer(await open(token));
        }
      );
      await walk(
        {
          given: { ...RESETS, beyondPassword: 'settled' },
          events: ['START'],
          ends: 'bad_request.stronger_factor',
        },
        async () => {
          const { userId, token } = await withPassword('mail');
          await bindApp(userId);
          return httpAnswer(await open(token));
        }
      );
    });

    it('offers a passkey alone where no password could sign in', async () => {
      const passkeyAlone = (given: Given, link: () => Promise<Opened>) =>
        walk({ given, events: ['START'], ends: 'atCeremonyPage' }, async () => {
          const at = await link();
          expect(await offered(at.id)).toEqual(['options']);
          return httpAnswer(at.opened);
        });
      await passkeyAlone({ address: 'none', delivery: 'copy' }, () =>
        startInvited(null)
      );
      await passkeyAlone({ address: 'tooLong' }, () =>
        startInvited(LONG_ADDRESS)
      );
      await passkeyAlone({ address: 'taken' }, async () => {
        const address = newAddress();
        const { userId, token } = await invite(address);
        await answer(await startInvited(address), {
          new_password: E2E_PASSWORD,
        });
        return start(token, userId);
      });
      await allow('passkey');
      await passkeyAlone({ passwords: 'off' }, () => startInvited());
    });

    it('asks for a new password where the account holds one', async () => {
      const resets = (
        given: Given,
        delivery: Delivery,
        prepare?: (userId: string) => unknown
      ) =>
        walk(
          {
            given: { ...RESETS, delivery, ...given },
            events: ['START'],
            ends: 'atCeremonyPage',
          },
          async () => {
            const { userId, token } = await withPassword(delivery);
            await prepare?.(userId);
            const at = await start(token, userId);
            expect((await stepOf(at.id)).step).toBe(NEW_PASSWORD);
            return httpAnswer(at.opened);
          }
        );
      await resets({}, 'copy');
      await resets({}, 'mail');
      await resets({ beyondPassword: 'newOnly' }, 'mail', (id) =>
        bindApp(id, Date.now() + DAY)
      );
      const { token } = await withPassword();
      await allow('passkey');
      await walk(
        {
          given: { ...RESETS, delivery: 'copy', passwords: 'off' },
          events: ['START'],
          ends: 'bad_request.nothing_offered',
        },
        async () => httpAnswer(await open(token))
      );
    });
  });

  describe('on a server with passkey sign-in off', () => {
    let withPasskeys: FastifyInstance;
    let without: BootedAuthServer | undefined;

    beforeAll(async () => {
      if (server === undefined) return;
      withPasskeys = app;
      without = await bootAuthServer({
        ...environment,
        WEBAUTHN_ENABLED: 'false',
        // Two nodes of one deployment differ only while a change is rolled out.
        CONFIG_DIGEST_ROLLOUT: 'true',
      });
    }, 120_000);
    beforeEach(() => {
      app = defined(without).app;
      app.realmHostCache.clear();
    });
    afterEach(() => {
      app = withPasskeys;
    });
    afterAll(async () => {
      await without?.close();
    });

    it('offers a password alone, and is refused with nothing to offer', async () => {
      await walk(
        {
          given: { passkeys: 'off' },
          events: ['START'],
          ends: 'atCeremonyPage',
        },
        async () => {
          const at = await startInvited();
          expect(await offered(at.id)).toEqual(['password']);
          return httpAnswer(at.opened);
        }
      );
      await walk(
        {
          given: { passkeys: 'off', address: 'none', delivery: 'copy' },
          events: ['START'],
          ends: 'bad_request.nothing_offered',
        },
        async () => httpAnswer(await open((await invite(null)).token))
      );
    });
  });

  describe('a store that fails while a link is opened', () => {
    const fails = (
      effect: string,
      ends: string,
      fail: () => { readonly failed: () => boolean },
      reset = false
    ) =>
      walk(
        {
          given: reset ? RESETS : {},
          events: openFailsAt(effect, reset ? RESET_OPENS : OPENS),
          ends: `server_error.${ends}`,
        },
        async () => {
          const { token } = reset ? await withPassword('mail') : await invite();
          const { failed } = fail();
          const answered = await open(token);
          expect(failed()).toBe(true);
          vi.restoreAllMocks();
          // Nothing was spent: the link still opens.
          expect((await open(token)).statusCode).toBe(303);
          return httpAnswer(answered);
        }
      );

    it('answers an error, and leaves the link as it was', async () => {
      const { realms, userCredentials, users } = app.repositories;
      await fails('caps', 'send_caps_store', () =>
        failOnce(app.redis, 'get', { when: keyHolds(':pass:') })
      );
      await fails('link', 'link_store', () =>
        failOnce(users, 'findRedeemableSetupLink')
      );
      await fails('account', 'account_store', () =>
        failOnce(users, 'findById')
      );
      await fails('credentials', 'credentials_store', () =>
        failOnce(userCredentials, 'findAllByUserId')
      );
      await fails('address', 'address_store', () =>
        failOnce(userCredentials, 'findByRealmProviderSub')
      );
      await fails('step', 'step_store', () => failOnce(realms, 'findById'));
      await fails('interaction', 'interaction_store', () =>
        failTransactionOnce(app.redis)
      );
      await fails(
        'factors',
        'factor_store',
        () => failOnce(users, 'findById', { after: 1 }),
        true
      );
      await fails(
        'step',
        'step_store',
        () => failOnce(realms, 'findById'),
        true
      );
    });
  });

  const AT_STEP: WalkEvent[] = ['START', 'READ'];
  /** The step as it is read. The graph's `error` is there only after a refused answer. */
  async function stepAnswer(id: string) {
    const read = httpAnswer(await readStep(id));
    return { ...read, body: { error: 'none', ...read.body } };
  }

  it('gives the step to the page and its personal data to the browser', async () => {
    const at = await startInvited();
    await walk({ events: AT_STEP, ends: 'showingStep' }, () =>
      stepAnswer(at.id)
    );
    await walk(
      { events: [...AT_STEP, 'READ_PERSONAL'], ends: 'showingPersonal' },
      async () => httpAnswer(await readPersonal(at))
    );
    await walk(
      { events: [...AT_STEP, 'READ_PERSONAL', 'READ'], ends: 'showingStep' },
      () => stepAnswer(at.id)
    );
  });

  describe('a password', () => {
    it('is stored, and the browser goes on to a sign-in', async () => {
      const stored = (
        given: Given,
        verified: boolean,
        at: () => Promise<Opened>,
        events: WalkEvent[] = [...AT_STEP, 'ANSWER']
      ) =>
        walk({ given, events, ends: 'set_up.password' }, async () => {
          const opened = await at();
          if (events.includes('READ_PERSONAL')) await readPersonal(opened);
          const saved = await answer(opened, { new_password: E2E_PASSWORD });
          expect(await credentialsOf(opened.userId)).toEqual([
            `password:${verified}`,
          ]);
          expect(await linkIsSpent(opened.userId)).toBe(true);
          expectSignInStarted(opened, saved);
          return httpAnswer(saved);
        });
      await stored({}, true, () => startInvited());
      await stored({}, true, () => startInvited(), [
        ...AT_STEP,
        'READ_PERSONAL',
        'ANSWER',
      ]);
      await stored({ delivery: 'copy', proof: 'none' }, false, () =>
        startInvited(undefined, 'copy')
      );
    });

    it('is accepted when the breach list cannot be asked', async () => {
      await setPolicies({ password: { breachListSource: 'k_anonymity' } });
      await walk(
        {
          given: { newPassword: 'checkFailed' },
          events: [...AT_STEP, 'ANSWER'],
          ends: 'set_up.password',
        },
        async () => {
          const at = await startInvited();
          const saved = await answer(at, { new_password: E2E_PASSWORD });
          const { rows } = await app.dbPool.query(
            `SELECT 1 FROM events WHERE type LIKE '%user.password_breach_check_failed%' AND subject_id = $1`,
            [at.userId]
          );
          expect(rows).toHaveLength(1);
          return httpAnswer(saved);
        }
      );
    });

    it('is asked for again when the policy or the breach list refuses it', async () => {
      await setPolicies({ password: { breachListSource: 'local' } });
      for (const [newPassword, value, reason] of [
        ['rejected', 'short', undefined],
        ['listed', LISTED, 'blocklisted'],
      ] as const) {
        const given = { newPassword };
        const at = await startInvited();
        const events = [...AT_STEP, 'ANSWER'];
        await walk(
          { given, events, ends: 'askingAfterPasswordRefusal' },
          async () => {
            const refused = await answer(at, { new_password: value });
            await expectAskedAgain(at, refused, 'password_rejected');
            await expectNothingStored(at);
            return httpAnswer(refused);
          }
        );
        await walk(
          { given, events: [...events, 'READ'], ends: 'showingStep' },
          async () => {
            const { params } = await stepOf(at.id);
            if (reason !== undefined)
              expect(params[SETUP]?.password?.reasons).toEqual([reason]);
            return httpAnswer(await readStep(at.id));
          }
        );
      }
    });
  });

  describe('a passkey', () => {
    const passkeyStored = (
      given: Given,
      address?: string | null,
      delivery?: Delivery
    ) =>
      walk(
        {
          given: { ...PASSKEY, ...given },
          events: [...AT_STEP, 'READ_PERSONAL', 'ANSWER'],
          ends: 'set_up.passkey',
        },
        async () => {
          const at = await startInvited(address, delivery);
          const saved = await answer(at, (await passkeyFor(at)).fields);
          expect(await credentialsOf(at.userId)).toEqual(['webauthn']);
          expect(await linkIsSpent(at.userId)).toBe(true);
          expectSignInStarted(at, saved);
          return httpAnswer(saved);
        }
      );

    it('is stored, and the browser goes on to a sign-in with it', async () => {
      await passkeyStored({});
      await passkeyStored({ address: 'none', delivery: 'copy' }, null);
    });

    /** The step again after a registration that `ends` names, and the read that follows. */
    async function askedAgain(
      given: Given,
      outcome: WalkEvent[],
      ends: string,
      run: (at: Opened) => Promise<LightMyRequestResponse>
    ): Promise<void> {
      const at = await startInvited();
      const events = [...AT_STEP, 'READ_PERSONAL', 'ANSWER', ...outcome];
      await walk(
        { given: { ...PASSKEY, ...given }, events, ends },
        async () => {
          const refused = await run(at);
          await expectAskedAgain(at, refused, 'invalid_credentials');
          await expectNothingStored(at);
          return httpAnswer(refused);
        }
      );
      await walk(
        {
          given: { ...PASSKEY, ...given },
          events: [...events, 'READ'],
          ends: 'showingStep',
        },
        () => stepAnswer(at.id)
      );
    }

    it('is asked for again when it was made without user verification', async () => {
      await askedAgain(
        { ceremony: 'refused' },
        [],
        'askingAfterRefusal',
        async (at) =>
          answer(at, (await passkeyFor(at, { userVerified: false })).fields)
      );
    });

    it('is asked for again when the realm holds its credential id', async () => {
      await askedAgain(
        {},
        [...done(2), 'FAIL.held'],
        'askingAfterHeldCredential',
        async (at) => {
          const passkey = await passkeyFor(at);
          const { userId } = await invite();
          await app.repositories.userCredentials.create({
            realmId,
            userId,
            providerType: 'webauthn',
            externalSub: passkey.id,
            credentialData: softPasskey(RP_ID).credentialData,
          });
          return answer(at, passkey.fields);
        }
      );
    });

    it('is asked for again under the RP ID the realm has now', async () => {
      await askedAgain(
        {},
        [...done(2), 'FAIL.rpIdChanged'],
        'askingUnderNewRpId',
        async (at) => {
          const refused = await answer(at, (await passkeyFor(at)).fields, () =>
            app.dbPool.query(
              `UPDATE realms SET webauthn_rp_id = 'example.com' WHERE id = $1`,
              [realmId]
            )
          );
          expect((await stepOf(at.id)).params[SETUP]?.options?.rp.id).toBe(
            'example.com'
          );
          return refused;
        }
      );
    });
  });

  describe('the new password of a reset', () => {
    const answers = { ...RESETS, boundSince: 'no' };

    it('replaces the old one, and the browser goes on to a sign-in', async () => {
      for (const delivery of ['copy', 'mail'] as const) {
        await walk(
          {
            given: { ...answers, delivery },
            events: [...AT_STEP, 'ANSWER'],
            ends: 'set_up.password',
          },
          async () => {
            const at = await startReset(delivery);
            const old = await passwordOf(at.userId);
            const saved = await answer(at, { new_password: RESET });
            expect(await passwordOf(at.userId)).not.toBe(old);
            expectSignInStarted(at, saved);
            return httpAnswer(saved);
          }
        );
      }
    });

    it('is accepted when the breach list cannot be asked', async () => {
      const at = await startReset();
      await setPolicies({ password: { breachListSource: 'k_anonymity' } });
      await walk(
        {
          given: { ...answers, delivery: 'copy', newPassword: 'checkFailed' },
          events: [...AT_STEP, 'ANSWER'],
          ends: 'set_up.password',
        },
        async () => httpAnswer(await answer(at, { new_password: RESET }))
      );
    });

    it('is asked for again when the policy or the breach list refuses it', async () => {
      await setPolicies({ password: { breachListSource: 'local' } });
      for (const [newPassword, value] of [
        ['rejected', 'short'],
        ['listed', LISTED],
      ] as const) {
        const given = { ...answers, delivery: 'copy', newPassword };
        const at = await startReset();
        const old = await passwordOf(at.userId);
        const events = [...AT_STEP, 'ANSWER'];
        await walk(
          { given, events, ends: 'askingAfterResetRefusal' },
          async () => {
            const refused = await answer(at, { new_password: value });
            await expectAskedAgain(at, refused, 'password_rejected');
            expect(await passwordOf(at.userId)).toBe(old);
            return httpAnswer(refused);
          }
        );
        // The graph names the set-up's step first and the reset's after it, in words.
        await walk(
          { given, events: [...events, 'READ'], ends: 'showingStep' },
          () => stepAnswer(at.id)
        );
      }
    });

    it('is the only answer a reset takes', async () => {
      await walk(
        {
          given: { ...answers, delivery: 'copy', answer: 'unoffered' },
          events: [...AT_STEP, 'ANSWER'],
          ends: 'invalid_answer.grammar',
        },
        async () => {
          // A well-formed registration response, which the step of a set-up would take.
          const at = await startReset();
          const passkey = softPasskey(RP_ID).create({
            challenge: 'unused',
            rp: { id: RP_ID },
          });
          return httpAnswer(await answer(at, { webauthn_response: passkey }));
        }
      );
    });
  });

  describe('an answer that sets nothing', () => {
    it('is refused, and the step stays as it was', async () => {
      const refuses = (
        given: Given,
        ends: string,
        fields: Readonly<Record<string, string>>,
        at: () => Promise<Opened> = () => startInvited()
      ) =>
        walk(
          {
            given,
            events: [...AT_STEP, 'ANSWER'],
            ends: `invalid_answer.${ends}`,
          },
          async () => {
            const opened = await at();
            const refused = await answer(opened, fields);
            await expectNothingStored(opened);
            expect((await stepOf(opened.id)).error).toBeUndefined();
            return httpAnswer(refused);
          }
        );
      await refuses({ answer: 'malformed' }, 'grammar', {
        new_password: E2E_PASSWORD,
        colour: 'blue',
      });
      await refuses({ answer: 'unoffered' }, 'not_offered', {});
    });
  });

  describe('what changes between the open and the answer', () => {
    /** The set-up ends with nothing stored, on the page that says so. */
    const refuses = (
      given: Given,
      outcome: WalkEvent[],
      at: () => Promise<Opened>,
      run: (at: Opened) => Promise<LightMyRequestResponse>
    ) =>
      walk(
        {
          given,
          events: [...AT_STEP, 'ANSWER', ...outcome],
          ends: 'refused.link_unusable',
        },
        async () => {
          const opened = await at();
          const stored = await credentialsOf(opened.userId);
          const password = await passwordOf(opened.userId);
          const ended = await run(opened);
          expect(String(ended.headers['location'])).toMatch(
            /\?result=refused$/
          );
          expect(await passwordOf(opened.userId)).toBe(password);
          expect(await credentialsOf(opened.userId)).toEqual(
            expect.arrayContaining(stored)
          );
          return httpAnswer(ended);
        }
      );
    const disable = (userId: string) =>
      app.db.transaction((tx) =>
        app.repositories.users.setEnabled(realmId, userId, false, tx)
      );
    const withNewPassword =
      (meanwhile: (at: Opened) => unknown) => (at: Opened) =>
        answer(at, { new_password: RESET }, () => meanwhile(at));

    it('ends the set-up when the realm no longer allows the method', async () => {
      await refuses(
        { methodSince: 'turnedOff' },
        [],
        () => startInvited(),
        withNewPassword(() => allow('passkey'))
      );
    });

    it('ends the set-up when the link can no longer be spent', async () => {
      await refuses(
        {},
        [...done(2), 'FAIL.spent'],
        () => startInvited(),
        withNewPassword(({ userId }) => disable(userId))
      );
      await refuses(
        PASSKEY,
        [...done(2), 'FAIL.spent'],
        () => startInvited(),
        async (at) =>
          answer(at, (await passkeyFor(at)).fields, () => disable(at.userId))
      );
      await refuses(
        { ...RESETS, delivery: 'copy' },
        [...done(2), 'FAIL.spent'],
        () => startReset(),
        withNewPassword(({ userId }) => disable(userId))
      );
    });

    it('ends the set-up when another account took the address', async () => {
      const address = newAddress();
      await refuses(
        {},
        [...done(2), 'FAIL.taken'],
        () => startInvited(address),
        withNewPassword(async () => {
          const other = await startInvited(address);
          await answer(other, { new_password: E2E_PASSWORD });
        })
      );
    });

    it('ends a mailed reset when a factor was bound since', async () => {
      await refuses(
        { ...RESETS, boundSince: 'yes' },
        [],
        () => startReset('mail'),
        withNewPassword(({ userId }) => bindApp(userId))
      );
    });

    it('refuses an answer and a cancel that come too late', async () => {
      const later = () =>
        vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 11 * 60_000 });
      await walk(
        {
          events: [...AT_STEP, 'ANSWER', 'FAIL.expired'],
          ends: 'interaction_expired.answered_late',
        },
        async () => {
          const at = await startInvited();
          return httpAnswer(
            await answer(at, { new_password: E2E_PASSWORD }, later)
          );
        }
      );
      vi.useRealTimers();
      await walk(
        {
          events: [...AT_STEP, 'CANCEL', 'FAIL.expired'],
          ends: 'interaction_expired.cancelled_late',
        },
        async () => httpAnswer(await cancel(await startInvited(), later))
      );
      vi.useRealTimers();
      await walk(
        {
          events: [...AT_STEP, 'ANSWER', ...done(3), 'FAIL.expired'],
          ends: 'interaction_expired.finished_late',
        },
        async () => {
          const at = await startInvited();
          const late = await answer(at, { new_password: E2E_PASSWORD }, () =>
            before(app.passwordHasher, 'hashPassword', async () => later())
          );
          // What the answer stored stands.
          expect(await credentialsOf(at.userId)).toEqual(['password:true']);
          return httpAnswer(late);
        }
      );
    });
  });

  it('is cancelled, and the link still works', async () => {
    for (const events of [AT_STEP, [...AT_STEP, 'READ_PERSONAL']]) {
      await walk(
        { events: [...events, 'CANCEL'], ends: 'cancelled' },
        async () => {
          const { userId, token } = await invite();
          const at = await start(token, userId);
          if (events !== AT_STEP) await readPersonal(at);
          const cancelled = await cancel(at);
          expect(String(cancelled.headers['location'])).toMatch(
            /\?result=cancelled$/
          );
          expect((await open(token)).statusCode).toBe(303);
          return httpAnswer(cancelled);
        }
      );
    }
  });

  describe('a store that fails while an answer is decided', () => {
    /** Every failure answers alike, so how far the answer got says which store it was. */
    type Reached = 'nothing' | 'hashed' | 'stored';

    const fails = (
      kind: { given?: Given; at?: () => Promise<Opened>; passkey?: boolean },
      outcome: number,
      ends: string,
      reached: Reached,
      fail: () => { readonly failed: () => boolean }
    ) =>
      walk(
        {
          given: kind.given ?? {},
          events: [...AT_STEP, 'ANSWER', ...done(outcome), 'FAIL.server'],
          ends: `server_error.${ends}`,
        },
        async () => {
          const at = await (kind.at ?? startInvited)();
          const fields =
            kind.passkey === true
              ? (await passkeyFor(at)).fields
              : { new_password: RESET };
          const held = [
            await credentialsOf(at.userId),
            await passwordOf(at.userId),
          ];
          const hashed = vi.spyOn(app.passwordHasher, 'hashPassword');
          let failed = () => false;
          const answered = await answer(at, fields, () => {
            ({ failed } = fail());
          });
          expect(failed()).toBe(true);
          const holds = [
            await credentialsOf(at.userId),
            await passwordOf(at.userId),
          ];
          if (reached === 'stored') expect(holds).not.toEqual(held);
          else expect(holds).toEqual(held);
          expect(hashed).toHaveBeenCalledTimes(reached === 'nothing' ? 0 : 1);
          vi.restoreAllMocks();
          return httpAnswer(answered);
        }
      );

    it('answers an error for a password', async () => {
      const { realms, userCredentials } = app.repositories;
      await fails({}, 0, 'interaction_store_at_answer', 'nothing', () =>
        failOnce(app.redis, 'getdel')
      );
      // The answer reads the realm for itself first, then for the policy.
      await fails({}, 1, 'password_check', 'nothing', () =>
        failOnce(realms, 'findById', { after: 1 })
      );
      await fails({}, 2, 'credential_store', 'hashed', () =>
        failOnce(userCredentials, 'create')
      );
      await fails({}, 3, 'interaction_store_at_finish', 'stored', () =>
        failTransactionOnce(app.redis)
      );
      await fails({}, 4, 'sign_in_start', 'stored', () =>
        failTransactionOnce(app.redis, { after: 1 })
      );
    });

    it('answers an error for a passkey', async () => {
      const passkey = { given: PASSKEY, passkey: true };
      await fails(passkey, 1, 'challenge_store_at_answer', 'nothing', () =>
        // The first takes the interaction's turn, the second the ceremony's challenge.
        failOnce(app.redis, 'getdel', { after: 1 })
      );
      await fails(passkey, 2, 'credential_store', 'nothing', () =>
        failOnce(app.repositories.userCredentials, 'create')
      );
    });

    it('answers an error for a reset', async () => {
      const { realms, userCredentials, users } = app.repositories;
      const given = { ...RESETS, boundSince: 'no' };
      const copied = {
        given: { ...given, delivery: 'copy' },
        at: () => startReset(),
      };
      await fails(copied, 1, 'password_check', 'nothing', () =>
        failOnce(realms, 'findById', { after: 1 })
      );
      await fails(
        { given, at: () => startReset('mail') },
        2,
        'factor_store_at_answer',
        'nothing',
        () => failOnce(users, 'findById')
      );
      await fails(copied, 2, 'credential_store', 'hashed', () =>
        failOnce(userCredentials, 'updatePassword')
      );
    });

    it('answers an error for a cancel', async () => {
      await walk(
        {
          events: [...AT_STEP, 'CANCEL', 'FAIL.server'],
          ends: 'server_error.interaction_store_at_cancel',
        },
        async () =>
          httpAnswer(
            await cancel(await startInvited(), () =>
              failTransactionOnce(app.redis)
            )
          )
      );
    });
  });
});
