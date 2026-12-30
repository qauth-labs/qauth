import type { createCheckedSignInEngine } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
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
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import { failOnce, keyHolds } from '../testing/flow-faults';

/**
 * What `core.sign-up` and `core.password-reset` (graphs/flows/core, #568) do on the server after their
 * commit, with Postgres and Redis: the sessions of an account that was ended, or whose password was
 * replaced, are ended too, and a store that fails there changes nothing of the answer. The engine's own
 * suites walk everything else of both flows over memory, where nothing comes after a commit
 * (libs/server/sign-in-engine/src/lib/sign-up.flow.test.ts and password-reset.flow.test.ts).
 */

type SignInEngine = ReturnType<typeof createCheckedSignInEngine>;
type Round = Awaited<ReturnType<SignInEngine['advance']>>;

/** What the server's own engine answered last: the pages show less of it than the graphs say. */
const engine = vi.hoisted(() => ({ last: undefined as unknown }));

vi.mock('@qauth-labs/fastify-plugin-sign-in-engine', async (original) => {
  const real =
    await original<
      typeof import('@qauth-labs/fastify-plugin-sign-in-engine')
    >();
  return {
    ...real,
    createCheckedSignInEngine: (
      options: Parameters<typeof real.createCheckedSignInEngine>[0]
    ) => {
      const built = real.createCheckedSignInEngine(options);
      const advance: SignInEngine['advance'] = async (...round) => {
        const result = await built.advance(...round);
        engine.last = result;
        return result;
      };
      return { ...built, advance };
    },
  };
});

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'replacement-notes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const ADDRESS = 'ada@example.test';
const NEW_PASSWORD = 'Copper-Heron-Lattice-Orchard-81';
const FROM_THE_PAGE = {
  origin: ORIGIN,
  'sec-fetch-site': 'same-origin',
  'content-type': 'application/x-www-form-urlencoded',
};
/** The index of an account's live transactions, read once its sessions are ended. */
const SESSION_INDEX = 'auth-session-user:';

// outside replay: a store that fails after the commit, which no request brings about
describe('an account replaced or ended, on the real server', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let codes: string[] = [];

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      REGISTRATION_RATE_LIMIT: '1000',
    });
    app = server.app;
    const send = app.emailService.sendEngineMail.bind(app.emailService);
    app.emailService.sendEngineMail = async (realm, to, mail, context) => {
      if ('code' in mail && typeof mail.code === 'string')
        codes.push(mail.code);
      return send(realm, to, mail, context);
    };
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
    await withoutProfileFields(app);
    codes = [];
    engine.last = undefined;
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('the default realm is missing');
    realmId = realm.id;
    await updatePolicies({ accounts: { allowSignUp: true } });
    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Notes',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app.dbPool.query(
      'UPDATE oauth_clients SET hosted_flows = $2::jsonb WHERE id = $1',
      [client.id, JSON.stringify(['register', 'reset'])]
    );
  }, 60_000);

  afterEach(() => {
    vi.restoreAllMocks();
  });

  async function updatePolicies(
    change: Parameters<FastifyInstance['policyStore']['update']>[1]
  ): Promise<void> {
    const policies = await app.policyStore.get(realmId);
    if (policies === undefined)
      throw new Error('the default realm has no policies');
    await app.policyStore.update(realmId, change, {
      expectedVersion: policies.version,
    });
    app.realmHostCache.clear();
  }

  /** One browser in one interaction: `answer` posts a step's form as its page does. */
  async function visit(extra: Record<string, string> = {}) {
    const jar = new CookieJar();
    const opened = await app.inject({
      method: 'GET',
      url: '/oauth/authorize',
      query: {
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid email',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'replacement',
        ...extra,
      },
    });
    jar.absorb(opened.headers['set-cookie']);
    const { pathname } = new URL(String(opened.headers['location']), ORIGIN);
    expect(pathname, opened.body).toContain(CEREMONY_PAGE_PREFIX);
    const url = `${INTERACTION_API_PREFIX}/${pathname.slice(CEREMONY_PAGE_PREFIX.length)}`;
    return async (
      step: Parameters<typeof stepUrn>[0],
      fields: Record<string, string> = {}
    ): Promise<LightMyRequestResponse> => {
      const { csrf } = (await app.inject({ method: 'GET', url })).json<{
        csrf: string;
      }>();
      const response = await app.inject({
        method: 'POST',
        url: `${url}/answer`,
        headers: { ...FROM_THE_PAGE, cookie: jar.header() ?? '' },
        payload: new URLSearchParams({
          type: stepUrn(step),
          csrf,
          ...fields,
        }).toString(),
      });
      jar.absorb(response.headers['set-cookie']);
      expect(response.statusCode, response.body).toBeLessThan(400);
      return response;
    };
  }

  /** The code of the last mail, once it is sent. */
  async function mailed(): Promise<string> {
    await vi.waitFor(() => expect(codes).toHaveLength(1), { timeout: 5_000 });
    return codes[0] ?? '';
  }

  /** The engine's last answer, as the graphs write a completed one. */
  function completed() {
    const last = engine.last as Round;
    if (last.kind !== 'complete')
      throw new Error(`a ${last.kind}, not a completed flow`);
    return { kind: last.kind, body: { transaction: null, ...last.signIn } };
  }

  const usersWithTheAddress = async (): Promise<unknown[]> =>
    (
      await app.dbPool.query<{ user_id: string }>(
        "SELECT user_id FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
        [ADDRESS]
      )
    ).rows.map(({ user_id }) => user_id);

  /** Takes Redis away for the read that ends the sessions, after the commit. */
  const sessionsCannotEnd = () =>
    failOnce(app.redis, 'zrangebyscore', { when: keyHolds(SESSION_INDEX) });

  const signUp = flowWalks('core/sign-up');
  const reset = flowWalks('core/password-reset');
  const UNCLAIMED = { holder: 'unclaimed', endOutcome: 'ended' } as const;

  it(`${signUp.id}: registers the address though the ended account's sessions cannot be dropped`, async () => {
    const plan = {
      given: UNCLAIMED,
      events: [
        'DONE', // the gate
        'ADDRESS',
        'RIGHT_CODE',
        'NEW_PASSWORD',
        'DONE', // the gate
        'DONE', // the breach list
        'DONE', // the end
        'FAIL.store',
      ],
      ends: 'registered',
    };
    await signUp.walk(plan, async () => {
      const old = await registerPasswordAccount(app, ADDRESS, E2E_PASSWORD, {
        emailVerified: false,
      });
      const answer = await visit({ prompt: 'create' });
      await answer('identifier', { login_hint: ADDRESS });
      await answer('email_code', { otp: await mailed() });
      const fault = sessionsCannotEnd();
      await answer('new_password', { new_password: NEW_PASSWORD });
      expect(fault.failed()).toBe(true);
      const ended = completed();
      expect(await usersWithTheAddress()).toEqual([ended.body.subject]);
      expect(ended.body.subject).not.toBe(old);
      return ended;
    });
  });

  it(`${reset.id}: registers the address though the ended account's sessions cannot be dropped`, async () => {
    const plan = {
      given: { ...UNCLAIMED, addressTaken: true, race: false },
      events: [
        'DONE', // the gate
        'RIGHT_CODE',
        'NEW_PASSWORD',
        'DONE', // the gate
        'DONE', // the breach list
        'DONE', // the end
        'FAIL.store',
      ],
      ends: 'registered',
    };
    await reset.walk(plan, async () => {
      const old = await registerPasswordAccount(app, ADDRESS, E2E_PASSWORD, {
        emailVerified: false,
      });
      const answer = await visit();
      await answer('identifier', { login_hint: ADDRESS });
      await answer('password_reset');
      await answer('email_code', { otp: await mailed() });
      const fault = sessionsCannotEnd();
      await answer('new_password', { new_password: NEW_PASSWORD });
      expect(fault.failed()).toBe(true);
      const ended = completed();
      expect(await usersWithTheAddress()).toEqual([ended.body.subject]);
      expect(ended.body.subject).not.toBe(old);
      return ended;
    });
  });

  it.each([
    { breach: 'answers', newPassword: 'accepted', lookup: 'DONE' },
    {
      breach: 'cannot be read',
      newPassword: 'checkFailed',
      lookup: 'FAIL.lookup',
    },
  ])(
    `${reset.id}: replaces the password though its sessions cannot be ended, while the breach list $breach`,
    async ({ newPassword, lookup }) => {
      const plan = {
        given: { newPassword, addressTaken: true },
        events: [
          'DONE', // the gate
          'RIGHT_CODE',
          'NEW_PASSWORD',
          'DONE', // the gate
          'DONE', // the account
          lookup,
          'DONE', // the write
          'FAIL.store',
        ],
        ends: 'recovered',
      };
      await reset.walk(plan, async () => {
        const held = await registerPasswordAccount(app, ADDRESS, E2E_PASSWORD, {
          emailVerified: true,
        });
        const answer = await visit();
        await answer('identifier', { login_hint: ADDRESS });
        await answer('password_reset');
        await answer('email_code', { otp: await mailed() });
        if (lookup !== 'DONE') {
          // The realm asks for a list this server was given none of: the lookup fails.
          await updatePolicies({ password: { breachListSource: 'local' } });
        }
        const fault = sessionsCannotEnd();
        await answer('new_password', { new_password: NEW_PASSWORD });
        expect(fault.failed()).toBe(true);
        const recovered = completed();
        expect(recovered.body.subject).toBe(held);
        return recovered;
      });
    }
  );
});
