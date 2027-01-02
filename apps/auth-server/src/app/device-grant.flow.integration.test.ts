import { createHash, randomBytes, randomUUID } from 'node:crypto';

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
  type PemKeyPair,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  before,
  failOnce,
  failTransactionOnce,
  keyHolds,
} from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import { REDIS_KEYS } from './constants/redis-keys';
import {
  findDeviceAuthorization,
  spendDeviceAuthorization,
} from './helpers/device-authorization';

/**
 * The walks of `core.device-grant` (graphs/flows/core/device-grant, RFC 8628, #659, #660) on the real
 * server, with Postgres and Redis: what the device is answered at its two endpoints, and what the person
 * is at `{issuer}/device`. What a request cannot bring about is done at the store: a read or a write that
 * fails, and a change another request makes between two reads of one request. The pages of the code entry
 * are replayed in a browser (binding.yaml). device-grant.integration.test.ts checks what is stored.
 */

const { id: flowId, walk } = flowWalks('core/device-grant');

const ORIGIN = 'https://auth.example.com';
const GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const ADMIN_API = 'urn:qauth:aud:admin:v1-rc.0';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const FROM_THE_PAGE = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const ERROR_PAGE = '/ui/error';

type Given = Readonly<Record<string, string>>;

/** Nothing is wrong, and the person has decided nothing: each walk says what differs. */
const PLAIN: Given = {
  endpoint: 'token',
  grant: 'held',
  scopeMode: 'within',
  target: 'accepted',
  resourceStatus: 'inForce',
  code: 'known',
  redeemed: 'never',
  expiry: 'live',
  decision: 'none',
  pace: 'waited',
  account: 'usable',
  approvalSignIn: 'standing',
  race: 'first',
  replay: 'none',
  errorPage: 'none',
  browser: 'signedIn',
  brought: 'none',
  entryLimit: 'under',
  userCode: 'pending',
  deviceClient: 'approvable',
  verdict: 'proceed',
  stillPending: 'yes',
  liveSession: 'live',
  consentShowable: 'yes',
  consentGuards: 'pass',
  decisionWrite: 'first',
  result: 'other',
};
const APPROVED: Given = { decision: 'approved' };
const LINK: Given = { brought: 'userCode' };

/** `count` effects that end well before the event after them. */
const done = (count: number): WalkEvent[] =>
  Array.from({ length: count }, () => 'DONE');

/** The effects of an event, in order, by the state each belongs to. */
const OPENS_LINK = ['session', 'limits', 'lookup', 'client', 'confirmation'];
const TYPES_CODE = [
  'turn',
  'limits',
  'lookup',
  'finish',
  'client',
  'confirmation',
];
const CONFIRMS = ['turn', 'finish', 'reread', 'client', 'session', 'consent'];
const DENIES = ['turn', 'finish', 'reread', 'denial'];
const ALLOWS = ['turn', 'finish', 'reread', 'client', 'session', 'approval'];
const failsAt = (
  effects: readonly string[],
  effect: string,
  event = 'FAIL.server'
) => {
  expect(effects).toContain(effect);
  return [...done(effects.indexOf(effect)), event];
};

const AT_CODE: WalkEvent[] = ['OPEN', 'READ'];
const AT_CONFIRM: WalkEvent[] = ['OPEN', 'READ'];
const AT_CONSENT: WalkEvent[] = [...AT_CONFIRM, 'ANSWER', 'READ'];

interface Device {
  readonly device_code: string;
  readonly user_code: string;
  readonly clientId: string;
}
interface Person {
  readonly email: string;
  readonly userId: string;
  readonly jar: CookieJar;
}
/** A browser at a ceremony page. */
interface AtPage {
  readonly jar: CookieJar;
  readonly id: string;
  readonly response: LightMyRequestResponse;
}
type Fault = () => { readonly failed: () => boolean };
type ClientSettings = Partial<
  Parameters<FastifyInstance['repositories']['oauthClients']['create']>[0]
>;

// outside replay: a device's own requests, and what the server answers where the stub of the pages has one answer
describe(`${flowId}, on the real server`, () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let realmId: string;
  let somebody: Person;

  /** Boots the server the walks after it run on, in place of the one before. */
  async function serve(
    infrastructure: E2eInfrastructure,
    environment: Record<string, string> = {}
  ): Promise<void> {
    await server?.close();
    server = undefined;
    server = await bootAuthServer({
      ...baseEnvironment(infrastructure, jwt),
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      DEVICE_AUTHORIZATION_RATE_LIMIT: '10000',
      LOGIN_RATE_LIMIT: '10000',
      TOKEN_RATE_LIMIT: '10000',
      ...environment,
    });
    app = server.app;
  }

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    await serve(infra);
    realmId = defined(
      await app.repositories.realms.findByName(E2E_REALM_NAME)
    ).id;
    somebody = await newPerson();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
  });

  beforeEach((context) => {
    if (server === undefined) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const sql = (text: string, values: unknown[] = []) =>
    app.dbPool.query(text, values);

  // --- The realm, its clients and its people -------------------------------------------------------

  async function newPerson(): Promise<Person> {
    const email = `device-walk-${randomUUID()}@example.test`;
    const userId = await registerPasswordAccount(app, email);
    return { email, userId, jar: await signInWithPassword(app, email) };
  }

  async function newClient(settings: ClientSettings = {}): Promise<string> {
    const { clientId } = await app.repositories.oauthClients.create({
      realmId,
      clientId: `device-walk-${randomUUID()}`,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Living-room TV app',
      redirectUris: [],
      responseTypes: [],
      scopes: ['openid', 'email'],
      grantTypes: [GRANT, 'refresh_token'],
      enabled: true,
      ...settings,
    });
    return clientId;
  }
  /** A production agent that may ask for the admin mode, a scope that takes a recent sign-in. */
  const agent: ClientSettings = {
    environment: 'production',
    isAgent: true,
    maxAgentMode: 'admin',
    scopes: ['openid', 'agent:admin'],
  };
  const change = (clientId: string, set: string) =>
    sql(`UPDATE oauth_clients SET ${set} WHERE client_id = $1`, [clientId]);
  /** A client's own sign-in policy that a password alone does not meet. */
  const PASSKEYS_ALONE = JSON.stringify({
    methods: ['passkey'],
    mfa: null,
    passkeyFirst: null,
    stepUp: { freshSignInSeconds: null },
  });
  const disable = (clientId: string) => change(clientId, 'enabled = false');

  async function newResource(
    settings: { status?: 'pending'; algorithm?: 'RS256' } = {}
  ) {
    const resource = `https://${randomUUID()}.example.com/mcp`;
    await app.repositories.protectedResources.create(realmId, resource, {
      scopes: [],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: settings.algorithm ?? null,
      ...(settings.status === undefined ? {} : { status: settings.status }),
    });
    return resource;
  }

  /** The person signs out, such as from another tab. */
  async function signOut({ userId }: Pick<Person, 'userId'>): Promise<void> {
    const { rows } = await sql('SELECT id FROM sessions WHERE user_id = $1', [
      userId,
    ]);
    const actor = { type: 'user', id: userId } as const;
    for (const { id: sid } of rows as { id: string }[]) {
      await app.sessionService.revoke({
        realmId,
        sid,
        userId,
        reason: 'sign_out',
        actor,
      });
    }
  }

  /** The whole realm is signed out, as an admin does it: every sign-in up to now has ended. */
  const signOutRealm = () =>
    app.repositories.realmSessionRevocations.start({
      realmId,
      reason: 'admin',
      activeSince: null,
      seenSince: null,
      createdThrough: Date.now(),
      requestedBy: { type: 'user', id: somebody.userId },
      families: 0,
    });

  /** Runs `run` in a realm that names an error page. */
  async function withErrorPage<T>(run: () => Promise<T>): Promise<T> {
    const set = async (errorPage: string | null) => {
      const { version } = defined(await app.policyStore.get(realmId));
      await app.policyStore.update(
        realmId,
        { ceremonyApp: { errorPage } },
        { expectedVersion: version }
      );
      app.realmHostCache.clear();
    };
    await set(ERROR_PAGE);
    try {
      return await run();
    } finally {
      await set(null);
    }
  }

  // --- The device ----------------------------------------------------------------------------------

  const form = (url: string, fields: string[][]) =>
    app.inject({
      method: 'POST',
      url,
      headers: FORM,
      payload: new URLSearchParams(fields).toString(),
    });

  const ask = (
    clientId: string,
    scope = 'openid email',
    resources: readonly string[] = []
  ) =>
    form('/oauth/device_authorization', [
      ['client_id', clientId],
      ['scope', scope],
      ...resources.map((resource) => ['resource', resource]),
    ]);

  /** A device that shows its user code. */
  async function newDevice(
    settings: ClientSettings = {},
    resources: readonly string[] = []
  ): Promise<Device> {
    const clientId = await newClient(settings);
    const asked = await ask(
      clientId,
      (settings.scopes ?? ['openid', 'email']).join(' '),
      resources
    );
    expect(asked.statusCode, asked.body).toBe(200);
    return { ...asked.json<Device>(), clientId };
  }

  const poll = ({
    device_code: code,
    clientId,
  }: Pick<Device, 'device_code' | 'clientId'>) =>
    form('/oauth/token', [
      ['grant_type', GRANT],
      ['device_code', code],
      ['client_id', clientId],
    ]);

  const hashOf = ({ device_code: code }: Device) =>
    createHash('sha256').update(code).digest('hex');
  const foundBy = async ({ device_code: code }: Device) =>
    defined(await findDeviceAuthorization(app.redis, realmId, code));

  /** The codes expire; the record stays for its grace period. */
  async function expire(device: Device): Promise<void> {
    const { record } = await foundBy(device);
    await app.redis.set(
      REDIS_KEYS.DEVICE_AUTHORIZATION(realmId, hashOf(device)),
      JSON.stringify({ ...record, expiresAt: Date.now() - 1_000 }),
      'KEEPTTL'
    );
  }

  /** The refresh tokens a device was issued, by whether they are revoked. */
  async function revokedOf({ clientId }: Device): Promise<boolean[]> {
    const { rows } = await sql(
      `SELECT t.revoked FROM refresh_tokens t JOIN oauth_clients c ON c.id = t.oauth_client_id
        WHERE c.client_id = $1`,
      [clientId]
    );
    return (rows as { revoked: boolean }[]).map(({ revoked }) => revoked);
  }

  /** The reasons of the events a client's requests left. */
  async function reasonsOf({
    clientId,
  }: Pick<Device, 'clientId'>): Promise<unknown[]> {
    const { rows } = await sql(
      `SELECT data->>'reason' AS reason FROM events WHERE client_id = $1`,
      [clientId]
    );
    return (rows as { reason: unknown }[]).map(({ reason }) => reason);
  }

  // --- The browser ---------------------------------------------------------------------------------

  /** The same browser, for one walk: the flow cookies it is given are its own. */
  function browserOf({ jar }: Person): CookieJar {
    const copy = new CookieJar();
    for (const pair of (jar.header() ?? '').split('; ')) copy.absorb(pair);
    return copy;
  }
  const cookieOf = (jar: CookieJar) => {
    const cookie = jar.header();
    return cookie === undefined ? {} : { cookie };
  };

  async function get(
    jar: CookieJar,
    url: string
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'GET',
      url,
      headers: cookieOf(jar),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }
  const linkOf = ({ user_code: code }: Pick<Device, 'user_code'>) =>
    `/device?user_code=${code}`;

  function pageOf(jar: CookieJar, response: LightMyRequestResponse): AtPage {
    const { pathname } = new URL(String(response.headers['location']), ORIGIN);
    expect(
      pathname.startsWith(CEREMONY_PAGE_PREFIX),
      response.body || pathname
    ).toBe(true);
    return { jar, id: pathname.slice(CEREMONY_PAGE_PREFIX.length), response };
  }

  interface Step {
    readonly step: string;
    readonly csrf: string;
    readonly error?: string;
  }
  const read = (id: string) =>
    app.inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });
  const stepOf = async ({ id }: AtPage) => (await read(id)).json<Step>();
  const personalOf = ({ jar, id }: AtPage) =>
    get(jar, `${INTERACTION_API_PREFIX}/${id}/personal`);
  const detailsOf = ({ jar, id }: AtPage) =>
    get(jar, `${INTERACTION_API_PREFIX}/${id}/device-details`);

  /** Opens `/device`, with a device's code or none, which leads to a page at `step`. */
  async function open(
    step: string,
    device?: Device,
    jar = browserOf(somebody)
  ): Promise<AtPage> {
    const at = pageOf(
      jar,
      await get(jar, device === undefined ? '/device' : linkOf(device))
    );
    expect((await stepOf(at)).step).toBe(stepUrn(step as 'consent'));
    return at;
  }

  async function post(
    { jar, id }: AtPage,
    to: 'answer' | 'cancel',
    fields: Readonly<Record<string, string>>,
    json = false
  ): Promise<LightMyRequestResponse> {
    const response = await app.inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/${to}`,
      headers: {
        ...(json ? { 'content-type': 'application/json' } : FORM),
        ...FROM_THE_PAGE,
        ...cookieOf(jar),
      },
      payload: json
        ? JSON.stringify(fields)
        : new URLSearchParams({ ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Answers the step shown; `meanwhile` happens before the server reads the answer. */
  async function answer(
    at: AtPage,
    fields: Readonly<Record<string, string>>,
    { meanwhile, json }: { meanwhile?: () => unknown; json?: boolean } = {}
  ): Promise<LightMyRequestResponse> {
    const { step, csrf } = await stepOf(at);
    await meanwhile?.();
    return post(at, 'answer', { type: step, csrf, ...fields }, json);
  }
  async function cancel(
    at: AtPage,
    meanwhile?: () => unknown
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await stepOf(at);
    await meanwhile?.();
    return post(at, 'cancel', { csrf });
  }

  const CONFIRM = { decision: 'confirm' };
  const ALLOW = { decision: 'allow', remember: 'true' };
  const DENY = { decision: 'deny' };

  /** The consent step of a device, confirmed in a person's browser. */
  async function consentFor(
    device: Device,
    person = somebody
  ): Promise<AtPage> {
    const at = await open('device_confirm', device, browserOf(person));
    const consent = pageOf(at.jar, await answer(at, CONFIRM));
    expect((await stepOf(consent)).step).toBe(stepUrn('consent'));
    return consent;
  }

  /** The person approves the device. */
  async function approve(device: Device, person = somebody): Promise<Device> {
    expectEnd(
      await answer(await consentFor(device, person), ALLOW),
      'approved'
    );
    return device;
  }

  /** The page a code entry ends on. */
  function expectEnd(response: LightMyRequestResponse, result: string): void {
    expect(response.headers['location'], response.body).toBe(
      `${ORIGIN}/device/status?result=${result}`
    );
  }
  async function expectAt(
    jar: CookieJar,
    response: LightMyRequestResponse,
    step: string
  ) {
    expect((await stepOf(pageOf(jar, response))).step).toBe(
      stepUrn(step as 'consent')
    );
  }

  /** A step as it is read. The graph's `error` is there only after a refused code. */
  async function stepAnswer({ id }: AtPage) {
    const shown = httpAnswer(await read(id));
    return { ...shown, body: { error: 'none', ...shown.body } };
  }

  /** One walk, whose `run` answers with a response of the server. */
  const answers = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    run: () => Promise<LightMyRequestResponse>
  ) =>
    walk({ given: { ...PLAIN, ...given }, events, ends }, async () =>
      httpAnswer(await run())
    );

  /** One walk to a store that fails: `run` is given what makes it fail, to do when the walk is there. */
  const breaks = (
    given: Given,
    events: readonly WalkEvent[],
    ends: string,
    fault: Fault,
    run: (fail: () => void) => Promise<LightMyRequestResponse>
  ) =>
    answers(given, events, `server_error.${ends}`, async () => {
      let failed = () => false;
      const response = await run(() => {
        ({ failed } = fault());
      });
      expect(failed(), 'the store failed').toBe(true);
      vi.restoreAllMocks();
      return response;
    });
  const redisFails = (command: 'get' | 'set', key: string): Fault => {
    return () => failOnce(app.redis, command, { when: keyHolds(key) });
  };

  describe('the device asks for its codes', () => {
    const asks = (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events: readonly WalkEvent[] = ['START']
    ) =>
      answers({ endpoint: 'deviceAuthorization', ...given }, events, ends, run);

    it('gets them', async () => {
      await asks({}, 'codes_issued', async () => ask(await newClient()));
    });

    it('is refused what its client may not ask for', async () => {
      await asks(
        { grant: 'missing' },
        'unauthorized_client.device_authorization',
        async () => ask(await newClient({ grantTypes: ['refresh_token'] }))
      );
      await asks(
        { scopeMode: 'beyond' },
        'invalid_scope.agent_scope_mode',
        async () => ask(await newClient(agent), 'openid agent:exec')
      );
      await asks(
        { target: 'audienceUnlisted' },
        'invalid_target.resources',
        async () => ask(await newClient(), 'openid', [ADMIN_API])
      );
      await asks(
        { target: 'algorithmsRefused' },
        'invalid_target.resources',
        async () =>
          ask(await newClient(), 'openid', [
            await newResource({ algorithm: 'RS256' }),
          ])
      );
      await asks(
        { resourceStatus: 'withheld' },
        'invalid_target.resource_not_approved',
        async () =>
          ask(await newClient(), 'openid', [
            await newResource({ status: 'pending' }),
          ])
      );
    });

    it('gets none while they cannot be stored', async () => {
      await breaks(
        { endpoint: 'deviceAuthorization' },
        ['START', 'FAIL.server'],
        'code_store',
        redisFails('set', 'device-user-code:'),
        async (fail) => {
          const clientId = await newClient();
          fail();
          return ask(clientId);
        }
      );
    });
  });

  describe('the device polls', () => {
    const polls = (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events: readonly WalkEvent[] = ['POLL']
    ) => answers(given, events, ends, run);

    it('gets its tokens once the person approved', async () => {
      await polls(APPROVED, 'tokens_issued', async () =>
        poll(await approve(await newDevice()))
      );
    });

    it('waits while the person has not decided, and is told to slow down', async () => {
      await polls({}, 'authorization_pending.undecided', async () =>
        poll(await newDevice())
      );
      await polls({ pace: 'tooSoon' }, 'slow_down.interval', async () => {
        const device = await newDevice();
        await poll(device);
        return poll(device);
      });
    });

    it('is told that the person denied, and that its codes expired', async () => {
      await polls(
        { decision: 'denied' },
        'access_denied.user_denied',
        async () => {
          const device = await newDevice();
          expectEnd(
            await answer(await open('device_confirm', device), DENY),
            'denied'
          );
          return poll(device);
        }
      );
      await polls({ expiry: 'expired' }, 'expired_token.lifetime', async () => {
        const device = await newDevice();
        await expire(device);
        return poll(device);
      });
    });

    it('is refused without the grant, and with a code that is not its own', async () => {
      await polls(
        { grant: 'missing' },
        'unauthorized_client.token',
        async () => {
          const device = await newDevice();
          await change(device.clientId, `grant_types = '["refresh_token"]'`);
          return poll(device);
        }
      );
      await polls({ code: 'unknown' }, 'invalid_grant.unknown_code', async () =>
        poll({
          clientId: await newClient(),
          device_code: randomBytes(32).toString('base64url'),
        })
      );
      await polls(
        { code: 'otherClient' },
        'invalid_grant.client_mismatch',
        async () => {
          const { device_code } = await newDevice();
          return poll({ device_code, clientId: await newClient() });
        }
      );
    });

    it('gets nothing for an approval that no longer stands, and the code is spent', async () => {
      const spends = (
        given: Given,
        ends: string,
        reason: string,
        run: () => Promise<Device>
      ) =>
        polls({ ...APPROVED, ...given }, ends, async () => {
          const device = await run();
          const refused = await poll(device);
          expect(await reasonsOf(device)).toContain(reason);
          await polls(
            { ...APPROVED, ...given, redeemed: 'spent' },
            'invalid_grant.spent',
            async () => poll(device)
          );
          return refused;
        });
      await spends(
        { account: 'refused' },
        'invalid_grant.account_refused',
        'user_disabled',
        async () => {
          const person = await newPerson();
          const device = await approve(await newDevice(), person);
          await app.db.transaction((tx) =>
            app.repositories.users.setEnabled(realmId, person.userId, false, tx)
          );
          return device;
        }
      );
      await spends(
        { account: 'agentModeLowered' },
        'invalid_scope.agent_mode_lowered',
        'scope_exceeds_agent_mode',
        async () => {
          const device = await approve(await newDevice(agent));
          await change(device.clientId, `max_agent_mode = 'readonly'`);
          return device;
        }
      );
      try {
        await spends(
          { approvalSignIn: 'signedOut' },
          'invalid_grant.realm_signed_out',
          'realm_signed_out',
          async () => {
            const device = await approve(await newDevice());
            await signOutRealm();
            return device;
          }
        );
      } finally {
        await sql('DELETE FROM realm_session_revocations');
      }
    });

    it('is refused a resource the realm rejected since, and spends nothing', async () => {
      const resource = await newResource();
      const device = await approve(await newDevice({}, [resource]));
      const status = (to: string) =>
        sql('UPDATE protected_resources SET status = $2 WHERE resource = $1', [
          resource,
          to,
        ]);
      await status('rejected');
      await polls(
        { ...APPROVED, resourceStatus: 'withheld' },
        'invalid_target.resource_not_approved_at_token',
        () => poll(device)
      );
      await status('approved');
      await polls(APPROVED, 'tokens_issued', () => poll(device));
    });

    it('loses its tokens when the code is presented again', async () => {
      const revokes = (
        given: Given,
        run: (device: Device) => Promise<LightMyRequestResponse>
      ) =>
        polls({ ...APPROVED, ...given }, 'invalid_grant.replay', async () => {
          const device = await approve(await newDevice());
          const refused = await run(device);
          expect(await revokedOf(device)).toEqual([true]);
          return refused;
        });
      await revokes({ redeemed: 'issued' }, async (device) => {
        expect((await poll(device)).statusCode).toBe(200);
        return poll(device);
      });
      // The other request redeems the code after this one read that nobody had.
      await revokes({ race: 'second' }, async (device) => {
        let first: LightMyRequestResponse | undefined;
        before(app.repositories.users, 'findById', async () => {
          first = await poll(device);
        });
        const second = await poll(device);
        expect(first?.statusCode).toBe(200);
        return second;
      });
      await revokes({ replay: 'during' }, async (device) => {
        before(app.repositories.authorizationCodes, 'markUsed', async () => {
          expect((await poll(device)).statusCode).toBe(400);
        });
        return poll(device);
      });
    });

    it('gets nothing when another request spent the code first', async () => {
      await polls(
        { ...APPROVED, race: 'secondSpent' },
        'invalid_grant.spent',
        async () => {
          const device = await approve(await newDevice());
          before(app.repositories.users, 'findById', async () =>
            spendDeviceAuthorization(app.redis, await foundBy(device))
          );
          return poll(device);
        }
      );
    });

    it('gets nothing when the realm is signed out while its tokens are made', async () => {
      try {
        await polls(
          APPROVED,
          'invalid_grant.realm_signed_out',
          async () => {
            const device = await approve(await newDevice());
            before(app.repositories.refreshTokens, 'create', signOutRealm);
            const refused = await poll(device);
            expect(await revokedOf(device)).toEqual([]);
            return refused;
          },
          ['POLL', ...done(2), 'FAIL.signedOut']
        );
      } finally {
        await sql('DELETE FROM realm_session_revocations');
      }
    });

    it('is answered an error while a store fails', async () => {
      const approved = () => newDevice().then((device) => approve(device));
      const fails = (
        given: Given,
        outcome: number,
        ends: string,
        fault: Fault,
        prepare: () => Promise<Device> = approved
      ) =>
        breaks(
          { ...APPROVED, ...given },
          ['POLL', ...done(outcome), 'FAIL.server'],
          ends,
          fault,
          async (fail) => {
            const device = await prepare();
            fail();
            return poll(device);
          }
        );
      const { authorizationCodes, refreshTokens } = app.repositories;
      await fails(
        {},
        0,
        'code_read',
        redisFails('get', 'device-authorization:')
      );
      await fails(
        { decision: 'none' },
        1,
        'poll',
        redisFails('set', 'device-poll-window:'),
        newDevice
      );
      await fails({}, 1, 'redeem', redisFails('set', 'device-redemption:'));
      await fails({}, 2, 'issue', () =>
        failOnce(authorizationCodes, 'markUsed')
      );
      await fails({}, 3, 'replay_mark', redisFails('get', 'device-replay:'));
      await fails(
        { redeemed: 'issued' },
        1,
        'revoke',
        () => failOnce(refreshTokens, 'revokeFamily'),
        async () => {
          const device = await approved();
          await poll(device);
          return device;
        }
      );
      const burns = redisFails('set', 'device-redemption:');
      await fails({ account: 'refused' }, 1, 'burn', burns, async () => {
        const person = await newPerson();
        const device = await approve(await newDevice(), person);
        await app.db.transaction((tx) =>
          app.repositories.users.setEnabled(realmId, person.userId, false, tx)
        );
        return device;
      });
      await fails(
        { account: 'agentModeLowered' },
        1,
        'burn',
        burns,
        async () => {
          const device = await approve(await newDevice(agent));
          await change(device.clientId, `max_agent_mode = 'readonly'`);
          return device;
        }
      );
    });
  });

  describe('the person opens the verification address', () => {
    const wrong = 'ZZZZ-ZZZZ';
    const opens = (jar: CookieJar, code?: string) =>
      get(jar, code === undefined ? '/device' : `/device?user_code=${code}`);

    it('is asked for the code', async () => {
      await answers({}, ['OPEN'], 'atCodeStep', async () => {
        const { response } = await open('device_code');
        return response;
      });
      await walk(
        { given: PLAIN, events: AT_CODE, ends: 'showingCodeStep' },
        async () => stepAnswer(await open('device_code'))
      );
    });

    it('is asked to confirm the device whose code the address carries', async () => {
      await answers(LINK, ['OPEN'], 'atConfirmStep', async () => {
        const { response } = await open('device_confirm', await newDevice());
        return response;
      });
    });

    it('types a code the address carries in vain', async () => {
      await answers(
        { ...LINK, userCode: 'nothing' },
        ['OPEN'],
        'atCodeStep',
        async () => {
          const jar = browserOf(somebody);
          const response = await opens(jar, wrong);
          expect(await stepOf(pageOf(jar, response))).toMatchObject({
            error: 'invalid_user_code',
          });
          return response;
        }
      );
      await answers(
        { ...LINK, entryLimit: 'spent' },
        ['OPEN'],
        'atCodeStep',
        async () => {
          const device = await newDevice();
          for (let entry = 0; entry < 5; entry += 1)
            await open('device_confirm', device);
          const { response } = await open('device_code', device);
          return response;
        }
      );
    });

    it('is refused a client that may no longer be approved', async () => {
      await answers(
        { ...LINK, deviceClient: 'unusable' },
        ['OPEN'],
        'refused.client_unusable',
        async () => {
          const device = await newDevice();
          await disable(device.clientId);
          const refused = await opens(browserOf(somebody), device.user_code);
          expectEnd(refused, 'refused');
          return refused;
        }
      );
    });

    describe('with nobody signed in', () => {
      const OUT: Given = { browser: 'signedOut' };
      const signIn = async (
        at: AtPage,
        { email }: Pick<Person, 'email'>,
        meanwhile?: () => unknown
      ) => {
        expect((await answer(at, { login_hint: email })).statusCode).toBe(303);
        return answer(
          at,
          { password: E2E_PASSWORD },
          meanwhile === undefined ? {} : { meanwhile }
        );
      };
      const signsOut = () => open('identifier', undefined, new CookieJar());

      it('signs in first, and goes on with the code', async () => {
        await answers(
          OUT,
          ['OPEN'],
          'atSignIn',
          async () => (await signsOut()).response
        );
        await answers(OUT, ['OPEN', 'SIGNED_IN'], 'atCodeStep', async () => {
          const at = await signsOut();
          const response = await signIn(at, somebody);
          await expectAt(at.jar, response, 'device_code');
          return response;
        });
        await answers(
          { ...OUT, ...LINK },
          ['OPEN', 'SIGNED_IN'],
          'atConfirmStep',
          async () => {
            const at = await open(
              'identifier',
              await newDevice(),
              new CookieJar()
            );
            const response = await signIn(at, somebody);
            await expectAt(at.jar, response, 'device_confirm');
            return response;
          }
        );
      });

      it('cancels the sign-in', async () => {
        await answers(OUT, ['OPEN', 'CANCEL'], 'cancelled', async () => {
          const cancelled = await cancel(await signsOut());
          expectEnd(cancelled, 'cancelled');
          return cancelled;
        });
      });

      it('is refused when the new session ended at once', async () => {
        await answers(
          OUT,
          ['OPEN', { event: 'SIGNED_IN', then: { liveSession: 'gone' } }],
          'refused.session_gone',
          async () => {
            const person = await newPerson();
            const refused = await signIn(await signsOut(), person, () =>
              before(app.sessionService, 'get', () => signOut(person))
            );
            expectEnd(refused, 'refused');
            return refused;
          }
        );
      });

      it('is answered an error while a store fails', async () => {
        await breaks(
          OUT,
          ['OPEN', 'DONE', 'FAIL.server'],
          'interaction_store',
          () => failTransactionOnce(app.redis),
          async (fail) => {
            fail();
            return opens(new CookieJar());
          }
        );
        await breaks(
          OUT,
          ['OPEN', 'SIGNED_IN', 'FAIL.server'],
          'session_store',
          () => failOnce(app.sessionService, 'get'),
          async (fail) => signIn(await signsOut(), somebody, fail)
        );
      });
    });

    it('is answered an error while a store fails', async () => {
      const fails = (
        given: Given,
        outcome: WalkEvent[],
        ends: string,
        fault: Fault
      ) =>
        breaks(given, ['OPEN', ...outcome], ends, fault, async (fail) => {
          const device = await newDevice();
          fail();
          return opens(
            browserOf(somebody),
            given === LINK ? device.user_code : undefined
          );
        });
      const link = (effect: string, ends: string, fault: Fault) =>
        fails(LINK, failsAt(OPENS_LINK, effect), ends, fault);
      await link('session', 'session_store', () =>
        failOnce(app.sessionService, 'get')
      );
      await link('limits', 'entry_count', () => failOnce(app.redis, 'incr'));
      await link(
        'lookup',
        'code_lookup',
        redisFails('get', 'device-user-code:')
      );
      await link('client', 'client_read', () =>
        failOnce(app.repositories.oauthClients, 'findById')
      );
      const store = () => failTransactionOnce(app.redis);
      await link('confirmation', 'interaction_store', store);
      await fails({}, ['DONE', 'FAIL.server'], 'interaction_store', store);
    });
  });

  describe('the person types the code', () => {
    const TYPED: WalkEvent[] = [...AT_CODE, 'ANSWER'];
    const typing = (
      given: Given,
      outcome: readonly WalkEvent[],
      ends: string,
      run: (at: AtPage, device: Device) => Promise<LightMyRequestResponse>
    ) =>
      answers(given, [...TYPED, ...outcome], ends, async () =>
        run(await open('device_code'), await newDevice())
      );

    it('is asked to confirm the device', async () => {
      await typing({}, [], 'atConfirmStep', async (at, { user_code }) => {
        const response = await answer(at, {
          user_code: user_code.toLowerCase().replace('-', ' '),
        });
        await expectAt(at.jar, response, 'device_confirm');
        return response;
      });
    });

    it('is asked again when the code names nothing', async () => {
      const given = { userCode: 'nothing' };
      let refusedAt: AtPage | undefined;
      await typing(given, [], 'askingCodeAgain', async (at) => {
        const refused = await answer(at, { user_code: 'ZZZZ-ZZZB' });
        expect(pageOf(at.jar, refused).id).toBe(at.id);
        refusedAt = at;
        return refused;
      });
      await walk(
        {
          given: { ...PLAIN, ...given },
          events: [...TYPED, 'READ'],
          ends: 'showingCodeStep',
        },
        async () => {
          expect(await stepOf(defined(refusedAt))).toMatchObject({
            error: 'invalid_user_code',
          });
          return stepAnswer(defined(refusedAt));
        }
      );
    });

    it('is told to wait once a limit is spent, for a right code too', async () => {
      await typing(
        { entryLimit: 'spent' },
        [],
        'too_many_requests.code_entry',
        async (at, device) => {
          for (let entry = 0; entry < 5; entry += 1)
            await open('device_confirm', device);
          return answer(at, { user_code: device.user_code }, { json: true });
        }
      );
    });

    it('cancels', async () => {
      await answers({}, [...AT_CODE, 'CANCEL'], 'cancelled', async () => {
        const cancelled = await cancel(await open('device_code'));
        expectEnd(cancelled, 'cancelled');
        return cancelled;
      });
    });

    it('is refused when the session ended before the answer', async () => {
      const person = await newPerson();
      await answers(
        {},
        [...TYPED, ...failsAt(TYPES_CODE, 'finish', 'FAIL.expired')],
        'interaction_expired.finished_late',
        async () => {
          const device = await newDevice();
          const at = await open('device_code', undefined, browserOf(person));
          await signOut(person);
          return answer(at, { user_code: device.user_code });
        }
      );
    });

    it('is answered an error while a store fails', async () => {
      const fails = (effect: string, ends: string, fault: Fault) =>
        breaks(
          {},
          [...TYPED, ...failsAt(TYPES_CODE, effect)],
          ends,
          fault,
          async (fail) => {
            const { user_code } = await newDevice();
            return answer(
              await open('device_code'),
              { user_code },
              { meanwhile: fail }
            );
          }
        );
      await fails('turn', 'interaction_store_at_answer', () =>
        failOnce(app.redis, 'getdel')
      );
      await fails('finish', 'interaction_store_at_answer', () =>
        failTransactionOnce(app.redis)
      );
    });
  });

  describe('the person confirms the device', () => {
    const confirming = (
      then: Given,
      ends: string,
      run: (at: AtPage, device: Device) => Promise<LightMyRequestResponse>,
      outcome: readonly WalkEvent[] = [],
      settings?: ClientSettings
    ) =>
      answers(
        LINK,
        [...AT_CONFIRM, { event: 'ANSWER', then }, ...outcome],
        ends,
        async () => {
          const device = await newDevice(settings);
          return run(await open('device_confirm', device), device);
        }
      );

    it('reads what the page shows of it', async () => {
      const at = await open('device_confirm', await newDevice());
      const shows = (
        events: WalkEvent[],
        ends: string,
        run: () => Promise<unknown>
      ) =>
        walk(
          {
            given: { ...PLAIN, ...LINK },
            events: [...AT_CONFIRM, ...events],
            ends,
          },
          run
        );
      const step = () => stepAnswer(at);
      await shows([], 'showingConfirmStep', step);
      await shows(['READ'], 'showingConfirmStep', step);
      await shows(['READ_PERSONAL'], 'showingConfirmPersonal', async () =>
        httpAnswer(await personalOf(at))
      );
      await shows(['READ_PERSONAL', 'READ'], 'showingConfirmStep', step);
      await shows(['OPEN_DETAILS'], 'showingConfirmText', async () =>
        httpAnswer(await detailsOf(at))
      );
      await shows(['OPEN_DETAILS', 'READ'], 'showingConfirmStep', step);
    });

    it('is asked for consent next', async () => {
      await confirming({}, 'atConsentStep', async (at) => {
        const response = await answer(at, CONFIRM);
        await expectAt(at.jar, response, 'consent');
        return response;
      });
      await answers(
        LINK,
        [...AT_CONFIRM, 'READ_PERSONAL', 'ANSWER'],
        'atConsentStep',
        async () => {
          const at = await open('device_confirm', await newDevice());
          await personalOf(at);
          return answer(at, CONFIRM);
        }
      );
    });

    it('denies it', async () => {
      await confirming({ verdict: 'deny' }, 'denied', async (at) => {
        const denied = await answer(at, DENY);
        expectEnd(denied, 'denied');
        return denied;
      });
    });

    it('cancels, and the code works on', async () => {
      for (const events of [AT_CONFIRM, [...AT_CONFIRM, 'READ_PERSONAL']]) {
        await answers(LINK, [...events, 'CANCEL'], 'cancelled', async () => {
          const device = await newDevice();
          const at = await open('device_confirm', device);
          if (events !== AT_CONFIRM) await personalOf(at);
          const cancelled = await cancel(at);
          expectEnd(cancelled, 'cancelled');
          await open('device_confirm', device);
          return cancelled;
        });
      }
    });

    it('comes too late', async () => {
      await confirming(
        { stillPending: 'no' },
        'expired.ended',
        async (at, device) => {
          await expire(device);
          const late = await answer(at, CONFIRM);
          expectEnd(late, 'expired');
          return late;
        }
      );
      await confirming(
        { verdict: 'deny', decisionWrite: 'second' },
        'expired.decided_first',
        async (at, device) => {
          await claim(device);
          const late = await answer(at, DENY);
          expectEnd(late, 'expired');
          return late;
        }
      );
    });

    it('is refused what can no longer be approved', async () => {
      await confirming(
        { deviceClient: 'unusable' },
        'refused.client_unusable',
        async (at, device) => {
          await disable(device.clientId);
          const refused = await answer(at, CONFIRM);
          expectEnd(refused, 'refused');
          return refused;
        }
      );
      await confirming(
        { consentShowable: 'no' },
        'refused.consent_unshowable',
        async (at, device) => {
          const refused = await answer(at, CONFIRM);
          expectEnd(refused, 'refused');
          expect(await reasonsOf(device)).toContain('consent_unshowable');
          return refused;
        },
        [],
        { scopes: Array.from({ length: 300 }, (_, n) => `s${n}`) }
      );
    });

    it('signs in again where the session no longer does', async () => {
      const signsInAgain = (
        liveSession: string,
        end: (person: Person, device: Device) => unknown
      ) =>
        answers(
          LINK,
          [...AT_CONFIRM, { event: 'ANSWER', then: { liveSession } }],
          'atSignIn',
          async () => {
            const person = await newPerson();
            const device = await newDevice();
            const at = await open('device_confirm', device, browserOf(person));
            const response = await answer(at, CONFIRM, {
              meanwhile: () => end(person, device),
            });
            await expectAt(at.jar, response, 'identifier');
            return response;
          }
        );
      // The session is live as the answer is taken, and ended when it is read again.
      await signsInAgain('gone', (person) =>
        before(app.repositories.oauthClients, 'findById', () => signOut(person))
      );
      await signsInAgain('underPolicy', (_, { clientId }) =>
        change(clientId, `sign_in_policy = '${PASSKEYS_ALONE}'`)
      );
    });

    it('is refused when the interaction expired', async () => {
      const later = () =>
        vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60 * 60_000 });
      try {
        await confirming(
          {},
          'interaction_expired.answered_late',
          (at) => answer(at, CONFIRM, { meanwhile: later }),
          ['FAIL.expired']
        );
        vi.useRealTimers();
        await answers(
          LINK,
          [...AT_CONFIRM, 'CANCEL', 'FAIL.expired'],
          'interaction_expired.cancelled_late',
          async () =>
            cancel(await open('device_confirm', await newDevice()), later)
        );
      } finally {
        vi.useRealTimers();
      }
    });

    it('is answered an error while a store fails', async () => {
      const fails = (
        effect: string,
        ends: string,
        fault: Fault,
        deny = false
      ) =>
        breaks(
          { ...LINK, ...(deny ? { verdict: 'deny' } : {}) },
          [
            ...AT_CONFIRM,
            'ANSWER',
            ...failsAt(deny ? DENIES : CONFIRMS, effect),
          ],
          ends,
          fault,
          async (fail) =>
            answer(
              await open('device_confirm', await newDevice()),
              deny ? DENY : CONFIRM,
              {
                meanwhile: fail,
              }
            )
        );
      await fails(
        'reread',
        'decision_read',
        redisFails('get', 'device-authorization:')
      );
      await fails('client', 'client_read', () =>
        failOnce(app.repositories.oauthClients, 'findById')
      );
      // The answer reads the session for itself first.
      await fails('session', 'session_store', () =>
        failOnce(app.sessionService, 'get', { after: 1 })
      );
      // The first transaction ends the interaction, the second starts the next.
      await fails('consent', 'interaction_store', () =>
        failTransactionOnce(app.redis, { after: 1 })
      );
      await fails(
        'denial',
        'decision_write',
        redisFails('set', 'device-decision:'),
        true
      );
      await breaks(
        LINK,
        [...AT_CONFIRM, 'CANCEL', 'FAIL.server'],
        'interaction_store_at_cancel',
        () => failTransactionOnce(app.redis),
        async (fail) =>
          cancel(await open('device_confirm', await newDevice()), fail)
      );
    });
  });

  /** Another answer claims the decision, and has not published it yet. */
  async function claim(device: Device): Promise<void> {
    await app.redis.set(
      REDIS_KEYS.DEVICE_DECISION_CLAIM(realmId, hashOf(device)),
      String(Date.now()),
      'EX',
      600
    );
  }

  describe('the person consents', () => {
    const consenting = (
      then: Given,
      ends: string,
      run: (at: AtPage, device: Device) => Promise<LightMyRequestResponse>,
      settings?: ClientSettings
    ) =>
      answers(
        LINK,
        [...AT_CONSENT, { event: 'ANSWER', then }],
        ends,
        async () => {
          const device = await newDevice(settings);
          return run(await consentFor(device), device);
        }
      );

    it('reads what the device asks for', async () => {
      await walk(
        {
          given: { ...PLAIN, ...LINK },
          events: AT_CONSENT,
          ends: 'showingConsentStep',
        },
        async () => stepAnswer(await consentFor(await newDevice()))
      );
    });

    it('allows it, denies it or cancels', async () => {
      await consenting({}, 'approved', async (at) => {
        const approved = await answer(at, ALLOW);
        expectEnd(approved, 'approved');
        return approved;
      });
      await consenting({ verdict: 'deny' }, 'denied', async (at) => {
        const denied = await answer(at, DENY);
        expectEnd(denied, 'denied');
        return denied;
      });
      await answers(LINK, [...AT_CONSENT, 'CANCEL'], 'cancelled', async () =>
        cancel(await consentFor(await newDevice()))
      );
    });

    it('comes after another answer', async () => {
      await consenting(
        { decisionWrite: 'second' },
        'expired.decided_first',
        async (at, device) => {
          await claim(device);
          const late = await answer(at, ALLOW);
          expectEnd(late, 'expired');
          return late;
        }
      );
    });

    it('is refused what the client may no longer be granted', async () => {
      await consenting(
        { consentGuards: 'refused' },
        'refused.consent_guards',
        async (at, device) => {
          await change(device.clientId, `scopes = '["openid"]'`);
          const refused = await answer(at, ALLOW);
          expectEnd(refused, 'refused');
          return refused;
        }
      );
    });

    it('signs in again before a dangerous scope', async () => {
      const person = await newPerson();
      await answers(
        LINK,
        [...AT_CONSENT, { event: 'ANSWER', then: { consentGuards: 'stepUp' } }],
        'atSignIn',
        async () => {
          const at = await consentFor(await newDevice(agent), person);
          await sql(
            `UPDATE sessions SET auth_time = auth_time - 3600000 WHERE user_id = $1`,
            [person.userId]
          );
          for (const key of await app.redis.keys('browser-session:*'))
            await app.redis.del(key);
          const response = await answer(at, ALLOW);
          await expectAt(at.jar, response, 'identifier');
          return response;
        }
      );
    });

    it('is answered an error while the approval cannot be written', async () => {
      await breaks(
        LINK,
        [...AT_CONSENT, 'ANSWER', ...failsAt(ALLOWS, 'approval')],
        'decision_write',
        () => failOnce(app.repositories.authorizationCodes, 'create'),
        async (fail) =>
          answer(await consentFor(await newDevice()), ALLOW, {
            meanwhile: fail,
          })
      );
    });
  });

  describe('the page a code entry ends on', () => {
    const status = (result?: string) =>
      get(
        new CookieJar(),
        result === undefined
          ? '/device/status'
          : `/device/status?result=${result}`
      );

    it('says what its result names, and claims nothing for another', async () => {
      for (const [result, says] of [
        ['approved', 'Return to your device'],
        ['denied', 'The request is denied'],
        ['cancelled', 'Nothing was decided'],
        ['expired', 'This code can no longer be used'],
        ['refused', 'This request cannot be approved'],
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
            '<h1>This code can no longer be used</h1>'
          );
          return page;
        }
      );
    });

    it("is the realm's own where it names one", async () => {
      await withErrorPage(() =>
        answers(
          { errorPage: 'named', result: 'approved' },
          ['STATUS'],
          'status.error_page',
          async () => {
            const sent = await status('approved');
            const { pathname, searchParams } = new URL(
              String(sent.headers['location']),
              ORIGIN
            );
            expect(pathname).toBe(ERROR_PAGE);
            expect(Object.fromEntries(searchParams)).toMatchObject({
              code: 'device_finished',
              result: 'approved',
            });
            return sent;
          }
        )
      );
    });
  });

  // The last of the file: the server of the walks above is closed for this one.
  describe('with the Authority Tree on', () => {
    beforeAll(async () => {
      if (infra === undefined) return;
      await serve(infra, {
        DPOP_ENABLED: 'true',
        AUTHORITY_TREE_ENABLED: 'true',
      });
    }, 240_000);

    it('gives an agent nothing once its person ended every agent session, also while its tokens are made, and the code is spent', async () => {
      const endAgentSessions = ({ userId }: Person) =>
        sql('UPDATE users SET agent_sessions_revoked_at = $1 WHERE id = $2', [
          Date.now(),
          userId,
        ]);
      const isRefused = (end: (person: Person) => unknown): Promise<unknown> =>
        answers(
          APPROVED,
          ['POLL', ...done(2), 'FAIL.agentsEnded'],
          'invalid_grant.account_refused',
          async () => {
            const person = await newPerson();
            const device = await approve(
              await newDevice({ isAgent: true }),
              person
            );
            await end(person);
            const refused = await poll(device);
            expect(await reasonsOf(device)).toContain('device_approval_ended');
            expect(await revokedOf(device)).toEqual([]);
            await answers(
              { ...APPROVED, redeemed: 'spent' },
              ['POLL'],
              'invalid_grant.spent',
              () => poll(device)
            );
            return refused;
          }
        );

      await isRefused(endAgentSessions);
      // Ended after this request read the account, before it holds the person's token lock.
      await isRefused((person) =>
        before(app.repositories.refreshTokens, 'lockForIssue', () =>
          endAgentSessions(person)
        )
      );
    });
  });
});
