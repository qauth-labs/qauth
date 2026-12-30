import {
  flowWalks,
  type WalkEvent,
  type WalkPath,
  type WalkPlan,
} from '@qauth-labs/shared-testing/flow-walk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  createPortalApp,
  DEVELOPER_API,
  flowAnswer,
  ISSUER,
  PORTAL,
  type PortalApp,
} from './testing/portal-app';

/**
 * The walks of `developer.flow-test` (graphs/flows/developer): the flow test console's page, its three server
 * functions and the realm's answer, on the portal's own handler against the fake realm. Each step of a walk is
 * done as the page does it; what the page shows is replayed in a browser (its binding.yaml).
 */

vi.mock('@tanstack/react-start', async (original) => ({
  ...(await original<object>()),
  createServerFn: (await import('./testing/portal-app')).createServerFn,
}));
vi.mock('./server/portal-auth', async (original) => ({
  ...(await original<object>()),
  portalAuth: (await import('./testing/portal-app')).portalAuth,
}));

// Each app loads the portal's modules again, and the first load of a run compiles them.
vi.setConfig({ testTimeout: 30_000 });

const { id: flowId, walk } = flowWalks('developer/flow-test');

const ROW = '7d4f3b0e-0a4e-4a43-9d5b-2a1b8f3c9e11';
const CLIENT_ID = 'dev-app';
const CONSOLE = '/flow-test';
const CLIENT_PAGE = `${CONSOLE}?client=${ROW}`;
const SESSION_COOKIE = '__Host-qauth_portal_session';
const ELSEWHERE = 'https://elsewhere.example';

type World = Record<string, unknown>;
type Answer = Awaited<ReturnType<typeof flowAnswer>>;

/** The developer's client, as the developer API answers it for the walk's situation. */
const clientOf = ({ settings, environment, auth }: World) => ({
  id: ROW,
  client_id: CLIENT_ID,
  client_name: 'Dev app',
  description: null,
  redirect_uris:
    settings === 'noRedirect'
      ? ['https://app.example.com/callback']
      : ['https://app.example.com/callback', `${PORTAL}/flow-test/callback`],
  scopes: ['openid', 'profile'],
  grant_types:
    settings === 'noCodeGrant'
      ? ['client_credentials']
      : ['authorization_code'],
  response_types: ['code'],
  token_endpoint_auth_method:
    settings === 'keyAuth'
      ? 'private_key_jwt'
      : auth === 'confidential'
        ? 'client_secret_post'
        : 'none',
  enabled: settings !== 'disabled',
  suspended: false,
  requirePkce: true,
  environment,
  staticApiKeysAllowed: false,
  createdAt: '2026-11-02T09:00:00.000Z',
  updatedAt: '2026-12-01T10:30:00.000Z',
  lastUsedAt: null,
});

const realmOf = ({ realm, pairing }: World) => ({
  issuer: realm === 'other' ? 'https://other.example.com' : ISSUER,
  sandbox: pairing === 'sandbox',
  pairedRealm:
    pairing === 'unpaired'
      ? null
      : { name: 'acme-pair', issuer: 'https://pair.example.com' },
  flowTestEnvironments: [
    'development',
    'staging',
    ...(pairing === 'sandbox' ? ['production'] : []),
  ],
});

/** What the developer API, the realm's discovery or its token endpoint answers when the walk says it fails. */
const FAILURES: Record<string, () => Response> = {
  'FAIL.unauthenticated': () =>
    Response.json({ code: 'invalid_token' }, { status: 401 }),
  'FAIL.notFound': () => Response.json({ code: 'not_found' }, { status: 404 }),
  'FAIL.unavailable': () => new Response(null, { status: 503 }),
  'FAIL.refused': () =>
    Response.json({ error: 'invalid_grant' }, { status: 400 }),
  'FAIL.unreadable': () => new Response('<html>', { status: 200 }),
  'FAIL.unreachable': () => {
    throw new TypeError('fetch failed');
  },
};

/** Which requests of the portal's server a state of the graph waits for. */
const waitsFor = (state: string, { pathname }: URL): boolean => {
  if (state === 'readingMetadata')
    return pathname.endsWith('/openid-configuration');
  if (state === 'exchangingCode') return pathname === '/oauth/token';
  if (state === 'readingPage') return pathname === `${DEVELOPER_API}/clients`;
  return pathname === `${DEVELOPER_API}/clients/${ROW}`;
};

const isAction = (event: string) =>
  event !== 'always' && event !== 'DONE' && !event.startsWith('FAIL.');

/** Does each step of the walk as the browser does, and answers what the last one was answered. */
async function play(plan: WalkPlan, path: WalkPath): Promise<Answer> {
  const world: World = { ...path.given };
  let failing: { state: string; answer: () => Response } | undefined;
  const app: PortalApp = await createPortalApp({
    setUp: world['setUp'] === true,
    // Longer than the discovery document is kept, for the walk on which it is read again.
    realm: {
      testClients: [CLIENT_ID],
      accessTokenSeconds: 7200,
      ...(world['issSupported'] === true
        ? {}
        : {
            withoutMetadata: ['authorization_response_iss_parameter_supported'],
          }),
    },
    realmInfo: () => realmOf(world),
    clients: () => (world['clients'] === 'none' ? [] : [clientOf(world)]),
    between: ({ url }) =>
      failing !== undefined && waitsFor(failing.state, new URL(url))
        ? failing.answer()
        : undefined,
  });
  const { flowTestRuns } = await import('./server/flow-test-runs');
  if (world['setUp'] === true && world['session'] === 'live')
    await app.signIn();

  let address = CONSOLE;
  let authorizationUrl = '';
  let callback = new URL(`${PORTAL}/flow-test/callback?code=x&state=y`);
  let last: Answer | undefined;
  const go = async (to: string) => {
    address = to;
    last = await flowAnswer(await app.open(to));
  };
  const post = async (name: string, data?: unknown) => {
    const answer = await flowAnswer(
      await app.ask('flow-test', name, data, {
        origin: world['origin'] === 'own' ? PORTAL : ELSEWHERE,
      })
    );
    return { ...answer, body: answer.body as Record<string, unknown> };
  };
  const picked = () =>
    ({
      none: CONSOLE,
      own: CLIENT_PAGE,
      notTheirs: `${CONSOLE}?client=0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a99`,
    })[world['pick'] as 'none' | 'own' | 'notTheirs'];

  const steps: Record<string, () => Promise<void>> = {
    OPEN: () => go(picked()),
    OPEN_CLIENT: () => go(picked()),
    RELOAD: () => go(address),
    async START() {
      const answer = await post('startFlowTestFn', {
        clientId: ROW,
        scopes:
          world['scopes'] === 'registered' ? ['openid'] : ['openid', 'admin'],
      });
      if (answer.body['kind'] === 'started') {
        ({ authorizationUrl } = answer.body['run'] as {
          authorizationUrl: string;
        });
        await go(address);
      } else last = answer;
    },
    async GO_TO_REALM() {
      const asked = new URL(authorizationUrl).searchParams;
      expect(asked.get('code_challenge_method')).toBe('S256');
      callback = new URL(app.realm.authorize(authorizationUrl));
    },
    async CALLBACK() {
      const query = callback.searchParams;
      const { answer } = world;
      if (answer === 'wrongState') query.set('state', 'another');
      if (answer === 'otherIssuer') query.set('iss', 'https://x.example');
      if (answer === 'noIss') query.delete('iss');
      if (answer === 'realmError' || answer === 'noCode') query.delete('code');
      if (answer === 'realmError') query.set('error', 'access_denied');
      last = await flowAnswer(
        await app.open(`${callback.pathname}${callback.search}`)
      );
    },
    FOLLOW: () => go(last?.headers['Location'] ?? ''),
    // The page learns of neither: the run is gone from the server alone.
    async EXPIRE() {
      vi.setSystemTime(Date.now() + 10 * 60_000);
    },
    async SIGN_IN_AGAIN() {
      await app.signIn();
    },
    async EXCHANGE() {
      const answer = await post(
        'exchangeFlowTestFn',
        world['secret'] === 'pasted' ? { secret: 'pasted-secret' } : {}
      );
      if (answer.body['kind'] === 'no-code')
        await go(`${CLIENT_PAGE}&returned=no_run`);
      else last = answer;
    },
    async START_OVER() {
      await post('discardFlowTestFn');
      await go(CLIENT_PAGE);
    },
    async SIGN_OUT() {
      const session = app.cookies.get(SESSION_COOKIE) ?? '';
      expect(flowTestRuns.get(session)).toBeDefined();
      last = await flowAnswer(
        await app.open('/auth/logout', {
          method: 'POST',
          headers: { origin: PORTAL },
        })
      );
      expect(flowTestRuns.get(session)).toBeUndefined();
    },
  };

  const taken = path.transitions.map((transition) => transition.split('|'));
  const planned = plan.events.filter((step) =>
    isAction(typeof step === 'string' ? step : step.event)
  );
  for (const [at, [, event = '']] of taken.entries()) {
    if (!isAction(event)) continue;
    const step = planned.shift();
    if (typeof step === 'object') Object.assign(world, step.then);
    if (world['session'] === 'none') app.cookies.delete(SESSION_COOKIE);
    const rest = taken.slice(at + 1);
    const next = rest.findIndex(([, name = '']) => isAction(name));
    const failure = rest
      .slice(0, next === -1 ? undefined : next)
      .find(([, name = '']) => name.startsWith('FAIL.'));
    failing =
      failure === undefined
        ? undefined
        : {
            state: failure[0] ?? '',
            answer: FAILURES[failure[1] ?? ''] as () => Response,
          };
    // The portal keeps the discovery document for an hour.
    if (failing?.state === 'readingMetadata')
      vi.setSystemTime(Date.now() + 61 * 60_000);
    await steps[event]?.();
  }
  if (last === undefined) throw new Error('the walk was answered nothing');
  return last;
}

/** A walk, and what its last answer says: the page's words, or a member of a server function's answer. */
type Row = readonly [
  given: WalkPlan['given'],
  events: readonly WalkEvent[],
  ends: string,
  says?: string,
];

const walks = (rows: readonly Row[]) => {
  for (const [given = {}, events, ends, says] of rows)
    it(`${JSON.stringify(given)} ${JSON.stringify(events)}: ${ends}`, () => {
      const plan: WalkPlan = { given, events, ends };
      return walk(plan, async (path) => {
        const answer = await play(plan, path);
        if (says !== undefined)
          expect(
            typeof answer.body === 'string'
              ? answer.body
              : JSON.stringify(answer.body)
          ).toContain(says);
        return answer;
      });
    });
};

const then = (event: string, values: Record<string, string>): WalkEvent => ({
  event,
  then: values,
});

const READY = 'Build the authorization request';
const PICKER = 'Choose a client';
const RUN: readonly WalkEvent[] = ['OPEN', 'START'];
const CALLED_BACK: readonly WalkEvent[] = [...RUN, 'GO_TO_REALM', 'CALLBACK'];
const CODE: readonly WalkEvent[] = [...CALLED_BACK, 'FOLLOW'];
/** What a client must not be, and the refusal's code. */
const REFUSED = [
  [{ realm: 'other' }, 'realm_mismatch'],
  [{ environment: 'production' }, 'environment_refused'],
  [{ settings: 'disabled' }, 'client_disabled'],
  [{ settings: 'noCodeGrant' }, 'grant_missing'],
  [{ settings: 'keyAuth' }, 'client_authentication_unsupported'],
  [{ settings: 'noRedirect' }, 'redirect_uri_missing'],
] as const;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

// outside replay: redirects no browser stops at, and what the developer API answers at one moment
describe(`${flowId}, the page`, () => {
  walks([
    [{ setUp: false }, ['OPEN'], 'sign_in_required.not_set_up'],
    [{ session: 'none' }, ['OPEN'], 'sign_in_required.no_session'],
    [{}, ['OPEN', 'FAIL.unauthenticated'], 'sign_in_required.token_refused'],
    [
      {},
      ['OPEN', 'FAIL.unavailable'],
      'console_page.unavailable',
      'The realm could not be read',
    ],
    [
      { clients: 'none' },
      ['OPEN'],
      'console_page.no_clients',
      'You have no client yet',
    ],
    [{ pick: 'none' }, ['OPEN'], 'pickingClient', PICKER],
    [
      { pick: 'none' },
      ['OPEN', then('OPEN_CLIENT', { pick: 'own' })],
      'clientReady',
      READY,
    ],
    [{ pick: 'notTheirs' }, ['OPEN'], 'clientNotFound', 'client_not_found'],
    [
      { pick: 'notTheirs' },
      ['OPEN', then('OPEN_CLIENT', { pick: 'own' })],
      'clientReady',
      READY,
    ],
    ...REFUSED.map(([given, says]): Row => [
      given,
      ['OPEN'],
      'clientRefused',
      says,
    ]),
    [
      { settings: 'disabled' },
      ['OPEN', then('OPEN_CLIENT', { settings: 'runnable' })],
      'clientReady',
      READY,
    ],
    [
      {},
      ['OPEN', then('OPEN_CLIENT', { pick: 'none' })],
      'pickingClient',
      PICKER,
    ],
    [
      { environment: 'production', pairing: 'sandbox' },
      ['OPEN'],
      'clientReady',
      READY,
    ],
  ]);
});

// outside replay: posts of another site, and what the developer API and the realm answer at one moment
describe(`${flowId}, the start`, () => {
  walks([
    [{}, RUN, 'authorizing', 'Go to the realm'],
    [
      { environment: 'production', pairing: 'sandbox' },
      RUN,
      'authorizing',
      'Go to the realm',
    ],
    [
      {},
      ['OPEN', then('START', { session: 'none' })],
      'sign_in_required.start',
    ],
    [
      {},
      [...RUN, 'FAIL.unauthenticated'],
      'sign_in_required.start_token_refused',
    ],
    [
      {},
      ['OPEN', then('START', { origin: 'foreign' })],
      'startRefused',
      'forbidden',
    ],
    [{}, [...RUN, 'FAIL.notFound'], 'startRefused', 'client_not_found'],
    [{}, [...RUN, 'FAIL.unavailable'], 'startRefused', 'realm_unavailable'],
    [
      {},
      [...RUN, 'DONE', 'FAIL.unavailable'],
      'startRefused',
      'realm_unavailable',
    ],
    ...REFUSED.map(([values, says]): Row => [
      {},
      ['OPEN', then('START', values)],
      'startRefused',
      says,
    ]),
    [{ scopes: 'unregistered' }, RUN, 'startRefused', 'scope_not_registered'],
    [{}, [...RUN, 'FAIL.notFound', 'START'], 'authorizing', 'Go to the realm'],
    [{}, [...RUN, 'FAIL.notFound', 'OPEN_CLIENT'], 'clientReady', READY],
  ]);
});

// outside replay: a run that ended while the browser was away, and answers no realm of a browser's gives
describe(`${flowId}, the realm’s answer`, () => {
  walks([
    [{}, [...RUN, 'RELOAD'], 'authorizing', 'Go to the realm'],
    [{}, [...RUN, 'EXPIRE', 'RELOAD'], 'clientReady', READY],
    [{ setUp: false }, ['CALLBACK'], 'not_found.sign_in_not_set_up'],
    [{}, ['CALLBACK'], 'callbackNoRun'],
    [{ session: 'none' }, ['CALLBACK'], 'callbackNoRun'],
    [
      {},
      [...RUN, 'GO_TO_REALM', 'EXPIRE', 'CALLBACK', 'FOLLOW'],
      'pickingClient',
      'No run was waiting',
    ],
    [{}, [...RUN, 'GO_TO_REALM', 'SIGN_IN_AGAIN', 'CALLBACK'], 'callbackNoRun'],
    ...(
      [
        ['wrongState', 'callbackStateMismatch', 'state_mismatch'],
        ['otherIssuer', 'callbackIssMismatch', 'iss_mismatch'],
        ['noIss', 'callbackIssMissing', 'iss_missing'],
        ['realmError', 'callbackRealmError', 'access_denied'],
        ['noCode', 'callbackCodeMissing', 'code_missing'],
      ] as const
    ).flatMap(([answer, ends, says]): Row[] => [
      [{ answer }, CALLED_BACK, ends],
      [{ answer }, CODE, 'runStopped', says],
    ]),
    [{}, CALLED_BACK, 'callbackCodeKept'],
    [{ answer: 'noIss', issSupported: false }, CALLED_BACK, 'callbackCodeKept'],
    [{}, CODE, 'codeReceived', 'Exchange the code'],
  ]);
});

// outside replay: posts of another site, and what the developer API and the token endpoint answer at one moment
describe(`${flowId}, the exchange`, () => {
  const confidential = { auth: 'confidential' };
  walks([
    [{}, [...CODE, 'EXCHANGE'], 'tokensShown', 'access_token'],
    [{}, [...CODE, 'EXCHANGE', 'RELOAD'], 'runFinished', 'Start over'],
    [
      {},
      [...CODE, then('EXCHANGE', { session: 'none' })],
      'sign_in_required.exchange',
    ],
    [
      {},
      [...CODE, then('EXCHANGE', { origin: 'foreign' })],
      'codeReceived',
      'forbidden',
    ],
    [{}, [...CODE, 'EXPIRE', 'EXCHANGE'], 'clientReady', READY],
    [confidential, [...CODE, 'EXCHANGE'], 'secretMissing', 'needs-secret'],
    [
      confidential,
      [...CODE, 'EXCHANGE', then('EXCHANGE', { secret: 'pasted' })],
      'tokensShown',
      'access_token',
    ],
    [
      {},
      [...CODE, 'EXCHANGE', 'FAIL.unauthenticated'],
      'sign_in_required.exchange_token_refused',
    ],
    [
      {},
      [...CODE, 'EXCHANGE', 'FAIL.notFound'],
      'runStopped',
      'client_not_found',
    ],
    [
      {},
      [...CODE, 'EXCHANGE', 'FAIL.unavailable'],
      'runStopped',
      'realm_unavailable',
    ],
    ...REFUSED.map(([values, says]): Row => [
      {},
      [...CODE, then('EXCHANGE', values)],
      'runStopped',
      says,
    ]),
    [
      {},
      [...CODE, 'EXCHANGE', 'DONE', 'FAIL.refused'],
      'runStopped',
      'invalid_grant',
    ],
    [
      {},
      [...CODE, 'EXCHANGE', 'DONE', 'FAIL.unreadable'],
      'runStopped',
      'token_unreadable',
    ],
    [
      {},
      [...CODE, 'EXCHANGE', 'DONE', 'FAIL.unreachable'],
      'runStopped',
      'token_unreachable',
    ],
  ]);
});

// outside replay: a post of another site, and the sign-out's redirect, which no browser stops at
describe(`${flowId}, the end of a run`, () => {
  const stopped: readonly WalkEvent[] = [
    ...CODE,
    'EXCHANGE',
    'FAIL.unavailable',
  ];
  walks([
    [
      {},
      [...RUN, then('START_OVER', { origin: 'foreign' })],
      'authorizing',
      'Go to the realm',
    ],
    ...[
      RUN,
      CODE,
      [...CODE, 'EXCHANGE'],
      [...CODE, 'EXCHANGE', 'RELOAD'],
      stopped,
    ].flatMap((events): Row[] => [
      [{}, [...events, 'START_OVER'], 'clientReady', READY],
      [{}, [...events, 'SIGN_OUT'], 'signed_out.run_dropped'],
    ]),
    [
      { auth: 'confidential' },
      [...CODE, 'EXCHANGE', 'START_OVER'],
      'clientReady',
      READY,
    ],
  ]);
});
