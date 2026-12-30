/**
 * TEST SUPPORT: the developer portal as its server runs it, for the walks of its flow graphs. The pages, their
 * loaders and guards, the sign-in routes and the server functions' own code are the portal's, on the router's
 * request handler and Start's request scope; the realm is the one in memory (`fake-realm.ts`) and the
 * developer API a stub. Three things Start's Vite plugin makes at a build are stood in for, so a test file
 * mocks two modules:
 *
 * ```ts
 * vi.mock('@tanstack/react-start', async (original) => ({
 *   ...(await original<object>()),
 *   createServerFn: (await import('./testing/portal-app')).createServerFn,
 * }));
 * vi.mock('./server/portal-auth', async (original) => ({
 *   ...(await original<object>()),
 *   portalAuth: (await import('./testing/portal-app')).portalAuth,
 * }));
 * ```
 *
 * The modules are loaded again for each app, as the portal keeps its sign-in and its console for the process.
 */
import type { FetchLike, SessionStore } from '@qauth-labs/node';
import type { JWK } from 'jose';
import { vi } from 'vitest';

import type { PortalAuth } from '../server/portal-auth';
import type { PortalSettings } from '../server/settings';
import {
  createClientKeyPair,
  createFakeRealm,
  DEVELOPER_EMAIL,
  FAKE_CLIENT_ID,
  type FakeRealm,
} from './fake-realm';

export const ISSUER = 'https://auth.example.com';
export const PORTAL = 'https://portal.example.com';
const API = 'https://api.example.com';
/** The developer API's paths, as the stub is asked for them. */
export const DEVELOPER_API = '/developer/v1-rc.1';

/** What the app of the running test signs in with: this file is loaded again with the app, so it is no variable. */
const held = globalThis as { portalAuthUnderTest?: PortalAuth | undefined };

/** Stands in for `portalAuth()`, which reads the environment. */
export const portalAuth = (): PortalAuth | undefined =>
  held.portalAuthUnderTest;

/** Stands in for Start's `createServerFn`: the server's half, the validator and then the handler. */
export function createServerFn() {
  let validate: (data: unknown) => unknown = () => undefined;
  const builder = {
    validator(given: typeof validate) {
      validate = given;
      return builder;
    },
    handler:
      (handle: (context: { data: unknown }) => unknown) =>
      async (asked: { data?: unknown } = {}) =>
        handle({ data: validate(asked.data) }),
  };
  return builder;
}

/** Answers a request the portal's server sends, or leaves it to the realm and the stub API. */
export type Between = (
  request: Request,
  onward: () => Promise<Response>
) => Promise<Response | undefined> | Response | undefined;

export interface PortalAppOptions {
  /** Whether the portal has its sign-in settings. Default true. */
  readonly setUp?: boolean;
  readonly between?: Between;
  readonly store?: SessionStore;
  readonly realm?: Partial<Parameters<typeof createFakeRealm>[0]>;
  /** The realm of the developer API's answer, over a live one with no pair. */
  readonly realmInfo?: () => object;
  /** The developer's clients, as the developer API answers them. */
  readonly clients?: () => readonly { readonly id: string }[];
}

export interface PortalApp {
  readonly realm: FakeRealm;
  /** The browser's cookies, by name. */
  readonly cookies: Map<string, string>;
  /** One request of the browser. */
  open(path: string, init?: RequestInit): Promise<Response>;
  /** A server function of `module`, asked as the portal's page asks it. */
  ask(
    module: keyof typeof SERVER_FUNCTIONS,
    name: string,
    data?: unknown,
    headers?: Record<string, string>
  ): Promise<Response>;
  /** Signs the developer in: the portal's start, the realm, the portal's callback. */
  signIn(): Promise<Response>;
  /** What the portal logged. */
  readonly logged: { message: string; fields: object }[];
}

const SERVER_FUNCTIONS = {
  'flow-test': () => import('../server/actions/flow-test'),
};

let keys: { privateJwk: JWK; publicJwk: JWK } | undefined;

export async function createPortalApp(
  options: PortalAppOptions = {}
): Promise<PortalApp> {
  keys ??= await createClientKeyPair();
  const realm = await createFakeRealm({
    issuer: ISSUER,
    clientKey: keys.publicJwk,
    ...options.realm,
  });
  const logged: PortalApp['logged'] = [];

  const json = (status: number, body: unknown) =>
    Response.json(body, { status });
  /** The developer API and the realm's userinfo, for a live access token of the realm. */
  const api = (request: Request): Response => {
    const token = (request.headers.get('authorization') ?? '').slice(7);
    const subject = realm.liveAccessToken(token);
    if (subject === undefined) return json(401, { code: 'invalid_token' });
    const { pathname } = new URL(request.url);
    const clients = options.clients?.() ?? [];
    if (pathname === '/oauth/userinfo')
      return json(200, {
        sub: subject,
        email: DEVELOPER_EMAIL,
        email_verified: true,
      });
    if (pathname === `${DEVELOPER_API}/realm`)
      return json(200, {
        name: 'acme',
        issuer: ISSUER,
        environmentCeiling: 'production',
        sandbox: false,
        pairedRealm: null,
        flowTestEnvironments: ['development', 'staging'],
        ...options.realmInfo?.(),
      });
    if (pathname === `${DEVELOPER_API}/clients`)
      return json(200, { items: clients, nextCursor: null });
    const client = clients.find(
      ({ id }) => pathname === `${DEVELOPER_API}/clients/${id}`
    );
    return client === undefined
      ? json(404, { code: 'not_found' })
      : json(200, client);
  };
  const send: FetchLike = async (input, init) => {
    const request = new Request(input, init);
    const onward = async () =>
      new URL(request.url).origin === API
        ? api(request)
        : realm.fetch(request.clone());
    return (
      (await options.between?.(request.clone(), onward)) ?? (await onward())
    );
  };
  vi.stubGlobal('fetch', send);
  vi.stubEnv('AUTH_SERVER_URL', API);

  vi.resetModules();
  held.portalAuthUnderTest = undefined;
  const { createPortalAuth } = await import('../server/portal-auth');
  const { flowTestRuns } = await import('../server/flow-test-runs');
  if (options.setUp !== false) {
    held.portalAuthUnderTest = createPortalAuth({
      settings: {
        issuer: ISSUER,
        clientId: FAKE_CLIENT_ID,
        clientKey: keys.privateJwk as PortalSettings['clientKey'],
        publicOrigin: PORTAL,
      },
      fetch: send,
      log: (_level, message, fields = {}) => logged.push({ message, fields }),
      onSessionEnd: (sessionId) => flowTestRuns.drop(sessionId),
      ...(options.store === undefined ? {} : { store: options.store }),
    });
  }
  const { getRouter } = await import('../router');
  const { createRequestHandler, defaultStreamHandler } =
    await import('@tanstack/react-router/ssr/server');
  const { createServerEntry, getResponseHeaders } =
    await import('@tanstack/react-start/server');
  /** The headers a server function set, on the answer it is part of: Start puts them there, on no redirect. */
  const withSetHeaders = (response: Response) => {
    if (response.status < 300 || response.status > 399)
      for (const [name, value] of getResponseHeaders())
        response.headers.set(name, value);
    return response;
  };

  type Handler = (context: { request: Request }) => Promise<Response>;
  /** The route's server handler, or its page: what Start's handler chooses between. */
  const { fetch: answer } = createServerEntry({
    fetch: async (request: Request) => {
      const { routesByPath } = getRouter() as unknown as {
        routesByPath: Record<
          string,
          | { options: { server?: { handlers?: Record<string, Handler> } } }
          | undefined
        >;
      };
      const handler =
        routesByPath[new URL(request.url).pathname]?.options.server?.handlers?.[
          request.method
        ];
      if (handler !== undefined) return handler({ request });
      return withSetHeaders(
        await createRequestHandler({ createRouter: getRouter, request })(
          defaultStreamHandler
        )
      );
    },
  });

  const cookies = new Map<string, string>();
  const requestOf = (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    if (cookies.size > 0)
      headers.set(
        'cookie',
        [...cookies].map(([name, value]) => `${name}=${value}`).join('; ')
      );
    return new Request(new URL(path, PORTAL), { ...init, headers });
  };
  /** Keeps the answer's cookies, as a browser does. */
  const kept = (response: Response) => {
    for (const cookie of response.headers.getSetCookie()) {
      const [pair = ''] = cookie.split(';');
      const at = pair.indexOf('=');
      const [name, value] = [pair.slice(0, at), pair.slice(at + 1)];
      if (value === '' || /max-age=0/i.test(cookie)) cookies.delete(name);
      else cookies.set(name, value);
    }
    return response;
  };

  const app: PortalApp = {
    realm,
    cookies,
    logged,
    open: async (path, init) => kept(await answer(requestOf(path, init))),
    async ask(module, name, data, headers = { origin: PORTAL }) {
      const functions = (await SERVER_FUNCTIONS[module]()) as unknown as Record<
        string,
        (asked: { data: unknown }) => Promise<unknown>
      >;
      const asked = functions[name];
      if (asked === undefined) throw new Error(`no server function ${name}`);
      return createServerEntry({
        fetch: async () => withSetHeaders(Response.json(await asked({ data }))),
      }).fetch(requestOf('/_serverFn', { method: 'POST', headers }));
    },
    async signIn() {
      const started = await app.open('/auth/login');
      const back = new URL(
        realm.authorize(started.headers.get('location') ?? '')
      );
      return app.open(`${back.pathname}${back.search}`);
    },
  };
  return app;
}

/** A response as the flow graphs write one: its status, its headers under the graphs' names, and its body. */
export async function flowAnswer(response: Response) {
  const text = await response.text();
  const json = (response.headers.get('content-type') ?? '').includes('json');
  return {
    status: response.status,
    headers: Object.fromEntries(
      [...response.headers].map(([name, value]) => [
        name.replace(/(^|-)[a-z]/g, (start) => start.toUpperCase()),
        name === 'location' && value.startsWith(`${PORTAL}/`)
          ? value.slice(PORTAL.length)
          : value,
      ])
    ),
    body: json ? (JSON.parse(text) as Record<string, unknown>) : text,
  };
}
