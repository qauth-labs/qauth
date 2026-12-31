/**
 * A backend-for-frontend on `@qauth-labs/node`: the browser signs in through
 * this server, which keeps the user's tokens in its own session store and
 * calls the notes API for the browser. The browser holds one cookie, the
 * session's random id, and never an access or refresh token; at sign-out the
 * logout redirect carries the ID token as `id_token_hint`.
 *
 * - `GET /login`, `GET /callback`: the redirect login (authorization code with
 *   PKCE, state, nonce and the `iss` check), from the SDK's Fastify adapter,
 *   with a rate limit on each.
 * - `GET /me`: who is signed in.
 * - `GET /api/notes`, `POST /api/notes`, `GET /api/whoami`: the notes API with
 *   the session's access token, refreshed when it nears its expiry.
 * - `GET /api/whoami/delegated`: the notes API with a token exchanged for the
 *   user (RFC 8693), narrowed to `notes:read`, that names this BFF as its actor.
 * - `POST /logout`: revoke the refresh token, drop the session, and send the
 *   browser to QAuth's end-session endpoint.
 *
 * `server.ts` runs it; the end-to-end test in `examples/e2e` runs the same
 * `buildBff` against the Docker Compose stack.
 */
import rateLimit from '@fastify/rate-limit';
import {
  createClient,
  createSessionManager,
  type Session,
  SessionError,
  TokenError,
} from '@qauth-labs/node';
import { qauthLogin, toWebRequest } from '@qauth-labs/node/fastify';
import Fastify, {
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
} from 'fastify';

/** How many requests one address may send to each sign-in route in a minute. */
export const SIGN_IN_REQUESTS_PER_MINUTE = 10;

export interface BffOptions {
  /** The QAuth realm's issuer, exactly as its discovery document names it. */
  readonly issuer: string;
  /** The BFF's client, registered with `<origin>/callback` as its redirect URI. */
  readonly clientId: string;
  readonly clientSecret: string;
  /** This server's own origin, as the browser reaches it: `http://localhost:4001`. */
  readonly origin: string;
  /** The notes API (`examples/guarded-api`), the audience of the tokens it sends there. */
  readonly apiUrl: string;
  /** Fastify's logger: on in `server.ts`, off in tests. */
  readonly logger?: boolean;
}

export async function buildBff(options: BffOptions): Promise<FastifyInstance> {
  const { origin, apiUrl } = options;
  // `__Host-` cookies with `Secure` over https. Plain http on localhost is for
  // development only: the cookies lose the prefix and the flag.
  const secure = new URL(origin).protocol === 'https:';

  const qauth = createClient({
    issuer: options.issuer,
    clientId: options.clientId,
    redirectUri: `${origin}/callback`,
    // offline_access: a refresh token, so the session outlives one access token.
    scopes: [
      'openid',
      'profile',
      'email',
      'offline_access',
      'notes:read',
      'notes:write',
    ],
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: options.clientSecret,
    },
    // Every token is bound to a key the session keeps (RFC 9449): a token
    // copied out of the store is useless without it.
    dpop: true,
    cookie: { secure },
  });

  // The store defaults to this process's memory. Run more than one instance
  // with `createRedisSessionStore(redis)`.
  const sessions = createSessionManager({ client: qauth, cookie: { secure } });

  const app = Fastify({ logger: options.logger ?? false });

  // A state-changing request must come from this origin's own pages. The
  // session cookie is SameSite=Lax, so a cross-site form post carries none;
  // the Origin check refuses one whatever the browser does with cookies.
  app.addHook('onRequest', async (request, reply) => {
    if (request.method === 'GET' || request.method === 'HEAD') return;
    if (request.headers.origin !== origin) {
      return reply.code(403).send({ error: 'cross-origin request refused' });
    }
  });

  // Anyone may start a sign-in, with no credentials, and each start takes a
  // place in the store of pending sign-ins, which drops the oldest when it is
  // full: without a limit, one visitor could push out everybody else's.
  // `global: false` limits only the routes that ask for it, below. Register
  // the limiter first: it does not see routes added before it.
  //
  // It counts by `request.ip`. Behind a proxy that is the proxy's address, and
  // all visitors share one limit, until the app trusts the proxy:
  // `Fastify({ trustProxy: '10.0.0.5' })`, with the address of every proxy in
  // front of it. Never `trustProxy: true`, and never a proxy that passes on the
  // `X-Forwarded-For` a visitor sent as it is: the visitor then picks the
  // address they are counted by.
  await app.register(rateLimit, { global: false });

  await app.register(qauthLogin, {
    client: qauth,
    routeConfig: {
      rateLimit: { max: SIGN_IN_REQUESTS_PER_MINUTE, timeWindow: '1 minute' },
    },
    onLogin: async (result, request, reply) => {
      const { cookie } = await sessions.create(
        result,
        toWebRequest(request, origin)
      );
      reply.header('set-cookie', cookie);
    },
  });

  /** The request's session, or a 401 sent and `undefined`. */
  async function sessionOf(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<Session | undefined> {
    const session = await sessions.get(toWebRequest(request, origin));
    if (session === undefined) {
      await reply
        .code(401)
        .header('cache-control', 'no-store')
        .send({ signedIn: false });
    }
    return session;
  }

  /** Send the API's answer on to the browser, or end a session QAuth no longer honours. */
  async function relay(
    reply: FastifyReply,
    call: () => Promise<Response>
  ): Promise<FastifyReply> {
    let response: Response;
    try {
      response = await call();
    } catch (error) {
      if (error instanceof SessionError) {
        // The refresh token was refused: the user signs in again.
        return reply
          .code(401)
          .header('set-cookie', sessions.clearCookie())
          .send({ signedIn: false, error: error.code });
      }
      if (error instanceof TokenError) {
        return reply.code(502).send({ error: error.code });
      }
      throw error;
    }
    return reply
      .code(response.status)
      .header('cache-control', 'no-store')
      .type(response.headers.get('content-type') ?? 'application/json')
      .send(await response.text());
  }

  // What the browser may know: whether someone is signed in, and who. No token.
  app.get('/me', async (request, reply) => {
    const session = await sessionOf(request, reply);
    if (session === undefined) return reply;
    return reply.header('cache-control', 'no-store').send({
      signedIn: true,
      sub: session.sub,
      email: session.claims?.['email'],
    });
  });

  app.get('/api/notes', async (request, reply) => {
    const session = await sessionOf(request, reply);
    if (session === undefined) return reply;
    // `session.fetch` adds the access token, refreshed when near its expiry,
    // and a DPoP proof for this request.
    return relay(reply, () => session.fetch(`${apiUrl}/notes`));
  });

  app.post<{ Body: { text?: unknown } }>(
    '/api/notes',
    async (request, reply) => {
      const session = await sessionOf(request, reply);
      if (session === undefined) return reply;
      const text =
        typeof request.body?.text === 'string' ? request.body.text : '';
      return relay(reply, () =>
        session.fetch(`${apiUrl}/notes`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ text }),
        })
      );
    }
  );

  app.get('/api/whoami', async (request, reply) => {
    const session = await sessionOf(request, reply);
    if (session === undefined) return reply;
    return relay(reply, () => session.fetch(`${apiUrl}/whoami`));
  });

  // Token exchange (RFC 8693): a token for the user, narrowed to the notes
  // API and `notes:read`, whose `act` claim names this BFF. QAuth exchanges
  // tokens for agent clients only, so the BFF's client is registered as one.
  app.get('/api/whoami/delegated', async (request, reply) => {
    const session = await sessionOf(request, reply);
    if (session === undefined) return reply;
    return relay(reply, async () => {
      const delegated = await sessions.exchangeToken(session, {
        resource: apiUrl,
        scope: ['notes:read'],
      });
      // Bound to the session's DPoP key, so it goes out through session.fetch.
      return session.fetch(
        `${apiUrl}/whoami`,
        {},
        { accessToken: delegated.accessToken }
      );
    });
  });

  app.post('/logout', async (request, reply) => {
    const session = await sessions.get(toWebRequest(request, origin));
    if (session === undefined) {
      return reply
        .header('set-cookie', sessions.clearCookie())
        .redirect('/', 303);
    }
    // Revokes the refresh token, drops the session, and builds QAuth's
    // end-session URL; the post-logout URI is registered for the client.
    const result = await sessions.logout(session, {
      postLogoutRedirectUri: `${origin}/`,
    });
    return reply
      .header('set-cookie', result.clearCookie)
      .header('cache-control', 'no-store')
      .redirect(result.url ?? '/', 303);
  });

  app.get('/', async (_request, reply) =>
    reply
      .type('text/html')
      .send(
        '<!doctype html><title>QAuth BFF example</title>' +
          '<p><a href="/login">Sign in</a> · <a href="/me">Who am I</a> · <a href="/api/notes">Notes</a></p>' +
          '<form method="post" action="/logout" enctype="text/plain"><button>Sign out</button></form>'
      )
  );

  return app;
}
