/**
 * The vector adapter of `@qauth-labs/node` (#598, #676, #717): one function per vector
 * family this SDK claims in `claims.json`, each taking a case's `input` and
 * returning the outcome the SDK computes, in the shape the family's file
 * describes. The shared runner (`libs/shared/test-vectors`) imports this
 * module by path and compares every outcome with the case's `expected`;
 * `test-vectors/SDKS.md` states the contract.
 *
 * It drives the package through its public entry point, the way an app
 * does: a client made with `createClient`, a pending login in the app's
 * store, and the browser's callback request into `login.callback`. A fake
 * authorization server answers the client's calls in place of the network:
 * its metadata, its JWKS and its token endpoint. The clock is the case's
 * (`vi.setSystemTime`), and a `jti` the case fixes replaces the platform's
 * random UUID for the call. The token exchange and logout token families
 * call `exchangeToken` and `verifyLogoutToken` on such a client. The
 * first-party families (#717) drive a client made with
 * `createFirstPartyClient` the same way, against a fake challenge endpoint.
 * Test code: nothing here ships.
 */
import { createPublicKey, verify, type webcrypto } from 'node:crypto';

import { exportJWK, generateKeyPair, type JWK, SignJWT } from 'jose';
import { vi } from 'vitest';

import {
  createFirstPartyClient,
  createMemoryFirstPartyStore,
  type EndUser,
  FirstPartyError,
  type FirstPartyRecord,
  type FirstPartyResult,
  type FirstPartyStore,
  type StepAnswer,
  type StepName,
} from '../src/first-party.js';
import {
  type ClientAuthentication,
  codeChallengeS256,
  ConfigurationError,
  createClient,
  createMemoryPendingLoginStore,
  type FetchLike,
  LoginError,
  LogoutTokenError,
  type PendingLogin,
  TokenError,
  type TokenExchangeRequest,
} from '../src/index.js';

type JsonObject = Record<string, unknown>;

/** The client's redirect URI; its host is never reached. */
const REDIRECT_URI = 'https://client.vectors.invalid/callback';
/** The key the pending login is stored under, which the login cookie carries. */
const LOGIN_KEY = 'vector-login-key';
/** The client of the families whose input names none (the example of RFC 6749 §4.1.2). */
const EXAMPLE_CLIENT_ID = 's6BhdRkqt3';
/** A code verifier for the pending logins; no family checks it. */
const CODE_VERIFIER = 'vector-code-verifier-vector-code-verifier-0001';

/** The fake authorization server: what each of its endpoints answers. */
interface FakeServer {
  readonly issuer: string;
  readonly issParameterSupported?: boolean;
  readonly tokenEndpoint?: string;
  readonly jwks?: JsonObject;
  /** The token endpoint's answer to a request with `body`. */
  readonly token: (body: URLSearchParams) => JsonObject;
}

/** The fake server's `fetch`: its metadata, its JWKS, its token endpoint, and nothing else. */
function fakeFetch(server: FakeServer): FetchLike {
  const base = server.issuer.replace(/\/+$/, '');
  const tokenEndpoint = server.tokenEndpoint ?? `${base}/oauth/token`;
  const jwksUri = `${base}/jwks`;
  const metadata = {
    issuer: server.issuer,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: tokenEndpoint,
    jwks_uri: jwksUri,
    authorization_response_iss_parameter_supported:
      server.issParameterSupported ?? true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['EdDSA'],
  };
  return async (url, init) => {
    if (url === `${base}/.well-known/openid-configuration`)
      return Response.json(metadata);
    if (url === jwksUri && server.jwks !== undefined)
      return Response.json(server.jwks);
    if (url === tokenEndpoint && init?.method === 'POST') {
      return Response.json(
        server.token(new URLSearchParams(String(init.body)))
      );
    }
    throw new Error(`the vector server has no ${url}`);
  };
}

/** A pending login as `login.start` would have stored it. */
function pendingLogin(fields: {
  issuer: string;
  clientId: string;
  state: string;
  nonce?: string;
  maxAge?: number;
}): PendingLogin {
  return {
    issuer: fields.issuer,
    clientId: fields.clientId,
    state: fields.state,
    ...(fields.nonce === undefined ? {} : { nonce: fields.nonce }),
    codeVerifier: CODE_VERIFIER,
    redirectUri: REDIRECT_URI,
    returnTo: '/',
    scope: 'openid',
    ...(fields.maxAge === undefined ? {} : { maxAge: fields.maxAge }),
    expiresAt: Math.floor(Date.now() / 1000) + 600,
  };
}

/** The browser's callback: the redirect URI with `params`, and the login cookie. */
async function callback(
  options: {
    readonly server: FakeServer;
    readonly clientId: string;
    readonly scopes: readonly string[];
    readonly clientAuthentication?: ClientAuthentication;
    readonly idTokenSigningAlgorithms?: readonly string[];
    readonly pending?: PendingLogin;
  },
  params: Readonly<Record<string, string>>
) {
  const store = createMemoryPendingLoginStore();
  if (options.pending !== undefined)
    await store.set(LOGIN_KEY, options.pending, 600);
  const client = createClient({
    issuer: options.server.issuer,
    clientId: options.clientId,
    redirectUri: REDIRECT_URI,
    scopes: options.scopes,
    clientAuthentication: options.clientAuthentication ?? {
      method: 'client_secret_basic',
      clientSecret: 'throwaway test client secret',
    },
    ...(options.idTokenSigningAlgorithms === undefined
      ? {}
      : { idTokenSigningAlgorithms: options.idTokenSigningAlgorithms }),
    pendingLogins: store,
    fetch: fakeFetch(options.server),
  });
  const url = new URL(REDIRECT_URI);
  for (const [name, value] of Object.entries(params))
    url.searchParams.set(name, value);
  return client.login.callback(
    new Request(url, {
      headers: { cookie: `${client.login.cookieName}=${LOGIN_KEY}` },
    })
  );
}

/** Run `body` at `seconds` (Unix time), then restore the clock. */
async function at<T>(seconds: number, body: () => Promise<T>): Promise<T> {
  vi.setSystemTime(seconds * 1000);
  try {
    return await body();
  } finally {
    vi.useRealTimers();
  }
}

/** pkce/s256: the challenge `codeChallengeS256` computes, and whether it equals the stored one. */
async function pkceS256(input: JsonObject): Promise<JsonObject> {
  let computed: string | null;
  try {
    computed = await codeChallengeS256(input['code_verifier'] as string);
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    computed = null;
  }
  return {
    computed_challenge: computed,
    accepted: computed !== null && computed === input['code_challenge'],
  };
}

let signingKey:
  | Promise<{ privateKey: CryptoKey; jwks: JsonObject }>
  | undefined;

/** A key of the fake server's own, to sign the ID tokens of client/redirect-response. */
function serverKey() {
  signingKey ??= (async () => {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA');
    const jwk: JWK = {
      ...(await exportJWK(publicKey)),
      kid: 'vector-server-key',
      alg: 'EdDSA',
    };
    return { privateKey, jwks: { keys: [jwk] } };
  })();
  return signingKey;
}

/** client/redirect-response: the response checks of `login.callback`, and the code it redeems. */
async function redirectResponse(input: JsonObject): Promise<JsonObject> {
  const pending = input['pending'] as { state?: string; nonce?: string };
  const response = input['response'] as Record<string, string>;
  const claims = input['id_token_claims'] as JsonObject | undefined;
  const issuer = input['issuer'] as string;
  const key = await serverKey();
  const now =
    claims === undefined ? 1767225600 : (claims['iat'] as number) + 60;
  const idTokenValue =
    claims === undefined
      ? undefined
      : await new SignJWT(claims)
          .setProtectedHeader({
            alg: 'EdDSA',
            typ: 'JWT',
            kid: 'vector-server-key',
          })
          .sign(key.privateKey);
  let redeemed: string | null = null;
  const server: FakeServer = {
    issuer,
    issParameterSupported: input['iss_parameter_supported'] as boolean,
    jwks: key.jwks,
    token: (body) => {
      redeemed = body.get('code');
      return {
        access_token: 'vector-access-token',
        token_type: 'Bearer',
        expires_in: 900,
        ...(idTokenValue === undefined ? {} : { id_token: idTokenValue }),
      };
    },
  };
  return at(now, async () => {
    try {
      await callback(
        {
          server,
          clientId: EXAMPLE_CLIENT_ID,
          // Without an ID token the case ends at the authorization
          // response, as for a client that asks no openid scope.
          scopes: claims === undefined ? ['profile'] : ['openid'],
          ...(pending.state === undefined
            ? {}
            : {
                pending: pendingLogin({
                  issuer,
                  clientId: EXAMPLE_CLIENT_ID,
                  state: pending.state,
                  ...(pending.nonce === undefined
                    ? {}
                    : { nonce: pending.nonce }),
                }),
              }),
        },
        response
      );
      return { accepted: true, code: redeemed };
    } catch (error) {
      if (!(error instanceof LoginError)) throw error;
      switch (error.code) {
        case 'login_not_found':
          // No pending request to match: the state matches nothing.
          return { accepted: false, error: 'state_mismatch' };
        case 'state_mismatch':
        case 'iss_mismatch':
        case 'iss_missing':
        case 'code_missing':
          return { accepted: false, error: error.code };
        case 'authorization_error':
          return {
            accepted: false,
            error: 'authorization_error',
            oauth_error: error.oauthError,
          };
        case 'id_token_invalid':
          if (error.reason === 'nonce')
            return { accepted: false, error: 'nonce_mismatch' };
          throw error;
        default:
          throw error;
      }
    }
  });
}

/** The digest node:crypto signs each assertion algorithm with; EdDSA takes none. */
const DIGESTS: Record<string, string | null> = {
  ES256: 'sha256',
  ES384: 'sha384',
  ES512: 'sha512',
  RS256: 'sha256',
  RS384: 'sha384',
  RS512: 'sha512',
  EdDSA: null,
};

const decodeSegment = (segment: string): JsonObject =>
  JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as JsonObject;

/**
 * client/private-key-jwt: the assertion `login.callback` sends to the token
 * endpoint, read back from the request, its signature checked with
 * node:crypto rather than jose, which signed it.
 */
async function privateKeyJwt(input: JsonObject): Promise<JsonObject> {
  const key = input['key'] as {
    alg: string;
    jwk?: webcrypto.JsonWebKey & { kid?: string };
  };
  const issuer = input['issuer'] as string;
  let assertion: string | null = null;
  const server: FakeServer = {
    issuer,
    tokenEndpoint: input['token_endpoint'] as string,
    token: (body) => {
      assertion = body.get('client_assertion');
      return { access_token: 'vector-access-token', token_type: 'Bearer' };
    },
  };
  const jti = vi
    .spyOn(crypto, 'randomUUID')
    .mockReturnValue(input['jti'] as ReturnType<Crypto['randomUUID']>);
  try {
    return await at(input['now'] as number, async () => {
      try {
        await callback(
          {
            server,
            clientId: input['client_id'] as string,
            scopes: ['profile'],
            clientAuthentication: {
              method: 'private_key_jwt',
              privateKey: (key.jwk ?? {}) as JWK,
              algorithm: key.alg,
            },
            pending: pendingLogin({
              issuer,
              clientId: input['client_id'] as string,
              state: 'vector-state',
            }),
          },
          { code: 'vector-code', state: 'vector-state', iss: issuer }
        );
      } catch (error) {
        if (
          error instanceof ConfigurationError &&
          error.code === 'unsupported_alg'
        ) {
          return { error: 'unsupported_alg' };
        }
        throw error;
      }
      if (assertion === null || key.jwk === undefined)
        throw new Error('no assertion was sent');
      const [header, claims, signature] = (assertion as string).split('.');
      const alg = decodeSegment(header ?? '')['alg'] as string;
      const digest = DIGESTS[alg];
      if (digest === undefined)
        throw new Error(`no node:crypto check for ${alg}`);
      const verifies = verify(
        digest,
        Buffer.from(`${header}.${claims}`),
        {
          key: createPublicKey({ key: key.jwk, format: 'jwk' }),
          ...(alg.startsWith('ES')
            ? { dsaEncoding: 'ieee-p1363' as const }
            : {}),
        },
        Buffer.from(signature ?? '', 'base64url')
      );
      return {
        header: decodeSegment(header ?? ''),
        claims: decodeSegment(claims ?? ''),
        signature: verifies ? 'valid' : 'invalid',
      };
    });
  } finally {
    jti.mockRestore();
  }
}

/** client/id-token: the ID token checks of `login.callback`, on the token the endpoint answered. */
async function idToken(input: JsonObject): Promise<JsonObject> {
  const issuer = input['issuer'] as string;
  const maxAge = input['max_age'] as number | undefined;
  const server: FakeServer = {
    issuer,
    jwks: input['jwks'] as JsonObject,
    token: () => ({
      access_token: 'vector-access-token',
      token_type: 'Bearer',
      id_token: input['id_token'],
    }),
  };
  return at(input['now'] as number, async () => {
    try {
      const result = await callback(
        {
          server,
          clientId: input['client_id'] as string,
          scopes: ['openid'],
          idTokenSigningAlgorithms: input['algorithms'] as string[],
          pending: pendingLogin({
            issuer,
            clientId: input['client_id'] as string,
            state: 'vector-state',
            nonce: input['nonce'] as string,
            ...(maxAge === undefined ? {} : { maxAge }),
          }),
        },
        { code: 'vector-code', state: 'vector-state', iss: issuer }
      );
      return { valid: true, claims: result.claims };
    } catch (error) {
      // The SDK refuses a configuration that lists none or an HMAC algorithm.
      if (
        error instanceof ConfigurationError &&
        error.code === 'unsupported_alg'
      ) {
        return { valid: false, reason: 'alg' };
      }
      if (error instanceof LoginError && error.code === 'id_token_invalid') {
        return { valid: false, reason: error.reason };
      }
      throw error;
    }
  });
}

/** A client of `server`, authenticated with a secret in the Authorization header. */
function clientOf(
  server: FakeServer,
  clientId: string,
  algorithms?: readonly string[]
) {
  return createClient({
    issuer: server.issuer,
    clientId,
    redirectUri: REDIRECT_URI,
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: 'throwaway test client secret',
    },
    ...(algorithms === undefined
      ? {}
      : { idTokenSigningAlgorithms: algorithms }),
    fetch: fakeFetch(server),
  });
}

/** The client authentication parameters a client/token-exchange-request outcome leaves out. */
const CLIENT_AUTHENTICATION_PARAMETERS = new Set([
  'client_id',
  'client_secret',
  'client_assertion',
  'client_assertion_type',
]);

/**
 * client/token-exchange-request: the body `exchangeToken` sends to the token
 * endpoint, read back from the request, or the problem it refuses to send.
 */
async function tokenExchangeRequest(input: JsonObject): Promise<JsonObject> {
  let sent: URLSearchParams | undefined;
  const server: FakeServer = {
    issuer: 'https://as.example.com',
    token: (body) => {
      sent = body;
      return {
        access_token: 'vector-access-token',
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        token_type: 'Bearer',
      };
    },
  };
  const optional = (name: string) => input[name] as string | undefined;
  const lists = (name: string) => input[name] as string[] | undefined;
  const request: TokenExchangeRequest = {
    subjectToken: input['subject_token'] as string,
    subjectTokenType: input['subject_token_type'] as string,
    ...(optional('actor_token') === undefined
      ? {}
      : { actorToken: optional('actor_token') }),
    ...(optional('actor_token_type') === undefined
      ? {}
      : { actorTokenType: optional('actor_token_type') }),
    ...(optional('requested_token_type') === undefined
      ? {}
      : { requestedTokenType: optional('requested_token_type') }),
    ...(lists('resource') === undefined ? {} : { resource: lists('resource') }),
    ...(lists('audience') === undefined ? {} : { audience: lists('audience') }),
    ...(lists('scope') === undefined ? {} : { scope: lists('scope') }),
  } as TokenExchangeRequest;
  try {
    await clientOf(server, EXAMPLE_CLIENT_ID).exchangeToken(request);
  } catch (error) {
    if (
      error instanceof TokenError &&
      (error.reason === 'missing_actor_token_type' ||
        error.reason === 'actor_token_type_without_actor_token')
    ) {
      return { error: error.reason };
    }
    throw error;
  }
  if (sent === undefined) throw new Error('no token exchange request was sent');
  const body: Record<string, string[]> = {};
  for (const [name, value] of sent) {
    if (CLIENT_AUTHENTICATION_PARAMETERS.has(name)) continue;
    (body[name] ??= []).push(value);
  }
  return { body };
}

/** client/logout-token: the checks of `verifyLogoutToken`, at the case's clock. */
async function logoutToken(input: JsonObject): Promise<JsonObject> {
  const server: FakeServer = {
    issuer: input['issuer'] as string,
    jwks: input['jwks'] as JsonObject,
    token: () => {
      throw new Error('a logout token needs no token request');
    },
  };
  return at(input['now'] as number, async () => {
    try {
      const client = clientOf(
        server,
        input['client_id'] as string,
        input['algorithms'] as string[]
      );
      const claims = await client.verifyLogoutToken(
        input['logout_token'] as string
      );
      return { valid: true, claims };
    } catch (error) {
      // The SDK refuses a configuration that lists none or an HMAC algorithm.
      if (
        error instanceof ConfigurationError &&
        error.code === 'unsupported_alg'
      ) {
        return { valid: false, reason: 'alg' };
      }
      if (
        error instanceof LogoutTokenError &&
        error.code === 'logout_token_invalid'
      ) {
        return { valid: false, reason: error.reason };
      }
      throw error;
    }
  });
}

/** The app's redirect URI in the first-party families; no case redirects to it. */
const APP_REDIRECT_URI = 'com.example.vectors:/callback';
/** A handle for a sign-in a case only needs to be under way. */
const EXAMPLE_HANDLE = 'dmVjdG9yLWF1dGgtc2Vzc2lvbi1oYW5kbGUtMzItYnl';

let clientKey: Promise<JWK> | undefined;

/** A signing key for the client of the first-party families; `client/private-key-jwt` holds the signature. */
function firstPartyKey(): Promise<JWK> {
  clientKey ??= (async () => {
    const { privateKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    return {
      ...(await exportJWK(privateKey)),
      alg: 'ES256',
      kid: 'vector-client-key',
    };
  })();
  return clientKey;
}

/** `end_user` of a case as the SDK takes it. */
function endUserOf(input: JsonObject): EndUser {
  const forwardedFor = input['forwarded_for'] as string[] | undefined;
  const trustedProxies = input['trusted_proxies'] as string[] | undefined;
  return {
    peerAddress: (input['peer_address'] as string | null) ?? undefined,
    ...(forwardedFor === undefined ? {} : { forwardedFor }),
    ...(trustedProxies === undefined ? {} : { trustedProxies }),
  };
}

/** One answer of the fake challenge endpoint. */
interface ChallengeReply {
  readonly status: number;
  readonly headers?: Record<string, string>;
  readonly body: unknown;
}

/** A first-party client of a fake server whose challenge endpoint gives `replies`, in order. */
async function firstPartyClient(options: {
  readonly issuer: string;
  readonly clientId?: string;
  readonly steps?: readonly StepName[];
  readonly replies: ChallengeReply[];
}) {
  const { issuer, replies } = options;
  const base = issuer.replace(/\/+$/, '');
  const requests: {
    headers: Headers;
    method: string | undefined;
    body: URLSearchParams;
  }[] = [];
  let redeemed: string | null = null;
  const memory = createMemoryFirstPartyStore();
  let stored: string | undefined;
  const store: FirstPartyStore = {
    ...memory,
    set(key, record, ttl) {
      stored = key;
      return memory.set(key, record, ttl);
    },
  };
  const client = await createFirstPartyClient({
    issuer,
    clientId: options.clientId ?? EXAMPLE_CLIENT_ID,
    signingKey: await firstPartyKey(),
    steps: options.steps ?? [
      'identifier',
      'password',
      'email_code',
      'new_password',
      'password_reset',
      'captcha',
      'webauthn_get',
      'webauthn_create',
      'totp',
    ],
    redirectUri: APP_REDIRECT_URI,
    scopes: ['profile'],
    store,
    fetch: async (url, init) => {
      if (url === `${base}/.well-known/openid-configuration`) {
        return Response.json({
          issuer,
          authorization_endpoint: `${base}/oauth/authorize`,
          token_endpoint: `${base}/oauth/token`,
          jwks_uri: `${base}/jwks`,
          authorization_challenge_endpoint: `${base}/oauth/authorize-challenge`,
        });
      }
      const body = new URLSearchParams(String(init?.body));
      if (url === `${base}/oauth/token`) {
        redeemed = body.get('code');
        return Response.json({
          access_token: 'vector-access-token',
          token_type: 'Bearer',
        });
      }
      if (url !== `${base}/oauth/authorize-challenge`) {
        throw new Error(`the vector server has no ${url}`);
      }
      requests.push({
        headers: new Headers(init?.headers),
        method: init?.method,
        body,
      });
      const reply = replies.shift();
      if (reply === undefined)
        throw new Error('the vector server has no answer left');
      return typeof reply.body === 'string'
        ? new Response(reply.body, {
            status: reply.status,
            headers: { 'content-type': 'text/html', ...reply.headers },
          })
        : Response.json(reply.body, {
            status: reply.status,
            headers: reply.headers ?? {},
          });
    },
  });
  return {
    client,
    requests,
    redeemed: () => redeemed,
    /** The handle the next round would present. */
    handle: async () =>
      (
        (stored === undefined ? undefined : await memory.get(stored)) as
          | FirstPartyRecord
          | undefined
      )?.signIn?.authSession,
  };
}

/** first-party/end-user-ip: the address in the assertion of a sign-in's first request. */
async function endUserIpOf(input: JsonObject): Promise<JsonObject> {
  const issuer = 'https://auth.example.com';
  const { client, requests } = await firstPartyClient({
    issuer,
    replies: [{ status: 403, body: { error: 'redirect_to_web', iss: issuer } }],
  });
  try {
    await client.signIn.start({
      sessionKey: 'vector-session',
      endUser: endUserOf(input),
    });
  } catch (error) {
    if (error instanceof FirstPartyError && error.code === 'invalid_end_user') {
      return { error: error.code };
    }
    throw error;
  }
  const assertion = requests[0]?.body.get('client_assertion') ?? '';
  return {
    ip: decodeSegment(assertion.split('.')[1] ?? '')['qauth_end_user_ip'],
  };
}

/** The `answer` action of a case as the SDK takes it. */
function answerOf(action: JsonObject): StepAnswer {
  const { step, new_password: newPassword, ...members } = action;
  return {
    ...members,
    ...(newPassword === undefined ? {} : { newPassword }),
    type: step,
  } as unknown as StepAnswer;
}

/** Make the first two 32-byte random values of `body` the ones the base64url `values` encode. */
async function withRandom<T>(
  values: readonly string[],
  body: () => Promise<T>
): Promise<T> {
  const queue = [...values];
  const real = crypto.getRandomValues.bind(crypto);
  const random = vi
    .spyOn(crypto, 'getRandomValues')
    .mockImplementation((array) => {
      const next =
        array instanceof Uint8Array && array.length === 32
          ? queue.shift()
          : undefined;
      if (next === undefined)
        return real(array as Uint8Array<ArrayBuffer>) as typeof array;
      (array as unknown as Uint8Array).set(Buffer.from(next, 'base64url'));
      return array;
    });
  try {
    return await body();
  } finally {
    random.mockRestore();
  }
}

/** first-party/challenge-request: the request one action sends, read back from the wire. */
async function challengeRequest(input: JsonObject): Promise<JsonObject> {
  const issuer = input['issuer'] as string;
  const action = input['action'] as JsonObject;
  const received = input['received'];
  const { client, requests } = await firstPartyClient({
    issuer,
    clientId: input['client_id'] as string,
    steps: input['steps'] as StepName[],
    replies: [
      ...(received === undefined ? [] : [{ status: 403, body: received }]),
      { status: 403, body: { error: 'redirect_to_web', iss: issuer } },
    ],
  });
  const common = {
    sessionKey: 'vector-session',
    endUser: endUserOf(input['end_user'] as JsonObject),
  };
  const starting = {
    ...common,
    ...(action['scope'] === undefined
      ? {}
      : { scope: action['scope'] as string[] }),
    ...(action['resource'] === undefined
      ? {}
      : { resource: action['resource'] as string }),
  };
  const identifier = action['identifier'] as string;
  const run = async (): Promise<FirstPartyResult> => {
    switch (action['type']) {
      case 'sign_in':
        return client.signIn.start({
          ...starting,
          ...(identifier === undefined ? {} : { identifier }),
        });
      case 'sign_in_with_password':
        return client.signInWithPassword({
          ...starting,
          identifier,
          password: action['password'] as string,
        });
      case 'register':
        return client.register.start({ ...starting, identifier });
      case 'reset':
        return client.reset.start({ ...starting, identifier });
      case 'answer':
        await client.signIn.start(common);
        return client.signIn.continue({ ...common, answer: answerOf(action) });
      default:
        throw new Error(`no action ${String(action['type'])}`);
    }
  };
  const jti = vi
    .spyOn(crypto, 'randomUUID')
    .mockReturnValue(input['jti'] as ReturnType<Crypto['randomUUID']>);
  try {
    const fixed = [input['code_verifier'], input['nonce']].filter(
      (value): value is string => value !== undefined
    );
    const result = await at(input['now'] as number, () =>
      withRandom(fixed, run)
    );
    if (
      (result.kind === 'step' && result.step.error === 'invalid_format') ||
      (result.kind === 'failed' && result.reason === 'invalid_input')
    ) {
      return { error: 'invalid_format' };
    }
  } catch (error) {
    if (!(error instanceof FirstPartyError)) throw error;
    return { error: error.code };
  } finally {
    jti.mockRestore();
  }
  const sent = requests.at(-1);
  if (
    sent === undefined ||
    requests.length !== (received === undefined ? 1 : 2)
  ) {
    throw new Error(`${requests.length} requests were sent`);
  }
  const [header, claims] = (sent.body.get('client_assertion') ?? '').split('.');
  const authentication = [
    'client_id',
    'client_assertion',
    'client_assertion_type',
  ];
  return {
    method: sent.method,
    content_type: sent.headers.get('content-type'),
    params: Object.fromEntries(
      [...sent.body].filter(([name]) => !authentication.includes(name))
    ),
    assertion: {
      typ: decodeSegment(header ?? '')['typ'],
      claims: decodeSegment(claims ?? ''),
    },
  };
}

/** first-party/challenge-response: what the SDK makes of one answer, and the handle it keeps. */
async function challengeResponse(input: JsonObject): Promise<JsonObject> {
  const issuer = input['issuer'] as string;
  const presented = input['auth_session'] as string | null;
  const totp = 'urn:qauth:ia:totp:v1-rc.0';
  const underWay: ChallengeReply = {
    status: 403,
    body: {
      error: 'insufficient_authorization',
      iss: issuer,
      auth_session: presented ?? EXAMPLE_HANDLE,
      interaction_type_required: totp,
      qauth_interaction_types_offered: [totp],
      qauth_interaction_params: { [totp]: { digits: 6 } },
    },
  };
  const { client, handle, redeemed, requests } = await firstPartyClient({
    issuer,
    replies: [
      ...(presented === null ? [] : [underWay]),
      {
        status: input['status'] as number,
        headers: input['headers'] as Record<string, string>,
        body: input['body'],
      },
    ],
  });
  const common = {
    sessionKey: 'vector-session',
    endUser: { peerAddress: '203.0.113.7' },
  };
  let result: FirstPartyResult;
  try {
    result = await client.signIn.start(common);
    if (presented !== null) {
      result = await client.signIn.continue({
        ...common,
        answer: { type: 'totp', code: '123456' },
      });
      if (requests.at(-1)?.body.get('auth_session') !== presented) {
        throw new Error('the round did not present the handle of the case');
      }
    }
  } catch (error) {
    if (!(error instanceof FirstPartyError)) throw error;
    if (redeemed() !== null || (await handle()) !== undefined) {
      throw new Error('a refused answer left something to act on', {
        cause: error,
      });
    }
    return {
      error: error.code,
      ...(error.oauthError === undefined
        ? {}
        : { oauth_error: error.oauthError }),
    };
  }
  const next = await handle();
  const session = next === undefined ? {} : { auth_session: next };
  switch (result.kind) {
    case 'tokens':
      return { outcome: 'code', authorization_code: redeemed(), ...session };
    case 'step':
      return {
        outcome: 'step',
        step: result.step as unknown as JsonObject,
        ...session,
      };
    case 'redirect_to_web':
      return { outcome: 'redirect_to_web', ...session };
    case 'failed': {
      const retryAfter = 'retryAfter' in result ? result.retryAfter : undefined;
      if ('resumable' in result && result.resumable !== (next !== undefined)) {
        throw new Error('resumable does not say whether the sign-in goes on');
      }
      return {
        outcome: result.reason,
        ...(retryAfter === undefined ? {} : { retry_after: retryAfter }),
        ...session,
      };
    }
  }
}

/** One function per claimed family, keyed by its id. */
export const adapters = {
  'client/id-token': idToken,
  'client/logout-token': logoutToken,
  'client/private-key-jwt': privateKeyJwt,
  'client/redirect-response': redirectResponse,
  'client/token-exchange-request': tokenExchangeRequest,
  'first-party/challenge-request': challengeRequest,
  'first-party/challenge-response': challengeResponse,
  'first-party/end-user-ip': endUserIpOf,
  'pkce/s256': pkceS256,
};
