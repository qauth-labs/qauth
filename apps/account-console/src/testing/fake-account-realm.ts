/**
 * TEST SUPPORT: a realm in memory, for the account console's tests and its
 * browser checks (#684). It plays the two public APIs the console is a client
 * of, the way QAuth answers them:
 *
 * - OpenID Connect: discovery, JWKS, the authorization endpoint (it signs the
 *   person in at once: the sign-in ceremony is the realm's, not the
 *   console's), the token endpoint (PKCE S256, `private_key_jwt` with the
 *   console's key, Bearer tokens, refresh rotation), revocation and
 *   end-session.
 * - The account API, under `/account/v1-rc.1/` on the issuer's origin: every
 *   call must carry a live access token; a read answers at once, and a change
 *   answers the fresh-authentication challenge of ACC-02 (`401
 *   insufficient_user_authentication`, `max_age="300"`, RFC 9470 §3) while
 *   the token's sign-in is older than five minutes, as `account.password.change`
 *   and the other credential operations do. It reads each person's sign-in
 *   methods (`/sign-in-methods`) and changes their password
 *   (`/password/change`) as QAuth does (#685): a wrong current password, a
 *   new one too short or on its breach list, and, once changed, every
 *   refresh token of the person ended.
 *
 * It records every request it is sent. {@link FakeAccountRealm.handle} answers
 * a `Request`, so `checks/serve.mts` serves it over HTTP with Node alone.
 * Erasable TypeScript only, for Node's type stripping. Never shipped: nothing
 * under `src/testing/` is part of the console's build.
 */
import {
  base64url,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  jwtVerify,
  SignJWT,
} from 'jose';

/** The console's client id at the fake realm. */
export const FAKE_CLIENT_ID = 'account-console';
/** The signed-in person's account. */
export const PERSON_SUBJECT = '2f6b8a1c-3d4e-4f5a-8b6c-7d8e9f0a1b2c';
/** Another person of the realm. */
export const OTHER_SUBJECT = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d';
/** The person's name in the ID token. */
export const PERSON_NAME = 'Ada Lovelace';

/** The account API's prefix, on the issuer's origin. */
export const ACCOUNT_PREFIX = '/account/v1-rc.1/';

/** The trace id of the account API's problem answers. */
export const FAKE_TRACE_ID = '4c1d7e2a-9b3f-4a6e-8d5c-2f1e0a9b8c7d';

/** How recent a sign-in a change needs, in seconds: the account API's rule. */
const FRESH_SECONDS = 300;

/** Every person's password at the fake realm, until they change it. */
export const FAKE_PASSWORD = 'violet-anchor-meadow-41';

/** A password long enough that is on the fake realm's breach list. */
export const FAKE_LISTED_PASSWORD = 'qwertyuiopasdfghjkl';

/** The shortest new password the fake realm takes: QAuth's default policy. */
export const FAKE_MIN_LENGTH = 15;

/** When the person's password was set, until they change it: a fixed day, for the visual checks. */
export const FAKE_PASSWORD_SET_AT = '2026-08-14T17:02:45Z';

/** A person's sign-in methods, as the fake realm answers `/sign-in-methods`. */
export interface FakeSignInMethods {
  readonly password: {
    readonly set: boolean;
    readonly changedAt: string | null;
    readonly minLength: number;
    readonly maxLength: number;
  };
  readonly passkeys: { readonly count: number; readonly available: boolean };
  readonly totp: { readonly enabled: boolean };
  readonly recoveryCodes: { readonly remaining: number };
  readonly linkedAccounts: { readonly count: number };
  readonly hasContactAddress: boolean;
  readonly freshAuthenticationFactor: 'pop' | 'otp' | 'pwd';
}

/** Every person's sign-in methods until a test sets others: a password alone, passkeys offered. */
export const DEFAULT_SIGN_IN_METHODS: FakeSignInMethods = Object.freeze({
  password: {
    set: true,
    changedAt: FAKE_PASSWORD_SET_AT,
    minLength: FAKE_MIN_LENGTH,
    maxLength: 256,
  },
  passkeys: { count: 0, available: true },
  totp: { enabled: false },
  recoveryCodes: { remaining: 0 },
  linkedAccounts: { count: 0 },
  hasContactAddress: true,
  freshAuthenticationFactor: 'pwd',
});

/** One request the console sent. */
export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

/** A change the account API made. */
export interface PerformedChange {
  readonly subject: string;
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}

interface IssuedCode {
  readonly subject: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
  used: boolean;
}

interface IssuedToken {
  readonly subject: string;
  readonly authTime: number;
  readonly expiresAt: number;
}

export interface FakeAccountRealmOptions {
  /** The realm's issuer, its OpenID endpoints under it and the account API on its origin. */
  readonly issuer: string;
  /** The public JWK of the console's client key. */
  readonly clientKey: JWK;
  /**
   * How recent a sign-in a change needs, in seconds: five minutes, the
   * account API's rule, by default. The browser checks, which sign in once
   * and run for longer, give a longer one.
   */
  readonly freshSeconds?: number;
}

export interface FakeAccountRealm {
  /** Every request the console sent, in order. */
  readonly requests: RecordedRequest[];
  /** The `fetch` to hand the console. */
  readonly fetch: (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  /** Answer one request. */
  handle(request: Request): Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the console's callback URL. */
  authorize(authorizationUrl: string): string;
  /** Sign `subject` in at the next sign-ins. */
  signInAs(subject: string): void;
  /** Make the person's sign-in `seconds` older, as a change refuses past five minutes. */
  ageSignIn(seconds: number): void;
  /** Every token the realm issued: access, refresh and ID tokens. */
  readonly issuedTokens: () => readonly string[];
  /** The refresh tokens revoked so far. */
  readonly revokedTokens: () => readonly string[];
  /** The changes the account API made, in order. */
  readonly changes: () => readonly PerformedChange[];
  /** Make the account API answer every call `status` (default 503), or nothing at all (`unreachable`). */
  failAccountApi(options?: { readonly status?: number; readonly unreachable?: boolean }): void;
  /** Give `subject` these sign-in methods, from now on. */
  setSignInMethods(subject: string, methods: FakeSignInMethods): void;
  /** `subject`'s password now. */
  passwordOf(subject: string): string;
}

/** A private JWK and its public half, for the console's client. */
export async function createClientKeyPair(): Promise<{ privateJwk: JWK; publicJwk: JWK }> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const kid = 'account-console-test-key';
  return {
    privateJwk: { ...(await exportJWK(privateKey)), alg: 'ES256', kid },
    publicJwk: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
  };
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

const problem = (
  status: number,
  code: string,
  title: string,
  extra: Record<string, unknown> = {},
  headers: Record<string, string> = {}
) =>
  new Response(
    JSON.stringify({ type: 'about:blank', title, status, code, trace_id: FAKE_TRACE_ID, ...extra }),
    {
      status,
      headers: { 'content-type': 'application/problem+json', ...headers },
    }
  );

/** Create the realm and its signing key. */
export async function createFakeAccountRealm(
  options: FakeAccountRealmOptions
): Promise<FakeAccountRealm> {
  const { issuer } = options;
  const freshSeconds = options.freshSeconds ?? FRESH_SECONDS;
  const accountOrigin = new URL(issuer).origin;
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const signingJwk = { ...(await exportJWK(publicKey)), kid: 'fake-realm-key', alg: 'ES256' };
  const clientKey = (await importJWK(options.clientKey, 'ES256')) as CryptoKey;
  const metadata = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/end-session`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    authorization_response_iss_parameter_supported: true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
  };

  const requests: RecordedRequest[] = [];
  const codes = new Map<string, IssuedCode>();
  let nextSubject = PERSON_SUBJECT;
  const accessTokens = new Map<string, IssuedToken>();
  const refreshTokens = new Map<string, { subject: string; authTime: number; used: boolean }>();
  const usedAssertions = new Set<string>();
  const issued: string[] = [];
  const revoked: string[] = [];
  const changes: PerformedChange[] = [];
  const methodsOf = new Map<string, FakeSignInMethods>();
  const passwords = new Map<string, string>();
  const signInMethods = (subject: string) => methodsOf.get(subject) ?? DEFAULT_SIGN_IN_METHODS;
  const passwordOf = (subject: string) => passwords.get(subject) ?? FAKE_PASSWORD;
  let failure: { readonly status?: number; readonly unreachable?: boolean } | undefined;
  let counter = 0;

  /** Whether the request carries a valid assertion of the console's key. */
  async function clientAuthenticated(body: URLSearchParams): Promise<boolean> {
    const assertion = body.get('client_assertion');
    if (
      assertion === null ||
      body.get('client_assertion_type') !== 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    ) {
      return false;
    }
    try {
      const { payload } = await jwtVerify(assertion, clientKey, {
        issuer: FAKE_CLIENT_ID,
        subject: FAKE_CLIENT_ID,
        audience: issuer,
      });
      if (typeof payload.jti !== 'string' || usedAssertions.has(payload.jti)) return false;
      usedAssertions.add(payload.jti);
      return true;
    } catch {
      return false;
    }
  }

  function issueTokens(subject: string, authTime: number): Record<string, unknown> {
    counter += 1;
    const accessToken = `fake-access-token-${counter}-${crypto.randomUUID()}`;
    const refreshToken = `fake-refresh-token-${counter}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      subject,
      authTime,
      expiresAt: Math.floor(Date.now() / 1000) + 900,
    });
    refreshTokens.set(refreshToken, { subject, authTime, used: false });
    issued.push(accessToken, refreshToken);
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 900,
      refresh_token: refreshToken,
      scope: 'openid qauth:account:read qauth:account:write',
    };
  }

  async function token(text: string): Promise<Response> {
    const body = new URLSearchParams(text);
    if (!(await clientAuthenticated(body))) return json(401, { error: 'invalid_client' });
    if (body.get('grant_type') === 'refresh_token') {
      const presented = refreshTokens.get(body.get('refresh_token') ?? '');
      if (presented === undefined || presented.used) return json(400, { error: 'invalid_grant' });
      presented.used = true;
      return json(200, issueTokens(presented.subject, presented.authTime));
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
    );
    if (
      code === undefined ||
      code.used ||
      code.redirectUri !== body.get('redirect_uri') ||
      challenge !== code.challenge
    ) {
      return json(400, { error: 'invalid_grant' });
    }
    code.used = true;
    const now = Math.floor(Date.now() / 1000);
    const idToken = await new SignJWT({
      nonce: code.nonce,
      auth_time: now,
      sid: `fake-session-${counter}`,
      name: PERSON_NAME,
      amr: ['pwd'],
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'fake-realm-key' })
      .setIssuer(issuer)
      .setSubject(code.subject)
      .setAudience(FAKE_CLIENT_ID)
      .setIssuedAt(now)
      .setExpirationTime(now + 900)
      .sign(privateKey);
    issued.push(idToken);
    return json(200, { ...issueTokens(code.subject, now), id_token: idToken });
  }

  function authorize(authorizationUrl: string): string {
    const query = new URL(authorizationUrl).searchParams;
    counter += 1;
    const code = `fake-code-${counter}-${crypto.randomUUID()}`;
    const redirectUri = query.get('redirect_uri') ?? '';
    codes.set(code, {
      subject: nextSubject,
      challenge: query.get('code_challenge') ?? '',
      nonce: query.get('nonce') ?? '',
      redirectUri,
      used: false,
    });
    const callback = new URL(redirectUri);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state') ?? '');
    callback.searchParams.set('iss', issuer);
    return callback.href;
  }

  /** The account API: a live Bearer token, then a read at once or a change with a recent sign-in. */
  function account(request: Request, text: string): Response {
    if (failure !== undefined) {
      // What fetch does when nothing answers.
      if (failure.unreachable === true) throw new TypeError('fetch failed');
      return problem(failure.status ?? 503, 'service_unavailable', 'Service Unavailable');
    }
    const [scheme, accessToken] = (request.headers.get('authorization') ?? '').split(' ');
    const held = accessTokens.get(accessToken ?? '');
    if (scheme !== 'Bearer' || held === undefined || held.expiresAt <= Date.now() / 1000) {
      return problem(
        401,
        'invalid_token',
        'Unauthorized',
        {},
        {
          'www-authenticate': 'Bearer error="invalid_token"',
        }
      );
    }
    const path = new URL(request.url).pathname.slice(ACCOUNT_PREFIX.length - 1);
    if (request.method === 'GET' && path === '/profile') {
      return json(200, { sub: held.subject, name: PERSON_NAME });
    }
    if (request.method === 'GET' && path === '/sign-in-methods') {
      return json(200, signInMethods(held.subject), { 'cache-control': 'no-store' });
    }
    if (request.method === 'GET') return problem(404, 'not_found', 'Not Found');
    // The challenge comes before the body is read, as QAuth's guard runs first.
    if (Math.floor(Date.now() / 1000) - held.authTime > freshSeconds) {
      return problem(
        401,
        'insufficient_user_authentication',
        'Insufficient user authentication',
        { max_age: freshSeconds },
        {
          'www-authenticate': `Bearer error="insufficient_user_authentication", max_age="${freshSeconds}"`,
        }
      );
    }
    const body: unknown = text === '' ? undefined : JSON.parse(text);
    if (request.method === 'POST' && path === '/password/change') {
      return changePassword(held.subject, body);
    }
    changes.push({ subject: held.subject, method: request.method, path, body });
    return json(200, { changed: path });
  }

  /** `POST /password/change`, as QAuth answers it. */
  function changePassword(subject: string, body: unknown): Response {
    const { currentPassword, newPassword } = (body ?? {}) as Record<string, unknown>;
    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
      return problem(400, 'validation_error', 'Bad Request', {
        errors: [{ field: 'newPassword', reason: 'required' }],
      });
    }
    const methods = signInMethods(subject);
    if (!methods.password.set) return problem(404, 'not_found', 'Not Found');
    if (currentPassword !== passwordOf(subject)) {
      return problem(400, 'invalid_current_password', 'Bad Request');
    }
    const reasons = [
      ...([...newPassword].length < methods.password.minLength ? ['too_short'] : []),
      ...(newPassword === FAKE_LISTED_PASSWORD ? ['breached'] : []),
    ];
    if (reasons.length > 0) {
      return problem(422, 'weak_password', 'Unprocessable Content', { reasons });
    }
    passwords.set(subject, newPassword);
    methodsOf.set(subject, {
      ...methods,
      password: { ...methods.password, changedAt: new Date().toISOString() },
    });
    // Every refresh-token family of the person ends, the caller's own too.
    for (const token of refreshTokens.values()) {
      if (token.subject === subject) token.used = true;
    }
    changes.push({ subject, method: 'POST', path: '/password/change', body });
    return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });
  }

  async function handle(request: Request): Promise<Response> {
    const text = request.method === 'GET' || request.method === 'HEAD' ? '' : await request.text();
    requests.push({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: text,
    });
    const url = new URL(request.url);
    const href = `${url.origin}${url.pathname}`;
    if (url.origin === accountOrigin && url.pathname.startsWith(ACCOUNT_PREFIX)) {
      return account(request, text);
    }
    if (href === `${issuer}/.well-known/openid-configuration`) return json(200, metadata);
    if (href === metadata.jwks_uri) return json(200, { keys: [signingJwk] });
    if (href === metadata.authorization_endpoint && request.method === 'GET') {
      return new Response(null, { status: 302, headers: { location: authorize(request.url) } });
    }
    if (href === metadata.token_endpoint && request.method === 'POST') return token(text);
    if (href === metadata.revocation_endpoint && request.method === 'POST') {
      const body = new URLSearchParams(text);
      if (!(await clientAuthenticated(body))) return json(401, { error: 'invalid_client' });
      const presented = refreshTokens.get(body.get('token') ?? '');
      if (presented !== undefined) {
        presented.used = true;
        revoked.push(body.get('token') ?? '');
      }
      return new Response(null, { status: 200 });
    }
    if (href === metadata.end_session_endpoint && request.method === 'GET') {
      const back = url.searchParams.get('post_logout_redirect_uri');
      return back === null
        ? new Response('signed out', { status: 200 })
        : new Response(null, { status: 302, headers: { location: back } });
    }
    return new Response('not found', { status: 404 });
  }

  return {
    requests,
    fetch: (input, init) =>
      handle(input instanceof Request ? input : new Request(String(input), init)),
    handle,
    authorize,
    signInAs(subject) {
      nextSubject = subject;
    },
    ageSignIn(seconds) {
      for (const [held, value] of accessTokens) {
        accessTokens.set(held, { ...value, authTime: value.authTime - seconds });
      }
      for (const value of refreshTokens.values()) value.authTime -= seconds;
    },
    issuedTokens: () => [...issued],
    revokedTokens: () => [...revoked],
    changes: () => [...changes],
    failAccountApi(failOptions = {}) {
      failure = failOptions;
    },
    setSignInMethods(subject, methods) {
      methodsOf.set(subject, methods);
    },
    passwordOf,
  };
}
