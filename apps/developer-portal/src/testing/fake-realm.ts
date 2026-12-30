/**
 * TEST SUPPORT: a realm in memory, for the developer portal's sign-in tests
 * and its browser checks (#710), after the account console's
 * (`apps/account-console/src/testing/fake-account-realm.ts`). It plays the
 * OpenID Connect endpoints the portal is a client of, the way QAuth answers
 * them: discovery, JWKS, the authorization endpoint (it signs the developer
 * in at once: the sign-in ceremony is the realm's, not the portal's), the
 * token endpoint (PKCE S256, `private_key_jwt` with the system client's key,
 * Bearer tokens, refresh rotation), revocation (RFC 7009: `200` for any token
 * once the client is authenticated) and end-session. For the flow test
 * console (#715) it also runs the code + PKCE flow of public test clients,
 * whose signed tokens it keeps apart from the system client's.
 *
 * It records every request it is sent and every token it issues.
 * {@link FakeRealm.handle} answers a `Request`, so `checks/serve.mts` serves
 * it over HTTP with Node alone. Erasable TypeScript only, for Node's type
 * stripping. Never shipped: nothing under `src/testing/` is part of the
 * portal's build.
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

/** The system client's id at the fake realm, the auth server's default. */
export const FAKE_CLIENT_ID = 'system';
/** The signed-in developer's account. */
export const DEVELOPER_SUBJECT = '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a01';
/** The developer's address in the ID token. */
export const DEVELOPER_EMAIL = 'developer@example.com';

/** One request the portal sent. */
export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string;
}

interface IssuedCode {
  /** The `client_id` of the authorization request. */
  readonly clientId: string;
  readonly challenge: string;
  readonly nonce: string;
  readonly redirectUri: string;
  readonly scope: string;
  used: boolean;
}

export interface FakeRealmOptions {
  /** The realm's issuer, its OpenID endpoints under it. */
  readonly issuer: string;
  /** The public JWK of the system client's key: the one its row holds. */
  readonly clientKey: JWK;
  /** The system client's id. Default {@link FAKE_CLIENT_ID}. */
  readonly clientId?: string;
  /** How long an access token lives, in seconds. Default 900. */
  readonly accessTokenSeconds?: number;
  /** Members of the discovery document to leave out. */
  readonly withoutMetadata?: readonly string[];
  /**
   * The redirect URIs the client's row lists: the authorization endpoint
   * refuses any other with a 400, as QAuth does. Any by default.
   */
  readonly redirectUris?: readonly string[];
  /**
   * The `client_id`s of public clients a developer tests with the flow test
   * console (#715): the realm runs the code + PKCE flow for them with no
   * client authentication, and issues them signed JWTs. Their tokens are
   * {@link FakeRealm.issuedTestTokens}, apart from the system client's.
   */
  readonly testClients?: readonly string[];
  /**
   * Whether the realm offers sign-up (#711): discovery's
   * `prompt_values_supported` lists `create` only then, and the authorization
   * endpoint refuses `prompt=create` otherwise. Default false, as QAuth's
   * `accounts.allowSignUp`.
   */
  readonly signUp?: boolean;
}

export interface FakeRealm {
  /** Every request the portal sent, in order. */
  readonly requests: RecordedRequest[];
  /** The `fetch` to hand the portal. */
  readonly fetch: (
    input: string | URL | Request,
    init?: RequestInit
  ) => Promise<Response>;
  /** Answer one request. */
  handle(request: Request): Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the portal's callback URL. */
  authorize(authorizationUrl: string): string;
  /** Every token the realm issued the system client: access, refresh and ID tokens. */
  readonly issuedTokens: () => readonly string[];
  /** Every token the realm issued a test client of {@link FakeRealmOptions.testClients}. */
  readonly issuedTestTokens: () => readonly string[];
  /** The refresh tokens revoked so far. */
  readonly revokedTokens: () => readonly string[];
  /** The subject of a live access token, or `undefined`. */
  liveAccessToken(token: string): string | undefined;
  /** Refuse every refresh token issued so far, as a revocation elsewhere would. */
  refuseRefreshTokens(): void;
  /** The end-session requests the browser made, by their query. */
  readonly endSessions: () => readonly URLSearchParams[];
}

/** A private JWK and its public half, for the system client. */
export async function createClientKeyPair(): Promise<{
  privateJwk: JWK;
  publicJwk: JWK;
}> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const kid = 'developer-portal-test-key';
  return {
    privateJwk: { ...(await exportJWK(privateKey)), alg: 'ES256', kid },
    publicJwk: { ...(await exportJWK(publicKey)), alg: 'ES256', kid },
  };
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });

/** Create the realm and its signing key. */
export async function createFakeRealm(
  options: FakeRealmOptions
): Promise<FakeRealm> {
  const { issuer } = options;
  const clientId = options.clientId ?? FAKE_CLIENT_ID;
  const accessTokenSeconds = options.accessTokenSeconds ?? 900;
  const { privateKey, publicKey } = await generateKeyPair('ES256');
  const signingJwk = {
    ...(await exportJWK(publicKey)),
    kid: 'fake-realm-key',
    alg: 'ES256',
  };
  const clientKey = (await importJWK(options.clientKey, 'ES256')) as CryptoKey;
  const metadata: Record<string, unknown> = {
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
    prompt_values_supported: [
      'none',
      'login',
      'consent',
      'select_account',
      ...(options.signUp === true ? ['create'] : []),
    ],
  };
  for (const member of options.withoutMetadata ?? []) delete metadata[member];

  const requests: RecordedRequest[] = [];
  const codes = new Map<string, IssuedCode>();
  const accessTokens = new Map<
    string,
    { subject: string; expiresAt: number }
  >();
  const refreshTokens = new Map<
    string,
    { subject: string; scope: string; used: boolean }
  >();
  const usedAssertions = new Set<string>();
  const issued: string[] = [];
  const testClients = new Set(options.testClients ?? []);
  const testIssued: string[] = [];
  const revoked: string[] = [];
  const endSessions: URLSearchParams[] = [];
  let counter = 0;

  /** Whether the request carries a valid assertion of the system client's key. */
  async function clientAuthenticated(body: URLSearchParams): Promise<boolean> {
    const assertion = body.get('client_assertion');
    if (
      assertion === null ||
      body.get('client_assertion_type') !==
        'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    ) {
      return false;
    }
    try {
      const { payload } = await jwtVerify(assertion, clientKey, {
        issuer: clientId,
        subject: clientId,
        audience: issuer,
      });
      if (typeof payload.jti !== 'string' || usedAssertions.has(payload.jti))
        return false;
      usedAssertions.add(payload.jti);
      return true;
    } catch {
      return false;
    }
  }

  function issueTokens(
    subject: string,
    scope: string
  ): Record<string, unknown> {
    counter += 1;
    const accessToken = `fake-access-token-${counter}-${crypto.randomUUID()}`;
    const refreshToken = `fake-refresh-token-${counter}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      subject,
      expiresAt: Math.floor(Date.now() / 1000) + accessTokenSeconds,
    });
    refreshTokens.set(refreshToken, { subject, scope, used: false });
    issued.push(accessToken, refreshToken);
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: accessTokenSeconds,
      refresh_token: refreshToken,
      scope,
    };
  }

  /** A code + PKCE exchange of a public test client: a signed access token and ID token. */
  async function testToken(body: URLSearchParams): Promise<Response> {
    const testClient = body.get('client_id') ?? '';
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(verifier)
        )
      )
    );
    if (
      body.get('grant_type') !== 'authorization_code' ||
      code === undefined ||
      code.used ||
      code.clientId !== testClient ||
      code.redirectUri !== body.get('redirect_uri') ||
      challenge !== code.challenge
    ) {
      return json(400, { error: 'invalid_grant' });
    }
    code.used = true;
    const now = Math.floor(Date.now() / 1000);
    const sign = (
      claims: Record<string, unknown>,
      audience: string,
      typ: string
    ) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: 'ES256', typ, kid: 'fake-realm-key' })
        .setIssuer(issuer)
        .setSubject(DEVELOPER_SUBJECT)
        .setAudience(audience)
        .setIssuedAt(now)
        .setExpirationTime(now + accessTokenSeconds)
        .setJti(crypto.randomUUID())
        .sign(privateKey);
    const accessToken = await sign(
      { client_id: testClient, scope: code.scope },
      `${issuer}/userinfo`,
      'at+jwt'
    );
    testIssued.push(accessToken);
    const scopes = code.scope.split(' ');
    const idToken = scopes.includes('openid')
      ? await sign({ auth_time: now, amr: ['pwd'] }, testClient, 'JWT')
      : undefined;
    if (idToken !== undefined) testIssued.push(idToken);
    return json(200, {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: accessTokenSeconds,
      scope: code.scope,
      ...(idToken === undefined ? {} : { id_token: idToken }),
    });
  }

  async function token(text: string): Promise<Response> {
    const body = new URLSearchParams(text);
    if (
      body.get('client_assertion') === null &&
      testClients.has(body.get('client_id') ?? '')
    ) {
      return testToken(body);
    }
    if (!(await clientAuthenticated(body)))
      return json(401, { error: 'invalid_client' });
    if (body.get('grant_type') === 'refresh_token') {
      const presented = refreshTokens.get(body.get('refresh_token') ?? '');
      if (presented === undefined || presented.used)
        return json(400, { error: 'invalid_grant' });
      presented.used = true;
      return json(200, issueTokens(presented.subject, presented.scope));
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    const challenge = base64url.encode(
      new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          new TextEncoder().encode(verifier)
        )
      )
    );
    if (
      code === undefined ||
      code.used ||
      // A test client's code is never the system client's.
      testClients.has(code.clientId) ||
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
      email: DEVELOPER_EMAIL,
      amr: ['pwd'],
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', kid: 'fake-realm-key' })
      .setIssuer(issuer)
      .setSubject(DEVELOPER_SUBJECT)
      .setAudience(clientId)
      .setIssuedAt(now)
      .setExpirationTime(now + 900)
      .sign(privateKey);
    issued.push(idToken);
    return json(200, {
      ...issueTokens(DEVELOPER_SUBJECT, code.scope),
      id_token: idToken,
    });
  }

  function authorize(authorizationUrl: string): string {
    const query = new URL(authorizationUrl).searchParams;
    counter += 1;
    const code = `fake-code-${counter}-${crypto.randomUUID()}`;
    const redirectUri = query.get('redirect_uri') ?? '';
    codes.set(code, {
      clientId: query.get('client_id') ?? '',
      challenge: query.get('code_challenge') ?? '',
      nonce: query.get('nonce') ?? '',
      redirectUri,
      scope: query.get('scope') ?? '',
      used: false,
    });
    const callback = new URL(redirectUri);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state') ?? '');
    callback.searchParams.set('iss', issuer);
    return callback.href;
  }

  async function handle(request: Request): Promise<Response> {
    const text =
      request.method === 'GET' || request.method === 'HEAD'
        ? ''
        : await request.text();
    requests.push({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body: text,
    });
    const url = new URL(request.url);
    const href = `${url.origin}${url.pathname}`;
    if (href === `${issuer}/.well-known/openid-configuration`)
      return json(200, metadata);
    if (href === metadata['jwks_uri']) return json(200, { keys: [signingJwk] });
    if (
      href === metadata['authorization_endpoint'] &&
      request.method === 'GET'
    ) {
      const redirectUri = url.searchParams.get('redirect_uri') ?? '';
      if (
        options.redirectUris !== undefined &&
        !options.redirectUris.includes(redirectUri)
      ) {
        return json(400, {
          error: 'invalid_request',
          error_description: 'unregistered redirect_uri',
        });
      }
      if (url.searchParams.get('prompt') === 'none') {
        // No browser session reaches the realm in memory: a request that
        // would show no page is answered login_required on the callback.
        const callback = new URL(redirectUri);
        callback.searchParams.set('error', 'login_required');
        callback.searchParams.set('state', url.searchParams.get('state') ?? '');
        callback.searchParams.set('iss', issuer);
        return new Response(null, {
          status: 302,
          headers: { location: callback.href },
        });
      }
      if (
        url.searchParams.get('prompt') === 'create' &&
        options.signUp !== true
      ) {
        const callback = new URL(redirectUri);
        callback.searchParams.set('error', 'invalid_request');
        callback.searchParams.set('state', url.searchParams.get('state') ?? '');
        callback.searchParams.set('iss', issuer);
        return new Response(null, {
          status: 302,
          headers: { location: callback.href },
        });
      }
      return new Response(null, {
        status: 302,
        headers: { location: authorize(request.url) },
      });
    }
    if (href === metadata['token_endpoint'] && request.method === 'POST')
      return token(text);
    if (href === metadata['revocation_endpoint'] && request.method === 'POST') {
      const body = new URLSearchParams(text);
      if (!(await clientAuthenticated(body)))
        return json(401, { error: 'invalid_client' });
      const presented = refreshTokens.get(body.get('token') ?? '');
      if (presented !== undefined) {
        presented.used = true;
        revoked.push(body.get('token') ?? '');
      }
      return new Response(null, { status: 200 });
    }
    if (href === metadata['end_session_endpoint'] && request.method === 'GET') {
      endSessions.push(url.searchParams);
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
      handle(
        input instanceof Request ? input : new Request(String(input), init)
      ),
    handle,
    authorize,
    issuedTokens: () => [...issued],
    issuedTestTokens: () => [...testIssued],
    revokedTokens: () => [...revoked],
    liveAccessToken(presented) {
      const held = accessTokens.get(presented);
      return held !== undefined && held.expiresAt > Date.now() / 1000
        ? held.subject
        : undefined;
    },
    refuseRefreshTokens() {
      for (const value of refreshTokens.values()) value.used = true;
    },
    endSessions: () => [...endSessions],
  };
}
