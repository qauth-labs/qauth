/**
 * TEST SUPPORT: an authorization server in memory, for the unit tests
 * (#598, #676). It serves its metadata and JWKS, records the authorization
 * requests `login.start` sends, and redeems codes at its token endpoint the
 * way QAuth does: PKCE S256 checked, the client authenticated, a code used
 * once, and an ID token, EdDSA unless told otherwise, with the request's
 * nonce. It rotates refresh
 * tokens and revokes the whole family when a used one comes back, revokes at
 * `/oauth/revoke`, exchanges tokens (RFC 8693), checks DPoP proofs and asks
 * for a nonce when told to, and signs back-channel logout tokens. A resource
 * server at {@link RESOURCE_URL} answers calls made with its access tokens.
 * Never shipped (tsconfig.npm.json leaves `src/testing/` out).
 */
import {
  base64url,
  calculateJwkThumbprint,
  type CryptoKey,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
  type JWTPayload,
  jwtVerify,
  SignJWT,
} from 'jose';

import { codeChallengeS256 } from '../lib/pkce.js';

export const ISSUER = 'https://as.example.com';
export const CLIENT_ID = 'client-0001';
export const CLIENT_SECRET = 'throwaway test client secret for the unit tests';
export const REDIRECT_URI = 'https://app.example.com/callback';
/** The resource server's API; it answers 200 with what it saw, or 401. */
export const RESOURCE_URL = 'https://rs.example.com/api/notes';
/** The audience a token exchange may narrow to; any other is `invalid_target`. */
export const EXCHANGE_AUDIENCE = 'https://api.example.com';
export const ACCESS_TOKEN_TYPE =
  'urn:ietf:params:oauth:token-type:access_token';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/** One call the client made. */
export interface RecordedCall {
  readonly url: string;
  readonly method: string;
  readonly headers: Headers;
  readonly body: string;
}

/** A code the fake server handed out, and what it was bound to. */
interface IssuedCode {
  readonly challenge: string;
  readonly nonce: string | undefined;
  readonly redirectUri: string;
  readonly resource: readonly string[];
  used: boolean;
}

/** A refresh token the fake server handed out. */
interface IssuedRefreshToken {
  readonly family: string;
  readonly jkt: string | undefined;
  used: boolean;
}

/** An access token the fake server handed out. */
interface IssuedAccessToken {
  readonly scope: string;
  readonly jkt: string | undefined;
  readonly expiresAt: number;
}

export interface FakeServerOptions {
  readonly issuer?: string;
  readonly issParameterSupported?: boolean;
  /** Changes to the ID token's claims (`undefined` removes one). */
  readonly idTokenClaims?: Readonly<Record<string, unknown>>;
  /** The algorithm of the server's key, which signs its ID and logout tokens. Default `EdDSA`. */
  readonly signingAlgorithm?: string;
  /** The public JWK a `private_key_jwt` client signs with. */
  readonly clientKey?: JWK;
  /** Extra metadata members, or members to drop (`undefined`). */
  readonly metadata?: Readonly<Record<string, unknown>>;
  /** The access tokens' `expires_in`, in seconds. Default 900. */
  readonly accessTokenSeconds?: number;
  /** How long a refresh takes, in milliseconds, so concurrent ones overlap. Default 0. */
  readonly refreshDelayMs?: number;
  /** The nonce the token endpoint asks DPoP proofs to carry (RFC 9449 §8). */
  readonly dpopNonce?: string;
  /** The nonce the resource server asks DPoP proofs to carry (RFC 9449 §9). */
  readonly resourceNonce?: string;
  /** Whether the token endpoint ignores DPoP proofs and issues Bearer tokens. */
  readonly ignoreDpop?: boolean;
}

/** The in-memory authorization server. */
export interface FakeServer {
  readonly issuer: string;
  /** Every call the client made, in order. */
  readonly calls: RecordedCall[];
  /** The `fetch` to hand `createClient`. */
  readonly fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** The authorization endpoint's answer to `authorizationUrl`: the callback URL, with `changes` to its parameters. */
  authorize(
    authorizationUrl: string,
    changes?: Readonly<Record<string, string | undefined>>
  ): Promise<string>;
  /** The token endpoint's next answer, in place of the normal one. */
  failNextToken(status: number, body: Readonly<Record<string, unknown>>): void;
  /** The token endpoint's calls with `grant_type` `grantType`. */
  tokenCalls(grantType: string): RecordedCall[];
  /** Whether the family of `refreshToken` was revoked (at `/oauth/revoke`, or by a replay). */
  familyRevoked(refreshToken: string): boolean;
  /** A back-channel logout token signed with the server's key: `claims` change the defaults (`undefined` removes one). */
  logoutToken(
    claims?: Readonly<Record<string, unknown>>,
    header?: Readonly<Record<string, unknown>>
  ): Promise<string>;
}

/** Create the server and its signing key. */
export async function createFakeServer(
  options: FakeServerOptions = {}
): Promise<FakeServer> {
  const issuer = options.issuer ?? ISSUER;
  const signingAlgorithm = options.signingAlgorithm ?? 'EdDSA';
  const { privateKey, publicKey } = await generateKeyPair(signingAlgorithm);
  const jwk = {
    ...(await exportJWK(publicKey)),
    kid: 'fake-server-key',
    alg: signingAlgorithm,
  };
  const metadata: Record<string, unknown> = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    end_session_endpoint: `${issuer}/oauth/end-session`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    authorization_response_iss_parameter_supported:
      options.issParameterSupported ?? true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: [signingAlgorithm],
    token_endpoint_auth_methods_supported: [
      'client_secret_basic',
      'client_secret_post',
      'private_key_jwt',
      'none',
    ],
  };
  for (const [name, value] of Object.entries(options.metadata ?? {})) {
    if (value === undefined) delete metadata[name];
    else metadata[name] = value;
  }
  const accessTokenSeconds = options.accessTokenSeconds ?? 900;
  const codes = new Map<string, IssuedCode>();
  const refreshTokens = new Map<string, IssuedRefreshToken>();
  const revokedFamilies = new Set<string>();
  const accessTokens = new Map<string, IssuedAccessToken>();
  const usedAssertions = new Set<string>();
  const usedProofs = new Set<string>();
  const calls: RecordedCall[] = [];
  let nextToken:
    | { status: number; body: Readonly<Record<string, unknown>> }
    | undefined;
  let counter = 0;
  let issued = 0;

  /** Whether the token request authenticates the client as its method says. */
  async function authenticated(
    body: URLSearchParams,
    headers: Headers
  ): Promise<boolean> {
    const basic = headers.get('authorization');
    if (basic !== null) {
      const decoded = atob(basic.replace(/^Basic /, ''));
      const [id, secret] = decoded
        .split(':')
        .map((part) => decodeURIComponent(part.replace(/\+/g, ' ')));
      return id === CLIENT_ID && secret === CLIENT_SECRET;
    }
    if (body.has('client_secret')) {
      return (
        body.get('client_id') === CLIENT_ID &&
        body.get('client_secret') === CLIENT_SECRET
      );
    }
    const assertion = body.get('client_assertion');
    if (assertion !== null) {
      if (options.clientKey === undefined) return false;
      const key = (await importJWK(
        options.clientKey,
        options.clientKey.alg
      )) as CryptoKey;
      let payload: JWTPayload;
      try {
        ({ payload } = await jwtVerify(assertion, key, {
          issuer: CLIENT_ID,
          subject: CLIENT_ID,
          audience: issuer,
          typ: 'client-authentication+jwt',
          requiredClaims: ['jti', 'exp', 'iat'],
        }));
      } catch {
        return false;
      }
      if (usedAssertions.has(payload.jti as string)) return false;
      usedAssertions.add(payload.jti as string);
      return (payload.exp as number) - (payload.iat as number) <= 60;
    }
    return body.get('client_id') === CLIENT_ID;
  }

  /**
   * The thumbprint of a valid DPoP proof for `method` and `url`, `undefined`
   * without one, or the refusal to answer with (RFC 9449 §4.3).
   */
  async function proofOf(
    headers: Headers,
    method: string,
    url: string,
    expected: { nonce?: string; accessToken?: string }
  ): Promise<{
    jkt?: string;
    refusal?: 'invalid_dpop_proof' | 'use_dpop_nonce';
  }> {
    const proof = headers.get('dpop');
    if (proof === null) return {};
    try {
      const header = decodeProtectedHeader(proof);
      if (
        header.typ !== 'dpop+jwt' ||
        header.jwk === undefined ||
        'd' in header.jwk
      ) {
        return { refusal: 'invalid_dpop_proof' };
      }
      const key = await importJWK(header.jwk, header.alg);
      const { payload } = await jwtVerify(proof, key, { typ: 'dpop+jwt' });
      const target = new URL(url);
      target.search = '';
      if (
        payload['htm'] !== method ||
        payload['htu'] !== target.href ||
        typeof payload.jti !== 'string' ||
        usedProofs.has(payload.jti) ||
        Math.abs((payload.iat ?? 0) - Date.now() / 1000) > 60
      ) {
        return { refusal: 'invalid_dpop_proof' };
      }
      if (expected.accessToken !== undefined) {
        const digest = new Uint8Array(
          await crypto.subtle.digest(
            'SHA-256',
            new TextEncoder().encode(expected.accessToken)
          )
        );
        if (payload['ath'] !== base64url.encode(digest))
          return { refusal: 'invalid_dpop_proof' };
      }
      if (expected.nonce !== undefined && payload['nonce'] !== expected.nonce) {
        return { refusal: 'use_dpop_nonce' };
      }
      usedProofs.add(payload.jti);
      return { jkt: await calculateJwkThumbprint(header.jwk) };
    } catch {
      return { refusal: 'invalid_dpop_proof' };
    }
  }

  /** The access and refresh tokens of a grant, bound to `jkt` when a proof came with it. */
  function issueTokens(
    family: string,
    scope: string,
    jkt: string | undefined
  ): Record<string, unknown> {
    issued += 1;
    const accessToken = `access-token-${issued}`;
    const refreshToken = `refresh-token-${issued}-${crypto.randomUUID()}`;
    accessTokens.set(accessToken, {
      scope,
      jkt,
      expiresAt: Math.floor(Date.now() / 1000) + accessTokenSeconds,
    });
    refreshTokens.set(refreshToken, { family, jkt, used: false });
    return {
      access_token: accessToken,
      token_type: jkt === undefined ? 'Bearer' : 'DPoP',
      expires_in: accessTokenSeconds,
      refresh_token: refreshToken,
      scope,
    };
  }

  async function refresh(
    body: URLSearchParams,
    jkt: string | undefined
  ): Promise<Response> {
    const presented = refreshTokens.get(body.get('refresh_token') ?? '');
    if (presented === undefined || revokedFamilies.has(presented.family)) {
      return Response.json({ error: 'invalid_grant' }, { status: 400 });
    }
    if (presented.jkt !== undefined && presented.jkt !== jkt) {
      return Response.json({ error: 'invalid_dpop_proof' }, { status: 400 });
    }
    if (presented.used) {
      // A used refresh token again: a replay. The whole family goes.
      revokedFamilies.add(presented.family);
      return Response.json({ error: 'invalid_grant' }, { status: 400 });
    }
    presented.used = true;
    if (options.refreshDelayMs !== undefined) {
      await new Promise((resolve) =>
        setTimeout(resolve, options.refreshDelayMs)
      );
    }
    return Response.json(
      issueTokens(presented.family, 'openid', presented.jkt)
    );
  }

  function exchange(body: URLSearchParams, jkt: string | undefined): Response {
    const subject = accessTokens.get(body.get('subject_token') ?? '');
    if (
      body.get('subject_token_type') !== ACCESS_TOKEN_TYPE ||
      subject === undefined
    ) {
      return Response.json({ error: 'invalid_request' }, { status: 400 });
    }
    if (subject.jkt !== undefined && subject.jkt !== jkt) {
      return Response.json({ error: 'invalid_dpop_proof' }, { status: 400 });
    }
    const targets = [...body.getAll('resource'), ...body.getAll('audience')];
    if (targets.some((target) => target !== EXCHANGE_AUDIENCE)) {
      return Response.json({ error: 'invalid_target' }, { status: 400 });
    }
    const held = subject.scope.split(' ');
    const requested = body.get('scope')?.split(' ') ?? held;
    if (requested.some((scope) => !held.includes(scope))) {
      return Response.json({ error: 'invalid_scope' }, { status: 400 });
    }
    issued += 1;
    const accessToken = `exchanged-token-${issued}`;
    accessTokens.set(accessToken, {
      scope: requested.join(' '),
      jkt,
      expiresAt: Math.floor(Date.now() / 1000) + 300,
    });
    return Response.json({
      access_token: accessToken,
      issued_token_type: ACCESS_TOKEN_TYPE,
      token_type: jkt === undefined ? 'Bearer' : 'DPoP',
      expires_in: 300,
      scope: requested.join(' '),
    });
  }

  async function token(
    body: URLSearchParams,
    headers: Headers
  ): Promise<Response> {
    if (nextToken !== undefined) {
      const answer = nextToken;
      nextToken = undefined;
      return Response.json(answer.body, { status: answer.status });
    }
    if (!(await authenticated(body, headers))) {
      return Response.json({ error: 'invalid_client' }, { status: 401 });
    }
    const endpoint = metadata['token_endpoint'] as string;
    const proof = options.ignoreDpop
      ? {}
      : await proofOf(headers, 'POST', endpoint, {
          ...(options.dpopNonce === undefined
            ? {}
            : { nonce: options.dpopNonce }),
        });
    if (proof.refusal !== undefined) {
      return Response.json(
        { error: proof.refusal },
        {
          status: 400,
          headers:
            proof.refusal === 'use_dpop_nonce' &&
            options.dpopNonce !== undefined
              ? { 'dpop-nonce': options.dpopNonce }
              : {},
        }
      );
    }
    const grantType = body.get('grant_type');
    if (grantType === 'refresh_token') return refresh(body, proof.jkt);
    if (grantType === TOKEN_EXCHANGE) return exchange(body, proof.jkt);
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    if (
      code === undefined ||
      code.used ||
      code.redirectUri !== (body.get('redirect_uri') ?? '') ||
      (await codeChallengeS256(verifier).catch(() => '')) !== code.challenge
    ) {
      return Response.json({ error: 'invalid_grant' }, { status: 400 });
    }
    code.used = true;
    const now = Math.floor(Date.now() / 1000);
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub: 'user-0001',
      aud: CLIENT_ID,
      iat: now,
      exp: now + 900,
      auth_time: now - 30,
      sid: 'session-0001',
      ...(code.nonce === undefined ? {} : { nonce: code.nonce }),
    };
    for (const [name, value] of Object.entries(options.idTokenClaims ?? {})) {
      if (value === undefined) delete claims[name];
      else claims[name] = value;
    }
    const idToken = await new SignJWT(claims)
      .setProtectedHeader({
        alg: signingAlgorithm,
        typ: 'JWT',
        kid: 'fake-server-key',
      })
      .sign(privateKey);
    return Response.json({
      ...issueTokens(crypto.randomUUID(), 'openid email', proof.jkt),
      ...(code.nonce === undefined ? {} : { id_token: idToken }),
    });
  }

  async function revoke(
    body: URLSearchParams,
    headers: Headers
  ): Promise<Response> {
    if (body.get('client_id') === CLIENT_ID && !body.has('client_secret')) {
      // A public client may not revoke here, as at QAuth.
      if (!body.has('client_assertion')) {
        return Response.json({ error: 'invalid_client' }, { status: 401 });
      }
    }
    if (!(await authenticated(body, headers))) {
      return Response.json({ error: 'invalid_client' }, { status: 401 });
    }
    const presented = refreshTokens.get(body.get('token') ?? '');
    if (presented !== undefined) revokedFamilies.add(presented.family);
    accessTokens.delete(body.get('token') ?? '');
    return new Response(null, { status: 200 });
  }

  /** The resource server: 200 with what it saw for a live token presented as issued, 401 otherwise. */
  async function resource(
    method: string,
    url: string,
    headers: Headers
  ): Promise<Response> {
    const [scheme, value] = (headers.get('authorization') ?? '').split(' ');
    const issuedToken = accessTokens.get(value ?? '');
    const unauthorized = (error: string, extra: Record<string, string> = {}) =>
      new Response(null, {
        status: 401,
        headers: {
          'www-authenticate': `${scheme ?? 'Bearer'} error="${error}"`,
          ...extra,
        },
      });
    if (
      issuedToken === undefined ||
      issuedToken.expiresAt <= Date.now() / 1000
    ) {
      return unauthorized('invalid_token');
    }
    if (issuedToken.jkt === undefined) {
      return scheme === 'Bearer'
        ? Response.json({ token: value, scheme })
        : unauthorized('invalid_token');
    }
    if (scheme !== 'DPoP') return unauthorized('invalid_token');
    const proof = await proofOf(headers, method, url, {
      accessToken: value ?? '',
      ...(options.resourceNonce === undefined
        ? {}
        : { nonce: options.resourceNonce }),
    });
    if (
      proof.refusal === 'use_dpop_nonce' &&
      options.resourceNonce !== undefined
    ) {
      return unauthorized('use_dpop_nonce', {
        'dpop-nonce': options.resourceNonce,
      });
    }
    if (proof.jkt !== issuedToken.jkt)
      return unauthorized('invalid_dpop_proof');
    return Response.json({ token: value, scheme });
  }

  return {
    issuer,
    calls,
    async fetch(input, init = {}) {
      const headers = new Headers(init.headers);
      const body = typeof init.body === 'string' ? init.body : '';
      const method = init.method ?? 'GET';
      calls.push({ url: input, method, headers, body });
      if (input === `${issuer}/.well-known/openid-configuration`)
        return Response.json(metadata);
      if (input === metadata['jwks_uri']) return Response.json({ keys: [jwk] });
      if (input === metadata['token_endpoint'] && method === 'POST') {
        return token(new URLSearchParams(body), headers);
      }
      if (input === metadata['revocation_endpoint'] && method === 'POST') {
        return revoke(new URLSearchParams(body), headers);
      }
      if (new URL(input).origin === new URL(RESOURCE_URL).origin) {
        return resource(method, input, headers);
      }
      return new Response('not found', { status: 404 });
    },
    async authorize(authorizationUrl, changes = {}) {
      const request = new URL(authorizationUrl).searchParams;
      counter += 1;
      const code = `code-${counter}-${crypto.randomUUID()}`;
      codes.set(code, {
        challenge: request.get('code_challenge') ?? '',
        nonce: request.get('nonce') ?? undefined,
        redirectUri: request.get('redirect_uri') ?? '',
        resource: request.getAll('resource'),
        used: false,
      });
      const callback = new URL(request.get('redirect_uri') ?? REDIRECT_URI);
      const params: Record<string, string | undefined> = {
        code,
        state: request.get('state') ?? undefined,
        iss: issuer,
        ...changes,
      };
      for (const [name, value] of Object.entries(params)) {
        if (value !== undefined) callback.searchParams.set(name, value);
      }
      return callback.href;
    },
    failNextToken(status, body) {
      nextToken = { status, body };
    },
    tokenCalls(grantType) {
      return calls.filter(
        (call) =>
          call.url === metadata['token_endpoint'] &&
          new URLSearchParams(call.body).get('grant_type') === grantType
      );
    },
    familyRevoked(refreshToken) {
      const presented = refreshTokens.get(refreshToken);
      return presented !== undefined && revokedFamilies.has(presented.family);
    },
    async logoutToken(claims = {}, header = {}) {
      const now = Math.floor(Date.now() / 1000);
      const payload: Record<string, unknown> = {
        iss: issuer,
        aud: CLIENT_ID,
        iat: now,
        exp: now + 120,
        jti: crypto.randomUUID(),
        events: { 'http://schemas.openid.net/event/backchannel-logout': {} },
        sub: 'user-0001',
        sid: 'session-0001',
      };
      for (const [name, value] of Object.entries(claims)) {
        if (value === undefined) delete payload[name];
        else payload[name] = value;
      }
      return new SignJWT(payload)
        .setProtectedHeader({
          alg: signingAlgorithm,
          typ: 'logout+jwt',
          kid: 'fake-server-key',
          ...header,
        })
        .sign(privateKey);
    },
  };
}

/** A browser request to `url`, carrying the cookie a `Set-Cookie` value sets. */
export function browserRequest(url: string, setCookie?: string): Request {
  const pair = setCookie?.split(';')[0];
  return new Request(
    url,
    pair === undefined ? {} : { headers: { cookie: pair } }
  );
}

/** The `name=value` pairs of `Set-Cookie` values, as a browser sends them back. */
export function cookieHeader(...setCookies: string[]): string {
  return setCookies.map((value) => value.split(';')[0]).join('; ');
}
