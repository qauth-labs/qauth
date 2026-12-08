/**
 * TEST SUPPORT: an authorization server in memory, for the unit tests
 * (#598). It serves its metadata and JWKS, records the authorization
 * requests `login.start` sends, and redeems codes at its token endpoint the
 * way QAuth does: PKCE S256 checked, the client authenticated, a code used
 * once, and an EdDSA ID token with the request's nonce. Never shipped
 * (tsconfig.npm.json leaves `src/testing/` out).
 */
import {
  type CryptoKey,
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

export interface FakeServerOptions {
  readonly issuer?: string;
  readonly issParameterSupported?: boolean;
  /** Changes to the ID token's claims (`undefined` removes one). */
  readonly idTokenClaims?: Readonly<Record<string, unknown>>;
  /** The public JWK a `private_key_jwt` client signs with. */
  readonly clientKey?: JWK;
  /** Extra metadata members, or members to drop (`undefined`). */
  readonly metadata?: Readonly<Record<string, unknown>>;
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
}

/** Create the server and its signing key. */
export async function createFakeServer(options: FakeServerOptions = {}): Promise<FakeServer> {
  const issuer = options.issuer ?? ISSUER;
  const { privateKey, publicKey } = await generateKeyPair('EdDSA');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'fake-server-key', alg: 'EdDSA' };
  const metadata: Record<string, unknown> = {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    authorization_response_iss_parameter_supported: options.issParameterSupported ?? true,
    code_challenge_methods_supported: ['S256'],
    id_token_signing_alg_values_supported: ['EdDSA'],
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
  const codes = new Map<string, IssuedCode>();
  const usedAssertions = new Set<string>();
  const calls: RecordedCall[] = [];
  let nextToken: { status: number; body: Readonly<Record<string, unknown>> } | undefined;
  let counter = 0;

  /** Whether the token request authenticates the client as its method says. */
  async function authenticated(body: URLSearchParams, headers: Headers): Promise<boolean> {
    const basic = headers.get('authorization');
    if (basic !== null) {
      const decoded = atob(basic.replace(/^Basic /, ''));
      const [id, secret] = decoded
        .split(':')
        .map((part) => decodeURIComponent(part.replace(/\+/g, ' ')));
      return id === CLIENT_ID && secret === CLIENT_SECRET;
    }
    if (body.has('client_secret')) {
      return body.get('client_id') === CLIENT_ID && body.get('client_secret') === CLIENT_SECRET;
    }
    const assertion = body.get('client_assertion');
    if (assertion !== null) {
      if (options.clientKey === undefined) return false;
      const key = (await importJWK(options.clientKey, options.clientKey.alg)) as CryptoKey;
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

  async function token(body: URLSearchParams, headers: Headers): Promise<Response> {
    if (nextToken !== undefined) {
      const answer = nextToken;
      nextToken = undefined;
      return Response.json(answer.body, { status: answer.status });
    }
    if (!(await authenticated(body, headers))) {
      return Response.json({ error: 'invalid_client' }, { status: 401 });
    }
    const code = codes.get(body.get('code') ?? '');
    const verifier = body.get('code_verifier') ?? '';
    if (
      code === undefined ||
      code.used ||
      code.redirectUri !== body.get('redirect_uri') ||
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
      .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT', kid: 'fake-server-key' })
      .sign(privateKey);
    return Response.json({
      access_token: `access-token-${counter}`,
      token_type: 'Bearer',
      expires_in: 900,
      refresh_token: `refresh-token-${counter}`,
      scope: 'openid',
      ...(code.nonce === undefined ? {} : { id_token: idToken }),
    });
  }

  return {
    issuer,
    calls,
    async fetch(input, init = {}) {
      const headers = new Headers(init.headers);
      const body = typeof init.body === 'string' ? init.body : '';
      const method = init.method ?? 'GET';
      calls.push({ url: input, method, headers, body });
      if (input === `${issuer}/.well-known/openid-configuration`) return Response.json(metadata);
      if (input === metadata['jwks_uri']) return Response.json({ keys: [jwk] });
      if (input === metadata['token_endpoint'] && method === 'POST') {
        return token(new URLSearchParams(body), headers);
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
  };
}

/** A browser request to `url`, carrying the cookie a `Set-Cookie` value sets. */
export function browserRequest(url: string, setCookie?: string): Request {
  const pair = setCookie?.split(';')[0];
  return new Request(url, pair === undefined ? {} : { headers: { cookie: pair } });
}
