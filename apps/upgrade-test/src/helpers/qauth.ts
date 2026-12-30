import { randomBytes } from 'node:crypto';

import { expect } from 'vitest';

import { serverPath } from '../config';
import { CookieJar, formBody, parseForms } from './browser';
import {
  answerInteraction,
  type InteractionAccount,
  interactionIdOf,
} from './interaction';
import { waitForSignUpCode, waitForVerificationToken } from './mail';
import { createPkcePair, type PkcePair } from './pkce';

/**
 * The HTTP calls the upgrade test makes, written against what every release
 * since the first baseline answers. Each call checks its own status and fails
 * with the method, the path and the body the server sent, so a CI log names
 * the request that broke.
 *
 * Where releases differ, the helper accepts each release's answer. No
 * registration names the user it makes, so the user id comes from the
 * developer token's `sub`, never from the registration.
 *
 * The largest difference is #711, which removed the `/auth/register`,
 * `/auth/verify` and `/auth/login` routes. A baseline from before it has them
 * and has neither hosted sign-up nor a client that may get a developer token;
 * a server from after it answers them with 404. So {@link createAccount} and
 * {@link passwordLogin} try the old route first, and on its 404 use the hosted
 * steps with the client of `seed/clients.json`.
 */

/**
 * The public client of `seed/clients.json`, which the script seeds once a
 * server without the legacy routes is up: it may start a sign-up and get a
 * token for the developer API or the account API.
 */
const CLI_CLIENT = {
  clientId: 'upgrade-cli',
  /** Port 9 (discard) never answers: the test reads the redirect. */
  redirectUri: 'http://127.0.0.1:9/upgrade-test/cli-callback',
} as const;

/** The audience of the developer API. */
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

/** The audience of the account API. */
const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

/** A client the developer created through `POST /api/clients`. */
export interface CreatedClient {
  /** The row id, used in `/api/clients/:id` paths. */
  readonly id: string;
  /** The OAuth `client_id`. */
  readonly clientId: string;
  /** The plaintext secret, returned once at creation. */
  readonly clientSecret: string;
}

/** The answer of the token endpoint. */
export interface TokenSet {
  readonly accessToken: string;
  readonly refreshToken: string | undefined;
  readonly idToken: string | undefined;
  readonly scope: string | undefined;
}

/** A static API key, as `POST /api/clients/:id/api-keys` returned it. */
export interface CreatedApiKey {
  readonly id: string;
  readonly key: string;
  readonly prefix: string;
  readonly last4: string;
}

/** The first part of a body for a failure message; bodies can be whole HTML pages. */
function excerpt(text: string): string {
  return text.length > 600 ? `${text.slice(0, 600)}…` : text;
}

async function readJson(
  label: string,
  response: Response,
  expected: readonly number[]
): Promise<Record<string, unknown>> {
  const text = await response.text();
  expect(
    expected,
    `${label} answered ${response.status}: ${excerpt(text)}`
  ).toContain(response.status);
  if (text === '') return {};
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(
      `${label} answered ${response.status} with a body that is not JSON: ${excerpt(text)}`
    );
  }
  expect(
    typeof body === 'object' && body !== null && !Array.isArray(body),
    `${label}: ${excerpt(text)}`
  ).toBe(true);
  return body as Record<string, unknown>;
}

function stringField(
  label: string,
  body: Record<string, unknown>,
  name: string
): string {
  const value = body[name];
  expect(typeof value, `${label}: "${name}" in ${JSON.stringify(body)}`).toBe(
    'string'
  );
  return value as string;
}

function optionalString(
  body: Record<string, unknown>,
  name: string
): string | undefined {
  const value = body[name];
  return typeof value === 'string' ? value : undefined;
}

/** The claims of a JWT, read without verifying it: the server is the judge of validity. */
export function jwtClaims(token: string): Record<string, unknown> {
  const parts = token.split('.');
  expect(parts.length, 'a JWT has three parts').toBe(3);
  return JSON.parse(
    Buffer.from(parts[1] ?? '', 'base64url').toString('utf8')
  ) as Record<string, unknown>;
}

function basicAuthorization(clientId: string, clientSecret: string): string {
  // RFC 6749 §2.3.1: each part is form-urlencoded before it is joined.
  const encode = (value: string) =>
    encodeURIComponent(value).replace(/%20/g, '+');
  return `Basic ${Buffer.from(`${encode(clientId)}:${encode(clientSecret)}`).toString('base64')}`;
}

function postJson(
  baseUrl: string,
  path: string,
  body: unknown
): Promise<Response> {
  return fetch(serverPath(baseUrl, path), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/**
 * An authorization code of {@link CLI_CLIENT}, and the verifier that redeems
 * it.
 */
async function cliAuthorization(
  options: Pick<
    AuthorizeOptions,
    | 'baseUrl'
    | 'email'
    | 'password'
    | 'scope'
    | 'resource'
    | 'prompt'
    | 'mailedCode'
  >
): Promise<{ readonly code: string; readonly verifier: string }> {
  const pkce = createPkcePair();
  const { code } = await authorizeInBrowser({
    ...options,
    ...CLI_CLIENT,
    pkce,
    state: randomBytes(16).toString('base64url'),
    nonce: randomBytes(16).toString('base64url'),
  });
  return { code, verifier: pkce.verifier };
}

/**
 * A new password account with a verified address, made the way the server
 * offers.
 *
 * `POST /auth/register` answers 202, and the mailed link's token goes to
 * `POST /auth/verify` with the password, which every release that has the
 * route requires. From #711 on it answers 404: there, the hosted sign-up
 * (`prompt=create`) asks for the address, the mailed code and the password.
 */
export async function createAccount(
  baseUrl: string,
  mailUrl: string,
  email: string,
  password: string
): Promise<void> {
  const response = await postJson(baseUrl, '/auth/register', {
    email,
    password,
  });
  if (response.status === 404) {
    await response.body?.cancel();
    await cliAuthorization({
      baseUrl,
      email,
      password,
      scope: 'openid',
      prompt: 'create',
      mailedCode: () => waitForSignUpCode(mailUrl, email),
    });
    return;
  }
  await readJson('POST /auth/register', response, [202]);
  const token = await waitForVerificationToken(mailUrl, email);
  await readJson(
    'POST /auth/verify',
    await postJson(baseUrl, '/auth/verify', { token, password }),
    [200]
  );
}

/**
 * Sign in with the password, for the developer API's access token.
 *
 * `POST /auth/login` returns one. From #711 on it answers 404: there, the
 * token comes from the code flow of a client the operator listed for the
 * developer API, with that API as the `resource` (RFC 8707).
 */
export async function passwordLogin(
  baseUrl: string,
  email: string,
  password: string
): Promise<{ readonly accessToken: string; readonly userId: string }> {
  const response = await postJson(baseUrl, '/auth/login', { email, password });
  let accessToken: string;
  if (response.status === 404) {
    await response.body?.cancel();
    accessToken = await cliToken(baseUrl, email, password, {
      resource: DEVELOPER_AUDIENCE,
      scope: 'openid qauth:developer:read qauth:developer:write',
    });
  } else {
    const body = await readJson(
      `POST /auth/login as ${email}`,
      response,
      [200]
    );
    accessToken = stringField('POST /auth/login', body, 'access_token');
  }
  const sub = jwtClaims(accessToken)['sub'];
  expect(typeof sub, 'the developer token carries the user id as sub').toBe(
    'string'
  );
  return { accessToken, userId: sub as string };
}

/** The person's access token for one of QAuth's APIs, from the code flow of the seeded client. */
async function cliToken(
  baseUrl: string,
  email: string,
  password: string,
  api: { readonly resource: string; readonly scope: string }
): Promise<string> {
  const { code, verifier } = await cliAuthorization({
    baseUrl,
    email,
    password,
    ...api,
  });
  const label = `POST /oauth/token (${CLI_CLIENT.clientId}) as ${email}`;
  const exchanged = await fetch(serverPath(baseUrl, '/oauth/token'), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: CLI_CLIENT.redirectUri,
      code_verifier: verifier,
      client_id: CLI_CLIENT.clientId,
      resource: api.resource,
    }),
  });
  return tokenSet(label, await readJson(label, exchanged, [200])).accessToken;
}

/** `POST /api/clients`: a confidential client owned by the signed-in developer. */
export async function createClient(
  baseUrl: string,
  managementToken: string,
  client: {
    readonly name: string;
    readonly redirectUri: string;
    readonly scopes: readonly string[];
  }
): Promise<CreatedClient> {
  const response = await fetch(serverPath(baseUrl, '/api/clients'), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${managementToken}`,
    },
    body: JSON.stringify({
      name: client.name,
      redirectUris: [client.redirectUri],
      scopes: client.scopes,
      grantTypes: ['authorization_code', 'refresh_token'],
      tokenEndpointAuthMethod: 'client_secret_basic',
    }),
  });
  const body = await readJson('POST /api/clients', response, [201]);
  return {
    id: stringField('POST /api/clients', body, 'id'),
    clientId: stringField('POST /api/clients', body, 'clientId'),
    clientSecret: stringField('POST /api/clients', body, 'clientSecret'),
  };
}

/** The code the authorization endpoint sent back to the client. */
export interface AuthorizationResult {
  readonly code: string;
  /** Whether the person was asked for consent, and allowed, on the way. */
  readonly consented: boolean;
}

/** An authorization request, and the person who answers what it leads to. */
export interface AuthorizeOptions extends InteractionAccount {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scope: string;
  /** The resource server the token is for (RFC 8707). */
  readonly resource?: string;
  /** `create` asks for a sign-up. */
  readonly prompt?: string;
  readonly pkce: PkcePair;
  readonly state: string;
  readonly nonce: string;
}

/**
 * The authorization code flow with PKCE (RFC 7636), driven as a browser would:
 * follow each redirect, sign in, allow, and stop at the client's redirect URI.
 *
 * Where the server redirects decides how it is signed in to. A ceremony page
 * (`/ui/interaction/<id>`) is answered through the Interaction API
 * (`interaction.ts`). A release that renders its own pages is signed in to on
 * the page with a password field, and allowed on the page with a
 * `decision=allow` button.
 */
export async function authorizeInBrowser(
  options: AuthorizeOptions
): Promise<AuthorizationResult> {
  const jar = new CookieJar();
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: options.clientId,
    redirect_uri: options.redirectUri,
    scope: options.scope,
    state: options.state,
    nonce: options.nonce,
    code_challenge: options.pkce.challenge,
    code_challenge_method: options.pkce.method,
    ...(options.resource === undefined ? {} : { resource: options.resource }),
    ...(options.prompt === undefined ? {} : { prompt: options.prompt }),
  });
  let url = `${serverPath(options.baseUrl, '/oauth/authorize')}?${query}`;
  let method = 'GET';
  let body: URLSearchParams | undefined;
  let consented = false;
  let signedIn = false;
  const trail: string[] = [];

  for (let step = 0; step < 15; step++) {
    const label = `${method} ${new URL(url).pathname}`;
    trail.push(label);
    const response = await fetch(url, {
      method,
      redirect: 'manual',
      headers: {
        accept: 'text/html',
        ...(jar.header() ? { cookie: jar.header() } : {}),
        ...(body
          ? { 'content-type': 'application/x-www-form-urlencoded' }
          : {}),
      },
      body,
    });
    jar.storeFrom(response);

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      expect(location, `${label} redirected without a Location`).toBeTruthy();
      let next = new URL(location as string, url);
      // Signing in and consenting may be two interactions, one after the other.
      while (
        next.origin === new URL(url).origin &&
        interactionIdOf(next) !== undefined
      ) {
        const outcome = await answerInteraction(jar, next, options);
        trail.push(`interaction (${outcome.steps.join(', ')})`);
        expect(
          trail.length,
          `the server keeps asking: ${trail.join(' → ')}`
        ).toBeLessThan(15);
        consented ||= outcome.steps.includes('consent');
        next = outcome.location;
      }
      if (next.href.startsWith(options.redirectUri)) {
        const error = next.searchParams.get('error');
        expect(
          error,
          `the server sent the client error=${error} (${next.searchParams.get('error_description')}) after ${trail.join(' → ')}`
        ).toBeNull();
        expect(
          next.searchParams.get('state'),
          'the redirect returns the state'
        ).toBe(options.state);
        const code = next.searchParams.get('code');
        expect(code, `the redirect carries a code: ${next.href}`).toBeTruthy();
        return { code: code as string, consented };
      }
      url = next.href;
      method = 'GET';
      body = undefined;
      continue;
    }

    const text = await response.text();
    expect(
      response.status,
      `${label} after ${trail.join(' → ')}: ${excerpt(text)}`
    ).toBe(200);
    const forms = parseForms(text).filter((form) => form.method === 'post');
    const login = forms.find((form) =>
      form.inputs.some((input) => input.type === 'password')
    );
    const consent = forms.find((form) =>
      form.buttons.some(
        (button) => button.name === 'decision' && button.value === 'allow'
      )
    );
    if (login) {
      // A second sign-in page means the first password was refused. Submitting
      // it again would only count towards the account's lockout.
      expect(
        signedIn,
        `the sign-in was refused after ${trail.join(' → ')}: ${excerpt(text)}`
      ).toBe(false);
      signedIn = true;
      body = formBody(login, {
        email: options.email,
        password: options.password,
      });
      url = new URL(login.action || url, url).href;
    } else if (consent) {
      body = formBody(consent, {}, { name: 'decision', value: 'allow' });
      url = new URL(consent.action || url, url).href;
      consented = true;
    } else {
      throw new Error(
        `${label} showed a page with neither a sign-in nor a consent form after ${trail.join(' → ')}: ${excerpt(text)}`
      );
    }
    method = 'POST';
  }
  throw new Error(
    `The authorization flow did not reach the client: ${trail.join(' → ')}`
  );
}

function tokenRequest(
  baseUrl: string,
  client: { readonly clientId: string; readonly clientSecret: string },
  parameters: Record<string, string>
): Promise<Response> {
  return fetch(serverPath(baseUrl, '/oauth/token'), {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basicAuthorization(client.clientId, client.clientSecret),
    },
    body: new URLSearchParams(parameters),
  });
}

function tokenSet(label: string, body: Record<string, unknown>): TokenSet {
  return {
    accessToken: stringField(label, body, 'access_token'),
    refreshToken: optionalString(body, 'refresh_token'),
    idToken: optionalString(body, 'id_token'),
    scope: optionalString(body, 'scope'),
  };
}

/** Exchange an authorization code at the token endpoint (RFC 6749 §4.1.3, RFC 7636 §4.5). */
export async function exchangeCode(
  baseUrl: string,
  client: { readonly clientId: string; readonly clientSecret: string },
  code: string,
  redirectUri: string,
  verifier: string
): Promise<TokenSet> {
  const label = 'POST /oauth/token (authorization_code)';
  const response = await tokenRequest(baseUrl, client, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    code_verifier: verifier,
  });
  return tokenSet(label, await readJson(label, response, [200]));
}

/** Use a refresh token (RFC 6749 §6). */
export async function refresh(
  baseUrl: string,
  client: { readonly clientId: string; readonly clientSecret: string },
  refreshToken: string
): Promise<TokenSet> {
  const label = 'POST /oauth/token (refresh_token)';
  const response = await tokenRequest(baseUrl, client, {
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  });
  return tokenSet(label, await readJson(label, response, [200]));
}

/** The token endpoint's answer to a refresh token it must refuse: status and `error`. */
export async function refusedRefresh(
  baseUrl: string,
  client: { readonly clientId: string; readonly clientSecret: string },
  refreshToken: string
): Promise<{ readonly status: number; readonly error: unknown }> {
  const response = await tokenRequest(baseUrl, client, {
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
  });
  const text = await response.text();
  let error: unknown;
  try {
    error = (JSON.parse(text) as Record<string, unknown>)['error'];
  } catch {
    error = undefined;
  }
  return { status: response.status, error };
}

/** Token introspection (RFC 7662 §2), authenticated as the client. */
export async function introspect(
  baseUrl: string,
  client: { readonly clientId: string; readonly clientSecret: string },
  token: string
): Promise<Record<string, unknown>> {
  const response = await fetch(serverPath(baseUrl, '/oauth/introspect'), {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basicAuthorization(client.clientId, client.clientSecret),
    },
    body: new URLSearchParams({ token }),
  });
  return readJson('POST /oauth/introspect', response, [200]);
}

/**
 * The UserInfo endpoint with an access token (OIDC Core 1.0 §5.3). Its path is
 * read from discovery: releases serve it at `/oauth/userinfo`.
 */
export async function userinfo(
  baseUrl: string,
  accessToken: string
): Promise<Record<string, unknown>> {
  const discovery = await fetch(
    serverPath(baseUrl, '/.well-known/openid-configuration')
  );
  const metadata = await readJson(
    'GET /.well-known/openid-configuration',
    discovery,
    [200]
  );
  const endpoint = stringField('discovery', metadata, 'userinfo_endpoint');
  const response = await fetch(endpoint, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  return readJson(`GET ${new URL(endpoint).pathname}`, response, [200]);
}

/**
 * The person's consents. `GET /api/consents` lists them to the developer token
 * of {@link passwordLogin}. v0.4 removed it (#691) and answers 404: there, the
 * account API lists them, to a token for it that the seeded client gets.
 */
export async function listConsents(
  baseUrl: string,
  person: {
    readonly email: string;
    readonly password: string;
    /** The person's developer API token. */
    readonly accessToken: string;
  }
): Promise<
  ReadonlyArray<{
    readonly clientId: string;
    readonly scopes: readonly string[];
  }>
> {
  const old = await fetch(serverPath(baseUrl, '/api/consents'), {
    headers: { authorization: `Bearer ${person.accessToken}` },
  });
  if (old.status !== 404) {
    const body = await readJson('GET /api/consents', old, [200]);
    expect(
      Array.isArray(body['consents']),
      `GET /api/consents: ${JSON.stringify(body)}`
    ).toBe(true);
    return body['consents'] as { clientId: string; scopes: string[] }[];
  }
  await old.body?.cancel();
  const accountToken = await cliToken(baseUrl, person.email, person.password, {
    resource: ACCOUNT_AUDIENCE,
    scope: 'openid qauth:account:read',
  });
  const path = '/account/v1-rc.1/consents';
  const response = await fetch(serverPath(baseUrl, path), {
    headers: { authorization: `Bearer ${accountToken}` },
  });
  const body = await readJson(`GET ${path}`, response, [200]);
  expect(
    Array.isArray(body['items']),
    `GET ${path}: ${JSON.stringify(body)}`
  ).toBe(true);
  return (body['items'] as { client_id: string; scopes: string[] }[]).map(
    (item) => ({
      clientId: item.client_id,
      scopes: item.scopes,
    })
  );
}

/** `POST /api/clients/:id/api-keys`: a static API key for a development client. */
export async function createApiKey(
  baseUrl: string,
  managementToken: string,
  clientRowId: string,
  name: string
): Promise<CreatedApiKey> {
  const label = `POST /api/clients/${clientRowId}/api-keys`;
  const response = await fetch(
    serverPath(baseUrl, `/api/clients/${clientRowId}/api-keys`),
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${managementToken}`,
      },
      body: JSON.stringify({ name }),
    }
  );
  const body = await readJson(label, response, [201]);
  return {
    id: stringField(label, body, 'id'),
    key: stringField(label, body, 'key'),
    prefix: stringField(label, body, 'prefix'),
    last4: stringField(label, body, 'last4'),
  };
}

/** The client's API keys, as `GET /api/clients/:id/api-keys` lists them (masked). */
export async function listApiKeys(
  baseUrl: string,
  managementToken: string,
  clientRowId: string
): Promise<ReadonlyArray<Record<string, unknown>>> {
  const label = `GET /api/clients/${clientRowId}/api-keys`;
  const response = await fetch(
    serverPath(baseUrl, `/api/clients/${clientRowId}/api-keys`),
    {
      headers: { authorization: `Bearer ${managementToken}` },
    }
  );
  const body = await readJson(label, response, [200]);
  expect(
    Array.isArray(body['apiKeys']),
    `${label}: ${JSON.stringify(body)}`
  ).toBe(true);
  return body['apiKeys'] as Record<string, unknown>[];
}
