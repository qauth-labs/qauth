import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { CookieJar, formBody, parseForms } from './browser';
import { ISSUER } from './compose';
import { call, type Endpoint, excerpt, header, jsonObject, type Reply } from './http';
import { waitForVerificationToken } from './mail';

/**
 * The OAuth flows of the suites, as a developer, a person in a browser and a
 * client make them. Each call goes to the endpoint it is given: a node
 * directly, or the proxy.
 */

/** Where the client's redirect goes: no server listens there, the test reads the Location. */
export const REDIRECT_URI = 'http://127.0.0.1:9/distributed-e2e/callback';

/** The scopes the client asks for. */
export const SCOPE = 'openid profile email offline_access';

/** A password account, verified. */
export interface Account {
  readonly email: string;
  readonly password: string;
}

/** A client the developer created through `POST /api/clients`. */
export interface Client {
  readonly clientId: string;
  readonly clientSecret: string;
}

/** A PKCE pair (RFC 7636), S256. */
export interface Pkce {
  readonly verifier: string;
  readonly challenge: string;
}

export function newPkce(): Pkce {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

function expectStatus(label: string, reply: Reply, expected: number): void {
  if (reply.status !== expected) {
    throw new Error(`${label} answered ${reply.status}, not ${expected}: ${excerpt(reply.text)}`);
  }
}

function stringField(label: string, body: Record<string, unknown>, name: string): string {
  const value = body[name];
  if (typeof value !== 'string') {
    throw new Error(`${label}: no string "${name}" in ${JSON.stringify(body)}`);
  }
  return value;
}

function postJson(endpoint: Endpoint, path: string, body: unknown, token?: string): Promise<Reply> {
  return call(endpoint, path, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token === undefined ? {} : { authorization: `Bearer ${token}` }),
    },
    body: JSON.stringify(body),
  });
}

/**
 * A new password account, verified with the token of its verification mail:
 * `POST /auth/register`, then `POST /auth/verify`, both at `api`.
 */
export async function newVerifiedAccount(api: Endpoint, mailUrl: string): Promise<Account> {
  const account = {
    email: `distributed-e2e-${randomUUID()}@example.com`,
    password: `Distributed-${randomBytes(12).toString('base64url')}-7`,
  };
  expectStatus(
    `POST /auth/register at ${api.name}`,
    await postJson(api, '/auth/register', account),
    202
  );
  const token = await waitForVerificationToken(mailUrl, account.email);
  expectStatus(
    `POST /auth/verify at ${api.name}`,
    await postJson(api, '/auth/verify', { token, password: account.password }),
    200
  );
  return account;
}

/** `POST /auth/login`: the developer's management token. */
export async function managementToken(api: Endpoint, account: Account): Promise<string> {
  const label = `POST /auth/login at ${api.name}`;
  const reply = await postJson(api, '/auth/login', account);
  expectStatus(label, reply, 200);
  return stringField(label, jsonObject(label, reply), 'access_token');
}

/** `POST /api/clients`: a confidential client of the developer. */
export async function createClient(api: Endpoint, token: string): Promise<Client> {
  const label = `POST /api/clients at ${api.name}`;
  const reply = await postJson(
    api,
    '/api/clients',
    {
      name: 'Distributed deployment test',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPE.split(' '),
      grantTypes: ['authorization_code', 'refresh_token'],
      tokenEndpointAuthMethod: 'client_secret_basic',
    },
    token
  );
  expectStatus(label, reply, 201);
  const body = jsonObject(label, reply);
  return {
    clientId: stringField(label, body, 'clientId'),
    clientSecret: stringField(label, body, 'clientSecret'),
  };
}

/** What the authorization endpoint sent the client, and what the browser saw on the way. */
export interface Authorization {
  readonly code: string;
  readonly pkce: Pkce;
  /** Whether a sign-in page was shown. */
  readonly signedIn: boolean;
  /** Whether a consent page was shown and allowed. */
  readonly consented: boolean;
  /** The paths the browser went through. */
  readonly trail: readonly string[];
}

/**
 * The authorization code flow with PKCE, in the browser `jar`, at one web
 * node: follow each redirect at that node, sign in as `account` on a page
 * with a password field, allow on a page with a `decision=allow` button, and
 * stop at the client's redirect URI.
 *
 * A redirect to the realm's issuer origin is followed at `web`, as the proxy
 * would send it to a web node. Without `account`, a sign-in page fails the
 * flow: the browser's session must carry it.
 */
export async function authorize(options: {
  readonly web: Endpoint;
  readonly jar: CookieJar;
  readonly client: Client;
  readonly account?: Account;
}): Promise<Authorization> {
  const { web, jar } = options;
  const pkce = newPkce();
  const state = randomBytes(16).toString('base64url');
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: options.client.clientId,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
    state,
    nonce: randomBytes(16).toString('base64url'),
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
  });
  let url = new URL(`/oauth/authorize?${query}`, ISSUER);
  let method = 'GET';
  let body: URLSearchParams | undefined;
  let signedIn = false;
  let consented = false;
  const trail: string[] = [];

  for (let step = 0; step < 15; step++) {
    const label = `${method} ${url.pathname} at ${web.name}`;
    trail.push(`${method} ${url.pathname}`);
    const cookie = jar.header();
    const reply = await call(web, `${url.pathname}${url.search}`, {
      method,
      headers: {
        accept: 'text/html',
        ...(cookie === undefined ? {} : { cookie }),
        ...(body === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
      },
      ...(body === undefined ? {} : { body: body.toString() }),
    });
    const setCookie = reply.headers['set-cookie'];
    jar.storeAll(setCookie);

    if (reply.status >= 300 && reply.status < 400) {
      const location = header(reply, 'location');
      if (location === undefined) throw new Error(`${label} redirected with no Location`);
      const next = new URL(location, url);
      if (next.href.startsWith(REDIRECT_URI)) {
        const error = next.searchParams.get('error');
        if (error !== null) {
          throw new Error(
            `The server sent the client error=${error} (${next.searchParams.get('error_description')}) after ${trail.join(' → ')}`
          );
        }
        if (next.searchParams.get('state') !== state) {
          throw new Error(`The redirect did not return the state: ${next.href}`);
        }
        const code = next.searchParams.get('code');
        if (code === null) throw new Error(`The redirect carries no code: ${next.href}`);
        return { code, pkce, signedIn, consented, trail };
      }
      if (next.origin !== ISSUER) {
        throw new Error(`${label} redirected off the realm's origin, to ${next.href}`);
      }
      url = next;
      method = 'GET';
      body = undefined;
      continue;
    }

    if (reply.status !== 200) {
      throw new Error(
        `${label} answered ${reply.status} after ${trail.join(' → ')}: ${excerpt(reply.text)}`
      );
    }
    const forms = parseForms(reply.text).filter((form) => form.method === 'post');
    const login = forms.find((form) => form.inputs.some((input) => input.type === 'password'));
    const consent = forms.find((form) =>
      form.buttons.some((button) => button.name === 'decision' && button.value === 'allow')
    );
    if (login) {
      if (options.account === undefined) {
        throw new Error(
          `${web.name} asked the browser to sign in, though its session should carry it, after ${trail.join(' → ')}`
        );
      }
      // A second sign-in page means the first password was refused.
      if (signedIn) {
        throw new Error(
          `The sign-in was refused after ${trail.join(' → ')}: ${excerpt(reply.text)}`
        );
      }
      signedIn = true;
      body = formBody(login, { email: options.account.email, password: options.account.password });
      url = new URL(login.action || url.href, url);
    } else if (consent) {
      body = formBody(consent, {}, { name: 'decision', value: 'allow' });
      url = new URL(consent.action || url.href, url);
      consented = true;
    } else {
      throw new Error(
        `${label} showed a page with neither a sign-in nor a consent form after ${trail.join(' → ')}: ${excerpt(reply.text)}`
      );
    }
    if (url.origin !== ISSUER) {
      throw new Error(`A form at ${web.name} posts off the realm's origin, to ${url.href}`);
    }
    method = 'POST';
  }
  throw new Error(`The authorization flow did not reach the client: ${trail.join(' → ')}`);
}

function basicAuthorization(client: Client): string {
  // RFC 6749 §2.3.1: each part is form-urlencoded before it is joined.
  const encode = (value: string) => encodeURIComponent(value).replace(/%20/g, '+');
  return `Basic ${Buffer.from(`${encode(client.clientId)}:${encode(client.clientSecret)}`).toString('base64')}`;
}

/** A token request as the client, the answer as it came. */
export function tokenRequest(
  endpoint: Endpoint,
  client: Client,
  parameters: Readonly<Record<string, string>>
): Promise<Reply> {
  return call(endpoint, '/oauth/token', {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basicAuthorization(client),
    },
    body: new URLSearchParams(parameters).toString(),
  });
}

/** The code exchange (RFC 6749 §4.1.3, RFC 7636 §4.5), the answer as it came. */
export function exchangeCode(
  endpoint: Endpoint,
  client: Client,
  authorization: Authorization
): Promise<Reply> {
  return tokenRequest(endpoint, client, {
    grant_type: 'authorization_code',
    code: authorization.code,
    redirect_uri: REDIRECT_URI,
    code_verifier: authorization.pkce.verifier,
  });
}

/** The tokens of a token endpoint answer. */
export interface Tokens {
  readonly accessToken: string;
  readonly idToken: string;
  readonly refreshToken: string;
}

/** The tokens of a 200 token answer, or a failure naming what came instead. */
export function tokensOf(label: string, reply: Reply): Tokens {
  expectStatus(label, reply, 200);
  const body = jsonObject(label, reply);
  return {
    accessToken: stringField(label, body, 'access_token'),
    idToken: stringField(label, body, 'id_token'),
    refreshToken: stringField(label, body, 'refresh_token'),
  };
}

/** The realm's discovery document, as `endpoint` serves it. */
export async function discovery(endpoint: Endpoint): Promise<{
  readonly reply: Reply;
  readonly document: Record<string, unknown>;
}> {
  const label = `GET /.well-known/openid-configuration at ${endpoint.name}`;
  const reply = await call(endpoint, '/.well-known/openid-configuration');
  expectStatus(label, reply, 200);
  return { reply, document: jsonObject(label, reply) };
}

/** The path of an endpoint discovery names, which is a URL under the issuer. */
export function pathOf(document: Record<string, unknown>, member: string): string {
  const value = document[member];
  if (typeof value !== 'string' || !value.startsWith(`${ISSUER}/`)) {
    throw new Error(`Discovery's ${member} is not a URL under ${ISSUER}: ${String(value)}`);
  }
  const url = new URL(value);
  return `${url.pathname}${url.search}`;
}
