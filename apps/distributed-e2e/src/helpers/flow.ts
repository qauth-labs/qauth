import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import {
  CookieJar,
  formBody,
  type HtmlForm,
  parseForms,
  refreshTarget,
} from './browser';
import { ISSUER } from './compose';
import {
  call,
  type Endpoint,
  excerpt,
  header,
  jsonObject,
  type Reply,
} from './http';
import { waitForMailedCode } from './mail';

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

/**
 * A client: one the developer created (`POST /api/clients`), one that
 * registered itself, or the seeded one.
 */
export interface Client {
  readonly clientId: string;
  /** Absent for a public client, which sends its `client_id` alone. */
  readonly clientSecret?: string;
}

/** A PKCE pair (RFC 7636), S256. */
export interface Pkce {
  readonly verifier: string;
  readonly challenge: string;
}

export function newPkce(): Pkce {
  const verifier = randomBytes(32).toString('base64url');
  return {
    verifier,
    challenge: createHash('sha256').update(verifier).digest('base64url'),
  };
}

function expectStatus(label: string, reply: Reply, expected: number): void {
  if (reply.status !== expected) {
    throw new Error(
      `${label} answered ${reply.status}, not ${expected}: ${excerpt(reply.text)}`
    );
  }
}

function stringField(
  label: string,
  body: Record<string, unknown>,
  name: string
): string {
  const value = body[name];
  if (typeof value !== 'string') {
    throw new Error(`${label}: no string "${name}" in ${JSON.stringify(body)}`);
  }
  return value;
}

function postJson(
  endpoint: Endpoint,
  path: string,
  body: unknown,
  token?: string
): Promise<Reply> {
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
 * The public client of `seed/clients.json`, seeded as the deployment starts
 * (`Deployment.start`): the operator lets it start a sign-up and get a
 * developer API token.
 */
const CLI_CLIENT: Client = { clientId: 'distributed-e2e-cli' };

/** The audience of the developer API. */
const DEVELOPER_AUDIENCE = 'urn:qauth:aud:developer:v1-rc.1';

/**
 * A new password account, made as a person makes one in a browser: a request
 * with `prompt=create`, then the address, the code mailed to it and the new
 * password, on the ceremony app's pages through `proxy`.
 *
 * The server mails at most ten codes an hour for one address the browser
 * comes from, so a suite makes one account and shares it.
 */
export async function newVerifiedAccount(
  proxy: Endpoint,
  mailUrl: string
): Promise<Account> {
  const account = {
    email: `distributed-e2e-${randomUUID()}@example.com`,
    password: `Distributed-${randomBytes(12).toString('base64url')}-7`,
  };
  await authorize({
    web: proxy,
    proxy,
    jar: new CookieJar(),
    client: CLI_CLIENT,
    account,
    parameters: { scope: 'openid', prompt: 'create' },
    mailedCode: () => waitForMailedCode(mailUrl, account.email),
  });
  return account;
}

/**
 * The developer's management token: the code flow of the seeded client, with
 * the developer API as the `resource` (RFC 8707), through `proxy`.
 */
export async function managementToken(
  proxy: Endpoint,
  account: Account
): Promise<string> {
  const authorization = await authorize({
    web: proxy,
    proxy,
    jar: new CookieJar(),
    client: CLI_CLIENT,
    account,
    parameters: {
      scope: 'openid qauth:developer:read qauth:developer:write',
      resource: DEVELOPER_AUDIENCE,
    },
  });
  const label = `POST /oauth/token (${CLI_CLIENT.clientId}) at ${proxy.name}`;
  const reply = await exchangeCode(proxy, CLI_CLIENT, authorization, {
    resource: DEVELOPER_AUDIENCE,
  });
  expectStatus(label, reply, 200);
  return stringField(label, jsonObject(label, reply), 'access_token');
}

/** `POST /api/clients`: a confidential client of the developer. */
export async function createClient(
  api: Endpoint,
  token: string,
  scopes: readonly string[] = SCOPE.split(' ')
): Promise<Client> {
  const label = `POST /api/clients at ${api.name}`;
  const reply = await postJson(
    api,
    '/api/clients',
    {
      name: 'Distributed deployment test',
      redirectUris: [REDIRECT_URI],
      scopes,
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

/**
 * `POST /oauth/register` (RFC 7591): a public client that registers itself, as
 * an MCP client does, or with a developer's `token` a client the developer owns.
 */
export async function registerClient(
  api: Endpoint,
  metadata: Readonly<Record<string, unknown>>,
  token?: string
): Promise<Client> {
  const label = `POST /oauth/register at ${api.name}`;
  const reply = await postJson(
    api,
    '/oauth/register',
    {
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_method: 'none',
      ...metadata,
    },
    token
  );
  expectStatus(label, reply, 201);
  return {
    clientId: stringField(label, jsonObject(label, reply), 'client_id'),
  };
}

/** A ceremony page the browser was shown, by the step it asks for. */
export type Page =
  | 'identifier'
  | 'password'
  | 'email_code'
  | 'new_password'
  | 'profile'
  | 'consent';

/** What the authorization endpoint sent the client, and what the browser saw on the way. */
export interface Authorization {
  readonly code: string;
  readonly pkce: Pkce;
  /** The `iss` of the authorization response (RFC 9207). */
  readonly iss: string | null;
  /** The pages shown, in order. Empty when the browser went straight back to the client. */
  readonly pages: readonly Page[];
  /** The HTML of the last consent page shown. */
  readonly consentPage?: string;
  /** Whether a password was asked for. */
  readonly signedIn: boolean;
  /** Whether a consent page was shown and allowed. */
  readonly consented: boolean;
  /** The requests the browser made. */
  readonly trail: readonly string[];
}

export interface AuthorizeOptions {
  /**
   * Where the auth server's own paths go: one web node, to say which node
   * served what, or the proxy, which picks one.
   */
  readonly web: Endpoint;
  /** Where the ceremony app's pages (`/ui/`) go: only the proxy routes to them. */
  readonly proxy: Endpoint;
  readonly jar: CookieJar;
  readonly client: Client;
  readonly account?: Account;
  /**
   * The code mailed to `account`'s address, for a sign-up (`prompt=create`),
   * whose new password is `account`'s. Without it, a page that asks for either
   * fails the flow.
   */
  readonly mailedCode?: () => Promise<string>;
  /** More parameters of the authorization request, or others in place of the usual ones. */
  readonly parameters?: Readonly<Record<string, string>>;
  /** Whether "Remember this decision" stays ticked on the consent page. Default true. */
  readonly remember?: boolean;
}

/** The step's URN, as a form of the ceremony page names it in `type`. */
const stepUrn = (step: Page): string => `urn:qauth:ia:${step}:v1-rc.0`;

/** The form of a page that answers `step`: its hidden `type` names the step. */
function stepForm(
  forms: readonly HtmlForm[],
  step: Page,
  has: (form: HtmlForm) => boolean
): HtmlForm | undefined {
  // A path form ("Not you?", "Forgot password?") names a step too, without its field.
  return forms.find(
    (form) =>
      form.inputs.some(
        (input) => input.name === 'type' && input.value === stepUrn(step)
      ) && has(form)
  );
}

const hasField = (name: string) => (form: HtmlForm) =>
  form.inputs.some((input) => input.name === name);

/** The page a person sees, and the form that answers it. */
function pageOf(
  html: string
): { readonly page: Page; readonly form: HtmlForm } | undefined {
  const forms = parseForms(html).filter((form) => form.method === 'post');
  const identifier = stepForm(forms, 'identifier', hasField('login_hint'));
  if (identifier) return { page: 'identifier', form: identifier };
  const password = stepForm(forms, 'password', hasField('password'));
  if (password) return { page: 'password', form: password };
  // The code page has a second form of the step, "Resend code", without the field.
  const code = stepForm(forms, 'email_code', hasField('otp'));
  if (code) return { page: 'email_code', form: code };
  const newPassword = stepForm(forms, 'new_password', hasField('new_password'));
  if (newPassword) return { page: 'new_password', form: newPassword };
  const profile = stepForm(forms, 'profile', (form) =>
    form.inputs.some((input) => input.name.startsWith('values.'))
  );
  if (profile) return { page: 'profile', form: profile };
  const consent = stepForm(forms, 'consent', (form) =>
    form.buttons.some(
      (button) => button.name === 'decision' && button.value === 'allow'
    )
  );
  return consent && { page: 'consent', form: consent };
}

/**
 * The most pages one authorization may show: the identifier, the mailed code,
 * the new password, the profile details and the consent of a sign-up; fewer
 * for a sign-in.
 */
const MAX_PAGES = 5;

/** What `account` types on a page that asks who the person is or signs them up. */
async function answerOf(
  page: Exclude<Page, 'consent'>,
  account: Account,
  mailedCode: AuthorizeOptions['mailedCode']
): Promise<Record<string, string>> {
  if (page === 'identifier') return { login_hint: account.email };
  if (page === 'password') return { password: account.password };
  if (mailedCode === undefined)
    throw new Error(`A sign-in was asked for the ${page} page`);
  // A new realm asks for a display name, which may stay empty.
  if (page === 'profile') return {};
  return page === 'email_code'
    ? { otp: await mailedCode() }
    : { new_password: account.password };
}

/**
 * The authorization code flow with PKCE, in the browser `jar`, as a browser
 * without JavaScript runs it: open the authorization endpoint, follow each
 * redirect, answer the ceremony app's pages with their own forms (sign in as
 * `account`, or sign it up, and allow the consent), follow the page the last answer leaves the
 * realm from, and stop at the client's redirect URI.
 *
 * The pages come through the proxy. The auth server's paths, which the forms
 * post to, go to `web`, as the proxy would send them to a web node. Without
 * `account`, a sign-in page fails the flow: the browser's session must carry it.
 */
export async function authorize(
  options: AuthorizeOptions
): Promise<Authorization> {
  const { web, proxy, jar } = options;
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
    ...options.parameters,
  });
  let url = new URL(`/oauth/authorize?${query}`, ISSUER);
  let body: URLSearchParams | undefined;
  let consentPage: string | undefined;
  const pages: Page[] = [];
  const trail: string[] = [];
  const seen = () => trail.join(' → ');

  for (let step = 0; step < 15; step++) {
    const method = body === undefined ? 'GET' : 'POST';
    const endpoint = url.pathname.startsWith('/ui/') ? proxy : web;
    const label = `${method} ${url.pathname} at ${endpoint.name}`;
    trail.push(`${method} ${url.pathname}`);
    const cookie = jar.header();
    const reply = await call(endpoint, `${url.pathname}${url.search}`, {
      method,
      headers: {
        accept: 'text/html',
        // What a browser says of a navigation; a form post names its origin.
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': step === 0 ? 'cross-site' : 'same-origin',
        ...(cookie === undefined ? {} : { cookie }),
        ...(body === undefined
          ? {}
          : {
              origin: ISSUER,
              'content-type': 'application/x-www-form-urlencoded',
            }),
      },
      ...(body === undefined ? {} : { body: body.toString() }),
    });
    jar.storeAll(reply.headers['set-cookie']);

    // The ceremony app counts each browser's page loads by its address, which
    // every browser of the suite shares: wait the window out, as it asks.
    if (reply.status === 429 && endpoint === proxy && method === 'GET') {
      await delay((Number(header(reply, 'retry-after')) || 60) * 1000);
      continue;
    }

    const redirect =
      reply.status >= 300 && reply.status < 400
        ? header(reply, 'location')
        : undefined;
    if (reply.status >= 300 && reply.status < 400 && redirect === undefined) {
      throw new Error(`${label} redirected with no Location`);
    }
    const target =
      redirect ??
      (reply.status === 200 ? refreshTarget(reply.text) : undefined);
    if (target !== undefined) {
      const next = new URL(target, url);
      body = undefined;
      if (next.href.startsWith(REDIRECT_URI)) {
        const error = next.searchParams.get('error');
        if (error !== null) {
          throw new Error(
            `The server sent the client error=${error} (${next.searchParams.get('error_description')}) after ${seen()}`
          );
        }
        if (next.searchParams.get('state') !== state) {
          throw new Error(
            `The redirect did not return the state: ${next.href}`
          );
        }
        const code = next.searchParams.get('code');
        if (code === null)
          throw new Error(`The redirect carries no code: ${next.href}`);
        return {
          code,
          pkce,
          iss: next.searchParams.get('iss'),
          pages,
          ...(consentPage === undefined ? {} : { consentPage }),
          signedIn: pages.includes('password'),
          consented: pages.includes('consent'),
          trail,
        };
      }
      if (next.origin !== ISSUER) {
        throw new Error(`${label} led off the realm's origin, to ${next.href}`);
      }
      url = next;
      continue;
    }

    if (reply.status !== 200) {
      throw new Error(
        `${label} answered ${reply.status} after ${seen()}: ${excerpt(reply.text)}`
      );
    }
    const shown = pageOf(reply.text);
    if (shown === undefined) {
      throw new Error(
        `${label} showed a page with neither a sign-in nor a consent form after ${seen()}: ${excerpt(reply.text)}`
      );
    }
    const { page, form } = shown;
    // A page shown twice means its first answer was refused.
    if (pages.includes(page) || pages.length >= MAX_PAGES) {
      throw new Error(
        `The ${page} page came back after ${seen()}: ${excerpt(reply.text)}`
      );
    }
    pages.push(page);
    if (page === 'consent') {
      consentPage = reply.text;
      const kept =
        options.remember === false
          ? {
              ...form,
              inputs: form.inputs.filter((input) => input.name !== 'remember'),
            }
          : form;
      body = formBody(kept, {}, { name: 'decision', value: 'allow' });
    } else {
      if (options.account === undefined) {
        throw new Error(
          `The browser was asked to sign in, though its session at ${web.name} should carry it, after ${seen()}`
        );
      }
      body = formBody(
        form,
        await answerOf(page, options.account, options.mailedCode)
      );
    }
    url = new URL(form.action || url.href, url);
    if (url.origin !== ISSUER) {
      throw new Error(
        `A form at ${endpoint.name} posts off the realm's origin, to ${url.href}`
      );
    }
  }
  throw new Error(`The authorization flow did not reach the client: ${seen()}`);
}

function basicAuthorization(clientId: string, clientSecret: string): string {
  // RFC 6749 §2.3.1: each part is form-urlencoded before it is joined.
  const encode = (value: string) =>
    encodeURIComponent(value).replace(/%20/g, '+');
  return `Basic ${Buffer.from(`${encode(clientId)}:${encode(clientSecret)}`).toString('base64')}`;
}

/** A token request as the client, the answer as it came. */
export function tokenRequest(
  endpoint: Endpoint,
  client: Client,
  parameters: Readonly<Record<string, string>>
): Promise<Reply> {
  const { clientId, clientSecret } = client;
  return call(endpoint, '/oauth/token', {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      ...(clientSecret === undefined
        ? {}
        : { authorization: basicAuthorization(clientId, clientSecret) }),
    },
    body: new URLSearchParams({
      ...parameters,
      ...(clientSecret === undefined ? { client_id: clientId } : {}),
    }).toString(),
  });
}

/** The code exchange (RFC 6749 §4.1.3, RFC 7636 §4.5), the answer as it came. */
export function exchangeCode(
  endpoint: Endpoint,
  client: Client,
  authorization: Authorization,
  parameters: Readonly<Record<string, string>> = {}
): Promise<Reply> {
  return tokenRequest(endpoint, client, {
    grant_type: 'authorization_code',
    code: authorization.code,
    redirect_uri: REDIRECT_URI,
    code_verifier: authorization.pkce.verifier,
    ...parameters,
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
export function pathOf(
  document: Record<string, unknown>,
  member: string
): string {
  const value = document[member];
  if (typeof value !== 'string' || !value.startsWith(`${ISSUER}/`)) {
    throw new Error(
      `Discovery's ${member} is not a URL under ${ISSUER}: ${String(value)}`
    );
  }
  const url = new URL(value);
  return `${url.pathname}${url.search}`;
}
