import { readFileSync } from 'node:fs';

import { decodeJwt, type JWK, type JWTPayload } from 'jose';
import { expect } from 'vitest';

import { authorityTreeConfig } from '../config';
import { type AuthorizationResponse, Browser } from '../helpers/browser';
import { clientAssertion } from '../helpers/client-assertion';
import { dpopProof, sendWithProof } from '../helpers/dpop';
import { expectOAuthError } from '../helpers/error-shape';
import {
  call,
  type Operation,
  operationUrl,
  parseOperation,
} from '../helpers/operations';
import { type SigningKey, signingKeyOf } from '../helpers/signing-key';
import {
  accessTokenHash,
  spawnAssertion,
  type SpawnAssertionParts,
} from '../helpers/spawn-assertion';
import { LEAD, type TreeClient } from './authority-tree-clients';
import {
  type AuthorizationRequest,
  authorizationRequest,
  readTokenResponse,
  type SignedInBrowser,
  type TokenResponse,
} from './authorization';
import { signInAccount } from './users';

/**
 * Agents of the server with the Authority Tree on, acting as their programs do:
 * a person allows a root, and an agent refreshes, narrows or hands on what it
 * got, each time with a client assertion and a DPoP proof.
 *
 * The suite's own copy of the contract, as in `helpers/`: the grant, the token
 * type and the type of the rights are written out, so that a server that changes
 * one fails here.
 */

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

/** The `type` of the one kind of `authorization_details` the server takes. */
export const AGENT_TASK_TYPE = 'https://schemas.qauth.dev/agent-task/v1-rc.0';

/** One object of `authorization_details`. */
export type Rights = Readonly<Record<string, unknown>>;

/** The right to do `actions` at `locations`. */
export const rights = (
  locations: readonly string[],
  actions: readonly string[]
): Rights => ({ type: AGENT_TASK_TYPE, locations, actions });

type Form = Readonly<Record<string, string>>;

let clientKeys: Record<string, JWK> | undefined;

/** The key `client` signs its assertions with, as the start-up script made it for this run. */
export async function keyOfClient({ id }: TreeClient): Promise<SigningKey> {
  clientKeys ??= JSON.parse(
    readFileSync(authorityTreeConfig().keysFile, 'utf8')
  ) as Record<string, JWK>;
  const key = clientKeys[id];
  if (key === undefined)
    throw new Error(
      `QAUTH_WIRE_AUTHORITY_TREE_KEYS_FILE has no key of the client ${id}`
    );
  return signingKeyOf(key);
}

/** How a request proves who sends it. */
export interface RequestProofs {
  /** The DPoP key it proves; it carries no proof without one. */
  readonly key?: SigningKey;
  /** What the client authenticates with, in place of a new client assertion. */
  readonly credential?: {
    readonly form?: Form;
    readonly headers?: Form;
  };
}

/** Post `form` to `operation` as `client`. */
export async function postAs(
  operation: Operation,
  client: TreeClient,
  form: Form,
  { key, credential }: RequestProofs = {}
): Promise<Response> {
  const { baseUrl } = authorityTreeConfig();
  const signer = await keyOfClient(client);
  const send = async (proof?: string): Promise<Response> => {
    const sent = credential ?? {
      form: await clientAssertion({
        clientId: client.id,
        key: signer,
        issuer: baseUrl,
      }),
    };
    return call(operation, {
      baseUrl,
      headers: {
        ...sent.headers,
        ...(proof === undefined ? {} : { dpop: proof }),
      },
      form: { ...form, ...sent.form },
    });
  };
  if (key === undefined) return send();
  return sendWithProof(
    key,
    { method: 'POST', url: operationUrl(operation, undefined, baseUrl) },
    send
  );
}

/** Ask the token endpoint for a token, as `client`. */
export const requestToken = (
  client: TreeClient,
  form: Form,
  proofs?: RequestProofs
): Promise<Response> => postAs('POST /oauth/token', client, form, proofs);

/** A token an agent got, and the key it is bound to. */
export interface TreeToken {
  readonly client: TreeClient;
  readonly key: SigningKey;
  readonly tokens: TokenResponse;
  /**
   * What the access token says, read without a check of its signature. Only a
   * test may do that, to see what the server signed. To a client an access token
   * is opaque (RFC 9068 §6): what it may do, the answer that came with it says.
   */
  readonly claims: JWTPayload;
}

/** The token an answer gives `client`, which proved `key`. */
export async function grantedToken(
  client: TreeClient,
  key: SigningKey,
  response: Response
): Promise<TreeToken> {
  const tokens = await readTokenResponse(response);
  return { client, key, tokens, claims: decodeJwt(tokens.access_token) };
}

/** Hold an answer to a refusal of the token endpoint. */
export const expectRefused = (
  response: Response,
  error: string,
  status = 400
): Promise<unknown> => expectOAuthError(response, { status, error });

/**
 * The headers that show `token` at `operation` as its holder does (RFC 9449 §7.1):
 * under the `DPoP` scheme, with a proof for this one request under its key, or `key`.
 */
export async function shown(
  { tokens: { access_token }, key: own }: TreeToken,
  operation: Operation,
  key = own
): Promise<Form> {
  const { baseUrl } = authorityTreeConfig();
  const proof = await dpopProof(
    key,
    {
      method: parseOperation(operation).method,
      url: operationUrl(operation, undefined, baseUrl),
    },
    { ath: accessTokenHash(access_token) }
  );
  return { authorization: `DPoP ${access_token}`, dpop: proof };
}

/**
 * Post `form` to `operation` as the agent that holds `token`: with a client assertion
 * of its type and the token, {@link shown} under `key`.
 */
export const postAsHolder = async (
  token: TreeToken,
  operation: Operation,
  form: Form = {},
  key = token.key
): Promise<Response> =>
  call(operation, {
    baseUrl: authorityTreeConfig().baseUrl,
    headers: await shown(token, operation, key),
    form: {
      ...form,
      ...(await clientAssertion({
        clientId: token.client.id,
        key: await keyOfClient(token.client),
        issuer: authorityTreeConfig().baseUrl,
      })),
    },
  });

/**
 * Which of `tokens` work, by name, as introspection answers the client that holds each.
 * It reads the ledger, so an end shows at once, and no test waits for the denylist. Of
 * a token that does not work it says that and nothing else.
 */
export async function active(
  tokens: Readonly<Record<string, TreeToken>>
): Promise<string[]> {
  const names: string[] = [];
  for (const [name, { client, tokens: held }] of Object.entries(tokens)) {
    const response = await postAs('POST /oauth/introspect', client, {
      token: held.access_token,
    });
    const text = await response.text();
    expect(response.status, text).toBe(200);
    const answer = JSON.parse(text) as Record<string, unknown>;
    if (answer['active'] === true) names.push(name);
    else expect(answer, name).toEqual({ active: false });
  }
  return names;
}

/** What a root asks the person for, beside its client's own `scope`. */
export interface RootRequest {
  readonly scope?: string;
  /** The one resource it is for; without one, all of its client's `audience`. */
  readonly resource?: string;
  readonly details?: readonly Rights[];
  /** The agent of the person's own that it names, by its handle or its id. */
  readonly agentId?: string;
  /** `none`: no page may be shown (OIDC Core 1.0 §3.1.2.1). */
  readonly prompt?: 'none';
}

/** The authorization request of an agent. */
export function rootRequest(
  client: TreeClient,
  { scope = client.scope, resource, details, agentId, prompt }: RootRequest = {}
): AuthorizationRequest {
  return authorizationRequest(
    {
      redirect_uri: client.redirectUri,
      scope,
      ...(resource === undefined ? {} : { resource }),
      ...(details === undefined
        ? {}
        : { authorization_details: JSON.stringify(details) }),
      ...(agentId === undefined ? {} : { agent_id: agentId }),
      ...(prompt === undefined ? {} : { prompt }),
    },
    client,
    authorityTreeConfig().baseUrl
  );
}

/** Send the browser of `session` through `request`, signing in and allowing what it is asked. */
export const askPerson = (
  { browser, credentials }: SignedInBrowser,
  request: AuthorizationRequest
): Promise<AuthorizationResponse> =>
  browser.authorize(request.url, request.redirectUri, { credentials });

let ownBrowser: SignedInBrowser | undefined;

/** The run's account in one browser for the tests of a file, so that it signs in once. */
const personOfFile = (): SignedInBrowser =>
  (ownBrowser ??= { browser: new Browser(), credentials: signInAccount() });

/** What a person was asked for a code, and the form that redeems it. */
export interface Approval extends Pick<
  AuthorizationResponse,
  'pages' | 'steps'
> {
  readonly form: Form;
}

/** Have `person` sign in, when asked, and allow `client` what it asks for. */
export async function approve(
  client: TreeClient,
  asks?: RootRequest,
  person = personOfFile()
): Promise<Approval> {
  const request = rootRequest(client, asks);
  const { params, pages, steps, url } = await askPerson(person, request);
  const code = params.get('code');
  if (code === null)
    throw new Error(`the authorization returned no code: ${url.href}`);
  return {
    pages,
    steps,
    form: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: request.redirectUri,
      code_verifier: request.pkce.verifier,
    },
  };
}

/**
 * {@link approve} for an agent, which is allowed anew each time: the form that redeems
 * the code.
 */
export async function allowRoot(
  client: TreeClient = LEAD,
  asks?: RootRequest,
  person?: SignedInBrowser
): Promise<Form> {
  const { form, pages } = await approve(client, asks, person);
  // No agent gets a root that no person allowed.
  expect(pages, 'what the person was asked').toContain('consent');
  return form;
}

/** A root: sign in, allow `client` what it asks for, and redeem the code under `key`. */
export async function newRoot(
  key: SigningKey,
  client: TreeClient = LEAD,
  asks?: RootRequest,
  person?: SignedInBrowser
): Promise<TreeToken> {
  return grantedToken(
    client,
    key,
    await requestToken(client, await allowRoot(client, asks, person), { key })
  );
}

/** The form that renews the access token of a root. */
export function refreshForm({ tokens }: TreeToken): Form {
  const { refresh_token } = tokens;
  if (refresh_token === undefined)
    throw new Error('the root has no refresh token');
  return { grant_type: 'refresh_token', refresh_token };
}

/** The form that exchanges a token (RFC 8693 §2.1). */
export const exchangeForm = ({ tokens }: Pick<TreeToken, 'tokens'>): Form => ({
  grant_type: TOKEN_EXCHANGE,
  subject_token: tokens.access_token,
  subject_token_type: ACCESS_TOKEN,
});

/** What the server answers when an agent narrows its own token to what `form` asks for. */
export const narrow = (token: TreeToken, form: Form = {}): Promise<Response> =>
  requestToken(
    token.client,
    { ...exchangeForm(token), ...form },
    { key: token.key }
  );

/** How a parent starts a child. */
export interface SpawnRequest extends SpawnAssertionParts {
  /** The child's key, which its request proves. */
  readonly key: SigningKey;
  /** What the child's request asks for, beside the exchange. */
  readonly form?: Form;
}

/**
 * The form by which a child of `client` gets its first token from `parent`, with
 * an assertion the parent signed for it. It allows all of the parent's scopes
 * unless its `claims` say otherwise.
 */
export async function spawnForm(
  parent: TreeToken,
  client: TreeClient,
  { key, form, ...parts }: SpawnRequest
): Promise<Form> {
  const assertion = await spawnAssertion(
    {
      parent: {
        clientId: parent.client.id,
        accessToken: parent.tokens.access_token,
        key: parent.key,
      },
      child: { clientId: client.id, thumbprint: key.thumbprint },
      issuer: authorityTreeConfig().baseUrl,
      scope: parent.tokens.scope ?? '',
    },
    parts
  );
  return { ...exchangeForm(parent), spawn_assertion: assertion, ...form };
}

/** What the server answers when `parent` starts a child of `client`. */
export const spawn = async (
  parent: TreeToken,
  client: TreeClient,
  request: SpawnRequest
): Promise<Response> =>
  requestToken(client, await spawnForm(parent, client, request), {
    key: request.key,
  });

/** A child of `client` that `parent` started. */
export const newChild = async (
  parent: TreeToken,
  client: TreeClient,
  request: SpawnRequest
): Promise<TreeToken> =>
  grantedToken(client, request.key, await spawn(parent, client, request));
