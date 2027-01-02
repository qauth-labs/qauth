import { createHash } from 'node:crypto';

import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';
import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_PREFIX,
} from '@qauth-labs/shared-account-contract';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { AgentRights } from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { expect, onTestFinished, vi } from 'vitest';

import { isJtiRevoked } from '../app/helpers/token-revocation';
import { signTestAccessToken } from './access-tokens';
import { dpopProof, type DpopTestKey, sendWithDpopNonce } from './admin-dpop';
import {
  CLIENT_AUTHENTICATION_TYP,
  clientAssertionFields,
  type ClientAssertionKey,
  clientJwks,
} from './client-assertion';
import {
  answerInteractionStep,
  browserOf,
  CookieJar,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type InteractionAnswerResult,
  interactionIdOf,
  type InteractionInBrowser,
  pkcePair,
  registerPasswordAccount,
  REQUIRED_TEST_ENVIRONMENT,
  signedInSession,
  signInWithPassword,
} from './e2e-harness';
import { spawnAssertion, type SpawnAssertionParts } from './spawn-assertion';

/**
 * TEST SUPPORT — Authority Trees (ADR-014), made as clients make them: a person
 * approves an agent on the consent screen, and the agent refreshes and exchanges
 * what it got.
 *
 * {@link buildTree} builds a whole tree from its shape. Make every tree of a
 * suite with it, so that what a grant asks for, such as the spawn assertion of an
 * exchange to another key (#1694), is known to this file alone.
 */

const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
/** What an agent holds beside the two grants of an ordinary app. */
const AGENT_GRANTS = [
  'client_credentials',
  TOKEN_EXCHANGE,
  'urn:ietf:params:oauth:grant-type:jwt-bearer',
  'urn:ietf:params:oauth:grant-type:device_code',
] as const;

/** The person who approves. */
export const OWNER_EMAIL = 'tree-owner@example.test';

/** The resource every registered client's tokens are for, beside the agent. */
export const API = 'https://api.example.com/notes';
/** The authorization server and the resource an agent may get an ID-JAG for. */
export const PARTNER_ISSUER = 'https://as.partner.example.com';
export const PARTNER_RESOURCE = 'https://mcp.partner.example.com/';

/** The settings a tree needs beside the harness's, but for the switch itself. */
export const TREE_SETTINGS: Readonly<Record<string, string>> = Object.freeze({
  DPOP_ENABLED: 'true',
  ID_JAG_ENABLED: 'true',
  AUTHORIZE_RATE_LIMIT: '10000',
  TOKEN_RATE_LIMIT: '10000',
});

export interface TreeClient {
  readonly id: string;
  readonly redirectUri: string;
  /** None for a public client and for an agent type. */
  readonly secret?: string;
  /**
   * The key it signs client assertions with, for an agent type (#1673). Such a
   * client owes a DPoP proof with a nonce at each token request (#1691), so a
   * request it makes with a {@link RequestOptions.key} asks for the nonce first.
   */
  readonly assertionKey?: ClientAssertionKey;
  readonly scopes: readonly string[];
  /** What an operator registered an agent type for (#1701); no right unless it says so. */
  readonly registeredRights?: AgentRights;
  /** The agent types an operator lets an agent type start (#1687); none unless it says so. */
  readonly spawnAllowlist?: readonly string[];
}

/** An agent client: a root agent, which also holds the grants that start no tree. */
export const AGENT: TreeClient = {
  id: 'tree-agent',
  redirectUri: 'https://agent.example.com/callback',
  secret: 'tree-agent-secret-of-sufficient-length',
  scopes: ['openid', 'read:notes'],
};
/** A second agent. It may exchange a token of {@link AGENT} once that one's `audience` lists it. */
export const AIDE: TreeClient = {
  id: 'tree-aide',
  redirectUri: 'https://aide.example.com/callback',
  secret: 'tree-aide-secret-of-sufficient-length',
  scopes: ['openid', 'read:notes'],
};
/** An ordinary app, whose tokens name the agent in their audience. */
export const APP: TreeClient = {
  id: 'tree-app',
  redirectUri: 'https://app.example.com/callback',
  secret: 'tree-app-secret-of-sufficient-length',
  scopes: ['openid', 'read:notes'],
};

export interface Tokens {
  readonly access_token: string;
  readonly token_type?: string;
  readonly expires_in?: number;
  readonly refresh_token?: string;
  readonly id_token?: string;
  readonly authorization_details?: unknown;
}

/** The person signed in, in a realm with the registered clients. */
export interface TreeWorld {
  readonly realm: { readonly id: string; readonly issuer: string };
  readonly userId: string;
  readonly jar: CookieJar;
}

/** The person and the clients, in a database that holds neither. */
export async function createTreeWorld(
  app: FastifyInstance
): Promise<TreeWorld> {
  const userId = await registerPasswordAccount(app, OWNER_EMAIL);
  const realm = defined(
    (await app.repositories.realms.findByName(E2E_REALM_NAME)) ?? undefined
  );
  for (const client of [AGENT, AIDE, APP]) {
    const isAgent = client !== APP;
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: client.id,
      clientSecretHash: await app.passwordHasher.hashPassword(
        defined(client.secret)
      ),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: client.id,
      redirectUris: [client.redirectUri],
      scopes: [...client.scopes],
      grantTypes: [
        'authorization_code',
        'refresh_token',
        ...(isAgent ? AGENT_GRANTS : []),
      ],
      audience: [AGENT.id, API],
      isAgent,
      idJagTargets: isAgent ? [PARTNER_ISSUER, PARTNER_RESOURCE] : [],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
  }
  return {
    realm: { id: realm.id, issuer: defined(realm.issuer ?? undefined) },
    userId,
    jar: await signInWithPassword(app, OWNER_EMAIL),
  };
}

/**
 * Register `client`, an agent type: it signs assertions, holds the grants of a
 * tree alone, and its tokens are for `audience`. Its row says that it sends no
 * DPoP proofs, which the server asks of it all the same.
 */
export async function registerAgentType(
  app: FastifyInstance,
  { realm }: TreeWorld,
  client: TreeClient,
  audience: readonly string[]
): Promise<void> {
  await app.repositories.oauthClients.create({
    realmId: realm.id,
    clientId: client.id,
    clientSecretHash: 'unused-private-key-jwt-client',
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwks: clientJwks(defined(client.assertionKey)),
    name: client.id,
    redirectUris: [client.redirectUri],
    scopes: [...client.scopes],
    grantTypes: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE],
    audience: [...audience],
    isAgent: true,
    maxAgentMode: 'readonly',
    registeredRights: client.registeredRights ?? {},
    spawnAllowlist: [...(client.spawnAllowlist ?? [])],
    dpopBoundAccessTokens: false,
    enabled: true,
    requirePkce: true,
    provisionedByOperator: true,
  });
}

/** The operator gives {@link AGENT} another `audience`. */
export async function setAudience(
  app: FastifyInstance,
  audience: readonly string[]
): Promise<void> {
  const { rowCount } = await app.dbPool.query(
    'UPDATE oauth_clients SET audience = $2 WHERE client_id = $1',
    [AGENT.id, JSON.stringify(audience)]
  );
  if (rowCount !== 1) throw new Error(`no client ${AGENT.id}`);
}

/**
 * A call to the account API by the person, from a sign-in of its own a moment ago:
 * ready to be sent, so that a race can hold it back. With an `act` someone else
 * makes it for them.
 */
export async function ownerCall(
  app: FastifyInstance,
  { realm, userId }: Pick<TreeWorld, 'realm' | 'userId'>,
  method: 'GET' | 'POST' | 'DELETE',
  path: string,
  {
    payload,
    act,
  }: {
    readonly payload?: Record<string, unknown>;
    readonly act?: ActClaim;
  } = {}
): Promise<() => Promise<LightMyRequestResponse>> {
  const signIn = {
    authTime: Math.floor(Date.now() / 1000) * 1000 - 5000,
    amr: ['pwd'],
  };
  // The code exchange's claims of the sign-in, its session among them.
  const claims = {
    ...signIn,
    sid: await signedInSession(app, realm.id, userId, signIn),
  };
  const token = await signTestAccessToken(
    app,
    { id: realm.id },
    {
      sub: userId,
      clientId: 'account-console',
      aud: ACCOUNT_API_AUDIENCE,
      scope: 'qauth:account:read qauth:account:write',
      ...claims,
      ...(act === undefined ? {} : { act }),
    }
  );
  return () =>
    app.inject({
      method,
      url: `${ACCOUNT_API_PREFIX}${path}`,
      headers: { authorization: `Bearer ${token}` },
      ...(payload === undefined ? {} : { payload }),
    });
}

type Form = Readonly<Record<string, string>>;

/** What a request has beside its form. */
interface RequestOptions {
  /** The endpoint; the token endpoint unless it says otherwise. */
  readonly url?: string;
  /** The DPoP key it proves; no proof without one. */
  readonly key?: DpopTestKey;
}

/** What `client` authenticates with: a new assertion, its secret, or its `client_id` alone. */
export async function credentialOf({
  id,
  secret,
  assertionKey,
}: TreeClient): Promise<Form> {
  if (assertionKey !== undefined) {
    const issuer = defined(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER']);
    return clientAssertionFields(assertionKey, id, issuer, {
      typ: CLIENT_AUTHENTICATION_TYP,
    });
  }
  return {
    client_id: id,
    ...(secret === undefined ? {} : { client_secret: secret }),
  };
}

/** Post `form` as `client`, with its credential, and a DPoP proof when it has a `key`. */
export async function post(
  app: FastifyInstance,
  client: TreeClient,
  form: Form,
  { url = '/oauth/token', key }: RequestOptions = {}
): Promise<LightMyRequestResponse> {
  const send = async (headers: Form = {}) =>
    app.inject({
      method: 'POST',
      url,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...headers,
      },
      payload: new URLSearchParams({
        ...form,
        ...(await credentialOf(client)),
      }).toString(),
    });
  if (key === undefined) return send();
  const target = {
    method: 'POST',
    url: `${defined(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'])}${url}`,
  };
  return client.assertionKey === undefined
    ? send({ dpop: await dpopProof(key, target) })
    : sendWithDpopNonce(key, target, send);
}

/** The tokens `form` gets `client`. */
export async function tokensOf(
  app: FastifyInstance,
  client: TreeClient,
  form: Form,
  options: RequestOptions = {}
): Promise<Tokens> {
  const response = await post(app, client, form, options);
  if (response.statusCode !== 200)
    throw new Error(`no tokens: ${response.statusCode} ${response.body}`);
  return response.json<Tokens>();
}

/** Hold an answer to a refusal, which carries no token. */
export function expectRefusal(
  response: LightMyRequestResponse,
  status: number,
  error: string
): void {
  expect(response.statusCode, response.body).toBe(status);
  const body = response.json<Record<string, unknown>>();
  expect(body).toMatchObject({ error });
  for (const member of ['access_token', 'refresh_token', 'id_token'])
    expect(body).not.toHaveProperty(member);
}

/** The address and headers of the browser a person approves in. */
export type ApprovalBrowser = NonNullable<Parameters<typeof browserOf>[1]>;

/** An authorization request, as the endpoint answered it. */
export interface AskedApproval {
  readonly response: LightMyRequestResponse;
  /** The `code_verifier` of the request. */
  readonly verifier: string;
  /** The interaction it started, in the person's browser. Throws when it started none. */
  interaction(): InteractionInBrowser;
}

/**
 * Send the person to the authorization endpoint for `client`, with `parameters` of
 * the request's own. A list sends its parameter once for each value.
 */
export async function askApproval(
  app: FastifyInstance,
  { jar }: TreeWorld,
  client: TreeClient,
  parameters: Readonly<Record<string, string | readonly string[]>> = {}
): Promise<AskedApproval> {
  const pkce = pkcePair();
  const cookie = defined(jar.header());
  const asked = {
    response_type: 'code',
    client_id: client.id,
    redirect_uri: client.redirectUri,
    scope: client.scopes.join(' '),
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    state: 'tree-state',
    // A client that is no agent is let through by a consent it has already.
    prompt: 'consent',
    ...parameters,
  };
  const query = new URLSearchParams(
    Object.entries(asked).flatMap(([name, value]) =>
      [value].flat().map((one): [string, string] => [name, one])
    )
  );
  const response = await app.inject({
    method: 'GET',
    url: `/oauth/authorize?${query.toString()}`,
    headers: { cookie },
  });
  const browser = new CookieJar();
  browser.absorb(cookie.split('; '));
  browser.absorb(response.headers['set-cookie']);
  return {
    response,
    verifier: pkce.verifier,
    interaction: () => ({
      jar: browser,
      interactionId: interactionIdOf(response, 'the authorization request'),
    }),
  };
}

/** What a request names in `authorization_details`, as the parameter has it (#1695, #1710). */
export const detailsForm = (details: unknown): Form =>
  details === undefined
    ? {}
    : { authorization_details: JSON.stringify(details) };

/** What a suite says of the person's answer on the consent screen. */
interface ApprovalAnswer {
  /** Whether "Remember this decision" is ticked; it is unless this is false. */
  readonly remember?: boolean;
  /** The browser, when the suite reads where it was approved. */
  readonly from?: ApprovalBrowser;
}

/** The server's answer when the person allows what was `asked`, whatever it says. */
export const answerApproval = (
  app: FastifyInstance,
  asked: AskedApproval,
  { remember = true, from }: ApprovalAnswer = {}
): Promise<LightMyRequestResponse> =>
  answerInteractionStep(
    app,
    asked.interaction(),
    {
      type: stepUrn('consent'),
      decision: 'allow',
      ...(remember ? { remember: true } : {}),
    },
    browserOf(app, from)
  );

/** The person allows `client` what it `asked`: the request that redeems the code. */
export async function allowApproval(
  app: FastifyInstance,
  client: TreeClient,
  asked: AskedApproval,
  answer?: ApprovalAnswer
): Promise<Form> {
  const allowed = await answerApproval(app, asked, answer);
  if (allowed.statusCode !== 200)
    throw new Error(`no consent: ${allowed.statusCode} ${allowed.body}`);
  const next = allowed.json<InteractionAnswerResult>();
  if (next.result !== 'redirect')
    throw new Error(`the consent goes on at ${next.interaction.step}`);
  const code = new URL(next.location).searchParams.get('code');
  if (code === null) throw new Error(`no code in ${next.location}`);
  return {
    grant_type: 'authorization_code',
    code,
    redirect_uri: client.redirectUri,
    code_verifier: asked.verifier,
  };
}

/** What a suite says of the request that asks for the approval. */
interface ApprovalRequest {
  /** What it names in `authorization_details`. */
  readonly details?: unknown;
  /** Its other parameters, such as the `agent_id` the tree roots in (#1696). */
  readonly asks?: Form;
}

/** The request that redeems a new approval of `client`, which asks for `details` when it does. */
export async function codeForm(
  app: FastifyInstance,
  world: TreeWorld,
  client: TreeClient,
  { details, asks, ...answer }: ApprovalAnswer & ApprovalRequest = {}
): Promise<Form> {
  return allowApproval(
    app,
    client,
    await askApproval(app, world, client, { ...detailsForm(details), ...asks }),
    answer
  );
}

/** The tokens of a new approval ({@link codeForm}), redeemed once `beforeRedeeming` has run. */
export async function approve(
  app: FastifyInstance,
  world: TreeWorld,
  client: TreeClient,
  {
    remember,
    from,
    details,
    asks,
    beforeRedeeming,
    key,
  }: ApprovalAnswer &
    ApprovalRequest & {
      readonly beforeRedeeming?: () => void;
      readonly key?: DpopTestKey;
    } = {}
): Promise<Tokens> {
  const form = await codeForm(app, world, client, {
    remember,
    from,
    details,
    asks,
  });
  beforeRedeeming?.();
  return tokensOf(app, client, form, { key });
}

export const refreshForm = (tokens: Tokens): Form => ({
  grant_type: 'refresh_token',
  refresh_token: defined(tokens.refresh_token),
});

export const exchangeForm = (subject: Tokens): Form => ({
  grant_type: TOKEN_EXCHANGE,
  subject_token: subject.access_token,
  subject_token_type: ACCESS_TOKEN,
});

/** The exchange of `subject` for an ID-JAG. */
export const idJagForm = (subject: Tokens): Form => ({
  ...exchangeForm(subject),
  requested_token_type: ID_JAG,
  audience: PARTNER_ISSUER,
  resource: PARTNER_RESOURCE,
  scope: 'read:notes',
});

/**
 * The exchange by which `parent`, whose token is bound to its key, starts `client`
 * under `key`: with the parent's assertion, which allows all the scopes of its
 * token unless `parts` says otherwise.
 */
export async function spawnForm(
  { realm }: TreeWorld,
  parent: BuiltToken,
  { client, key }: { readonly client: TreeClient; readonly key: DpopTestKey },
  parts?: SpawnAssertionParts
): Promise<Form> {
  return {
    ...exchangeForm(parent),
    spawn_assertion: await spawnAssertion(
      {
        parent: {
          clientId: parent.client.id,
          token: parent.access_token,
          key: defined(parent.key),
        },
        child: { clientId: client.id, thumbprint: key.thumbprint },
        issuer: realm.issuer,
        scope: String(parent.claims['scope'] ?? ''),
      },
      parts
    ),
  };
}

/** One token of a tree's shape. */
export interface TreeStep {
  /** The token before it in the shape that it is made from; none for one a person approves. */
  readonly from?: string;
  /** How it is made from that one: by an exchange unless it says otherwise. */
  readonly by?: 'exchange' | 'refresh' | 'id-jag';
  /** Who asks: unless it says otherwise, the client of `from`, and {@link AGENT} for an approval. */
  readonly client?: TreeClient;
  /**
   * The DPoP key the request proves. An exchange under another key than the one
   * the token before is bound to comes with the spawn assertion of that one.
   */
  readonly key?: DpopTestKey;
  /**
   * The `authorization_details` the token is asked for with: by the agent in its
   * authorization request or for its own narrower token, and for one that another
   * starts in the assertion of that one.
   */
  readonly details?: readonly object[];
  /** What the authorization request of an approval asks beside that, such as its `agent_id`. */
  readonly asks?: Form;
  /** What the token request asks beside that, such as a narrower `scope`. */
  readonly form?: Form;
}

type LedgerRow = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['agentTokenLedger']['findByJti']>
  >
>;

/** A token of a built tree. */
export interface BuiltToken extends Tokens {
  readonly client: TreeClient;
  /** The key its request proved. */
  readonly key: DpopTestKey | undefined;
  /** The claims of the access token, or of the ID-JAG. */
  readonly claims: Readonly<Record<string, unknown>>;
  /** Its row in the ledger; `undefined` for a token the ledger has none of. */
  readonly row: LedgerRow | undefined;
}

const FORMS = {
  exchange: exchangeForm,
  refresh: refreshForm,
  'id-jag': idJagForm,
} as const;

/**
 * Build the tree of `shape`, one token after the other in the order the shape
 * names them, each by a real request. For example a root, its refresh, and a
 * child under a key of its own:
 *
 * ```ts
 * const { root, child } = await buildTree(app, world, {
 *   root: {},
 *   refreshed: { from: 'root', by: 'refresh' },
 *   child: { from: 'refreshed', key },
 * });
 * ```
 */
export async function buildTree<Name extends string>(
  app: FastifyInstance,
  world: TreeWorld,
  shape: Readonly<Record<Name, TreeStep>>
): Promise<Record<Name, BuiltToken>> {
  const built: Record<string, BuiltToken> = {};
  for (const [name, step] of Object.entries<TreeStep>(shape)) {
    const { from, by = 'exchange', key, details, asks } = step;
    const above = from === undefined ? undefined : defined(built[from]);
    const client = step.client ?? above?.client ?? AGENT;
    const spawns =
      above?.claims['cnf'] !== undefined &&
      above.key !== key &&
      key !== undefined &&
      by === 'exchange';
    const tokens =
      above === undefined
        ? await approve(app, world, client, { key, details, asks })
        : await tokensOf(
            app,
            client,
            {
              ...(spawns
                ? await spawnForm(
                    world,
                    above,
                    { client, key },
                    { claims: { authorization_details: details } }
                  )
                : { ...FORMS[by](above), ...detailsForm(details) }),
              ...step.form,
            },
            { key }
          );
    const claims = decodeJwtClaims(tokens.access_token);
    const row = await app.repositories.agentTokenLedger.findByJti(
      world.realm.id,
      String(claims['jti'])
    );
    built[name] = { ...tokens, client, key, claims, row };
  }
  return built as Record<Name, BuiltToken>;
}

/** What a request of a node says otherwise than the node would (#1712). */
export interface NodeRequest {
  /** The form; a new assertion of the node's agent type unless it says otherwise. */
  readonly form?: Form;
  /** Headers in place of the node's; `undefined` leaves one out. */
  readonly headers?: Readonly<Record<string, string | undefined>>;
}

/** The URL a proof of a request to `path` names. */
const urlOf = (path: string): string =>
  `${defined(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'])}${path}`;

/** The proof of a request to `path` with the token of `node`, but for what `claims` say. */
export const nodeProof = (
  { access_token, key }: Pick<BuiltToken, 'access_token' | 'key'>,
  path: string,
  claims: Readonly<Record<string, unknown>> = {}
): Promise<string> =>
  dpopProof(defined(key), {
    method: 'POST',
    url: urlOf(path),
    accessToken: access_token,
    claims,
  });

/**
 * What the API of a tree's nodes answers `node` at `path`: a request with an
 * assertion of its agent type, its token and a proof under its key.
 */
export async function askAsNode(
  app: FastifyInstance,
  node: BuiltToken,
  path: string,
  { form, headers }: NodeRequest = {}
): Promise<LightMyRequestResponse> {
  const sent = Object.entries({
    'content-type': 'application/x-www-form-urlencoded',
    authorization: `DPoP ${node.access_token}`,
    dpop: await nodeProof(node, path),
    ...headers,
  }).filter((header): header is [string, string] => header[1] !== undefined);
  return app.inject({
    method: 'POST',
    url: path,
    headers: Object.fromEntries(sent),
    payload: new URLSearchParams(
      form ?? (await credentialOf(node.client))
    ).toString(),
  });
}

/** Which of `tokens` introspection has active, and which the denylist holds, by name. */
export async function standing<Name extends string>(
  app: FastifyInstance,
  tokens: Readonly<Record<Name, BuiltToken>>
): Promise<{ active: string[]; denied: string[] }> {
  const active: string[] = [];
  const denied: string[] = [];
  for (const [name, token] of Object.entries<BuiltToken>(tokens)) {
    const response = await post(
      app,
      token.client,
      { token: token.access_token },
      { url: '/oauth/introspect' }
    );
    expect(response.statusCode, response.body).toBe(200);
    if (response.json<{ active: boolean }>().active) active.push(name);
    if (await isJtiRevoked(app, String(token.claims['jti']))) denied.push(name);
  }
  return { active, denied };
}

/**
 * The records of what ended in any tree, oldest first. Whether one was told of is not
 * among them: a job does it while a test runs (#1736).
 */
export async function ends(app: FastifyInstance) {
  const { rows } = await app.dbPool.query<Record<string, unknown>>(
    `SELECT tree_id, realm_id, user_id, node_id, jti, whole_tree, ended_by, reason
       FROM agent_tree_ends ORDER BY id`
  );
  return rows;
}

/**
 * Redis takes no entry of the denylist until the function it gives is called, or
 * the test ends. The server of a suite runs its jobs, and the one that repairs the
 * denylist writes every revoked row there within ten seconds (#1702): a test of what
 * the ledger alone says keeps it from doing so.
 */
export function denylistIsDown(app: FastifyInstance): () => void {
  const failing = vi.spyOn(app.redis, 'pipeline').mockImplementation(() => {
    throw new Error('Connection is closed.');
  });
  const isBack = () => failing.mockRestore();
  onTestFinished(isBack);
  return isBack;
}

/** The kind of every row of the ledger, sorted. */
export async function ledgerKinds(app: FastifyInstance): Promise<string[]> {
  const { rows } = await app.dbPool.query<{ kind: string }>(
    'SELECT kind::text AS kind FROM agent_token_ledger'
  );
  return rows.map(({ kind }) => kind).sort();
}

/** The row of a refresh token. */
export async function refreshRowOf(app: FastifyInstance, tokens: Tokens) {
  const { rows } = await app.dbPool.query<{
    tree_id: string | null;
    granted_aud: string[] | null;
    revoked: boolean;
    revoked_reason: string | null;
  }>(
    `SELECT tree_id, granted_aud, revoked, revoked_reason FROM refresh_tokens
      WHERE token_hash = $1`,
    [createHash('sha256').update(defined(tokens.refresh_token)).digest('hex')]
  );
  return defined(rows[0]);
}

/** Why the server refused the last token request, as it recorded it. */
export async function recordedReason(
  app: FastifyInstance,
  event = 'token.request_failed'
): Promise<unknown> {
  const { rows } = await app.dbPool.query<{ reason: string | null }>(
    `SELECT data->>'reason' AS reason FROM events
      WHERE type = $1 ORDER BY seq DESC LIMIT 1`,
    [`urn:qauth:event:${event}:v1-rc.0`]
  );
  return rows[0]?.reason;
}
