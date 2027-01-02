import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';

import { type DpopTestKey, sendWithDpopNonce } from './admin-dpop';
import {
  CLIENT_AUTHENTICATION_TYP,
  clientAssertionFields,
  type ClientAssertionKey,
  clientJwks,
} from './client-assertion';
import {
  allowConsentStep,
  type CookieJar,
  decodeJwtClaims,
  E2E_REALM_NAME,
  leadsToCeremonyPage,
  pkcePair,
  registerPasswordAccount,
  signInWithPassword,
} from './e2e-harness';
import {
  type Answer,
  type Placeholder,
  recordedAnswer,
  recordingFile,
} from './recorded-answers';

/**
 * TEST SUPPORT — the requests whose answers `AUTHORITY_TREE_ENABLED` must not
 * change while it is off (ADR-014 "Decision", #1660), made as clients make
 * them: a person signs in and allows, and each client redeems, refreshes,
 * exchanges and introspects.
 *
 * Two clients, one of each kind. The agent is an agent type (`max_agent_mode`
 * set) that also holds what the tree refuses an agent type, a client secret,
 * `client_credentials` and an ID-JAG among it: with the switch off, all of it
 * must work as it does today. The ordinary client is one the tree never
 * concerns.
 *
 * With the switch on, an agent type authenticates by a strict client assertion
 * alone (#1673), and proves a DPoP key at each token request (#1691). Given both
 * keys for the agent, the cases make the same requests with them, so that what
 * the tree does not change is still compared.
 */

/** The deployment settings the cases need besides the harness's. */
export const AUTHORITY_TREE_CASE_ENVIRONMENT: Readonly<Record<string, string>> =
  Object.freeze({
    ID_JAG_ENABLED: 'true',
    AUTHORIZE_RATE_LIMIT: '10000',
    TOKEN_RATE_LIMIT: '10000',
  });

/** The two clients, as the case names begin. */
export const ORDINARY = 'ordinary client';
export const AGENT = 'agent client';

/**
 * A client of the cases, which signs its requests with `key` when it has one, and
 * proves `dpopKey` at the token endpoint when it has that.
 */
export interface CaseClient {
  readonly id: string;
  readonly secret: string;
  readonly redirectUri: string;
  readonly scopes: readonly string[];
  readonly key?: ClientAssertionKey;
  readonly dpopKey?: DpopTestKey;
  /** Whether its requests carry what the tree reads while it is on ({@link TREE_PARAMETERS}). */
  readonly sendsTreeParameters?: boolean;
}

/** What an agent type signs with while the Authority Tree is on. */
export type AgentKeys = Required<Pick<CaseClient, 'key' | 'dpopKey'>>;

const APP_CLIENT: CaseClient = {
  id: 'recorded-app',
  secret: 'recorded-app-secret-of-sufficient-length',
  redirectUri: 'https://app.example.com/callback',
  scopes: ['openid', 'email', 'read:notes'],
};
export const AGENT_CLIENT: CaseClient = {
  id: 'recorded-agent',
  secret: 'recorded-agent-secret-of-sufficient-length',
  redirectUri: 'https://agent.example.com/callback',
  scopes: ['openid', 'email', 'read:notes', 'agent:readonly'],
};

export const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
export const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
export const FOREIGN_ISSUER = 'https://as.partner.example.com';
export const FOREIGN_RESOURCE = 'https://mcp.partner.example.com/';

/** The email of the person in every case. */
const EMAIL = 'recorded@example.test';

/** An answered case: what came back, and how it is recorded. */
export interface AnsweredCase {
  readonly answer: Answer;
  readonly placeholders: readonly Placeholder[];
  readonly text: string;
}

/** The fixture's own words, at its top. */
const FIXTURE_PREAMBLE = [
  'What the auth server answers while AUTHORITY_TREE_ENABLED is off (ADR-014 "Decision", #1660).',
  '',
  'Only a pull request that means to change what the server answers today may touch this file. One',
  'that builds a part of the Authority Tree leaves it as it is: while the switch is off, the tree',
  'changes nothing.',
  '',
  'authority-tree-off.integration.test.ts compares every build with it, as text: a member added,',
  'gone or in another place fails. <...> stands for a value that differs on every run. To record',
  'the file anew, delete it and run that suite on your machine.',
];

/** The fixture that holds `texts`. */
export function authorityTreeFixture(
  texts: ReadonlyMap<string, string>
): string {
  return recordingFile(FIXTURE_PREAMBLE, texts);
}

/** What an agent asks to do, and the most an operator registers its type for. */
const RIGHTS = {
  locations: ['https://git.example.com/acme/widgets'],
  actions: ['contents:write'],
};
const AUTHORIZATION_DETAILS = JSON.stringify([
  { type: AGENT_TASK_TYPE, purpose: 'Open the release PR', ...RIGHTS },
]);
/**
 * What the tree adds to a request, each in a form it takes or refuses while it is on: the
 * parameters (#1695, #1714, #1696, #1694), and the headers a node asks introspection with (#1724).
 */
const TREE_PARAMETERS = {
  authorize: {
    authorization_details: AUTHORIZATION_DETAILS,
    qauth_binding_code: 'K7PX29QD',
    agent_id: 'release-bot',
  },
  token: {
    authorization_details: AUTHORIZATION_DETAILS,
    spawn_assertion: 'a.b.c',
  },
  introspect: { authorization: 'DPoP a.b.c', dpop: 'a.b.c' },
} as const;

/** The agent type {@link AGENT_CLIENT} may start, when the cases give it a list (#1687). */
const HELPER_ID = 'recorded-helper';

/** The clients, in the default realm, and the person's consent to each. */
async function createClients(
  app: FastifyInstance,
  userId: string,
  agentClient: CaseClient,
  startsHelper: boolean
) {
  const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
  if (realm === undefined) throw new Error('the default realm is missing');
  if (startsHelper) {
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: HELPER_ID,
      clientSecretHash: 'unused',
      name: 'Recorded helper',
      redirectUris: [],
      isAgent: true,
      maxAgentMode: 'readonly',
      provisionedByOperator: true,
    });
  }
  for (const client of [APP_CLIENT, agentClient]) {
    const isAgent = client === agentClient;
    const created = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: client.id,
      clientSecretHash: await app.passwordHasher.hashPassword(client.secret),
      ...(client.key === undefined
        ? { tokenEndpointAuthMethod: 'client_secret_post' as const }
        : {
            tokenEndpointAuthMethod: 'private_key_jwt' as const,
            jwks: clientJwks(client.key),
          }),
      name: isAgent ? 'Recorded agent' : 'Recorded app',
      redirectUris: [client.redirectUri],
      scopes: [...client.scopes],
      // The ordinary client lists the exchange too, so that not being an
      // agent is the one reason it is refused.
      grantTypes: [
        'authorization_code',
        'refresh_token',
        'client_credentials',
        TOKEN_EXCHANGE,
      ],
      ...(isAgent
        ? {
            isAgent: true,
            maxAgentMode: 'readonly' as const,
            idJagTargets: [FOREIGN_ISSUER, FOREIGN_RESOURCE],
            spawnAllowlist: startsHelper ? [client.id, HELPER_ID] : [],
            registeredRights: client.sendsTreeParameters ? { git: RIGHTS } : {},
          }
        : {}),
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      created.id,
      [...client.scopes]
    );
  }
}

/** The issuer of the default realm. */
async function issuerOf(app: FastifyInstance): Promise<string> {
  const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
  if (!realm?.issuer) throw new Error('the default realm has no issuer');
  return realm.issuer;
}

/** What `client` authenticates with: a strict assertion of its key, or its secret. */
export async function credentialOf(
  app: FastifyInstance,
  { id, secret, key }: CaseClient
): Promise<Record<string, string>> {
  return key === undefined
    ? { client_id: id, client_secret: secret }
    : clientAssertionFields(key, id, await issuerOf(app), {
        typ: CLIENT_AUTHENTICATION_TYP,
      });
}

/** Post `form` as `client`, with its credential, and its DPoP proof at the token endpoint. */
export async function post(
  app: FastifyInstance,
  url: string,
  client: CaseClient,
  form: Readonly<Record<string, string>>
): Promise<Answer> {
  const send = async (
    headers: Readonly<Record<string, string>> = {}
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method: 'POST',
      url,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...(client.sendsTreeParameters && url === '/oauth/introspect'
          ? TREE_PARAMETERS.introspect
          : {}),
        ...headers,
      },
      payload: new URLSearchParams({
        ...form,
        ...(client.sendsTreeParameters && url === '/oauth/token'
          ? TREE_PARAMETERS.token
          : {}),
        ...(await credentialOf(app, client)),
      }).toString(),
    });
  const response =
    client.dpopKey === undefined || url !== '/oauth/token'
      ? await send()
      : await sendWithDpopNonce(
          client.dpopKey,
          { method: 'POST', url: `${await issuerOf(app)}${url}` },
          send
        );
  return { status: response.statusCode, body: response.body };
}

/** The answer to the code `client` gets for the person signed in in `jar`. */
export async function redeemCode(
  app: FastifyInstance,
  client: CaseClient,
  jar: CookieJar
): Promise<Answer> {
  const pkce = pkcePair();
  const cookie = jar.header() ?? '';
  const authorized = await app.inject({
    method: 'GET',
    url: `/oauth/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: client.id,
      redirect_uri: client.redirectUri,
      scope: client.scopes.join(' '),
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state: 'recorded-state',
      nonce: 'recorded-nonce',
      ...(client.sendsTreeParameters ? TREE_PARAMETERS.authorize : {}),
    }).toString()}`,
    headers: { cookie },
  });
  // An agent always gets the consent screen (ADR-015 Decision 11).
  const location = leadsToCeremonyPage(authorized)
    ? await allowConsentStep(app, cookie, authorized)
    : String(authorized.headers['location']);
  const code = new URL(location).searchParams.get('code');
  if (code === null) throw new Error(`no code for ${client.id}: ${location}`);
  return post(app, '/oauth/token', client, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: client.redirectUri,
    code_verifier: pkce.verifier,
  });
}

/** The member `name` of a successful token answer. */
export function memberOf(answer: Answer, name: string): string {
  const value = (JSON.parse(answer.body) as Record<string, unknown>)[name];
  if (answer.status !== 200 || typeof value !== 'string') {
    throw new Error(`no ${name} in ${answer.status}: ${answer.body}`);
  }
  return value;
}

/**
 * Make every case's request at `app`, whose database holds neither client, and
 * answer them by name, the ordinary client's first. With `agentKeys` the agent
 * is registered for `private_key_jwt`, signs its requests and proves its DPoP
 * key; nothing else of it differs. With `startsHelper` an operator lets it start
 * itself and another agent type (`spawn_allowlist`, #1687). With
 * `sendsTreeParameters` both clients send what the tree reads while it is on, and
 * an operator registered the agent for the rights it asks for (#1701).
 */
export async function answerAuthorityTreeCases(
  app: FastifyInstance,
  {
    agentKeys,
    startsHelper = false,
    sendsTreeParameters = false,
  }: {
    readonly agentKeys?: AgentKeys;
    readonly startsHelper?: boolean;
    readonly sendsTreeParameters?: boolean;
  } = {}
): Promise<Map<string, AnsweredCase>> {
  const appClient: CaseClient = { ...APP_CLIENT, sendsTreeParameters };
  const agentClient: CaseClient = {
    ...AGENT_CLIENT,
    ...agentKeys,
    sendsTreeParameters,
  };
  const userId = await registerPasswordAccount(app, EMAIL);
  await createClients(app, userId, agentClient, startsHelper);
  const jar = await signInWithPassword(app, EMAIL);

  const answered = new Map<string, AnsweredCase>();
  const record = (
    name: string,
    answer: Answer,
    more: readonly Placeholder[] = []
  ): Answer => {
    const placeholders = [[`"${userId}"`, '"<user id>"'] as const, ...more];
    answered.set(name, {
      answer,
      placeholders,
      text: recordedAnswer(answer, placeholders),
    });
    return answer;
  };
  /** The grants both clients hold, and the introspection of each token by its own client. */
  const commonCases = async (name: string, client: CaseClient) => {
    const token = (form: Readonly<Record<string, string>>) =>
      post(app, '/oauth/token', client, form);
    const introspected = async (
      what: string,
      of: Answer,
      more: readonly Placeholder[] = []
    ) => {
      record(
        `${name}: introspection of the ${what} access token`,
        await post(app, '/oauth/introspect', client, {
          token: memberOf(of, 'access_token'),
        }),
        more
      );
    };
    const code = record(
      `${name}: authorization_code with openid`,
      await redeemCode(app, client, jar)
    );
    await introspected('authorization_code', code);
    const refreshed = record(
      `${name}: refresh_token`,
      await token({
        grant_type: 'refresh_token',
        refresh_token: memberOf(code, 'refresh_token'),
      })
    );
    await introspected('refresh_token', refreshed);
    const own = record(
      `${name}: client_credentials`,
      await token({ grant_type: 'client_credentials', scope: 'read:notes' })
    );
    // Refused to an agent type of the tree: no token to introspect.
    if (own.status === 200) await introspected('client_credentials', own);

    const subject = memberOf(refreshed, 'access_token');
    const exchange = (form: Readonly<Record<string, string>>) =>
      token({
        grant_type: TOKEN_EXCHANGE,
        subject_token: subject,
        subject_token_type: ACCESS_TOKEN,
        ...form,
      });
    return { subject, exchange, introspected };
  };

  const ordinary = await commonCases(ORDINARY, appClient);
  record(
    `${ORDINARY}: token exchange refused, not an agent`,
    await ordinary.exchange({})
  );

  const agent = await commonCases(AGENT, agentClient);
  // A delegated token ends with its subject token, up to a minute sooner than
  // the lifetime of a new one, which a tree caps (#1703).
  const { iat, exp } = decodeJwtClaims(agent.subject);
  const lifetime = Number(exp) - Number(iat);
  const left = Array.from({ length: 61 }, (_, passed) => lifetime - passed);
  const untilSubjectEnds: readonly Placeholder[] = [
    [`"exp":${String(exp)}`, '"exp":<exp of the subject token>'],
    [
      new RegExp(`"expires_in":(?:${left.join('|')})(?=[,}])`, 'g'),
      '"expires_in":<seconds until the subject token ends>',
    ],
  ];
  const delegated = record(
    `${AGENT}: token exchange, delegated access token`,
    await agent.exchange({ scope: 'read:notes agent:readonly' }),
    untilSubjectEnds
  );
  await agent.introspected('delegated', delegated, untilSubjectEnds);
  record(
    `${AGENT}: token exchange minting an ID-JAG`,
    await agent.exchange({
      requested_token_type: ID_JAG,
      audience: FOREIGN_ISSUER,
      resource: FOREIGN_RESOURCE,
      scope: 'read:notes',
    })
  );
  record(
    `${AGENT}: token exchange refused, a wider scope`,
    await agent.exchange({ scope: 'read:notes write:notes' })
  );
  record(
    `${AGENT}: token exchange refused, an audience outside the subject token`,
    await agent.exchange({ audience: 'https://other.example.com/' })
  );
  return answered;
}
