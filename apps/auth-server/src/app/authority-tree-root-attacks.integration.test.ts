import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  AIDE,
  allowApproval,
  askApproval,
  type AskedApproval,
  createTreeWorld,
  credentialOf,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  registerAgentType,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import { clientAssertionKey } from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  readInteractionStep,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE ROOT OF AN AUTHORITY TREE, AS SOMEBODY WHO WANTS MORE OF IT TRIES IT
 * (ADR-014 §1 to §3, §5 and §11, #1887), end to end against a real Postgres and
 * Redis. Each test holds what an agent type's credential, code or token is worth
 * to whoever uses it again, without its key, or for what the person was not shown.
 *
 * The suites of the parts hold the rest: how an agent type authenticates
 * (`agent-types`), its key and its bearer leaf (`agent-type-dpop`), the consent
 * step and its ceiling (`authority-tree-consent`, `authority-tree-ceiling.flow`),
 * its rights (`registered-rights`), the ledger and introspection
 * (`authority-tree-ledger`, `authority-tree-introspection`).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

type Form = Readonly<Record<string, string>>;

const CONSENT = stepUrn('consent');
const ISSUER = defined(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER']);
/** The resource that takes only `Bearer`. */
const LISTED = 'https://mcp.example.com/notes';
const OTHER = 'https://api.example.com/tasks';
/** A registered resource that a token mapper adds to an agent's tokens. */
const MAPPED = 'https://reports.example.com/';
/** The agent type that gets it. */
const BARE = 'tree-bare';
const SETTINGS: Readonly<Record<string, string>> = {
  ...TREE_SETTINGS,
  AGENT_BEARER_LEAF_RESOURCES: LISTED,
};

const RIGHTS = {
  locations: ['https://git.example.com/acme/widgets'],
  actions: ['contents:write'],
};
/** What the agent says it is going to do, and the id of its own session. */
const DETAIL = {
  type: AGENT_TASK_TYPE,
  purpose: 'Open the release PR',
  ...RIGHTS,
};
const SESSION_REF = 'harness-session-7';
const AGENT_TASK: Form = {
  authorization_details: JSON.stringify([
    { ...DETAIL, session_ref: SESSION_REF },
  ]),
};

/** The server of {@link LISTED}, which introspects the tokens it is sent. */
const NOTES_SERVER: TreeClient = {
  id: 'notes-server',
  redirectUri: 'https://notes-server.example.com/callback',
  secret: 'notes-server-secret-of-sufficient-length',
  scopes: [],
};

const INACTIVE = '{"active":false}';

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type that roots a tree, and the one it may start, which may start none. */
let lead: TreeClient;
let reviewer: TreeClient;
let key: DpopTestKey;
let otherKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (id: string): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    registeredRights: { git: RIGHTS },
  });
  reviewer = await agentType('tree-reviewer');
  lead = { ...(await agentType('tree-lead')), spawnAllowlist: [reviewer.id] };
  key = await dpopTestKey();
  otherKey = await dpopTestKey();
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch on or off. */
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });

/** The person, the two agent types and the resource server, in an emptied database. */
async function reset(app: FastifyInstance): Promise<TreeWorld> {
  await resetE2eState(app);
  const world = await createTreeWorld(app);
  for (const type of [lead, reviewer])
    await registerAgentType(app, world, type, [type.id, LISTED, OTHER]);
  await app.repositories.oauthClients.create({
    realmId: world.realm.id,
    clientId: NOTES_SERVER.id,
    clientSecretHash: await app.passwordHasher.hashPassword(
      defined(NOTES_SERVER.secret)
    ),
    tokenEndpointAuthMethod: 'client_secret_post',
    name: NOTES_SERVER.id,
    redirectUris: [],
    grantTypes: ['client_credentials'],
    audience: [LISTED],
    enabled: true,
  });
  return world;
}

const claimsOf = ({ access_token }: Tokens) => decodeJwtClaims(access_token);

/** Where the consent step of `asked` says the tokens work: its resources, then its audience. */
async function placesOn(
  app: FastifyInstance,
  asked: AskedApproval
): Promise<string[]> {
  const { params } = await readInteractionStep(
    app,
    asked.interaction().interactionId
  );
  const { resources, audience = [] } = defined(params[CONSENT]) as {
    resources: string[];
    audience?: string[];
  };
  return [...resources, ...audience];
}

/** The request that redeems what the person allows `client`, asked with `parameters`. */
const approved = async (
  app: FastifyInstance,
  world: TreeWorld,
  client: TreeClient,
  parameters: Form = {}
): Promise<Form> =>
  allowApproval(app, client, await askApproval(app, world, client, parameters));

describe('with AUTHORITY_TREE_ENABLED=true (#1887, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    world = await reset(app);
  });

  /** The tokens of a new approval of {@link lead}, asked with `parameters`. */
  const rootOf = async (parameters: Form = {}): Promise<Tokens> =>
    tokensOf(app, lead, await approved(app, world, lead, parameters), { key });

  const narrowed = (root: Tokens): Promise<Tokens> =>
    tokensOf(
      app,
      lead,
      { ...exchangeForm(root), resource: LISTED, scope: 'read:notes' },
      { key }
    );

  const introspect = async (
    { access_token: token }: Tokens,
    caller: TreeClient
  ): Promise<string> => {
    const response = await post(
      app,
      caller,
      { token },
      { url: '/oauth/introspect' }
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.body;
  };

  it('takes one client assertion once, also of four requests at once and at another endpoint', async () => {
    const root = await rootOf();
    const used = await credentialOf(lead);
    const send = (url: string, form: Form) =>
      app.inject({
        method: 'POST',
        url,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({ ...form, ...used }).toString(),
      });
    const ask = { token: root.access_token };

    const atOnce = await Promise.all(
      Array.from({ length: 4 }, () => send('/oauth/introspect', ask))
    );

    expect(atOnce.map(({ statusCode }) => statusCode).sort()).toEqual([
      200, 401, 401, 401,
    ]);
    for (const [url, form] of [
      ['/oauth/introspect', ask],
      ['/oauth/revoke', ask],
      ['/oauth/token', refreshForm(root)],
    ] as const)
      expectRefusal(await send(url, form), 401, 'invalid_client');

    // It revoked nothing and spent nothing.
    expect(JSON.parse(await introspect(root, lead))).toMatchObject({
      active: true,
    });
    await tokensOf(app, lead, refreshForm(root), { key });
  });

  it('gives one approval one root, and ends its tokens when the code comes back', async () => {
    const contested = await approved(app, world, lead);
    const answers = await Promise.all(
      [key, otherKey].map((by) => post(app, lead, contested, { key: by }))
    );
    expect(answers.map(({ statusCode }) => statusCode).sort()).toEqual([
      200, 400,
    ]);
    expect(await ledgerKinds(app)).toEqual(['root']);

    const code = await approved(app, world, lead);
    const root = await tokensOf(app, lead, code, { key });
    const child = await tokensOf(app, lead, exchangeForm(root), { key });

    expectRefusal(await post(app, lead, code, { key }), 400, 'invalid_grant');

    expect(await recordedReason(app)).toBe('code_replay');
    expectRefusal(
      await post(app, lead, refreshForm(root), { key }),
      400,
      'invalid_grant'
    );
    for (const token of [root, child]) {
      expect(await introspect(token, lead)).toBe(INACTIVE);
      expectRefusal(
        await post(app, lead, exchangeForm(token), { key }),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe('subject_token_revoked');
    }
    expect(await ledgerKinds(app)).toEqual(['narrow', 'root', 'root']);
  });

  it('redeems a code that names a key under that key alone, and a refusal spends nothing', async () => {
    const code = await approved(app, world, lead, {
      dpop_jkt: key.thumbprint,
    });

    expectRefusal(
      await post(app, lead, code, { key: otherKey }),
      400,
      'invalid_dpop_proof'
    );

    expect(await recordedReason(app)).toBe('dpop_key_mismatch');
    expect(await ledgerKinds(app)).toEqual([]);
    await tokensOf(app, lead, code, { key });
    expect(await ledgerKinds(app)).toEqual(['root']);
  });

  it('gives the agents its audience names nothing for a copy of the root, under a key of their own or none', async () => {
    // An agent type of its list, and an agent without a mode, which owes no proof.
    await app.dbPool.query(
      'UPDATE oauth_clients SET audience = $2 WHERE client_id = $1',
      [lead.id, JSON.stringify([AIDE.id])]
    );
    const root = await rootOf();
    expect(claimsOf(root)['aud']).toEqual([AIDE.id, lead.id, reviewer.id]);

    for (const copier of [reviewer, AIDE]) {
      expectRefusal(
        await post(app, copier, exchangeForm(root), { key: otherKey }),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe('subject_token_key_mismatch');
      expectRefusal(
        await post(app, copier, exchangeForm(root)),
        400,
        'invalid_dpop_proof'
      );
      expect(await recordedReason(app)).toBe('dpop_missing_proof');
    }
    expect(await ledgerKinds(app)).toEqual(['root']);
  });

  it('answers userinfo for the root under its own key alone, and never for a bearer leaf', async () => {
    const root = await rootOf();
    const leaf = await narrowed(root);
    expect(leaf.token_type).toBe('Bearer');
    const userinfo = async (
      scheme: 'Bearer' | 'DPoP',
      { access_token: accessToken }: Tokens,
      by?: DpopTestKey
    ) =>
      app.inject({
        method: 'GET',
        url: '/oauth/userinfo',
        headers: {
          authorization: `${scheme} ${accessToken}`,
          ...(by === undefined
            ? {}
            : {
                dpop: await dpopProof(by, {
                  method: 'GET',
                  url: `${ISSUER}/oauth/userinfo`,
                  accessToken,
                }),
              }),
        },
      });

    const own = await userinfo('DPoP', root, key);
    expect(own.statusCode, own.body).toBe(200);
    expect(own.json()).toMatchObject({ sub: world.userId });

    for (const copied of [
      await userinfo('Bearer', root),
      await userinfo('DPoP', root),
      await userinfo('DPoP', root, otherKey),
      await userinfo('Bearer', leaf),
      await userinfo('DPoP', leaf, key),
    ]) {
      expect(copied.statusCode, copied.body).toBe(401);
      expect(copied.body).not.toContain(world.userId);
    }
  });

  it('binds a root for the listed resource alone, and each refresh of it: only a narrow is a bearer token', async () => {
    const root = await tokensOf(
      app,
      reviewer,
      await approved(app, world, reviewer, { resource: LISTED }),
      { key }
    );
    const refreshed = await tokensOf(
      app,
      reviewer,
      { ...refreshForm(root), resource: LISTED },
      { key: otherKey }
    );

    for (const [tokens, by] of [
      [root, key],
      [refreshed, otherKey],
    ] as const) {
      expect(tokens.token_type).toBe('DPoP');
      expect(claimsOf(tokens)).toMatchObject({
        aud: LISTED,
        cnf: { jkt: by.thumbprint },
      });
    }
  });

  it('tells a resource server nothing of a root that is not its own alone, and of a leaf no more than where it stands', async () => {
    const root = await rootOf(AGENT_TASK);
    expect(claimsOf(root)['authorization_details']).toEqual([DETAIL]);
    const leaf = await narrowed(root);
    const findPath = vi.spyOn(app.repositories.agentTokenLedger, 'findPath');
    try {
      // `aud` names the server's resource and the type on the list, and others.
      for (const caller of [NOTES_SERVER, reviewer])
        expect(await introspect(root, caller)).toBe(INACTIVE);
      expect(findPath).not.toHaveBeenCalled();
    } finally {
      findPath.mockRestore();
    }

    const body = await introspect(leaf, NOTES_SERVER);

    const { jti, iat, tree_id } = claimsOf(root);
    expect(JSON.parse(body)).toMatchObject({
      active: true,
      aud: LISTED,
      scope: 'read:notes',
      tree_id,
    });
    expect(
      (JSON.parse(body) as { qauth_delegation: { chain: unknown } })
        .qauth_delegation.chain
    ).toEqual([{ jti, client_id: lead.id, issued_at: iat }]);
    for (const ofTheRoot of [
      'openid',
      OTHER,
      reviewer.id,
      key.thumbprint,
      SESSION_REF,
      DETAIL.purpose,
      ...RIGHTS.locations,
      ...RIGHTS.actions,
    ])
      expect(body, ofTheRoot).not.toContain(ofTheRoot);
  });

  it.each<[string, readonly string[], Form, readonly string[]]>([
    ['its own audience', [OTHER], {}, [OTHER, MAPPED]],
    ['no audience of its own', [], {}, [BARE, MAPPED]],
    ['a resource of the request', [OTHER], { resource: LISTED }, [LISTED]],
  ])(
    'issues a root with %s for the places its consent step showed, also where a token mapper adds one',
    async (_what, audience, parameters, places) => {
      const bare: TreeClient = { ...reviewer, id: BARE };
      await registerAgentType(app, world, bare, audience);
      const { realm } = world;
      const { id: oauthClientId } = defined(
        await app.repositories.oauthClients.findByClientId(realm.id, BARE)
      );
      await app.repositories.protectedResources.create(realm.id, MAPPED, {
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: null,
      });
      const mapper = await app.repositories.tokenMappers.create(
        realm.id,
        { oauthClientId },
        {
          name: 'reports',
          definition: { type: 'audience', resource: MAPPED },
        }
      );
      expect(mapper.ok).toBe(true);

      const asked = await askApproval(app, world, bare, parameters);

      expect(await placesOn(app, asked)).toEqual(places);
      const root = await tokensOf(
        app,
        bare,
        await allowApproval(app, bare, asked),
        { key }
      );
      expect([claimsOf(root)['aud']].flat()).toEqual(places);
    }
  );

  it('takes no name of its own records from a request: neither rights, nor agents, nor another tree', async () => {
    const first = await rootOf();
    const names: Form = {
      agent_task: JSON.stringify({ details: [DETAIL] }),
      registered_rights: JSON.stringify({ git: RIGHTS }),
      spawn_audience: JSON.stringify([reviewer.id]),
      spawn_allowlist: JSON.stringify([reviewer.id]),
      tree_id: String(claimsOf(first)['tree_id']),
    };
    const asked = await askApproval(app, world, reviewer, names);

    const { params } = await readInteractionStep(
      app,
      asked.interaction().interactionId
    );
    expect(params[CONSENT]?.['agent']).toMatchObject({
      tree: { agents: [], rights: [], continues: false },
    });

    const code = await allowApproval(app, reviewer, asked);
    const claims = claimsOf(
      await tokensOf(app, reviewer, { ...code, ...names }, { key })
    );
    expect(claims['aud']).toEqual([reviewer.id, LISTED, OTHER]);
    expect(claims).not.toHaveProperty('authorization_details');
    expect(claims['tree_id']).not.toBe(names['tree_id']);
    expect(await ledgerKinds(app)).toEqual(['root', 'root']);
  });
});

describe('a code approved on one side of AUTHORITY_TREE_ENABLED and redeemed on the other (#1887, real containers)', () => {
  /** What `use` gives, on a server of its own. */
  async function during<T>(
    on: boolean,
    use: (app: FastifyInstance) => Promise<T>
  ): Promise<T> {
    const server = await boot(on);
    try {
      return await use(server.app);
    } finally {
      await server.close();
    }
  }

  /**
   * What the person allowed {@link lead} in an emptied database: the places the
   * step showed, and the request that redeems the code.
   */
  const approvedWhile = (on: boolean) =>
    during(on, async (app) => {
      const world = await reset(app);
      const asked = await askApproval(app, world, lead, AGENT_TASK);
      return {
        places: await placesOn(app, asked),
        code: await allowApproval(app, lead, asked),
      };
    });

  it('starts a tree with no right and no agent to start for one whose consent step showed none while it was off', async () => {
    const { places, code } = await approvedWhile(false);

    await during(true, async (app) => {
      const root = await tokensOf(app, lead, code, { key });

      expect(root.token_type).toBe('DPoP');
      expect(root).not.toHaveProperty('authorization_details');
      const claims = claimsOf(root);
      expect(claims).toHaveProperty('tree_id');
      expect(claims).not.toHaveProperty('authorization_details');
      // Without the type on the list, which the step did not name.
      expect(places).toEqual([lead.id, LISTED, OTHER]);
      expect(claims['aud']).toEqual(places);
      expect(await ledgerKinds(app)).toEqual(['root']);
    });
  }, 240_000);

  it('issues what a server without the tree does for one the person approved while it was on', async () => {
    const { places, code } = await approvedWhile(true);
    expect(places).toContain(reviewer.id);

    await during(false, async (app) => {
      const granted = await tokensOf(app, lead, code);
      const refreshed = await tokensOf(app, lead, refreshForm(granted));

      for (const tokens of [granted, refreshed]) {
        expect(tokens.token_type).toBe('Bearer');
        expect(tokens).not.toHaveProperty('authorization_details');
        const claims = claimsOf(tokens);
        for (const claim of ['tree_id', 'authorization_details', 'cnf'])
          expect(claims).not.toHaveProperty(claim);
        expect(claims['aud']).toEqual([lead.id, LISTED, OTHER]);
      }
      expect(await refreshRowOf(app, refreshed)).toMatchObject({
        tree_id: null,
        granted_aud: null,
        revoked: false,
      });
      expect(await ledgerKinds(app)).toEqual([]);
    });
  }, 240_000);
});
