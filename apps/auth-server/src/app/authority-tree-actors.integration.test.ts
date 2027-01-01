import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_PREFIX,
} from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  decodeProtectedHeader,
  importPKCS8,
  type JWTHeaderParameters,
  SignJWT,
} from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  APP,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  post,
  recordedReason,
  refreshForm,
  registerAgentType,
  setAudience,
  spawnForm,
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
  developerPortalToken,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * THE ACTORS OF AN AUTHORITY TREE'S TOKENS (ADR-014 §3 and §4, #1700), end to end
 * against a real Postgres and Redis. The root names its own agent in `act`, and
 * only another type of agent adds an actor: a narrow and a child of the same type
 * leave the chain as it is. What bounds the two, and what an agent's actor must
 * not be taken for, an admin who acts for the person (#523).
 *
 * That four leads below a lead are one actor is in
 * `spawn-assertion.integration.test.ts`, an admin's own token in
 * `admin-act-chain-tokens.integration.test.ts`, and what the switch leaves alone in
 * `authority-tree-off.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const NOTES = 'https://api.example.com/notes';
const TASKS = 'https://api.example.com/tasks';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** Five types, of which each may start every one after it, and `lead` its own too. */
let lead: TreeClient;
let reviewer: TreeClient;
let tester: TreeClient;
let writer: TreeClient;
let editor: TreeClient;
/** A key for each of five processes. */
let keys: DpopTestKey[];

beforeAll(async () => {
  const agentType = async (
    id: string,
    spawnAllowlist: readonly string[]
  ): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    spawnAllowlist,
  });
  lead = await agentType('lead', [
    'lead',
    'reviewer',
    'tester',
    'writer',
    'editor',
  ]);
  reviewer = await agentType('reviewer', ['tester', 'writer', 'editor']);
  tester = await agentType('tester', ['writer', 'editor']);
  writer = await agentType('writer', ['editor']);
  editor = await agentType('editor', []);
  keys = await Promise.all(Array.from({ length: 5 }, dpopTestKey));
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(TREE_SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** The `act` of a token, as JSON text: two that are equal have the same members in the same order. */
const actText = ({ access_token }: Tokens): string =>
  JSON.stringify(decodeJwtClaims(access_token)['act']);

describe('with AUTHORITY_TREE_ENABLED=true (#1700, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      ...TREE_SETTINGS,
      AUTHORITY_TREE_ENABLED: 'true',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    for (const type of [lead, reviewer, tester, writer, editor])
      await registerAgentType(app, world, type, [NOTES, TASKS]);
  });

  const keyOf = (process: number): DpopTestKey => defined(keys[process]);
  /** An actor as QAuth names an agent of this realm. */
  const actor = ({ id }: TreeClient, before?: object) => ({
    iss: world.realm.issuer,
    sub: id,
    sub_profile: 'ai_agent',
    ...(before && { act: before }),
  });

  /** A lead that started a reviewer, that started a tester, that started a writer. */
  const fourTypes = () =>
    buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      reviewed: { from: 'root', client: reviewer, key: keyOf(1) },
      tested: { from: 'reviewed', client: tester, key: keyOf(2) },
      written: { from: 'tested', client: writer, key: keyOf(3) },
    });

  /** What `client` gets for `tokens`, its own, after `times` narrows in a row. */
  async function narrowed(
    times: number,
    client: TreeClient,
    tokens: Tokens,
    key: DpopTestKey
  ): Promise<Tokens> {
    let last = tokens;
    for (let time = 1; time <= times; time++)
      last = await tokensOf(app, client, exchangeForm(last), { key });
    return last;
  }

  /** `token` with other claims, signed with the key of the realm. */
  async function resigned(
    token: BuiltToken,
    claims: Readonly<Record<string, unknown>>
  ): Promise<BuiltToken> {
    const changed = { ...token.claims, ...claims };
    return {
      ...token,
      claims: changed,
      access_token: await new SignJWT(changed)
        .setProtectedHeader(
          decodeProtectedHeader(token.access_token) as JWTHeaderParameters
        )
        .sign(await importPKCS8(jwt.privateKey, 'EdDSA')),
    };
  }

  it("names the root's own agent, and the same on a refresh, as JSON text", async () => {
    const typed = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      refreshed: { from: 'root', by: 'refresh', key: keyOf(1) },
    });
    // An agent without a mode is no agent type, and its grant starts a tree too.
    const bare = await buildTree(app, world, {
      root: {},
      refreshed: { from: 'root', by: 'refresh' },
    });

    for (const [{ root, refreshed }, client] of [
      [typed, lead],
      [bare, AGENT],
    ] as const) {
      expect(root.claims['act']).toEqual(actor(client));
      expect(actText(refreshed)).toBe(actText(root));
      for (const { access_token } of [root, refreshed])
        expect(decodeJwtClaims(access_token)).toHaveProperty('tree_id');
    }
    expect(decodeJwtClaims(defined(typed.root.id_token))).not.toHaveProperty(
      'act'
    );
  });

  it('leaves the chain as it is on a narrow, which is a token of its own in the same node', async () => {
    const { root, child, narrow, ofChild } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      child: { from: 'root', client: reviewer, key: keyOf(1) },
      narrow: { from: 'root', key: keyOf(0) },
      ofChild: { from: 'child', key: keyOf(1) },
    });

    for (const [token, subject] of [
      [narrow, root],
      [ofChild, child],
    ] as const) {
      expect(actText(token)).toBe(actText(subject));
      expect(token.claims['tree_id']).toBe(subject.claims['tree_id']);
      expect(token.claims['jti']).not.toBe(subject.claims['jti']);
      expect(token.row).toMatchObject({
        kind: 'narrow',
        depth: subject.row?.depth,
        nodeId: subject.row?.nodeId,
        parentJti: subject.claims['jti'],
      });
    }
  });

  it('adds an actor for each other type, and keeps those before it as they are', async () => {
    const { root, reviewed, tested } = await fourTypes();

    expect(reviewed.claims['act']).toEqual(actor(reviewer, actor(lead)));
    expect(
      JSON.stringify((reviewed.claims['act'] as { act: unknown }).act)
    ).toBe(actText(root));
    expect(tested.claims['act']).toEqual(
      actor(tester, actor(reviewer, actor(lead)))
    );
  });

  it('narrows a token that names four actors, and starts no fifth type from it', async () => {
    const { written } = await fourTypes();
    expect(await narrowed(1, writer, written, keyOf(3)).then(actText)).toBe(
      actText(written)
    );

    expectRefusal(
      await post(
        app,
        editor,
        await spawnForm(world, written, { client: editor, key: keyOf(4) }),
        { key: keyOf(4) }
      ),
      400,
      'invalid_request'
    );
    expect(await recordedReason(app)).toBe('delegation_too_deep');
  });

  it('narrows a token eight times in a row and no ninth, and eight times again once it is renewed', async () => {
    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      child: { from: 'root', client: reviewer, key: keyOf(1) },
    });
    /** Narrow `tokens` as often as the server lets it. */
    const exhaust = async (
      client: TreeClient,
      tokens: Tokens,
      key: DpopTestKey
    ) => {
      const last = await narrowed(8, client, tokens, key);
      const rows = await ledgerKinds(app);
      expectRefusal(
        await post(app, client, exchangeForm(last), { key }),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe('narrowed_too_often');
      expect(await ledgerKinds(app)).toEqual(rows);
    };

    await exhaust(reviewer, child, keyOf(1));
    const renewed = await tokensOf(
      app,
      reviewer,
      await spawnForm(world, root, { client: reviewer, key: keyOf(1) }),
      { key: keyOf(1) }
    );
    await exhaust(reviewer, renewed, keyOf(1));

    await exhaust(lead, root, keyOf(0));
    const refreshed = await tokensOf(app, lead, refreshForm(root), {
      key: keyOf(0),
    });
    await exhaust(lead, refreshed, keyOf(0));
  });

  it('refuses an actor token that has actors of its own, and takes none from one that has not', async () => {
    const { root, ordinary } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      ordinary: { client: APP },
    });
    const beside = ({ access_token }: Tokens) =>
      post(
        app,
        lead,
        {
          ...exchangeForm(root),
          actor_token: access_token,
          actor_token_type: ACCESS_TOKEN,
        },
        { key: keyOf(0) }
      );

    expectRefusal(await beside(root), 400, 'invalid_request');
    expect(await recordedReason(app)).toBe('actor_token_delegated');
    expect(await ledgerKinds(app)).toEqual(['root']);

    const taken = await beside(ordinary);
    expect(taken.statusCode, taken.body).toBe(200);
    expect(actText(taken.json<Tokens>())).toBe(actText(root));
  });

  it('passes no may_act on', async () => {
    const { root } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
    });
    const subject = await resigned(root, { may_act: { sub: reviewer.id } });

    const tokens = await tokensOf(app, lead, exchangeForm(subject), {
      key: keyOf(0),
    });

    expect(decodeJwtClaims(subject.access_token)).toHaveProperty('may_act');
    expect(decodeJwtClaims(tokens.access_token)).not.toHaveProperty('may_act');
    expect(actText(tokens)).toBe(actText(root));
  });

  it('exchanges and introspects a token from before the change, and copies its old actor as it is', async () => {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const { child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    const old = await resigned(child, { act: { sub: AGENT.id } });

    const own = await tokensOf(app, AGENT, exchangeForm(old));
    expect(actText(own)).toBe(JSON.stringify({ sub: AGENT.id }));
    const other = await tokensOf(app, AIDE, exchangeForm(old));
    expect(decodeJwtClaims(other.access_token)['act']).toEqual(
      actor(AIDE, { sub: AGENT.id })
    );

    const answer = await post(
      app,
      AGENT,
      { token: old.access_token },
      { url: '/oauth/introspect' }
    );
    expect(answer.statusCode, answer.body).toBe(200);
    expect(answer.json()).toMatchObject({ active: true });
    expect(answer.json<{ act: unknown }>().act).toEqual({ sub: AGENT.id });
  });

  it('neither narrows a token for one resource nor starts an agent with it', async () => {
    const { leaf } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      leaf: { from: 'root', key: keyOf(0), form: { resource: NOTES } },
    });
    expect(leaf.claims['aud']).toBe(NOTES);

    expectRefusal(
      await post(app, lead, exchangeForm(leaf), { key: keyOf(0) }),
      400,
      'invalid_request'
    );
    expectRefusal(
      await post(
        app,
        reviewer,
        await spawnForm(world, leaf, { client: reviewer, key: keyOf(1) }),
        { key: keyOf(1) }
      ),
      400,
      'invalid_request'
    );
    expect(await ledgerKinds(app)).toEqual(['narrow', 'root']);
  });

  it('gives a child the types that its own list and the aud of its parent both name', async () => {
    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key: keyOf(0) },
      child: { from: 'root', client: tester, key: keyOf(1) },
    });
    expect(root.claims['aud']).toEqual([
      NOTES,
      TASKS,
      lead.id,
      reviewer.id,
      tester.id,
      writer.id,
      editor.id,
    ]);
    expect(child.claims['aud']).toEqual([
      NOTES,
      TASKS,
      tester.id,
      writer.id,
      editor.id,
    ]);

    /** The tester the lead starts for `audience`. */
    const asked = async (audience: string): Promise<LightMyRequestResponse> =>
      post(
        app,
        tester,
        {
          ...(await spawnForm(world, root, { client: tester, key: keyOf(2) })),
          audience,
        },
        { key: keyOf(2) }
      );
    for (const outside of [lead, reviewer]) {
      expectRefusal(await asked(outside.id), 400, 'invalid_target');
      expect(await recordedReason(app)).toBe(
        'audience_outside_spawn_allowlist'
      );
    }
    const granted = await asked(writer.id);
    expect(granted.statusCode, granted.body).toBe(200);
  });

  describe("a root's token is an agent's", () => {
    /**
     * A token for `aud` that is a root's in all else, its actor, its agent and its
     * tree, and the same one in no tree, as it is read once the switch is off again:
     * what is refused of the first alone is refused for its `tree_id` (#1664).
     */
    async function rootFor(
      aud: string,
      scope: string,
      clientId = AGENT.id
    ): Promise<{ readonly ofTree: string; readonly inNoTree: string }> {
      const { root } = await buildTree(app, world, { root: {} });
      const sign = (tree: { readonly treeId?: string }) =>
        signTestAccessToken(
          app,
          { id: world.realm.id },
          {
            ...tree,
            sub: world.userId,
            clientId,
            aud,
            scope,
            act: root.claims['act'] as { sub: string },
          }
        );
      return {
        ofTree: await sign({ treeId: String(root.claims['tree_id']) }),
        inNoTree: await sign({}),
      };
    }
    const call = (
      method: 'GET' | 'POST',
      url: string,
      token: string,
      payload?: Record<string, unknown>
    ) =>
      app.inject({
        method,
        url,
        headers: { authorization: `Bearer ${token}` },
        ...(payload === undefined ? {} : { payload }),
      });

    it('which the account API refuses for its tree, and never as an admin whose session has ended', async () => {
      const { ofTree, inNoTree } = await rootFor(
        ACCOUNT_API_AUDIENCE,
        'qauth:account:read qauth:account:write'
      );

      for (const list of ['consents', 'sessions']) {
        const url = `${ACCOUNT_API_PREFIX}/${list}`;
        const refused = await call('GET', url, ofTree);
        expect(refused.statusCode, refused.body).toBe(401);
        expect(refused.json()).toMatchObject({ code: 'invalid_access_token' });
        // An admin's actor with no live session would be refused here (#523).
        const listed = await call('GET', url, inNoTree);
        expect(listed.statusCode, listed.body).toBe(200);
      }

      const refused = await call(
        'POST',
        `${ACCOUNT_API_PREFIX}/password/change`,
        inNoTree,
        { currentPassword: 'irrelevant', newPassword: 'irrelevant as well' }
      );
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.json()).toMatchObject({ code: 'delegated_token_refused' });
    });

    it('which the developer API and its deprecated paths refuse, in a tree and for its act alone', async () => {
      const { ofTree, inNoTree } = await rootFor(
        API_FAMILY_AUDIENCES.developer,
        'qauth:developer:read',
        'system'
      );
      const portal = await developerPortalToken(app, world.userId);

      for (const url of ['/developer/v1-rc.1/clients', '/api/clients']) {
        const own = await call('GET', url, portal);
        expect(own.statusCode, `${url}: ${own.body}`).toBe(200);
        for (const token of [ofTree, inNoTree]) {
          const refused = await call('GET', url, token);
          expect(refused.statusCode, `${url}: ${refused.body}`).toBe(401);
        }
      }
    });

    it('and the event of its own request names the agent as the actor, not the person', async () => {
      const { root } = await buildTree(app, world, { root: {} });

      const answer = await call('GET', '/oauth/userinfo', root.access_token);

      expect(answer.statusCode, answer.body).toBe(200);
      const { rows } = await app.dbPool.query(
        `SELECT actor_type, actor_id, actor_delegation_chain FROM events
          WHERE type = 'urn:qauth:event:userinfo.served:v1-rc.0'`
      );
      expect(rows).toEqual([
        {
          actor_type: 'client',
          actor_id: AGENT.id,
          actor_delegation_chain: [AGENT.id],
        },
      ]);
    });
  });
});
