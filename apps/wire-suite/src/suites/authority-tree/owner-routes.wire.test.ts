import { setTimeout as sleep } from 'node:timers/promises';

import { beforeAll, describe, expect, it } from 'vitest';

import { authorityTreeConfig } from '../../config';
import {
  active,
  allowRoot,
  type Approval,
  approve,
  exchangeForm,
  expectRefused,
  grantedToken,
  narrow,
  newChild,
  newRoot,
  refreshForm,
  requestToken,
  type RootRequest,
  shown,
  type TreeToken,
} from '../../fixtures/authority-tree';
import {
  LEAD,
  NOTES_APP,
  REVIEWER,
} from '../../fixtures/authority-tree-clients';
import {
  readTokenResponse,
  type SignedInBrowser,
  type TokenResponse,
} from '../../fixtures/authorization';
import { ownerAccount } from '../../fixtures/users';
import { Browser } from '../../helpers/browser';
import { expectProblem } from '../../helpers/error-shape';
import { call, type Operation, operationAt } from '../../helpers/operations';
import { newSigningKey } from '../../helpers/signing-key';

/**
 * The person's own hand over their agents, on the account API (ADR-014 §6 and decision
 * 1, ADR-015 Decisions 1 and 3): they read a tree and end a part of it, all of it or
 * every one, and no token of a tree does any of that.
 *
 * Three of these calls end more than one tree, so this file has an account to itself.
 * Keep every test of such a call here, where the tests run one after the other.
 */

/** The audience of the account API, and the scopes of its two kinds of operation. */
const ACCOUNT_API = 'urn:qauth:aud:account:v1-rc.1';
const ACCOUNT_SCOPES = 'qauth:account:read qauth:account:write';

/**
 * How long after the end of every agent session an approval still counts as one from
 * before: two seconds, for `iat` has no fraction of one.
 */
const MARGIN_MS = 2_100;

const { baseUrl } = authorityTreeConfig();

/** The person, in the one browser they use. */
let person: SignedInBrowser;
/** Their own token for the account API. */
let own: string;

/** What the ordinary app gets when the person allows it what it `asks` for. */
async function appTokens(
  asks?: RootRequest
): Promise<{ readonly tokens: TokenResponse } & Pick<Approval, 'pages'>> {
  const { form, pages } = await approve(NOTES_APP, asks, person);
  return {
    pages,
    tokens: await readTokenResponse(await requestToken(NOTES_APP, form)),
  };
}

const accountTokens = () =>
  appTokens({ resource: ACCOUNT_API, scope: `openid ${ACCOUNT_SCOPES}` });

beforeAll(async () => {
  person = { browser: new Browser(), credentials: ownerAccount() };
  own = (await accountTokens()).tokens.access_token;
});

/** What the account API answers the person, whose call it must not refuse. */
async function asPerson(operation: Operation): Promise<unknown> {
  const response = await call(operation, {
    baseUrl,
    headers: { authorization: `Bearer ${own}` },
  });
  const text = await response.text();
  expect([200, 204], `${operation}: ${response.status} ${text}`).toContain(
    response.status
  );
  return text === '' ? undefined : JSON.parse(text);
}

/** A root of the person, and a reviewer that it started. */
async function newTree(): Promise<Record<'root' | 'child', TreeToken>> {
  const root = await newRoot(await newSigningKey(), LEAD, undefined, person);
  const child = await newChild(root, REVIEWER, {
    key: await newSigningKey(),
    claims: { scope: 'read:notes' },
  });
  return { root, child };
}

const jtiOf = ({ claims }: TreeToken) => String(claims.jti);
const treeIdOf = ({ claims }: TreeToken) => String(claims['tree_id']);

const refresh = (root: TreeToken) =>
  requestToken(LEAD, refreshForm(root), { key: root.key });

/** End every agent session of the person, and wait until a new approval counts as one. */
async function endEverySession(): Promise<void> {
  await asPerson('POST /account/v1-rc.1/agent-sessions/revoke-all');
  await sleep(MARGIN_MS);
}

/** The ids of the nodes of a tree, root first, as the person reads them. */
async function nodesOf(treeId: string): Promise<readonly string[]> {
  const { nodes } = (await asPerson(
    operationAt('GET /account/v1-rc.1/agent-sessions/{treeId}', { treeId })
  )) as { nodes: readonly { readonly nodeId: string }[] };
  return nodes.map(({ nodeId }) => nodeId);
}

describe('[GET /account/v1-rc.1/agent-sessions] [GET /account/v1-rc.1/agent-sessions/{treeId}] [GET /account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens] [POST /account/v1-rc.1/agent-sessions/{treeId}/revoke] [POST /account/v1-rc.1/agent-tokens/{jti}/revoke] [POST /account/v1-rc.1/agent-sessions/revoke-all] RFC 6750 §3.1 — who may call the agent session routes', () => {
  it("answers the person's own token: it reads the tree, its nodes and their tokens, ends one node, and then the rest", async () => {
    const tree = await newTree();
    const treeId = treeIdOf(tree.root);

    expect(await asPerson('GET /account/v1-rc.1/agent-sessions')).toMatchObject(
      {
        items: expect.arrayContaining([
          expect.objectContaining({ treeId, state: 'live', liveNodes: 2 }),
        ]) as unknown,
      }
    );
    const nodes = await nodesOf(treeId);
    expect(nodes).toHaveLength(2);
    for (const [place, token] of [tree.root, tree.child].entries())
      expect(
        await asPerson(
          operationAt(
            'GET /account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens',
            { treeId, nodeId: String(nodes[place]) }
          )
        )
      ).toMatchObject({ items: [{ jti: jtiOf(token) }] });

    expect(
      await asPerson(
        operationAt('POST /account/v1-rc.1/agent-tokens/{jti}/revoke', {
          jti: jtiOf(tree.child),
        })
      )
    ).toMatchObject({ endedNodes: 1 });
    expect(await active(tree)).toEqual(['root']);

    expect(
      await asPerson(
        operationAt('POST /account/v1-rc.1/agent-sessions/{treeId}/revoke', {
          treeId,
        })
      )
    ).toMatchObject({ endedNodes: 1 });
    expect(await active(tree)).toEqual([]);
  });

  it('refuses a root, a node and a leaf token of the tree itself on each with 401, and ends nothing (§3.1; RFC 9449 §7.1)', async () => {
    // `lead` is registered for the account API. The node and the leaf have its
    // audience alone and both of its scopes, as the person's own token does, so this
    // 401 is for the tree they are of: an act claim alone is a 403. A root of `lead`
    // names itself in its audience as well, which is a 401 of its own.
    const forAccount = { resource: ACCOUNT_API, scope: ACCOUNT_SCOPES };
    const root = await newRoot(await newSigningKey(), LEAD, forAccount, person);
    const node = await newChild(root, LEAD, {
      key: await newSigningKey(),
      form: { resource: ACCOUNT_API },
    });
    const leaf = await grantedToken(
      LEAD,
      root.key,
      await narrow(root, forAccount)
    );
    for (const { claims, tokens } of [node, leaf]) {
      expect(claims.aud).toBe(ACCOUNT_API);
      expect(tokens.scope).toBe(ACCOUNT_SCOPES);
    }
    const tree = { root, node, leaf };
    const treeId = treeIdOf(root);
    const nodeId = String((await nodesOf(treeId))[0]);
    const jti = jtiOf(node);

    for (const operation of [
      'GET /account/v1-rc.1/agent-sessions',
      operationAt('GET /account/v1-rc.1/agent-sessions/{treeId}', { treeId }),
      operationAt(
        'GET /account/v1-rc.1/agent-sessions/{treeId}/nodes/{nodeId}/tokens',
        { treeId, nodeId }
      ),
      operationAt('POST /account/v1-rc.1/agent-sessions/{treeId}/revoke', {
        treeId,
      }),
      operationAt('POST /account/v1-rc.1/agent-tokens/{jti}/revoke', { jti }),
      'POST /account/v1-rc.1/agent-sessions/revoke-all',
    ] as const)
      for (const token of Object.values(tree))
        // Shown as its holder shows it, so nothing is wrong with the request itself.
        await expectProblem(
          await call(operation, {
            baseUrl,
            headers: await shown(token, operation),
          }),
          { status: 401, code: 'invalid_access_token' }
        );

    expect(await active(tree)).toEqual(['root', 'node', 'leaf']);
  });
});

describe('[GET /account/v1-rc.1/consents] [DELETE /account/v1-rc.1/consents/{consentId}] a person who withdraws the consent of an agent', () => {
  it('ends its tree, and its next refresh is invalid_grant', async () => {
    const tree = await newTree();
    const { items } = (await asPerson('GET /account/v1-rc.1/consents')) as {
      items: readonly { readonly id: string; readonly client_id: string }[];
    };
    const consent = items.find(({ client_id }) => client_id === LEAD.id);

    await asPerson(
      operationAt('DELETE /account/v1-rc.1/consents/{consentId}', {
        consentId: String(consent?.id),
      })
    );

    expect(await active(tree)).toEqual([]);
    await expectRefused(await refresh(tree.root), 'invalid_grant');
  });
});

describe('[POST /account/v1-rc.1/sessions/end-all] [POST /account/v1-rc.1/agent-sessions/revoke-all] a person who signs out everywhere, and then ends every agent session', () => {
  it('keeps the tree at the sign-out, where it still refreshes, and ends it with the second call', async () => {
    const tree = await newTree();

    await asPerson('POST /account/v1-rc.1/sessions/end-all');

    // The browser is signed out: the next request asks who the person is.
    expect((await accountTokens()).pages).toContain('sign-in');
    expect(await active(tree)).toEqual(['root', 'child']);
    const refreshed = await grantedToken(
      LEAD,
      tree.root.key,
      await refresh(tree.root)
    );
    expect(treeIdOf(refreshed)).toBe(treeIdOf(tree.root));

    await endEverySession();

    expect(await active({ ...tree, refreshed })).toEqual([]);
    await expectRefused(await refresh(refreshed), 'invalid_grant');
  });
});

describe('[POST /account/v1-rc.1/agent-sessions/revoke-all] [POST /oauth/token] RFC 8693 §2.2.2 — what an agent was given before the end of every agent session', () => {
  it("starts no tree: an ordinary client's token is invalid_request and an agent's code invalid_grant, and those from after it start one each (§2.2.2; RFC 6749 §5.2)", async () => {
    const key = await newSigningKey();
    const exchanged = (tokens: TokenResponse) =>
      requestToken(LEAD, exchangeForm({ tokens }), { key });
    const older = {
      app: (await appTokens()).tokens,
      code: await allowRoot(LEAD, undefined, person),
    };

    await endEverySession();

    await expectRefused(await exchanged(older.app), 'invalid_request');
    await expectRefused(
      await requestToken(LEAD, older.code, { key }),
      'invalid_grant'
    );

    const exchange = await exchanged((await appTokens()).tokens);
    const started = {
      fromApp: await grantedToken(LEAD, key, exchange),
      fromCode: await newRoot(key, LEAD, undefined, person),
    };
    expect(treeIdOf(started.fromApp)).not.toBe(treeIdOf(started.fromCode));
    expect(await active(started)).toEqual(['fromApp', 'fromCode']);
  });
});
