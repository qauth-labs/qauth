import { beforeEach, describe, expect, it } from 'vitest';

import {
  active,
  expectRefused,
  grantedToken,
  newChild,
  newRoot,
  postAs,
  postAsHolder,
  refreshForm,
  requestToken,
  spawn,
  type TreeToken,
} from '../../fixtures/authority-tree';
import { LEAD, REVIEWER } from '../../fixtures/authority-tree-clients';
import { type Operation, operationAt } from '../../helpers/operations';
import { newSigningKey } from '../../helpers/signing-key';

/**
 * What an agent ends in its own tree, and that what has ended stays so (ADR-014 §6 and
 * "Phasing" P2, ADR-015 Decision 1): by the revocation endpoint, by the API of a tree's
 * nodes, and by a refresh token that comes back.
 *
 * What the person ends is in `owner-routes.wire.test.ts`. That a store which fails, and
 * a request at the same moment, leave no token alive cannot be made from outside: the
 * auth server's `authority-tree-revocation.integration.test.ts` has it.
 */

/** A root, an agent of its type that it started, and a reviewer that this one started. */
type Family = Record<'root' | 'child' | 'grandchild', TreeToken>;

async function newFamily(): Promise<Family> {
  const root = await newRoot(await newSigningKey());
  const child = await newChild(root, LEAD, {
    key: await newSigningKey(),
    claims: { scope: 'read:notes' },
  });
  const grandchild = await newChild(child, REVIEWER, {
    key: await newSigningKey(),
  });
  return { root, child, grandchild };
}

let family: Family;

beforeEach(async () => {
  family = await newFamily();
  // What a test finds ended, it ended itself.
  expect(await active(family)).toEqual(['root', 'child', 'grandchild']);
});

/** The call that ends the node of `token`, by the token's `jti`. */
const endOfNode = ({ claims }: TreeToken): Operation =>
  operationAt('POST /agent/v1-rc.0/tokens/{jti}/revoke', {
    jti: String(claims.jti),
  });

/** The call that ends the tree `token` is of. */
const endOfTree = ({ claims }: TreeToken): Operation =>
  operationAt('POST /agent/v1-rc.0/sessions/{tree_id}/revoke', {
    tree_id: String(claims['tree_id']),
  });

/** Hold an answer to the empty 200, which does not say whether anything ended. */
async function expectSilence(response: Response): Promise<void> {
  const text = await response.text();
  expect(response.status, text).toBe(200);
  expect(text).toBe('');
}

/** Hold `root` to having no way on: its refresh token is good for nothing. */
const expectNoRefresh = async (root: TreeToken) =>
  expectRefused(
    await requestToken(LEAD, refreshForm(root), { key: root.key }),
    'invalid_grant'
  );

describe('[POST /oauth/revoke] RFC 7009 §2.1 — the token of a node of an Authority Tree', () => {
  it('ends the node and the one it started, and leaves the root (§2.1, §2.2)', async () => {
    await expectSilence(
      await postAs('POST /oauth/revoke', LEAD, {
        token: family.child.tokens.access_token,
      })
    );

    expect(await active(family)).toEqual(['root']);
  });
});

describe('[POST /agent/v1-rc.0/tokens/{jti}/revoke] a node that ends one below it', () => {
  it('ends its child by the jti of its token, and nothing above', async () => {
    await expectSilence(
      await postAsHolder(family.child, endOfNode(family.grandchild))
    );

    expect(await active(family)).toEqual(['root', 'child']);
  });

  it('is answered the same 200 and ends nothing when it names its parent, and when a node of another tree of the same type names it', async () => {
    const other = await newFamily();

    for (const [by, named] of [
      [family.child, family.root],
      // The same place and the same type, in another tree of the same person.
      [other.child, family.grandchild],
      [other.root, family.child],
    ] as const)
      await expectSilence(await postAsHolder(by, endOfNode(named)));

    expect(await active(family)).toEqual(['root', 'child', 'grandchild']);
    expect(await active(other)).toEqual(['root', 'child', 'grandchild']);
  });

  it('leaves a child that cannot be renewed: a new spawn assertion for the same key is invalid_request', async () => {
    const { root, child } = family;
    const again = {
      key: child.key,
      claims: { scope: 'read:notes' },
    };
    // Until then the root renews it so, as often as it likes.
    const renewed = await newChild(root, LEAD, again);

    await expectSilence(await postAsHolder(root, endOfNode(renewed)));

    await expectRefused(await spawn(root, LEAD, again), 'invalid_request');
    expect(await active({ ...family, renewed })).toEqual(['root']);
  });
});

describe('[POST /agent/v1-rc.0/sessions/{tree_id}/revoke] a root that ends its tree', () => {
  it('ends every node by the tree_id, and its next refresh is invalid_grant', async () => {
    await expectSilence(
      await postAsHolder(family.root, endOfTree(family.root))
    );

    expect(await active(family)).toEqual([]);
    await expectNoRefresh(family.root);
  });

  it('is the one node that can: one it started is answered the same 200, and the tree goes on', async () => {
    await expectSilence(
      await postAsHolder(family.child, endOfTree(family.root))
    );

    expect(await active(family)).toEqual(['root', 'child', 'grandchild']);
  });
});

describe('[POST /oauth/token] RFC 9700 §4.14.2 — a refresh token of a root that is used twice', () => {
  it('ends the whole tree, the newest refresh token with it (§4.14.2)', async () => {
    const refreshed = async (root: TreeToken) =>
      grantedToken(
        LEAD,
        root.key,
        await requestToken(LEAD, refreshForm(root), { key: root.key })
      );
    // Two refreshes, and the first token again. A client that lost an answer repeats
    // the last one (ADR-015 Decision 2), and never one from before it.
    const second = await refreshed(family.root);
    const third = await refreshed(second);
    expect(await active({ second, third })).toEqual(['second', 'third']);

    await expectNoRefresh(family.root);

    expect(await active({ ...family, second, third })).toEqual([]);
    await expectNoRefresh(third);
  });
});
