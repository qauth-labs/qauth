import { beforeAll, describe, expect, it } from 'vitest';

import {
  grantedToken,
  narrow,
  newChild,
  newRoot,
  postAs,
  type TreeToken,
} from '../../fixtures/authority-tree';
import {
  NOTES,
  NOTES_API,
  REVIEWER,
  TASKS,
} from '../../fixtures/authority-tree-clients';
import { newSigningKey } from '../../helpers/signing-key';

/**
 * What the resource of a leaf learns when it introspects the token it was given
 * (ADR-014 §2): the tree, the token's place in it and the tokens it comes from,
 * and no key but the one the token itself is bound to.
 */

/** The answer `notes-api`, the resource server of {@link NOTES}, gets about a token. */
async function introspected({ tokens }: TreeToken): Promise<{
  readonly text: string;
  readonly answer: Record<string, unknown>;
}> {
  const response = await postAs('POST /oauth/introspect', NOTES_API, {
    token: tokens.access_token,
  });
  const text = await response.text();
  expect(response.status, text).toBe(200);
  return { text, answer: JSON.parse(text) as Record<string, unknown> };
}

/** The entry of the chain for a token above another. */
const inChain = ({ claims }: TreeToken) => ({
  jti: claims.jti,
  client_id: claims['client_id'],
  issued_at: claims.iat,
});

const READ = { claims: { scope: 'read:notes' } };

let root: TreeToken;
/** A child of another type, whose narrower token for {@link NOTES} is the leaf. */
let child: TreeToken;
let leaf: TreeToken;
/** Another child of the root, which the leaf does not come from. */
let sibling: TreeToken;

/** The token `token` narrows itself to, for one resource. */
const narrowedTo = async (token: TreeToken, resource: string) =>
  grantedToken(token.client, token.key, await narrow(token, { resource }));

beforeAll(async () => {
  root = await newRoot(await newSigningKey());
  child = await newChild(root, REVIEWER, {
    key: await newSigningKey(),
    ...READ,
  });
  sibling = await newChild(root, REVIEWER, {
    key: await newSigningKey(),
    ...READ,
  });
  leaf = await narrowedTo(child, NOTES);
});

describe('[POST /oauth/introspect] RFC 7662 §2.2 — a leaf of an Authority Tree, asked about by its resource', () => {
  it('has its tree, its actors, its place and the tokens above it, root first (§2.2; RFC 8693 §4.1)', async () => {
    const { answer } = await introspected(leaf);

    expect(answer).toMatchObject({
      active: true,
      token_type: 'DPoP',
      aud: NOTES,
      scope: 'read:notes',
      tree_id: root.claims['tree_id'],
      act: leaf.claims['act'],
    });
    expect(answer['qauth_delegation']).toEqual({
      node_id: expect.any(String) as unknown,
      parent_jti: child.claims.jti,
      depth: 1,
      revoked: false,
      chain: [inChain(root), inChain(child)],
    });
  });

  it('names the key the leaf is bound to, and the key of no other node (§2.2; RFC 9449 §6.2)', async () => {
    const { text, answer } = await introspected(leaf);

    expect(answer['cnf']).toEqual({ jkt: child.key.thumbprint });
    for (const { key } of [root, sibling])
      expect(text).not.toContain(key.thumbprint);
  });

  it("answers another resource's token of the tree with active false and nothing else (§2.2)", async () => {
    const { answer } = await introspected(await narrowedTo(child, TASKS));

    expect(answer).toEqual({ active: false });
  });
});
