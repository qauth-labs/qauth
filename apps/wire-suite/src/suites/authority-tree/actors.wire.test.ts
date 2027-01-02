import { beforeAll, describe, expect, it } from 'vitest';

import { authorityTreeConfig } from '../../config';
import {
  expectRefused,
  grantedToken,
  narrow,
  newChild,
  newRoot,
  spawn,
  type TreeToken,
} from '../../fixtures/authority-tree';
import {
  LEAD,
  NOTES,
  REVIEWER,
  type TreeClient,
} from '../../fixtures/authority-tree-clients';
import { newSigningKey, type SigningKey } from '../../helpers/signing-key';

/**
 * Who acts in a tree (ADR-014 §4): the `act` of a token gets longer only when an
 * agent of another type takes over, and a leaf ends its branch.
 */

const { baseUrl } = authorityTreeConfig();

/** What `act` says of an agent type, with those before it. */
const actor = ({ id }: TreeClient, before?: object) => ({
  iss: baseUrl,
  sub: id,
  sub_profile: 'ai_agent',
  ...(before === undefined ? {} : { act: before }),
});

const READ = { claims: { scope: 'read:notes' } };

let root: TreeToken;
let childKey: SigningKey;

beforeAll(async () => {
  childKey = await newSigningKey();
  root = await newRoot(await newSigningKey());
});

/** The token `token` narrows itself to. */
const narrowed = async (
  token: TreeToken,
  form?: Readonly<Record<string, string>>
) => grantedToken(token.client, token.key, await narrow(token, form));

describe('[POST /oauth/token] RFC 8693 §4.1 — the act claim of a tree', () => {
  it('stays as it is, byte for byte, when an agent narrows its own token and when it starts a child of its own type (§4.1)', async () => {
    expect(root.claims['act']).toEqual(actor(LEAD));

    const narrow = await narrowed(root, { scope: 'read:notes' });
    const sameType = await newChild(root, LEAD, { key: childKey, ...READ });

    for (const token of [narrow, sameType]) {
      expect(JSON.stringify(token.claims['act'])).toBe(
        JSON.stringify(root.claims['act'])
      );
      expect(token.claims['tree_id']).toBe(root.claims['tree_id']);
    }
    // One stays under the key of the root, the other has its own.
    expect(narrow.claims['cnf']).toEqual({ jkt: root.key.thumbprint });
    expect(sameType.claims['cnf']).toEqual({ jkt: childKey.thumbprint });
  });

  it('gets one actor more, the newest first, for a child of another type, also below a child of its own (§4.1)', async () => {
    const sameType = await newChild(root, LEAD, {
      key: await newSigningKey(),
      ...READ,
    });
    const deeper = await newSigningKey();

    for (const parent of [root, sameType]) {
      const reviewer = await newChild(parent, REVIEWER, {
        key: parent === root ? await newSigningKey() : deeper,
        ...READ,
      });

      expect(reviewer.claims['act']).toEqual(actor(REVIEWER, actor(LEAD)));
      // The child's own narrower token names no one else either.
      const { claims } = await narrowed(reviewer);
      expect(claims['act']).toEqual(reviewer.claims['act']);
    }
  });
});

describe('[POST /oauth/token] RFC 8693 §2.2.2 — a leaf starts nothing', () => {
  it('refuses a child of a reviewer with actor_unauthorized: its type may start none, its own among them (§2.2.2)', async () => {
    const reviewer = await newChild(root, REVIEWER, {
      key: await newSigningKey(),
      ...READ,
    });
    expect(reviewer.claims.aud).toContain(REVIEWER.id);

    await expectRefused(
      await spawn(reviewer, REVIEWER, { key: await newSigningKey() }),
      'actor_unauthorized'
    );
  });

  it('refuses a child, and a narrower token, of one that is for a resource alone with invalid_request (§2.2.2)', async () => {
    const leaf = await narrowed(root, { resource: NOTES, scope: 'read:notes' });
    expect(leaf.claims.aud).toBe(NOTES);

    for (const client of [REVIEWER, LEAD])
      await expectRefused(
        await spawn(leaf, client, { key: await newSigningKey() }),
        'invalid_request'
      );
    await expectRefused(await narrow(leaf), 'invalid_request');
  });
});
