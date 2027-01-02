import { beforeAll, describe, expect, it } from 'vitest';

import {
  exchangeForm,
  expectRefused,
  grantedToken,
  newRoot,
  requestToken,
  spawn,
  spawnForm,
  type TreeToken,
} from '../../fixtures/authority-tree';
import { LEAD, REVIEWER, SOLO } from '../../fixtures/authority-tree-clients';
import {
  newSigningKey,
  nowInSeconds,
  type SigningKey,
} from '../../helpers/signing-key';
import {
  accessTokenHash,
  type SpawnAssertionParts,
} from '../../helpers/spawn-assertion';

/**
 * How an agent starts another under a key of that one's own (ADR-014 §4, GATE
 * 3d): with an assertion it signs with the key its token is bound to, for that
 * child and that key, used once, and only for an agent type its own may start.
 */

let root: TreeToken;
let rootKey: SigningKey;
let childKey: SigningKey;
let otherKey: SigningKey;

beforeAll(async () => {
  [rootKey, childKey, otherKey] = await Promise.all([
    newSigningKey(),
    newSigningKey(),
    newSigningKey(),
  ]);
  // No more than a reviewer may have, so that the assertion alone decides.
  root = await newRoot(rootKey, LEAD, { scope: REVIEWER.scope });
});

describe('[POST /oauth/token] RFC 8693 §2.1 — the spawn_assertion of a token exchange (GATE 3d)', () => {
  it('starts a reviewer under its own key in the tree of the lead, once: the same assertion again is invalid_request (§2.1, §2.2.1, §2.2.2; RFC 9449 §5)', async () => {
    const form = await spawnForm(root, REVIEWER, { key: childKey });
    const send = () => requestToken(REVIEWER, form, { key: childKey });

    const { tokens, claims } = await grantedToken(
      REVIEWER,
      childKey,
      await send()
    );
    expect(tokens['issued_token_type']).toBe(
      'urn:ietf:params:oauth:token-type:access_token'
    );
    expect(tokens.token_type).toBe('DPoP');
    expect(tokens).not.toHaveProperty('refresh_token');
    expect(claims).toMatchObject({
      sub: root.claims.sub,
      client_id: REVIEWER.id,
      tree_id: root.claims['tree_id'],
      cnf: { jkt: childKey.thumbprint },
    });
    // It never outlives the token it comes from.
    expect(Number(claims.exp)).toBeLessThanOrEqual(Number(root.claims.exp));

    await expectRefused(await send(), 'invalid_request');
  });

  it('refuses an exchange under another key that has no assertion with invalid_request (§2.2.2)', async () => {
    await expectRefused(
      await requestToken(REVIEWER, exchangeForm(root), { key: childKey }),
      'invalid_request'
    );
  });

  it.each<[string, () => SpawnAssertionParts | Promise<SpawnAssertionParts>]>([
    [
      'that another key signed than the one it carries',
      () => ({ signWith: otherKey }),
    ],
    [
      'for another token of the same agent',
      async () => {
        const { tokens } = await newRoot(rootKey);
        return { claims: { ath: accessTokenHash(tokens.access_token) } };
      },
    ],
    [
      'for another key than the one the child proves',
      () => ({ claims: { cnf: { jkt: otherKey.thumbprint } } }),
    ],
    ['for another child', () => ({ claims: { sub: LEAD.id } })],
    [
      'that lives 61 seconds',
      () => {
        const iat = nowInSeconds();
        return { claims: { iat, exp: iat + 61 } };
      },
    ],
    [
      'whose time is over',
      () => {
        const iat = nowInSeconds() - 180;
        return { claims: { iat, exp: iat + 60 } };
      },
    ],
  ])(
    'refuses an assertion %s with invalid_request (§2.2.2)',
    async (_what, parts) => {
      await expectRefused(
        await spawn(root, REVIEWER, { key: childKey, ...(await parts()) }),
        'invalid_request'
      );
    }
  );

  it('refuses an assertion that another agent signed with its own key, and carries that key, with invalid_request (§2.2.2)', async () => {
    await expectRefused(
      await spawn({ ...root, key: otherKey }, REVIEWER, { key: childKey }),
      'invalid_request'
    );
  });

  it('refuses a type outside the list of the parent with actor_unauthorized, though the aud of its token names it (§2.2.2)', async () => {
    expect(root.claims.aud).toContain(SOLO.id);

    await expectRefused(
      await spawn(root, SOLO, { key: otherKey, claims: { scope: SOLO.scope } }),
      'actor_unauthorized'
    );
  });

  it('refuses a type that starts itself and is not on its own list with actor_unauthorized, though the aud of its token names it (§2.2.2)', async () => {
    const solo = await newRoot(rootKey, SOLO);
    expect(solo.claims.aud).toContain(SOLO.id);

    await expectRefused(
      await spawn(solo, SOLO, { key: otherKey }),
      'actor_unauthorized'
    );
  });
});
