import { beforeAll, describe, expect, it } from 'vitest';

import {
  expectRefused,
  narrow,
  newChild,
  newRoot,
  rights,
  spawn,
  type SpawnRequest,
  type TreeToken,
} from '../../fixtures/authority-tree';
import {
  GEARS,
  LEAD,
  NOTES,
  REVIEWER,
  TASKS,
  WIDGETS,
} from '../../fixtures/authority-tree-clients';
import { newSigningKey, type SigningKey } from '../../helpers/signing-key';

/**
 * The most a child may have (ADR-014 §4, GATE 4a to 4d): of the scopes, the
 * audience and the rights of its parent, what the parent's assertion allows and
 * the child's own type is registered for. Each case breaks one bound and keeps
 * the others, so no other gate could have refused it.
 */

/** A root for one resource, without the scope `agent:readonly` and with no right at `GEARS`. */
let parent: TreeToken;
/** A root with every scope and every right of its type. */
let wideParent: TreeToken;
let childKey: SigningKey;

beforeAll(async () => {
  childKey = await newSigningKey();
  const key = await newSigningKey();
  parent = await newRoot(key, undefined, {
    scope: 'openid read:notes write:notes',
    resource: NOTES,
    details: [rights([WIDGETS], ['read', 'write'])],
  });
  wideParent = await newRoot(key, undefined, {
    details: [rights([WIDGETS, GEARS], ['read', 'write'])],
  });

  // The gates share their error codes: a case says which one refused it only
  // while the parents hold, and lack, what it says they do.
  expect(parent.tokens.scope?.split(' ')).not.toContain('agent:readonly');
  expect(parent.claims.aud).not.toContain(TASKS);
  expect(wideParent.tokens.scope?.split(' ').sort()).toEqual(
    LEAD.scope.split(' ').sort()
  );
  expect(wideParent.claims.aud).toContain(TASKS);
  for (const [token, places] of [
    [parent, [WIDGETS]],
    [wideParent, [WIDGETS, GEARS]],
  ] as const)
    expect(token.claims['authorization_details']).toEqual([
      rights(places, ['read', 'write']),
    ]);
});

/** What the assertion of a case allows, and what the child asks for. */
type Case = readonly [string, () => TreeToken, Omit<SpawnRequest, 'key'>];

const refuses =
  (error: string) =>
  async (
    _what: string,
    from: () => TreeToken,
    request: Omit<SpawnRequest, 'key'>
  ) => {
    await expectRefused(
      await spawn(from(), REVIEWER, { key: childKey, ...request }),
      error
    );
  };

describe('[POST /oauth/token] RFC 8693 §2.1 — the scope of a child (GATE 4a, 4c, 4d)', () => {
  it.each<Case>([
    [
      'its parent does not have, though the assertion allows it',
      () => parent,
      { claims: { scope: 'read:notes agent:readonly' } },
    ],
    [
      'the assertion leaves out, though its parent has it',
      () => wideParent,
      {
        claims: { scope: 'read:notes' },
        form: { scope: 'read:notes agent:readonly' },
      },
    ],
    [
      'its type is not registered for, though its parent has it and the assertion allows it',
      () => wideParent,
      { claims: { scope: 'read:notes write:notes' } },
    ],
    [
      'of a mode above the cap of its type, though its type is registered for it',
      () => wideParent,
      { claims: { scope: 'read:notes agent:admin' } },
    ],
  ])(
    'refuses a scope %s, with invalid_scope (§2.1; RFC 6749 §5.2)',
    refuses('invalid_scope')
  );

  it('gives all the assertion allows to a child that names no scope, and less to one that asks for less (§2.1)', async () => {
    const claims = { scope: 'read:notes agent:readonly' };

    const whole = await newChild(wideParent, REVIEWER, {
      key: childKey,
      claims,
    });
    const less = await newChild(wideParent, REVIEWER, {
      key: childKey,
      claims,
      form: { scope: 'read:notes' },
    });

    expect(whole.tokens.scope).toBe('read:notes agent:readonly');
    expect(less.tokens.scope).toBe('read:notes');
    expect(less.claims['scope']).toBe('read:notes');
  });
});

describe('[POST /oauth/token] RFC 8693 §2.2.2 — the audience of a child (GATE 4b)', () => {
  const claims = { scope: 'read:notes' };

  it.each<Case>([
    [
      'its parent does not have',
      () => parent,
      { claims, form: { resource: TASKS } },
    ],
    [
      'the assertion leaves out',
      () => wideParent,
      { claims: { ...claims, resource: NOTES }, form: { resource: TASKS } },
    ],
  ])(
    'refuses an audience %s, with invalid_target (§2.2.2)',
    refuses('invalid_target')
  );

  it('gives a child the one resource it names, and no other (§2.1)', async () => {
    const child = await newChild(parent, REVIEWER, {
      key: childKey,
      claims,
      form: { resource: NOTES },
    });

    expect(child.claims.aud).toBe(NOTES);
  });
});

describe('[POST /oauth/token] RFC 9396 §6 — the rights of a child (GATE 4d)', () => {
  const naming = (...asked: Parameters<typeof rights>) => ({
    claims: { scope: 'read:notes', authorization_details: [rights(...asked)] },
  });

  it.each<Case>([
    [
      'at a place its parent has none for',
      () => parent,
      naming([GEARS], ['read']),
    ],
    [
      'its type is not registered for, though its parent has it',
      () => wideParent,
      naming([WIDGETS], ['write']),
    ],
  ])(
    'refuses a right %s, with invalid_authorization_details (§6, §8)',
    refuses('invalid_authorization_details')
  );

  it('gives a child the part its parent names, with the token that caused it (§6, §7.1)', async () => {
    const child = await newChild(wideParent, REVIEWER, {
      key: childKey,
      ...naming([WIDGETS], ['read']),
    });

    const given = [
      { ...rights([WIDGETS], ['read']), caused_by: wideParent.claims.jti },
    ];
    expect(child.tokens['authorization_details']).toEqual(given);
    expect(child.claims['authorization_details']).toEqual(given);
  });

  it('refuses an agent that narrows its own token a right the token does not have, with invalid_authorization_details (§6, §8)', async () => {
    await expectRefused(
      await narrow(parent, {
        authorization_details: JSON.stringify([rights([GEARS], ['read'])]),
      }),
      'invalid_authorization_details'
    );
  });
});
