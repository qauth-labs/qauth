import { describe, expect, it } from 'vitest';

import { createRealmTurns, RealmTurnRefusedError } from './realm-turns';

const LIMITS = { total: 2, perRealm: 2, queuePerRealm: 10, maxWaitMs: 1_000 };
const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

describe('the turns of the realms', () => {
  it('gives a free place to the realms in turn, whoever queued first', async () => {
    const turns = createRealmTurns(LIMITS);
    const order: string[] = [];
    const leaves: (() => void)[] = [];
    const enter = async (realm: string) => {
      const leave = await turns.enter(realm);
      order.push(realm);
      leaves.push(leave);
    };
    const all = ['a', 'a', 'a', 'a', 'a', 'b', 'c'].map(enter);
    await settle();
    expect(order).toEqual(['a', 'a']);
    for (let index = 0; index < all.length; index += 1) {
      leaves[index]?.();
      await settle();
    }
    await Promise.all(all);
    expect(order.slice(0, 5).sort()).toEqual(['a', 'a', 'a', 'b', 'c']);
  });

  it("holds a realm to its own share while places are free, and lets another's call in", async () => {
    const turns = createRealmTurns({ ...LIMITS, total: 3, perRealm: 1 });
    await turns.enter('a');
    let second = false;
    void turns.enter('a').then(() => (second = true));
    await turns.enter('b');
    await settle();
    expect(second).toBe(false);
  });

  it('refuses a call past the queue and one that waits too long, and frees a place once', async () => {
    const turns = createRealmTurns({
      total: 1,
      perRealm: 1,
      queuePerRealm: 1,
      maxWaitMs: 20,
    });
    const leave = await turns.enter('a');
    const waiting = turns.enter('a');
    await expect(turns.enter('a')).rejects.toBeInstanceOf(
      RealmTurnRefusedError
    );
    await expect(waiting).rejects.toBeInstanceOf(RealmTurnRefusedError);
    leave();
    leave();
    await turns.enter('a');
    await expect(turns.enter('b')).rejects.toBeInstanceOf(
      RealmTurnRefusedError
    );
  });
});
