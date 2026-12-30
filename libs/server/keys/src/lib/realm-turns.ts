/**
 * The places a process's calls to one server share between realms: at most
 * `total` run at once and at most `perRealm` of one realm. A call past either
 * waits in its realm's queue, and a free place goes to the realms in turn, so
 * one realm's burst waits behind itself and not in front of the others.
 */
export interface RealmTurns {
  /**
   * Wait for a place for `realm`. The answer frees it, once. Rejects with
   * {@link RealmTurnRefusedError} when the realm's queue is full or no place
   * came within `maxWaitMs`.
   */
  enter(realm: string): Promise<() => void>;
}

/** Limits of {@link createRealmTurns}. */
export interface RealmTurnLimits {
  /** Calls that run at once. */
  readonly total: number;
  /** Calls of one realm that run at once. */
  readonly perRealm: number;
  /** Calls of one realm that wait. */
  readonly queuePerRealm: number;
  /** The longest a call waits, in ms. */
  readonly maxWaitMs: number;
}

/** No place came for a call: it never ran. */
export class RealmTurnRefusedError extends Error {
  constructor() {
    super('No place came for the call of this realm');
    this.name = 'RealmTurnRefusedError';
  }
}

interface Realm {
  running: number;
  /** The calls that wait, oldest first; each takes the place it is given. */
  readonly waiting: Set<() => void>;
}

/** Make the places. */
export function createRealmTurns(limits: RealmTurnLimits): RealmTurns {
  // The realms with a call, the one whose turn is next first.
  const realms = new Map<string, Realm>();
  let running = 0;

  const take = (name: string, realm: Realm): (() => void) => {
    running += 1;
    realm.running += 1;
    let held = true;
    return () => {
      if (!held) return;
      held = false;
      running -= 1;
      realm.running -= 1;
      forget(name, realm);
      next();
    };
  };

  const forget = (name: string, realm: Realm): void => {
    if (realm.running === 0 && realm.waiting.size === 0) realms.delete(name);
  };

  /** Give the free places away, one realm after another. */
  const next = (): void => {
    while (running < limits.total) {
      let given = false;
      for (const [name, realm] of realms) {
        if (realm.waiting.size === 0 || realm.running >= limits.perRealm)
          continue;
        // Behind the others from now on.
        realms.delete(name);
        realms.set(name, realm);
        const [first] = realm.waiting;
        first?.();
        given = true;
        break;
      }
      if (!given) return;
    }
  };

  return {
    enter(name) {
      let realm = realms.get(name);
      if (realm === undefined) {
        realm = { running: 0, waiting: new Set() };
        realms.set(name, realm);
      }
      const own = realm;
      if (
        own.waiting.size === 0 &&
        own.running < limits.perRealm &&
        running < limits.total
      ) {
        return Promise.resolve(take(name, own));
      }
      if (own.waiting.size >= limits.queuePerRealm) {
        return Promise.reject(new RealmTurnRefusedError());
      }
      return new Promise((resolve, reject) => {
        const begin = (): void => {
          clearTimeout(deadline);
          own.waiting.delete(begin);
          resolve(take(name, own));
        };
        const deadline = setTimeout(() => {
          own.waiting.delete(begin);
          forget(name, own);
          reject(new RealmTurnRefusedError());
        }, limits.maxWaitMs);
        deadline.unref?.();
        own.waiting.add(begin);
      });
    },
  };
}
