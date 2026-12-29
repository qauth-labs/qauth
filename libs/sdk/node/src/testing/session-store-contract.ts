/**
 * TEST SUPPORT: the checks every {@link SessionStore} passes (#676). The
 * memory store runs them in the unit tests; the Redis store runs the same
 * list against a real Redis in the auth server's integration suite
 * (`node-sdk-session.integration.test.ts`), which loads this file by path.
 * It throws plain errors and imports no test runner, so either runner can
 * call it. Never shipped (tsconfig.npm.json leaves `src/testing/` out).
 */
import {
  SESSION_RECORD_FORMAT,
  type SessionRecord,
  type SessionStore,
} from '../lib/session-store.js';

/** What a run of the contract needs from the store under test. */
export interface SessionStoreContractContext {
  /** A store that shares no key with any other this run made. */
  makeStore(): SessionStore | Promise<SessionStore>;
  /** Let `ms` milliseconds pass for the store's expiries: a fake clock moved, or a real wait. */
  elapse(ms: number): Promise<void>;
}

/** One check of the contract. */
export interface SessionStoreContractCase {
  readonly name: string;
  run(context: SessionStoreContractContext): Promise<void>;
}

let counter = 0;

/** A session id that no other check uses. */
const newId = () => {
  counter += 1;
  return `${'s'.repeat(30)}${String(counter).padStart(6, '0')}${Math.random().toString(36).slice(2, 9).padEnd(7, '0')}`;
};

/** A record with `sid`, and `accessToken` to tell records apart. */
function record(
  sid: string | undefined,
  accessToken = 'access-token-1'
): SessionRecord {
  const now = Math.floor(Date.now() / 1000);
  return {
    format: SESSION_RECORD_FORMAT,
    issuer: 'https://as.example.com',
    clientId: 'client-0001',
    sub: 'user-0001',
    ...(sid === undefined ? {} : { sid }),
    tokens: {
      accessToken,
      tokenType: 'Bearer',
      expiresAt: now + 900,
      refreshToken: 'refresh-token-1',
      idToken: 'header.payload.signature',
      scope: 'openid',
    },
    createdAt: now,
    expiresAt: now + 3600,
  };
}

function assert(condition: boolean, message: string): asserts condition {
  if (!condition) throw new Error(`session store contract: ${message}`);
}

const same = (a: unknown, b: unknown) =>
  JSON.stringify(a) === JSON.stringify(b);

const sorted = (ids: readonly string[]) => [...ids].sort();

export const sessionStoreContract: readonly SessionStoreContractCase[] = [
  {
    name: 'has nothing under an id it was never given',
    async run({ makeStore }) {
      const store = await makeStore();
      assert(
        (await store.get(newId())) === undefined,
        'get of an unknown id returned a record'
      );
    },
  },
  {
    name: 'hands back the record it was given, as it was given',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      const kept = record('sid-a');
      await store.set(id, kept, 60);
      assert(
        same(await store.get(id), kept),
        'get did not return the record set'
      );
    },
  },
  {
    name: 'replaces a record that set writes again',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      await store.set(id, record('sid-a', 'first'), 60);
      await store.set(id, record('sid-a', 'second'), 60);
      assert(
        (await store.get(id))?.tokens.accessToken === 'second',
        'the second set was lost'
      );
    },
  },
  {
    name: 'replace writes only while a record is there',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      assert(
        (await store.replace(id, record('sid-a'), 60)) === false,
        'replace wrote a new record'
      );
      assert(
        (await store.get(id)) === undefined,
        'replace left a record behind'
      );
      await store.set(id, record('sid-a', 'first'), 60);
      assert(
        (await store.replace(id, record('sid-a', 'second'), 60)) === true,
        'replace refused'
      );
      assert(
        (await store.get(id))?.tokens.accessToken === 'second',
        'replace did not write'
      );
      assert(
        sorted(await store.findBySid('sid-a')).includes(id),
        'replace dropped the sid index'
      );
    },
  },
  {
    name: 'delete removes the record and its sid entry; deleting nothing is no error',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      await store.set(id, record('sid-a'), 60);
      await store.delete(id);
      assert((await store.get(id)) === undefined, 'the record survived delete');
      assert(
        !(await store.findBySid('sid-a')).includes(id),
        'the sid index kept a deleted id'
      );
      await store.delete(id);
      await store.delete(newId());
    },
  },
  {
    name: 'replace does not bring back a deleted session',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      await store.set(id, record('sid-a'), 60);
      await store.delete(id);
      assert(
        (await store.replace(id, record('sid-a'), 60)) === false,
        'replace wrote'
      );
      assert(
        (await store.get(id)) === undefined,
        'the deleted session came back'
      );
      assert(
        !(await store.findBySid('sid-a')).includes(id),
        'the deleted session is indexed'
      );
    },
  },
  {
    name: 'finds every live session of a sid, and only those',
    async run({ makeStore }) {
      const store = await makeStore();
      const [a, b, c, d] = [newId(), newId(), newId(), newId()];
      await store.set(a, record('sid-a'), 60);
      await store.set(b, record('sid-a'), 60);
      await store.set(c, record('sid-c'), 60);
      await store.set(d, record(undefined), 60);
      assert(
        same(sorted(await store.findBySid('sid-a')), sorted([a, b])),
        'findBySid sid-a'
      );
      assert(same(await store.findBySid('sid-c'), [c]), 'findBySid sid-c');
      assert(
        same(await store.findBySid('sid-none'), []),
        'findBySid of an unknown sid'
      );
    },
  },
  {
    name: 'moves a session to its new sid when set writes another',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      await store.set(id, record('sid-old'), 60);
      await store.set(id, record('sid-new'), 60);
      assert(
        same(await store.findBySid('sid-old'), []),
        'the old sid still lists the session'
      );
      assert(
        same(await store.findBySid('sid-new'), [id]),
        'the new sid does not list it'
      );
    },
  },
  {
    name: 'forgets a record, and its sid entry, once its time is up',
    async run({ makeStore, elapse }) {
      const store = await makeStore();
      const short = newId();
      const long = newId();
      await store.set(short, record('sid-a'), 1);
      await store.set(long, record('sid-a'), 60);
      await elapse(1_500);
      assert(
        (await store.get(short)) === undefined,
        'an expired record was returned'
      );
      assert(
        same(await store.findBySid('sid-a'), [long]),
        'findBySid listed an expired session'
      );
      assert(
        (await store.replace(short, record('sid-a'), 60)) === false,
        'replace wrote an expired record'
      );
      assert(
        (await store.get(long)) !== undefined,
        'a live record expired too soon'
      );
    },
  },
  {
    name: 'keeps a record with a DPoP key whole',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      const base = record('sid-a');
      const bound: SessionRecord = {
        ...base,
        tokens: { ...base.tokens, tokenType: 'DPoP' },
        dpop: {
          algorithm: 'ES256',
          privateJwk: {
            kty: 'EC',
            crv: 'P-256',
            x: 'WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbm8PxLD7Ntk',
            y: 'Ft64NGqgUi-Lmmt5NnuyXD3Lb7RAlFnzXcoUlbFRO6g',
            d: 'pQ3Tu4t2ZMb0tuB0oRBNB3oBJRmJ6qjxH8tSi3kt0Rk',
          },
          publicJwk: {
            kty: 'EC',
            crv: 'P-256',
            x: 'WbbXwVYGdJoP4Xm3qCkGvBRcRvKtEfXDbm8PxLD7Ntk',
            y: 'Ft64NGqgUi-Lmmt5NnuyXD3Lb7RAlFnzXcoUlbFRO6g',
          },
        },
      };
      await store.set(id, bound, 60);
      assert(
        same(await store.get(id), bound),
        'the DPoP key did not come back whole'
      );
    },
  },
  {
    name: 'keeps when a sid ended, until its time is up',
    async run({ makeStore, elapse }) {
      const store = await makeStore();
      if (store.markEnded === undefined || store.endedAt === undefined) return;
      const key = newId();
      assert(
        (await store.endedAt(key)) === undefined,
        'a sid that never ended has a mark'
      );
      await store.markEnded(key, 1_800_000_000, 1);
      assert((await store.endedAt(key)) === 1_800_000_000, 'the mark was lost');
      assert(
        (await store.endedAt(newId())) === undefined,
        'marks are not per key'
      );
      await elapse(1_500);
      assert(
        (await store.endedAt(key)) === undefined,
        'the mark outlived its time'
      );
    },
  },
  {
    name: 'lets one holder take a session lock at a time',
    async run({ makeStore }) {
      const store = await makeStore();
      const id = newId();
      const first = await store.lock(id, 10_000);
      assert(
        typeof first === 'string' && first !== '',
        'the free lock was refused'
      );
      assert(
        (await store.lock(id, 10_000)) === undefined,
        'a held lock was taken again'
      );
      assert(
        typeof (await store.lock(newId(), 10_000)) === 'string',
        'locks are not per session'
      );
      await store.unlock(id, 'not-the-holder');
      assert(
        (await store.lock(id, 10_000)) === undefined,
        'a stranger released the lock'
      );
      await store.unlock(id, first);
      const second = await store.lock(id, 10_000);
      assert(
        typeof second === 'string' && second !== first,
        'the released lock was refused'
      );
    },
  },
  {
    name: 'frees a lock its holder never releases once its time is up',
    async run({ makeStore, elapse }) {
      const store = await makeStore();
      const id = newId();
      assert(
        typeof (await store.lock(id, 300)) === 'string',
        'the free lock was refused'
      );
      await elapse(600);
      assert(
        typeof (await store.lock(id, 300)) === 'string',
        'an expired lock was still held'
      );
    },
  },
];
