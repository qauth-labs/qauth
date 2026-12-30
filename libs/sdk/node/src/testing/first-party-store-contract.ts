/**
 * TEST SUPPORT: the checks every {@link FirstPartyStore} passes (#717). The
 * memory store runs them in the unit tests; the Redis store runs the same
 * list against a real Redis in the auth server's integration suite
 * (`node-sdk-first-party.integration.test.ts`), which loads this file by path.
 * It throws plain errors and imports no test runner, so either runner can call
 * it. Never shipped (tsconfig.npm.json leaves `src/testing/` out).
 */
import {
  FIRST_PARTY_RECORD_FORMAT,
  type FirstPartyRecord,
  type FirstPartyStore,
} from '../lib/first-party/store.js';

/** What a run of the contract needs from the store under test. */
export interface FirstPartyStoreContractContext {
  /** A store that shares no key with any other this run made. */
  makeStore(): FirstPartyStore | Promise<FirstPartyStore>;
  /** Let `ms` milliseconds pass for the store's expiries: a fake clock moved, or a real wait. */
  elapse(ms: number): Promise<void>;
}

/** One check of the contract. */
export interface FirstPartyStoreContractCase {
  readonly name: string;
  run(context: FirstPartyStoreContractContext): Promise<void>;
}

let counter = 0;

/** A key that no other check uses. */
const newKey = () => {
  counter += 1;
  return `key-${counter}-${Math.random().toString(36).slice(2)}`;
};

/** A record with a sign-in in progress and tokens; `accessToken` tells records apart. */
const record = (accessToken = 'access-token-1'): FirstPartyRecord => ({
  format: FIRST_PARTY_RECORD_FORMAT,
  issuer: 'https://as.example.com',
  clientId: 'client-0001',
  signIn: {
    codeVerifier: 'verifier-1',
    nonce: 'nonce-1',
    scope: 'openid',
    redirectUri: 'com.example.app:/callback',
    expiresAt: 1_800_000_000,
    register: false,
    authSession: 'handle-1',
    step: { type: 'password', alternatives: [{ type: 'password_reset' }] },
  },
  tokens: { accessToken, tokenType: 'Bearer', refreshToken: 'refresh-token-1' },
});

function assert(condition: boolean, message: string): asserts condition {
  if (!condition) throw new Error(`first-party store contract: ${message}`);
}

const same = (left: unknown, right: unknown) =>
  JSON.stringify(left) === JSON.stringify(right);

export const firstPartyStoreContract: readonly FirstPartyStoreContractCase[] = [
  {
    name: 'reads back what was set, under its own key',
    async run({ makeStore }) {
      const store = await makeStore();
      const key = newKey();
      assert(
        (await store.get(key)) === undefined,
        'an unknown key reads undefined'
      );
      await store.set(key, record(), 60);
      assert(
        same(await store.get(key), record()),
        'the record reads back whole'
      );
      assert(
        (await store.get(newKey())) === undefined,
        'another key stays empty'
      );
      await store.set(key, record('access-token-2'), 60);
      assert(
        same(await store.get(key), record('access-token-2')),
        'set replaces'
      );
    },
  },
  {
    name: 'replaces a record only while one is there',
    async run({ makeStore }) {
      const store = await makeStore();
      const key = newKey();
      assert(!(await store.replace(key, record(), 60)), 'nothing to replace');
      assert(
        (await store.get(key)) === undefined,
        'a refused replace writes nothing'
      );
      await store.set(key, record(), 60);
      assert(
        await store.replace(key, record('access-token-2'), 60),
        'the record is replaced'
      );
      assert(
        same(await store.get(key), record('access-token-2')),
        'the new record reads back'
      );
    },
  },
  {
    name: 'deletes a record, and a round that ends later does not bring it back',
    async run({ makeStore }) {
      const store = await makeStore();
      const key = newKey();
      await store.set(key, record(), 60);
      assert(
        same(await store.delete(key), record()),
        'delete returns what it removed'
      );
      assert(
        (await store.delete(key)) === undefined,
        'and nothing the second time'
      );
      assert((await store.get(key)) === undefined, 'the record is gone');
      assert(
        !(await store.replace(key, record(), 60)),
        'replace does not revive it'
      );
    },
  },
  {
    name: 'forgets a record after its time to live',
    async run({ makeStore, elapse }) {
      const store = await makeStore();
      const key = newKey();
      await store.set(key, record(), 1);
      await elapse(1200);
      assert((await store.get(key)) === undefined, 'the record expired');
      assert(
        !(await store.replace(key, record(), 60)),
        'an expired record is not replaced'
      );
    },
  },
  {
    name: 'gives the lock of a key to one holder, until it is released',
    async run({ makeStore }) {
      const store = await makeStore();
      const key = newKey();
      const [first, second] = await Promise.all([
        store.lock(key, 5000),
        store.lock(key, 5000),
      ]);
      assert(
        (first === undefined) !== (second === undefined),
        'exactly one of two takes it'
      );
      const token = (first ?? second) as string;
      assert(
        (await store.lock(newKey(), 5000)) !== undefined,
        'another key is free'
      );
      await store.unlock(key, 'not-the-token');
      assert(
        (await store.lock(key, 5000)) === undefined,
        'only its holder releases it'
      );
      await store.unlock(key, token);
      const next = await store.lock(key, 5000);
      assert(
        next !== undefined && next !== token,
        'released, it goes to the next one'
      );
    },
  },
  {
    name: 'ends a lock by itself, and its old holder cannot release the next one',
    async run({ makeStore, elapse }) {
      const store = await makeStore();
      const key = newKey();
      const old = (await store.lock(key, 200)) as string;
      await elapse(300);
      assert((await store.lock(key, 5000)) !== undefined, 'the lock ended');
      await store.unlock(key, old);
      assert(
        (await store.lock(key, 5000)) === undefined,
        'the next holder still has it'
      );
    },
  },
];
