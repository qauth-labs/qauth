import type { FastifyInstance, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

// The helpers' modules read the environment at import; these rules read none of it.
vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import {
  type AddressChangeDependencies,
  startAddressChange,
} from './account-addresses';
import type { RealmRow } from './request-realm';

/**
 * The start of an address change does the same work whether or not the new
 * address is another account's (#690): the same lookups, one code digest, one
 * request to the send caps and one write, in the same order. The answer then
 * takes the same time on any machine, which a clock on a shared CI runner
 * cannot show to the millisecond. `account-addresses.integration.test.ts`
 * compares the answers themselves, over HTTP.
 */

const REALM = { id: 'realm-1' } as unknown as RealmRow;
const PERSON = 'user-1';
const OWN_ADDRESS = 'person@example.com';
const NEW_ADDRESS = 'new@example.com';
const NOW = 1_800_000_000_000;

/** What one start did, in order, and what it left for after the answer. */
interface Trace {
  readonly steps: string[];
  readonly answer: Awaited<ReturnType<typeof startAddressChange>>;
  /** The mail handed to the send caps, if any. */
  readonly codeMail: unknown;
  /** The held change, as written to Redis. */
  readonly held: Record<string, unknown>;
  readonly countQuiet: unknown;
  readonly addressChangeTaken: ReturnType<typeof vi.fn>;
}

/** Start a change to {@link NEW_ADDRESS}, whose password credential is `holder`'s. */
async function startWith(
  holder: { readonly userId: string } | undefined
): Promise<Trace> {
  const steps: string[] = [];
  /** A step that answers only on a later turn, as a store does. */
  const step = <Args extends unknown[], Result>(
    name: string,
    answer: (...args: Args) => Result
  ) =>
    vi.fn(async (...args: Args): Promise<Result> => {
      steps.push(name);
      await new Promise((resolve) => setImmediate(resolve));
      return answer(...args);
    });

  const redisEval = step('hold the change', () => 1);
  const fastify = {
    repositories: {
      userCredentials: {
        findByUserIdAndType: step('read the own password', () => ({
          realmId: REALM.id,
          userId: PERSON,
          externalSub: OWN_ADDRESS,
        })),
        findByRealmProviderSub: step('look the new address up', () => holder),
      },
    },
    policyStore: {
      ofRealm: () => ({
        policies: {
          accounts: { allowIdentifierChange: true },
          notices: {},
          password: {},
          mail: {},
          signIn: { methods: ['password'] },
        },
      }),
    },
    redis: { eval: redisEval, get: step('read the answers left', () => null) },
  } as unknown as FastifyInstance;

  const sendCode = step('ask the send caps', () => ({
    kind: 'accepted',
    passUsed: false,
  }));
  // Only a taken address has one.
  const addressChangeTaken = vi.fn();
  const deps = {
    mailer: { sendCode, addressChangeTaken },
    digest: step('digest the code', () => 'hmac'),
  } as unknown as AddressChangeDependencies;

  const answer = await startAddressChange(
    fastify,
    {} as FastifyRequest,
    deps,
    { realm: REALM, userId: PERSON, clientId: null },
    { use: 'sign_in', address: NEW_ADDRESS },
    NOW
  );
  const [, input] = sendCode.mock.calls[0] as unknown as [
    unknown,
    { mail?: unknown; countQuiet?: unknown },
  ];
  const [, , , held] = redisEval.mock.calls[0] as unknown as [
    string,
    number,
    string,
    string,
  ];
  return {
    steps,
    answer,
    codeMail: input.mail,
    countQuiet: input.countQuiet,
    held: JSON.parse(held) as Record<string, unknown>,
    addressChangeTaken,
  };
}

describe('startAddressChange — a taken address costs what a free one does (#690)', () => {
  it('takes the same steps, in the same order, and answers the same', async () => {
    const free = await startWith(undefined);
    const taken = await startWith({ userId: 'user-2' });

    expect(free.steps).toEqual([
      'read the own password',
      'read the answers left',
      'look the new address up',
      'digest the code',
      'ask the send caps',
      'hold the change',
    ]);
    expect(taken.steps).toEqual(free.steps);
    expect(free.answer).toMatchObject({ kind: 'started', use: 'sign_in' });
    expect(taken.answer).toEqual(free.answer);
  });

  it('mails the code to a free address, and only the notice to a taken one’s owner', async () => {
    const free = await startWith(undefined);
    const taken = await startWith({ userId: 'user-2' });

    expect(free.codeMail).toMatchObject({
      template: 'code',
      purpose: 'confirm_address',
    });
    expect(free.addressChangeTaken).not.toHaveBeenCalled();
    expect(free.held).toMatchObject({
      address: NEW_ADDRESS,
      from: OWN_ADDRESS,
      taken: false,
    });

    expect(taken.codeMail).toBeUndefined();
    expect(taken.addressChangeTaken).toHaveBeenCalledExactlyOnceWith(
      REALM,
      NEW_ADDRESS
    );
    // Either way a quietly dropped start counts on the account's own limit.
    expect([free.countQuiet, taken.countQuiet]).toEqual([true, true]);
    expect(taken.held).toMatchObject({
      address: NEW_ADDRESS,
      from: OWN_ADDRESS,
      taken: true,
    });
  });
});
