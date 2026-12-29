import type { EventEnvelope } from '@qauth-labs/shared-events';
import {
  createManualClock,
  type ManualClock,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';

import {
  createMemoryStore,
  type MemoryRow,
  type MemoryStore,
} from '../testing/memory-store';
import {
  DEFAULT_DELIVERY_SETTINGS,
  DELIVERY_HOLD_INTERVAL_MS,
  type DeliveryRole,
  type DeliveryRoleOptions,
  resolveDeliverySettings,
  SIGNER_HOLD_WARN_INTERVAL_MS,
  startDeliveryRole,
} from './delivery-role';
import type {
  Delivery,
  DeliveryContext,
  DeliveryOutcome,
  DeliveryRoute,
  DeliverySigner,
  DeliveryStore,
  RouteDestination,
} from './types';
import { RESPONSE_EXCERPT_MAX_LENGTH } from './types';

/**
 * The delivery role's own logic (issue #460) against a store in memory: what
 * it fans out, how it hands out its slots, retries and gives up, and how it
 * stops. The container suites of `@qauth-labs/fastify-plugin-event-delivery`
 * run it against Postgres.
 */

const REALM = '01920000-0000-7000-8000-000000000001';
const OTHER_REALM = '01920000-0000-7000-8000-000000000002';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
const START = 1_800_000_000_000;
const POLL = 1_000;

let counter = 0;
function envelope(realm = REALM, type = SIGNED_IN): EventEnvelope {
  counter += 1;
  return {
    id: `01920000-0000-7000-8000-${String(counter).padStart(12, '0')}`,
    type,
    time: new Date(START).toISOString(),
    realm,
    category: 'user',
    data: {},
  } as EventEnvelope;
}

interface Call {
  readonly delivery: Delivery;
  readonly event: EventEnvelope;
  readonly context: DeliveryContext;
  readonly at: number;
}

/** A route of kind `test` that records each call and answers with `answer`. */
function route(
  clock: ManualClock,
  destinations: RouteDestination[] | (() => Promise<RouteDestination[]>),
  answer: (
    delivery: Delivery,
    call: number
  ) => Promise<DeliveryOutcome> | DeliveryOutcome = () => ({
    ok: true,
    statusCode: 200,
  }),
  kind = 'test'
): DeliveryRoute & { calls: Call[] } {
  const calls: Call[] = [];
  return {
    kind,
    calls,
    destinations:
      typeof destinations === 'function'
        ? destinations
        : async () => destinations,
    async deliver(delivery, event, context) {
      calls.push({ delivery, event, context, at: clock.now() });
      return answer(delivery, calls.length);
    },
  };
}

const signer: DeliverySigner = {
  signWebhook: async () => 'v1,signature',
  signEventToken: async () => ({ token: 'header.payload.signature' }),
  decrypt: async () => new Uint8Array(),
};

function logger() {
  return { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
}

const roles: Array<{ role: DeliveryRole; clock: ManualClock }> = [];

afterEach(async () => {
  // A route that never answers holds stop() until the shutdown limit passes.
  await Promise.all(
    roles.splice(0).map(async ({ role, clock }) => {
      const stopped = role.stop();
      await clock.advanceBy(role.settings.shutdownTimeoutMs);
      await stopped;
    })
  );
});

interface Setup {
  clock: ManualClock;
  store: MemoryStore;
  log: ReturnType<typeof logger>;
  attempts: Array<{ kind: string; result: string }>;
  role: DeliveryRole;
}

/** Start a role and let its first cycle give each realm its position. */
async function setup(
  routes: (clock: ManualClock) => DeliveryRoute[],
  options: Partial<DeliveryRoleOptions> = {},
  waitForFanOut = true,
  wrap: (store: MemoryStore) => DeliveryStore = (store) => store,
  ownerOf?: (row: MemoryRow) => string | undefined
): Promise<Setup & { routes: DeliveryRoute[] }> {
  const clock = createManualClock(START);
  const store = createMemoryStore(ownerOf);
  const log = logger();
  const attempts: Array<{ kind: string; result: string }> = [];
  const list = routes(clock);
  const role = startDeliveryRole({
    store: wrap(store),
    routes: list,
    signer,
    log,
    metrics: { attempt: (kind, result) => attempts.push({ kind, result }) },
    clock,
    random: () => 0,
    ...options,
  });
  roles.push({ role, clock });
  await clock.advanceBy(0);
  if (waitForFanOut)
    await vi.waitFor(() => expect(store.calls.fanOut).toBeGreaterThan(0));
  return { clock, store, log, attempts, role, routes: list };
}

describe('startDeliveryRole', () => {
  it('delivers each new event to each matching destination, with the event id', async () => {
    let all!: ReturnType<typeof route>;
    const { clock, store } = await setup((clock) => {
      all = route(clock, [
        { id: 'everything', realmId: REALM },
        { id: 'sign-outs', realmId: REALM, types: [SIGNED_OUT] },
        { id: 'admin', realmId: REALM, categories: ['admin'] },
        { id: 'elsewhere', realmId: OTHER_REALM },
      ]);
      return [all];
    });
    const signIn = envelope();
    const signOut = envelope(REALM, SIGNED_OUT);
    store.append(signIn);
    store.append(signOut);
    await clock.advanceBy(POLL);

    await vi.waitFor(() =>
      expect(store.rows.every((row) => row.status === 'delivered')).toBe(true)
    );
    expect(
      all.calls.map((call) => [
        call.delivery.destinationId,
        call.delivery.eventId,
        call.event.id,
      ])
    ).toEqual(
      expect.arrayContaining([
        ['everything', signIn.id, signIn.id],
        ['everything', signOut.id, signOut.id],
        ['sign-outs', signOut.id, signOut.id],
      ])
    );
    expect(all.calls).toHaveLength(3);
    expect(all.calls[0]?.context.signer).toBe(signer);
    expect(all.calls[0]?.delivery).toMatchObject({
      realmId: REALM,
      attempt: 1,
      destinationKind: 'test',
    });
  });

  it('retries with growing delays and ends delivered', async () => {
    let flaky!: ReturnType<typeof route>;
    const { clock, store, attempts } = await setup(
      (clock) => {
        flaky = route(
          clock,
          [{ id: 'flaky', realmId: REALM }],
          (_delivery, call) =>
            call <= 3
              ? { ok: false, errorClass: 'http_status', statusCode: 503 }
              : { ok: true, statusCode: 204 }
        );
        return [flaky];
      },
      {
        settings: {
          retry: {
            initialDelayMs: 10_000,
            maxDelayMs: 600_000,
            multiplier: 2,
            jitter: 0.2,
          },
        },
      }
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(flaky.calls).toHaveLength(1));
    for (let i = 0; i < 6; i += 1) await clock.advanceBy(20_000);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('delivered'));

    const at = flaky.calls.map((call) => call.at);
    const gaps = at.slice(1).map((time, i) => time - defined(at[i]));
    expect(gaps).toHaveLength(3);
    expect(gaps[1]).toBeGreaterThan(defined(gaps[0]));
    expect(gaps[2]).toBeGreaterThan(defined(gaps[1]));
    expect(gaps[0]).toBeGreaterThanOrEqual(10_000);
    expect(store.rows[0]).toMatchObject({
      attempt: 4,
      lastStatusCode: 204,
      lastErrorClass: null,
    });
    expect(attempts.map((attempt) => attempt.result)).toEqual([
      'retry',
      'retry',
      'retry',
      'delivered',
    ]);
  });

  it('ends failed after the last attempt, and keeps the row', async () => {
    let down!: ReturnType<typeof route>;
    const { clock, store, attempts, log } = await setup(
      (clock) => {
        down = route(clock, [{ id: 'down', realmId: REALM }], () => ({
          ok: false,
          errorClass: 'connect_failed',
        }));
        return [down];
      },
      {
        settings: {
          maxAttempts: 3,
          retry: { initialDelayMs: 1_000, maxDelayMs: 1_000 },
        },
      }
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    for (let i = 0; i < 10; i += 1) await clock.advanceBy(1_000);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('failed'));

    expect(down.calls).toHaveLength(3);
    expect(store.rows[0]).toMatchObject({
      attempt: 3,
      lastErrorClass: 'connect_failed',
    });
    expect(attempts.map((attempt) => attempt.result)).toEqual([
      'retry',
      'retry',
      'failed',
    ]);
    expect(log.warn).toHaveBeenCalledWith(
      expect.objectContaining({
        destinationId: 'down',
        errorClass: 'connect_failed',
        attempt: 3,
      }),
      'event delivery failed for good'
    );
  });

  it('ends failed at once on a refusal the route marks final', async () => {
    let gone!: ReturnType<typeof route>;
    const { clock, store } = await setup((clock) => {
      gone = route(clock, [{ id: 'gone', realmId: REALM }], () => ({
        ok: false,
        errorClass: 'destination_gone',
        statusCode: 410,
        retry: false,
      }));
      return [gone];
    });
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('failed'));
    expect(gone.calls).toHaveLength(1);
    expect(store.rows[0]).toMatchObject({
      lastStatusCode: 410,
      lastErrorClass: 'destination_gone',
    });
  });

  it('spends no attempt on a delivery the route holds, and delivers it once the hold ends', async () => {
    let holding = true;
    let held!: ReturnType<typeof route>;
    const { clock, store, attempts } = await setup(
      (clock) => {
        held = route(clock, [{ id: 'paused', realmId: REALM }], () =>
          holding ? { ok: false, hold: true } : { ok: true, statusCode: 202 }
        );
        return [held];
      },
      { settings: { maxAttempts: 2 } }
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(held.calls).toHaveLength(1));
    // More holds than the delivery has attempts, one hold interval apart.
    for (let calls = 2; calls <= 5; calls += 1) {
      await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
      await vi.waitFor(() => expect(held.calls).toHaveLength(calls));
    }
    const at = held.calls.map((call) => call.at);
    expect(
      at
        .slice(1)
        .every((time, i) => time - defined(at[i]) >= DELIVERY_HOLD_INTERVAL_MS)
    ).toBe(true);
    expect(held.calls.map((call) => call.delivery.attempt)).toEqual([
      1, 1, 1, 1, 1,
    ]);
    expect(store.rows[0]).toMatchObject({
      status: 'pending',
      attempt: 0,
      lastErrorClass: null,
    });
    expect(attempts).toEqual([]);

    holding = false;
    await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('delivered'));
    expect(store.rows[0]?.attempt).toBe(1);
    expect(attempts.map((attempt) => attempt.result)).toEqual(['delivered']);
  });

  it('holds a delivery whose signer cannot be reached, spending no attempt (#495)', async () => {
    let signerUp = false;
    let signing!: ReturnType<typeof route>;
    const { clock, store, attempts, log } = await setup(
      (clock) => {
        signing = route(clock, [{ id: 'a', realmId: REALM }], () =>
          signerUp
            ? Promise.resolve({ ok: true, statusCode: 202 } as DeliveryOutcome)
            : Promise.reject(
                Object.assign(new Error('temporarily_unavailable'), {
                  statusCode: 503,
                  code: 'TEMPORARILY_UNAVAILABLE',
                })
              )
        );
        return [signing];
      },
      { settings: { maxAttempts: 2 } }
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(signing.calls).toHaveLength(1));
    // More refusals than the delivery has attempts.
    for (let calls = 2; calls <= 4; calls += 1) {
      await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
      await vi.waitFor(() => expect(signing.calls).toHaveLength(calls));
    }
    expect(store.rows[0]).toMatchObject({
      status: 'pending',
      attempt: 0,
      lastErrorClass: null,
    });
    expect(attempts).toEqual([]);
    expect(log.warn).not.toHaveBeenCalledWith(
      expect.anything(),
      'event delivery failed for good'
    );

    signerUp = true;
    await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('delivered'));
    expect(attempts.map((attempt) => attempt.result)).toEqual(['delivered']);
  });

  it('warns at the first signer hold and again at an interval, and counts the holds (#495)', async () => {
    let signerUp = false;
    let signing!: ReturnType<typeof route>;
    const { clock, store, log, role } = await setup((clock) => {
      signing = route(clock, [{ id: 'a', realmId: REALM }], () =>
        signerUp
          ? Promise.resolve({ ok: true, statusCode: 202 } as DeliveryOutcome)
          : Promise.reject(
              Object.assign(new Error('temporarily_unavailable'), {
                statusCode: 503,
                code: 'TEMPORARILY_UNAVAILABLE',
              })
            )
      );
      return [signing];
    });
    const held =
      'the signer is unavailable; the delivery is held and spends no attempt';
    const stillHeld =
      'the signer is still unavailable; the delivery is still held';
    const warnings = (message: string) =>
      log.warn.mock.calls.filter(([, text]) => text === message).length;

    expect(role.signerHeld()).toEqual({ count: 0, oldestSeconds: 0 });
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(signing.calls).toHaveLength(1));
    await vi.waitFor(() => expect(warnings(held)).toBe(1));
    expect(role.signerHeld().count).toBe(1);

    // Held again and again: quiet until the interval has passed.
    const holdsPerInterval =
      SIGNER_HOLD_WARN_INTERVAL_MS / DELIVERY_HOLD_INTERVAL_MS;
    for (let calls = 2; calls <= holdsPerInterval; calls += 1) {
      await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
      await vi.waitFor(() => expect(signing.calls).toHaveLength(calls));
    }
    expect(warnings(held)).toBe(1);
    expect(warnings(stillHeld)).toBe(0);
    await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
    await vi.waitFor(() => expect(warnings(stillHeld)).toBe(1));
    expect(role.signerHeld()).toEqual({
      count: 1,
      oldestSeconds: SIGNER_HOLD_WARN_INTERVAL_MS / 1000,
    });
    expect(log.info).not.toHaveBeenCalledWith(expect.anything(), held);

    signerUp = true;
    await clock.advanceBy(DELIVERY_HOLD_INTERVAL_MS);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('delivered'));
    expect(role.signerHeld()).toEqual({ count: 0, oldestSeconds: 0 });
  });

  it.each([
    ['throws', () => Promise.reject(new Error('boom'))],
    [
      'returns no outcome',
      () => Promise.resolve(undefined as unknown as DeliveryOutcome),
    ],
    [
      'gives a message as its error class',
      () =>
        Promise.resolve({
          ok: false,
          errorClass: 'It broke: token=abc',
        } as DeliveryOutcome),
    ],
  ])(
    'records route_error and retries when the route %s',
    async (_label, answer) => {
      const { clock, store } = await setup((clock) => [
        route(clock, [{ id: 'a', realmId: REALM }], answer),
      ]);
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() =>
        expect(store.rows[0]?.lastErrorClass).toBe('route_error')
      );
      expect(store.rows[0]?.status).toBe('pending');
    }
  );

  it('stops waiting at the time limit, records timeout, and retries', async () => {
    let hanging!: ReturnType<typeof route>;
    const { clock, store } = await setup(
      (clock) => {
        // Ignores its signal and never answers.
        hanging = route(
          clock,
          [{ id: 'hangs', realmId: REALM }],
          () => new Promise<DeliveryOutcome>(() => undefined)
        );
        return [hanging];
      },
      { settings: { attemptTimeoutMs: 5_000 } }
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(hanging.calls).toHaveLength(1));
    await clock.advanceBy(5_000);
    await vi.waitFor(() =>
      expect(store.rows[0]?.lastErrorClass).toBe('timeout')
    );
    expect(hanging.calls[0]?.context.signal.aborted).toBe(true);
    expect(store.rows[0]?.status).toBe('pending');
  });

  it('keeps a hanging destination to its share of the slots, so another is delivered at once', async () => {
    let both!: ReturnType<typeof route>;
    const { clock, store } = await setup(
      (clock) => {
        both = route(
          clock,
          [
            { id: 'a-stalled', realmId: REALM },
            { id: 'b-healthy', realmId: REALM },
          ],
          (delivery) =>
            delivery.destinationId === 'a-stalled'
              ? new Promise<DeliveryOutcome>(() => undefined)
              : { ok: true, statusCode: 200 }
        );
        return [both];
      },
      {
        settings: {
          concurrency: 4,
          maxInFlightPerDestination: 2,
          attemptTimeoutMs: 50_000,
        },
      }
    );
    for (let i = 0; i < 10; i += 1) store.append(envelope());
    await clock.advanceBy(POLL);

    await vi.waitFor(() =>
      expect(
        store.rows.filter(
          (row) =>
            row.destinationId === 'b-healthy' && row.status === 'delivered'
        )
      ).toHaveLength(10)
    );
    // No time passed: the healthy destination did not wait for the stalled one.
    expect(clock.now()).toBe(START + POLL);
    const stalled = both.calls.filter(
      (call) => call.delivery.destinationId === 'a-stalled'
    );
    expect(stalled).toHaveLength(2);
  });

  it('keeps one owner’s many hanging destinations to one destination’s share', async () => {
    const slow = Array.from(
      { length: 40 },
      (_, i) => `slow-${String(i).padStart(2, '0')}`
    );
    const owners: Record<string, string | undefined> = {
      theirs: 'bob',
      'admin-set': undefined,
    };
    let sent!: ReturnType<typeof route>;
    const { clock, store } = await setup(
      (clock) => {
        sent = route(
          clock,
          [...slow, 'theirs', 'admin-set'].map((id) => ({
            id,
            realmId: REALM,
          })),
          (delivery) =>
            delivery.destinationId.startsWith('slow')
              ? new Promise<DeliveryOutcome>(() => undefined)
              : { ok: true, statusCode: 200 }
        );
        return [sent];
      },
      {
        settings: {
          concurrency: 10,
          maxInFlightPerDestination: 2,
          attemptTimeoutMs: 50_000,
        },
      },
      true,
      undefined,
      ({ destinationId }) =>
        destinationId in owners ? owners[destinationId] : 'mallory'
    );
    store.append(envelope());
    await clock.advanceBy(POLL);

    await vi.waitFor(() =>
      expect(
        store.rows
          .filter((row) => row.status === 'delivered')
          .map((row) => row.destinationId)
      ).toEqual(['theirs', 'admin-set'])
    );
    expect(clock.now()).toBe(START + POLL);
    expect(
      sent.calls.filter((call) =>
        call.delivery.destinationId.startsWith('slow')
      )
    ).toHaveLength(2);
  });

  it('delivers to a destination two owners share while one of them holds their slots', async () => {
    const slow = Array.from(
      { length: 40 },
      (_, i) => `slow-${String(i).padStart(2, '0')}`
    );
    const [first, second] = [envelope(), envelope()];
    let sent!: ReturnType<typeof route>;
    const { clock, store } = await setup(
      (clock) => {
        sent = route(
          clock,
          [...slow, 'shared'].map((id) => ({ id, realmId: REALM })),
          (delivery) =>
            delivery.destinationId.startsWith('slow')
              ? new Promise<DeliveryOutcome>(() => undefined)
              : { ok: true, statusCode: 200 }
        );
        return [sent];
      },
      {
        settings: {
          concurrency: 10,
          maxInFlightPerDestination: 2,
          attemptTimeoutMs: 50_000,
        },
      },
      true,
      undefined,
      // The first event is the one owner's everywhere; the second is the
      // other's, and only the shared destination answers.
      ({ eventId, destinationId }) =>
        eventId === second.id && destinationId === 'shared' ? 'bob' : 'mallory'
    );
    store.append(first);
    store.append(second);
    await clock.advanceBy(POLL);
    await vi.waitFor(() =>
      expect(
        store.rows.find(
          (row) => row.destinationId === 'shared' && row.eventId === second.id
        )?.status
      ).toBe('delivered')
    );
    expect(
      sent.calls.filter((call) =>
        call.delivery.destinationId.startsWith('slow')
      ).length
    ).toBeLessThanOrEqual(2);
  });

  it('keeps the destinations of many owners to half of the slots together', async () => {
    let sent!: ReturnType<typeof route>;
    const { clock, store } = await setup(
      (clock) => {
        sent = route(
          clock,
          Array.from({ length: 40 }, (_, i) => ({
            id: `slow-${i}`,
            realmId: REALM,
          })),
          () => new Promise<DeliveryOutcome>(() => undefined)
        );
        return [sent];
      },
      {
        settings: {
          concurrency: 10,
          maxInFlightPerDestination: 2,
          attemptTimeoutMs: 50_000,
        },
      },
      true,
      undefined,
      ({ destinationId }) => destinationId
    );
    store.append(envelope());
    await clock.advanceBy(POLL);
    await clock.advanceBy(POLL);
    expect(sent.calls).toHaveLength(5);
  });

  it('fans out nothing while a route cannot list its destinations', async () => {
    let failing = true;
    const listing = vi.fn(async () => {
      if (failing) throw new Error('listing failed');
      return [{ id: 'a', realmId: REALM }];
    });
    let other!: ReturnType<typeof route>;
    const { clock, store, log } = await setup(
      (clock) => {
        other = route(clock, [{ id: 'b', realmId: REALM }], undefined, 'other');
        return [route(clock, listing), other];
      },
      {},
      false
    );
    await vi.waitFor(() => expect(listing).toHaveBeenCalled());
    expect(store.calls.fanOut).toBe(0);
    expect(log.warn).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'test' }),
      'a delivery route could not list its destinations; nothing is fanned out this cycle'
    );

    failing = false;
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(store.calls.fanOut).toBe(1));
    store.append(envelope());
    await clock.advanceBy(POLL);
    await vi.waitFor(() =>
      expect(store.rows.map((row) => row.destinationId).sort()).toEqual([
        'a',
        'b',
      ])
    );
  });

  it('gives a destination with a subject list only the events about those subjects', async () => {
    const { clock, store } = await setup((clock) => [
      route(clock, [
        { id: 'user-a', realmId: REALM, subjects: [{ type: 'user', id: 'a' }] },
        { id: 'nobody', realmId: REALM, subjects: [] },
        { id: 'anyone', realmId: REALM },
      ]),
    ]);
    const aboutA = {
      ...envelope(),
      subject: { type: 'user', id: 'a' },
    } as EventEnvelope;
    const aboutB = {
      ...envelope(),
      subject: { type: 'user', id: 'b' },
    } as EventEnvelope;
    const aboutNone = envelope();
    store.append(aboutA);
    store.append(aboutB);
    store.append(aboutNone);
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(store.rows).toHaveLength(4));
    const rowsOf = (id: string) =>
      store.rows
        .filter((row) => row.destinationId === id)
        .map((row) => row.eventId)
        .sort();
    expect(rowsOf('user-a')).toEqual([aboutA.id]);
    expect(rowsOf('nobody')).toEqual([]);
    expect(rowsOf('anyone')).toEqual(
      [aboutA.id, aboutB.id, aboutNone.id].sort()
    );
  });

  it('reads a type rule: the client as the subject, no subject filter, or one client only', async () => {
    const { clock, store } = await setup((clock) => [
      route(clock, [
        {
          id: 'client-a',
          realmId: REALM,
          subjects: [{ type: 'client', id: 'cli-a' }],
          typeRules: { [SIGNED_IN]: { subjectFrom: 'client' } },
        },
        {
          id: 'own-client',
          realmId: REALM,
          subjects: [{ type: 'user', id: 'a' }],
          typeRules: { [SIGNED_IN]: { clientId: 'cli-a' } },
        },
        {
          id: 'every-subject',
          realmId: REALM,
          subjects: [],
          typeRules: { [SIGNED_IN]: { subjectFrom: 'none' } },
        },
      ]),
    ]);
    const viaA = {
      ...envelope(),
      subject: { type: 'user', id: 'a' },
      client: { id: 'cli-a' },
    } as EventEnvelope;
    const viaB = {
      ...envelope(),
      subject: { type: 'user', id: 'a' },
      client: { id: 'cli-b' },
    } as EventEnvelope;
    store.append(viaA);
    store.append(viaB);
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(store.rows).toHaveLength(4));
    const rowsOf = (id: string) =>
      store.rows
        .filter((row) => row.destinationId === id)
        .map((row) => row.eventId)
        .sort();
    expect(rowsOf('client-a')).toEqual([viaA.id]);
    expect(rowsOf('own-client')).toEqual([viaA.id]);
    expect(rowsOf('every-subject')).toEqual([viaA.id, viaB.id].sort());
  });

  it('leaves out a malformed destination and says so once', async () => {
    const { clock, store, log } = await setup((clock) => [
      route(clock, [
        { id: 'ok', realmId: REALM },
        { id: '', realmId: REALM },
        { id: 'bad-realm', realmId: 'not-a-uuid' },
        {
          id: 'bad-subjects',
          realmId: REALM,
          subjects: [{ type: 'user' }] as never,
        },
        {
          id: 'bad-rule',
          realmId: REALM,
          typeRules: { [SIGNED_IN]: { subjectFrom: 'actor' } } as never,
        },
        { id: 'bad-rules', realmId: REALM, typeRules: [] as never },
        {
          id: 'empty-client',
          realmId: REALM,
          typeRules: { [SIGNED_IN]: { clientId: '' } },
        },
        {
          id: 'long-client',
          realmId: REALM,
          typeRules: { [SIGNED_IN]: { clientId: 'c'.repeat(256) } },
        },
        { id: 'bad-each', realmId: REALM, eachClient: 'webhook' as never },
      ]),
    ]);
    store.append(envelope());
    await clock.advanceBy(POLL);
    await clock.advanceBy(POLL);
    await vi.waitFor(() =>
      expect(store.rows.map((row) => row.destinationId)).toEqual(['ok'])
    );
    const malformed = log.warn.mock.calls.filter(
      ([, message]) =>
        message ===
        'a delivery route listed a malformed destination; it receives nothing'
    );
    expect(malformed).toHaveLength(8);
  });

  it('hands the store a destination that stands for every client of its realm', async () => {
    const listed = {
      id: REALM,
      realmId: REALM,
      eachClient: 'backchannel_logout',
    } as const;
    const { clock, store } = await setup((clock) => [route(clock, [listed])]);
    const fanOut = vi.spyOn(store, 'fanOut');
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(fanOut).toHaveBeenCalled());
    expect(fanOut.mock.calls[0]?.[0].destinations).toEqual([
      expect.objectContaining(listed),
    ]);
  });

  it('fails an event the store cannot read, without calling the route', async () => {
    let unread!: ReturnType<typeof route>;
    const { clock, store } = await setup((clock) => {
      unread = route(clock, [{ id: 'a', realmId: REALM }]);
      return [unread];
    });
    store.rows.push({
      id: 'delivery-unreadable',
      kind: 'test',
      destinationId: 'a',
      event: null,
      eventId: envelope().id,
      realmId: REALM,
      status: 'pending',
      attempt: 0,
      nextAttemptAt: 0,
      lockedUntil: null,
      lastStatusCode: null,
      lastErrorClass: null,
      history: [],
    });
    await clock.advanceBy(POLL);
    await vi.waitFor(() => expect(store.rows[0]?.status).toBe('failed'));
    expect(store.rows[0]).toMatchObject({
      attempt: 1,
      lastErrorClass: 'unreadable_event',
    });
    expect(unread.calls).toHaveLength(0);
  });

  it('with no route, fans nothing out, touches no position and claims nothing', async () => {
    const { clock, store } = await setup(() => [], {}, false);
    await clock.advanceBy(POLL * 5);
    expect(store.calls.fanOut).toBe(0);
    expect(store.calls.claim).toBe(0);
  });

  it('passes the kinds it serves to the fan-out', async () => {
    const fanOut = vi.fn();
    await setup(
      (clock) => [
        route(clock, [], undefined, 'webhook'),
        route(clock, [], undefined, 'ssf'),
      ],
      {},
      true,
      (store) => ({
        ...store,
        fanOut: (request) => {
          fanOut(request.kinds);
          return store.fanOut(request);
        },
      })
    );
    expect(fanOut).toHaveBeenCalledWith(['webhook', 'ssf']);
  });

  it('passes the backfill window of each route that sets one to the fan-out (#624)', async () => {
    const fanOut = vi.fn();
    await setup(
      (clock) => [
        route(clock, [], undefined, 'webhook'),
        {
          ...route(clock, [], undefined, 'backchannel_logout'),
          backfillMs: 86_400_000,
        },
      ],
      {},
      true,
      (store) => ({
        ...store,
        fanOut: (request) => {
          fanOut(request.backfillMs);
          return store.fanOut(request);
        },
      })
    );
    expect(fanOut).toHaveBeenCalledWith({ backchannel_logout: 86_400_000 });
  });

  describe('the delivery history and finished deliveries (#538)', () => {
    it('keeps each attempt with its start and the start of the answer, cleaned and cut', async () => {
      let answering!: ReturnType<typeof route>;
      const { clock, store } = await setup(
        (clock) => {
          answering = route(
            clock,
            [{ id: 'answering', realmId: REALM }],
            (_delivery, call) =>
              call === 1
                ? {
                    ok: false,
                    errorClass: 'http_status',
                    statusCode: 502,
                    responseExcerpt: `bad\u0000gateway\u202e${'x'.repeat(400)}`,
                  }
                : { ok: true, statusCode: 204, responseExcerpt: '   ' }
          );
          return [answering];
        },
        { settings: { retry: { initialDelayMs: 1_000, maxDelayMs: 1_000 } } }
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(answering.calls).toHaveLength(1));
      await clock.advanceBy(1_000);
      await vi.waitFor(() => expect(store.rows[0]?.status).toBe('delivered'));

      const [first, second] = defined(store.rows[0]).history;
      assert.isDefined(first);
      expect(first).toMatchObject({
        result: 'retry',
        attempt: 1,
        statusCode: 502,
        errorClass: 'http_status',
        startedAt: defined(answering.calls[0]).at,
      });
      expect(first.responseExcerpt).toHaveLength(RESPONSE_EXCERPT_MAX_LENGTH);
      expect(first.responseExcerpt?.startsWith('bad gateway x')).toBe(true);
      // Nothing but blanks is no excerpt.
      expect(second).toEqual({
        result: 'delivered',
        attempt: 2,
        statusCode: 204,
        startedAt: defined(answering.calls[1]).at,
      });
    });

    it('tells the route once a delivery failed for good, and not on a retry', async () => {
      const finished = vi.fn<NonNullable<DeliveryRoute['finished']>>(
        async () => undefined
      );
      let mixed!: ReturnType<typeof route>;
      const { clock, store } = await setup(
        (clock) => {
          mixed = route(
            clock,
            [{ id: 'mixed', realmId: REALM }],
            (_delivery, call) =>
              call === 1
                ? { ok: false, errorClass: 'http_status', statusCode: 500 }
                : {
                    ok: false,
                    errorClass: 'destination_gone',
                    statusCode: 410,
                    retry: false,
                  }
          );
          return [Object.assign(mixed, { finished })];
        },
        { settings: { retry: { initialDelayMs: 1_000, maxDelayMs: 1_000 } } }
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(mixed.calls).toHaveLength(1));
      expect(finished).not.toHaveBeenCalled();
      await clock.advanceBy(1_000);
      await vi.waitFor(() => expect(store.rows[0]?.status).toBe('failed'));
      await vi.waitFor(() => expect(finished).toHaveBeenCalledTimes(1));
      expect(finished).toHaveBeenCalledWith(
        expect.objectContaining({
          id: defined(store.rows[0]).id,
          destinationId: 'mixed',
          attempt: 2,
        }),
        {
          result: 'failed',
          errorClass: 'destination_gone',
          statusCode: 410,
          at: clock.now(),
        }
      );
    });

    it('tells the route of a delivered one, with its status', async () => {
      const finished = vi.fn<NonNullable<DeliveryRoute['finished']>>(
        async () => undefined
      );
      const { clock, store } = await setup((clock) => [
        Object.assign(route(clock, [{ id: 'fine', realmId: REALM }]), {
          finished,
        }),
      ]);
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(finished).toHaveBeenCalledTimes(1));
      expect(finished.mock.calls[0]?.[1]).toEqual({
        result: 'delivered',
        statusCode: 200,
        at: clock.now(),
      });
    });

    it('does not tell the route of an outcome the store did not record: the claim had lost its lease', async () => {
      const finished = vi.fn<NonNullable<DeliveryRoute['finished']>>(
        async () => undefined
      );
      const { clock, store, log } = await setup(
        (clock) => [
          Object.assign(route(clock, [{ id: 'lost', realmId: REALM }]), {
            finished,
          }),
        ],
        {},
        true,
        (store) => ({ ...store, record: async () => false })
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() =>
        expect(log.warn).toHaveBeenCalledWith(
          expect.any(Object),
          'event delivery outcome not recorded: the claim had lost its lease'
        )
      );
      await clock.advanceBy(0);
      expect(finished).not.toHaveBeenCalled();
    });

    it('logs a route that cannot take a finished delivery, and keeps the outcome', async () => {
      const finished = vi.fn<NonNullable<DeliveryRoute['finished']>>(
        async () => {
          throw new Error('the subscription store is down');
        }
      );
      const { clock, store, log } = await setup((clock) => [
        Object.assign(route(clock, [{ id: 'counted', realmId: REALM }]), {
          finished,
        }),
      ]);
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() =>
        expect(log.warn).toHaveBeenCalledWith(
          expect.objectContaining({
            kind: 'test',
            deliveryId: defined(store.rows[0]).id,
          }),
          'a delivery route could not take a finished delivery'
        )
      );
      expect(store.rows[0]?.status).toBe('delivered');
    });
  });

  describe('stop', () => {
    it('claims nothing more and lets an attempt in flight finish', async () => {
      let answer!: (outcome: DeliveryOutcome) => void;
      let slow!: ReturnType<typeof route>;
      const { clock, store, role } = await setup(
        (clock) => {
          slow = route(
            clock,
            [{ id: 'slow', realmId: REALM }],
            () => new Promise<DeliveryOutcome>((resolve) => (answer = resolve))
          );
          return [slow];
        },
        { settings: { concurrency: 1, maxInFlightPerDestination: 1 } }
      );
      store.append(envelope());
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(slow.calls).toHaveLength(1));

      const stopped = role.stop();
      answer({ ok: true, statusCode: 200 });
      await stopped;
      expect(store.rows.map((row) => row.status)).toEqual([
        'delivered',
        'pending',
      ]);
      expect(slow.calls).toHaveLength(1);
      await clock.advanceBy(POLL * 10);
      expect(slow.calls).toHaveLength(1);
      expect(store.calls.release).toBe(0);
    });

    it('aborts and releases what is still running at the shutdown limit', async () => {
      let stuck!: ReturnType<typeof route>;
      const { clock, store, role, log } = await setup(
        (clock) => {
          stuck = route(
            clock,
            [{ id: 'stuck', realmId: REALM }],
            () => new Promise<DeliveryOutcome>(() => undefined)
          );
          return [stuck];
        },
        { settings: { shutdownTimeoutMs: 2_000, attemptTimeoutMs: 50_000 } }
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(stuck.calls).toHaveLength(1));

      const stopped = role.stop();
      await clock.advanceBy(2_000);
      await stopped;
      expect(stuck.calls[0]?.context.signal.aborted).toBe(true);
      expect(store.rows[0]).toMatchObject({
        status: 'pending',
        attempt: 1,
        lockedUntil: null,
        nextAttemptAt: START + POLL + 2_000,
        lastErrorClass: 'attempt_interrupted',
      });
      expect(log.warn).toHaveBeenCalledWith(
        expect.objectContaining({ deliveries: 1 }),
        'event deliveries still running at the shutdown limit were released'
      );
    });

    it('keeps the lease of an attempt whose outcome is being recorded', async () => {
      let recorded!: () => void;
      const gate = new Promise<void>((resolve) => (recorded = resolve));
      let fast!: ReturnType<typeof route>;
      const { clock, store, role } = await setup(
        (clock) => {
          fast = route(clock, [{ id: 'a', realmId: REALM }]);
          return [fast];
        },
        { settings: { shutdownTimeoutMs: 2_000 } },
        true,
        (store) => ({
          ...store,
          record: async (claim, outcome, now) => {
            await gate;
            return store.record(claim, outcome, now);
          },
        })
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(fast.calls).toHaveLength(1));

      let done = false;
      const stopped = role.stop().then(() => (done = true));
      await clock.advanceBy(2_000);
      expect(store.calls.release).toBe(0);
      expect(done).toBe(false);
      recorded();
      await stopped;
      expect(store.rows[0]).toMatchObject({
        status: 'delivered',
        lockedUntil: null,
      });
      expect(store.calls.release).toBe(0);
    });

    it('does not wait for ever on a store that stopped answering', async () => {
      const { clock, store, role } = await setup(
        (clock) => [
          route(
            clock,
            [{ id: 'a', realmId: REALM }],
            () => new Promise<DeliveryOutcome>(() => undefined)
          ),
        ],
        { settings: { shutdownTimeoutMs: 2_000, attemptTimeoutMs: 50_000 } },
        true,
        (store) => ({
          ...store,
          release: () => new Promise<number>(() => undefined),
        })
      );
      store.append(envelope());
      await clock.advanceBy(POLL);
      await vi.waitFor(() => expect(store.rows[0]?.attempt).toBe(1));

      let done = false;
      const stopped = role.stop().then(() => (done = true));
      await clock.advanceBy(2_000);
      expect(done).toBe(false);
      // The release hangs; its own limit passes, and the role stops.
      await clock.advanceBy(2_000);
      await stopped;
      expect(done).toBe(true);
    });

    it('is safe to call twice', async () => {
      const { role } = await setup((clock) => [route(clock, [])]);
      await Promise.all([role.stop(), role.stop()]);
    });
  });
});

describe('resolveDeliverySettings', () => {
  it('fills in the defaults', () => {
    expect(resolveDeliverySettings()).toEqual(DEFAULT_DELIVERY_SETTINGS);
    expect(
      resolveDeliverySettings({ retry: { initialDelayMs: 5_000 } }).retry
    ).toEqual({
      ...DEFAULT_DELIVERY_SETTINGS.retry,
      initialDelayMs: 5_000,
    });
  });

  it.each([
    [
      'an attempt that may outlive its lease',
      { leaseMs: 10_000, attemptTimeoutMs: 10_000 },
    ],
    ['no attempt', { maxAttempts: 0 }],
    [
      'more per destination than in all',
      { concurrency: 2, maxInFlightPerDestination: 3 },
    ],
    ['a page over 1000', { fanOutPageSize: 1001 }],
  ])('refuses %s', (_label, settings) => {
    expect(() => resolveDeliverySettings(settings)).toThrow(TypeError);
  });

  it('refuses two routes of one kind, and a kind that is not lower case', () => {
    const clock = createManualClock(START);
    const options = {
      store: createMemoryStore(),
      signer,
      log: logger(),
      clock,
    };
    expect(() =>
      startDeliveryRole({
        ...options,
        routes: [route(clock, []), route(clock, [])],
      })
    ).toThrow(TypeError);
    expect(() =>
      startDeliveryRole({
        ...options,
        routes: [route(clock, [], undefined, 'Webhook')],
      })
    ).toThrow(TypeError);
  });

  it.each([-1, 1.5, 31 * 24 * 60 * 60 * 1000])(
    'refuses a backfill window of %s',
    (backfillMs) => {
      const clock = createManualClock(START);
      const options = {
        store: createMemoryStore(),
        signer,
        log: logger(),
        clock,
      };
      expect(() =>
        startDeliveryRole({
          ...options,
          routes: [{ ...route(clock, []), backfillMs }],
        })
      ).toThrow('backfill');
    }
  );
});
