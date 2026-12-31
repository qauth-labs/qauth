import {
  afterEach,
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { type SsfPollPlace, SsfPollWaits } from './poll-waits';

/** The polls that wait in one process (RFC 8936 §2.5, #1659). */

const NOW = 1_800_000_000_000;
const never = new AbortController().signal;

beforeEach(() => {
  vi.useFakeTimers({ now: NOW });
});

afterEach(() => {
  vi.useRealTimers();
});

function setup(maxWaiting = 10) {
  const streamsWithSets = vi.fn(
    async (_streamIds: readonly string[]): Promise<readonly string[]> => []
  );
  const log = { warn: vi.fn() };
  const waits = new SsfPollWaits({ streamsWithSets, maxWaiting, log });
  return { waits, streamsWithSets, log };
}

/** A place that waits, or the test fails. */
function placeOf(place: SsfPollPlace) {
  assert(place.kind === 'wait');
  return place;
}

/** A wait's end, once it has one. */
function ending(wait: Promise<boolean>) {
  const end: { woken?: boolean } = {};
  void wait.then((woken) => {
    end.woken = woken;
  });
  return end;
}

describe('SsfPollWaits', () => {
  it('asks once a second for every waiting stream together, and wakes those with a SET', async () => {
    const { waits, streamsWithSets } = setup();
    const a = ending(placeOf(waits.take('a')).next(NOW + 20_000, never));
    const alsoA = ending(placeOf(waits.take('a')).next(NOW + 20_000, never));
    const b = ending(placeOf(waits.take('b')).next(NOW + 20_000, never));

    await vi.advanceTimersByTimeAsync(2000);
    expect(streamsWithSets.mock.calls).toEqual([[['a', 'b']], [['a', 'b']]]);

    streamsWithSets.mockResolvedValueOnce(['a']);
    await vi.advanceTimersByTimeAsync(1000);
    expect([a.woken, alsoA.woken, b.woken]).toEqual([true, true, undefined]);

    await vi.advanceTimersByTimeAsync(1000);
    expect(streamsWithSets.mock.lastCall).toEqual([['b']]);
  });

  it('ends a wait at its deadline, and then asks nothing more', async () => {
    const { waits, streamsWithSets } = setup();
    const wait = ending(placeOf(waits.take('a')).next(NOW + 20_000, never));

    await vi.advanceTimersByTimeAsync(19_999);
    expect(wait.woken).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(wait.woken).toBe(false);

    streamsWithSets.mockClear();
    await vi.advanceTimersByTimeAsync(5000);
    expect(streamsWithSets).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
    expect(await placeOf(waits.take('a')).next(NOW + 20_000, never)).toBe(
      false
    );
  });

  it('wakes at once when a SET is stored in this process', async () => {
    const { waits, streamsWithSets } = setup();
    const a = ending(placeOf(waits.take('a')).next(NOW + 20_000, never));
    const b = ending(placeOf(waits.take('b')).next(NOW + 20_000, never));

    waits.wake('a');
    waits.wake('nobody-waits-here');
    await vi.advanceTimersByTimeAsync(0);

    expect([a.woken, b.woken]).toEqual([true, undefined]);
    expect(streamsWithSets).not.toHaveBeenCalled();
  });

  it('ends a wait when its client disconnects', async () => {
    const { waits } = setup();
    const client = new AbortController();
    const wait = ending(
      placeOf(waits.take('a')).next(NOW + 20_000, client.signal)
    );

    client.abort();
    await vi.advanceTimersByTimeAsync(0);

    expect(wait.woken).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    expect(
      await placeOf(waits.take('a')).next(NOW + 20_000, client.signal)
    ).toBe(false);
  });

  it('ends every wait when the server stops, and lets none begin', async () => {
    const { waits } = setup();
    const a = placeOf(waits.take('a'));
    const wait = ending(a.next(NOW + 20_000, never));
    const other = ending(placeOf(waits.take('b')).next(NOW + 20_000, never));

    waits.close();
    await vi.advanceTimersByTimeAsync(0);

    expect([wait.woken, other.woken]).toEqual([false, false]);
    expect(await a.next(NOW + 20_000, never)).toBe(false);
    expect(waits.take('c')).toEqual({ kind: 'full' });
    expect(vi.getTimerCount()).toBe(0);
  });

  it('gives a stream two places, until one is given back', () => {
    const { waits } = setup();
    const first = placeOf(waits.take('a'));
    placeOf(waits.take('a'));
    expect(waits.take('a')).toEqual({ kind: 'busy' });
    expect(waits.take('b').kind).toBe('wait');

    first.done();
    first.done();
    expect(waits.take('a').kind).toBe('wait');
    expect(waits.take('a')).toEqual({ kind: 'busy' });
  });

  it('is full at its limit before a stream is busy, so over the limit nobody is refused', () => {
    const { waits } = setup(2);
    const first = placeOf(waits.take('a'));
    placeOf(waits.take('a'));
    expect(waits.take('a')).toEqual({ kind: 'full' });
    expect(waits.take('b')).toEqual({ kind: 'full' });

    first.done();
    expect(waits.take('b').kind).toBe('wait');
    expect(setup(0).waits.take('a')).toEqual({ kind: 'full' });
  });

  it('waits on through a failing look, logs it once, and never runs two at a time', async () => {
    const { waits, streamsWithSets, log } = setup();
    streamsWithSets.mockRejectedValue(new Error('no database'));
    const wait = ending(placeOf(waits.take('a')).next(NOW + 20_000, never));

    await vi.advanceTimersByTimeAsync(3000);
    expect(streamsWithSets).toHaveBeenCalledTimes(3);
    expect(log.warn).toHaveBeenCalledTimes(1);

    let answer: (ids: readonly string[]) => void = () => undefined;
    streamsWithSets.mockImplementation(
      () => new Promise((resolve) => (answer = resolve))
    );
    await vi.advanceTimersByTimeAsync(3000);
    expect(streamsWithSets).toHaveBeenCalledTimes(4);
    answer(['a']);
    await vi.advanceTimersByTimeAsync(0);
    expect(wait.woken).toBe(true);
  });
});
