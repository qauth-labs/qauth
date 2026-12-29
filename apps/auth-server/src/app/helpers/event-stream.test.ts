import { describe, expect, it, vi } from 'vitest';

import { CursorExpiredError, InvalidCursorError } from './api-request-errors';
import { readEventStream } from './event-stream';

/**
 * The shared event stream read (#539): what the store answers becomes a page
 * of envelopes and a cursor that is never null, a position the store refuses
 * becomes `invalid_cursor`, and an expired one `cursor_expired`.
 */

const REALM = '0192f1c4-0000-7000-8000-000000000001';

function positionError(): Error {
  const error = new Error('not a position of this realm');
  error.name = 'EventPositionError';
  return error;
}

describe('readEventStream (#539)', () => {
  it('reads from earliest when no cursor is given, and answers the envelopes and the next position', async () => {
    const event = { id: 'e1' };
    const readStream = vi.fn().mockResolvedValue({
      expired: false,
      events: [{ event, position: 'p1' }],
      next: 'p1:next',
    });
    const tx = { tx: true };
    await expect(
      readEventStream(
        { readStream },
        { realmId: REALM, limit: 10, filters: { category: 'admin' } },
        tx as never
      )
    ).resolves.toEqual({ items: [event], nextCursor: 'p1:next' });
    expect(readStream).toHaveBeenCalledWith(
      REALM,
      'earliest',
      10,
      { category: 'admin' },
      tx
    );
  });

  it('passes a cursor, latest and earliest on as they are, and no filter as none', async () => {
    const readStream = vi
      .fn()
      .mockResolvedValue({ expired: false, events: [], next: 'n' });
    for (const cursor of ['latest', 'earliest', 'cDE6Li4u']) {
      await expect(
        readEventStream({ readStream }, { realmId: REALM, limit: 1, cursor })
      ).resolves.toEqual({ items: [], nextCursor: 'n' });
      expect(readStream).toHaveBeenLastCalledWith(
        REALM,
        cursor,
        1,
        {},
        undefined
      );
    }
  });

  it('answers a position the store refuses as invalid_cursor, and nothing else so', async () => {
    const refused = vi.fn().mockRejectedValue(positionError());
    await expect(
      readEventStream(
        { readStream: refused },
        { realmId: REALM, limit: 1, cursor: 'x' }
      )
    ).rejects.toBeInstanceOf(InvalidCursorError);
    const failing = vi
      .fn()
      .mockRejectedValue(new TypeError('limit out of range'));
    await expect(
      readEventStream({ readStream: failing }, { realmId: REALM, limit: 1 })
    ).rejects.toBeInstanceOf(TypeError);
  });

  it('answers an expired position as cursor_expired, 410', async () => {
    const readStream = vi.fn().mockResolvedValue({ expired: true });
    const error = await readEventStream(
      { readStream },
      { realmId: REALM, limit: 1, cursor: 'x' }
    )
      .then(() => undefined)
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(CursorExpiredError);
    expect(error).toMatchObject({ statusCode: 410, code: 'CURSOR_EXPIRED' });
  });
});
