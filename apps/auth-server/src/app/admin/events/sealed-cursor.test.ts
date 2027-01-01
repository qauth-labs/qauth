import { randomUUID } from 'node:crypto';

import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { PAGE_CURSOR_MAX_LENGTH } from '../../api-conventions/paging';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { InvalidCursorError } from '../../helpers/api-request-errors';
import { sealedValueContext } from '../secrets/sealed-values';
import { EVENT_OPERATION_IDS } from './operations';
import {
  EVENT_CURSOR_CONTEXT,
  openEventCursor,
  sealEventCursor,
} from './sealed-cursor';

/**
 * The cursor of the events read (#1868), over a real in-memory signer: what a
 * cursor shows of the position it holds, which cursors open, and which are
 * refused. The read itself runs against real containers in
 * `admin-events.integration.test.ts`.
 */

const SIGNER = createTestSigner();
/** The event store's answer on a plain position: whether an earlier release may have answered it. */
const acceptsPlainPosition = vi.fn<(position: string) => Promise<boolean>>();
const server = {
  signer: SIGNER.signer,
  repositories: { events: { acceptsPlainPosition } },
};
const REALM = randomUUID();
const OTHER_REALM = randomUUID();

/** The event store's plain text of a position (`libs/infra/db/src/lib/events/position.ts`). */
const positionOf = (xid: bigint, seq: bigint, realmId = REALM) =>
  Buffer.from(`p1:${realmId}:${xid}:${seq}`, 'utf8').toString('base64url');
const POSITION = positionOf(88_120_416n, 90_577_313n);
const LONGEST = positionOf(2n ** 64n - 1n, 2n ** 63n - 1n);

/** A cursor as a reader decodes it: its text, and each part of it as the bytes it spells. */
const decoded = (cursor: string) =>
  [
    cursor,
    ...cursor
      .split('.')
      .map((part) => Buffer.from(part, 'base64url').toString('latin1')),
  ].join('\n');

/** `text` with the character at `index` changed to another of the alphabet. */
const changedAt = (text: string, index: number) =>
  `${text.slice(0, index)}${text[index] === 'A' ? 'B' : 'A'}${text.slice(index + 1)}`;

beforeEach(() => {
  acceptsPlainPosition.mockReset().mockResolvedValue(true);
});

beforeAll(async () => {
  await SIGNER.addRealm({ issuer: 'https://alpha.example.com', id: REALM });
  await SIGNER.addRealm({
    issuer: 'https://beta.example.com',
    id: OTHER_REALM,
  });
});

describe('the sealed event cursor (#1868)', () => {
  it('opens to the position it was sealed from, in its realm', async () => {
    for (const position of [positionOf(0n, 0n), POSITION, LONGEST]) {
      const cursor = await sealEventCursor(server, REALM, position);
      await expect(openEventCursor(server, REALM, cursor)).resolves.toBe(
        position
      );
    }
  });

  it('shows neither counter, nor how long they are, nor whether two cursors are of one place', async () => {
    const cursor = await sealEventCursor(server, REALM, POSITION);
    const shown = decoded(cursor);
    for (const counter of ['88120416', '90577313', POSITION])
      expect(shown).not.toContain(counter);
    const [small, large, again] = await Promise.all([
      sealEventCursor(server, REALM, positionOf(0n, 0n)),
      sealEventCursor(server, REALM, LONGEST),
      sealEventCursor(server, REALM, POSITION),
    ]);
    expect(small).toHaveLength(cursor.length);
    expect(large).toHaveLength(cursor.length);
    expect(again).not.toBe(cursor);
  });

  it('fits the longest cursor a list takes, with the longest kid a ciphertext carries', async () => {
    const cursor = await sealEventCursor(server, REALM, LONGEST);
    const kid = cursor.split('.')[1] as string;
    expect(cursor.length - kid.length + 255).toBeLessThanOrEqual(
      PAGE_CURSOR_MAX_LENGTH
    );
    expect(encodeURIComponent(cursor)).toBe(cursor);
    await expect(
      sealEventCursor(server, REALM, 'x'.repeat(129))
    ).rejects.toBeInstanceOf(RangeError);
  });

  it('refuses a cursor changed anywhere, and one with a character more or less', async () => {
    const cursor = await sealEventCursor(server, REALM, POSITION);
    const [version, kid, nonce, body] = cursor.split('.') as [
      string,
      string,
      string,
      string,
    ];
    const changed = [
      ...Array.from(cursor, (character, index) =>
        character === '.' ? undefined : changedAt(cursor, index)
      ).filter((text) => text !== undefined),
      `${cursor}A`,
      cursor.slice(0, -1),
      `${version}.${kid}.${nonce}A.${body}`,
      `${cursor}.`,
      `${cursor}=`,
      ` ${cursor}`,
      `${kid}.${nonce}.${body}`,
      '.',
      'v1.a.b.c',
    ];
    for (const text of changed) {
      await expect(
        openEventCursor(server, REALM, text),
        text
      ).rejects.toMatchObject({
        name: 'InvalidCursorError',
        statusCode: 400,
        message: "The cursor is not one this realm's event stream answered.",
      });
    }
  });

  it("refuses another realm's cursor, and a value sealed for another use", async () => {
    const others = await sealEventCursor(
      server,
      OTHER_REALM,
      positionOf(1n, 1n, OTHER_REALM)
    );
    await expect(openEventCursor(server, REALM, others)).rejects.toBeInstanceOf(
      InvalidCursorError
    );
    const secret = await SIGNER.signer.encrypt('admin', {
      realmId: REALM,
      plaintext: Buffer.from(POSITION, 'utf8'),
      context: sealedValueContext('plugins.update', '/secrets/clientSecret', {
        params: {},
        scope: null,
      }),
    });
    await expect(openEventCursor(server, REALM, secret)).rejects.toBeInstanceOf(
      InvalidCursorError
    );
  });

  // `secrets.seal` seals a value of the caller's choice: it must never make a cursor.
  it('has a context no secret member is sealed under', () => {
    // Pinned as a string: a cursor a reader stored names it.
    expect(EVENT_CURSOR_CONTEXT).toBe('admin-sealed-value:events.list:cursor');
    expect(
      OPERATION_REGISTRY.get(EVENT_OPERATION_IDS.list)?.secretMembers ?? []
    ).toEqual([]);
    expect(
      sealedValueContext(EVENT_OPERATION_IDS.list, 'cursor', {
        params: {},
        scope: null,
      })
    ).not.toBe(EVENT_CURSOR_CONTEXT);
  });

  it('leaves a start as it is, and asks neither the signer nor the event store', async () => {
    const decrypt = vi.fn();
    const asked = { ...server, signer: { ...SIGNER.signer, decrypt } };
    for (const cursor of [undefined, 'earliest', 'latest'])
      await expect(openEventCursor(asked, REALM, cursor)).resolves.toBe(cursor);
    expect(decrypt).not.toHaveBeenCalled();
    expect(acceptsPlainPosition).not.toHaveBeenCalled();
  });

  it('reads a plain cursor the event store accepts, and asks the signer nothing', async () => {
    const decrypt = vi.fn();
    const asked = { ...server, signer: { ...SIGNER.signer, decrypt } };
    await expect(openEventCursor(asked, REALM, POSITION)).resolves.toBe(
      POSITION
    );
    expect(acceptsPlainPosition).toHaveBeenCalledExactlyOnceWith(POSITION);
    expect(decrypt).not.toHaveBeenCalled();
  });

  it('refuses a plain cursor the event store does not accept as it refuses a changed one', async () => {
    acceptsPlainPosition.mockResolvedValue(false);
    for (const cursor of [POSITION, 'x', 'Earliest'])
      await expect(
        openEventCursor(server, REALM, cursor),
        cursor
      ).rejects.toMatchObject({
        name: 'InvalidCursorError',
        statusCode: 400,
        message: "The cursor is not one this realm's event stream answered.",
      });
  });

  it('never asks the event store about a sealed cursor: the server answered it itself', async () => {
    acceptsPlainPosition.mockResolvedValue(false);
    const cursor = await sealEventCursor(server, REALM, LONGEST);
    await expect(openEventCursor(server, REALM, cursor)).resolves.toBe(LONGEST);
    expect(acceptsPlainPosition).not.toHaveBeenCalled();
  });

  it('passes on a failure of the signer as it is: it says nothing of the cursor', async () => {
    const cursor = await sealEventCursor(server, REALM, POSITION);
    const down = new Error('the signer does not answer');
    const failing = {
      ...server,
      signer: {
        ...SIGNER.signer,
        encrypt: () => Promise.reject(down),
        decrypt: () => Promise.reject(down),
      },
    };
    await expect(openEventCursor(failing, REALM, cursor)).rejects.toBe(down);
    await expect(sealEventCursor(failing, REALM, POSITION)).rejects.toBe(down);
  });
});
