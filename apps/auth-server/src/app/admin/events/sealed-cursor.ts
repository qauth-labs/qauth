import { ADMIN_SEALED_VALUE_CONTEXT_PREFIX } from '@qauth-labs/fastify-plugin-signer';
import type { FastifyInstance } from 'fastify';

import { InvalidCursorError } from '../../helpers/api-request-errors';
import { NOT_A_STREAM_CURSOR } from '../../helpers/event-stream';
import {
  isNotSealedHere,
  SEALED_VALUE_SIGNER_CALLER,
} from '../secrets/sealed-values';
import { EVENT_OPERATION_IDS } from './operations';

/**
 * THE CURSOR OF THE EVENTS READ, SEALED (ADR-019 Decision 8, issue #1868).
 *
 * The event store's position names the last event a reader has by two
 * counters of the whole database: the writing transaction's number and the
 * event's sequence number. Both grow with every realm's activity, so a reader
 * of one realm that could read them would learn how busy the others are. The
 * plain position stays inside the server. `events.list` answers it encrypted
 * with the realm's `data_at_rest` key, and opens it when a reader sends it
 * back.
 *
 * - The signer authenticates the realm and the context with the ciphertext,
 *   so a cursor opens only in the realm whose read answered it, and nothing
 *   sealed for another use opens as a cursor. It runs as the signer's `admin`
 *   caller, in the namespace of the values the admin API seals for itself
 *   (`../secrets/sealed-values.ts`). `secrets.seal` cannot make one:
 *   `events.list` declares no secret member, and a secret's context ends in
 *   the 43 characters of a digest.
 * - The plaintext has one length, whatever the counters are: AES-GCM keeps a
 *   plaintext's length, which would otherwise tell how many digits they have.
 * - Every seal has a nonce of its own, so two cursors of one place differ,
 *   and a reader that compares them does not learn whether the server moved.
 *
 * A release before 0.4.2 answered the plain position. A reader may have stored
 * one, so it is read as before; the page it gets answers a sealed cursor. The
 * plain form is read for that upgrade alone, and has to go in a later release:
 * nothing authenticates it, so a reader can still make positions up and find
 * by trial where its own events stand between the two counters.
 */

/** The context a cursor is sealed under. A stored cursor names it: it never changes. */
export const EVENT_CURSOR_CONTEXT = `${ADMIN_SEALED_VALUE_CONTEXT_PREFIX}${EVENT_OPERATION_IDS.list}:cursor`;

/** The length every position is padded to, in bytes; the longest one takes 107. */
const PADDED_POSITION_BYTES = 128;

/** What a position is padded with: no character of its base64url text. */
const PADDING = ' ';

/** Between the parts of a sealed value; a plain position never holds it. */
const PART_SEPARATOR = '.';

type WithSigner = Pick<FastifyInstance, 'signer'>;

/** The cursor to answer for `position`, a place in the stream of the realm `realmId`. */
export async function sealEventCursor(
  fastify: WithSigner,
  realmId: string,
  position: string
): Promise<string> {
  if (Buffer.byteLength(position, 'utf8') > PADDED_POSITION_BYTES) {
    throw new RangeError('The event position is longer than a cursor holds');
  }
  return fastify.signer.encrypt(SEALED_VALUE_SIGNER_CALLER, {
    realmId,
    plaintext: Buffer.from(
      position.padEnd(PADDED_POSITION_BYTES, PADDING),
      'utf8'
    ),
    context: EVENT_CURSOR_CONTEXT,
  });
}

/**
 * Where a read of the realm `realmId` starts, from the `cursor` its query
 * names: the position a sealed cursor holds. Anything else is returned as it
 * is, for the event store to check: `earliest`, `latest`, no cursor, or a
 * plain position an earlier release answered.
 *
 * @throws {InvalidCursorError} when a sealed cursor does not open: it was
 *   changed, or was not sealed for this use in this realm
 */
export async function openEventCursor(
  fastify: WithSigner,
  realmId: string,
  cursor: string | undefined
): Promise<string | undefined> {
  if (cursor === undefined || !cursor.includes(PART_SEPARATOR)) return cursor;
  if (!isSpelledOnce(cursor)) throw new InvalidCursorError(NOT_A_STREAM_CURSOR);
  try {
    const plaintext = await fastify.signer.decrypt(SEALED_VALUE_SIGNER_CALLER, {
      realmId,
      ciphertext: cursor,
      context: EVENT_CURSOR_CONTEXT,
    });
    return plaintext.toString('utf8').trimEnd();
  } catch (error) {
    if (isNotSealedHere(error)) {
      throw new InvalidCursorError(NOT_A_STREAM_CURSOR);
    }
    throw error;
  }
}

/**
 * Whether the parts of a sealed value are the base64url its bytes are written
 * as. A decoder ignores a stray last character, so a cursor with one would
 * open like the one it was made from.
 */
function isSpelledOnce(sealed: string): boolean {
  return sealed
    .split(PART_SEPARATOR)
    .slice(-2)
    .every(
      (part) => Buffer.from(part, 'base64url').toString('base64url') === part
    );
}
