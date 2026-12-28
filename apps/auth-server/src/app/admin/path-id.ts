import { z } from 'zod';

/**
 * An id in an admin path: a UUID in any case (RFC 9562 §4), read in lower
 * case, as Postgres prints it and every reader compares it. An event's
 * subject, a Redis key and an audit row take the id from the path, so each
 * admin route parses its ids with this and none with `z.uuid()`.
 */
export const pathIdSchema = z.uuid().toLowerCase();
