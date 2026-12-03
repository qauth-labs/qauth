import {
  ENVELOPE_SCHEMA_FILE,
  EVENT_CATEGORIES,
  EVENT_TYPE_PATTERN,
  SCHEMA_BASE_URL,
} from '@qauth-labs/shared-events';
import type { FastifyInstance, FastifyPluginAsync } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  PAGE_CURSOR_MAX_LENGTH,
  pageQuerySchema,
  streamPageSchema,
} from '../../api-conventions/paging';
import { type AdminOperation, operationSchemaExtensions } from '../../helpers/admin-operations';
import { type EventStreamFilters, readEventStream } from '../../helpers/event-stream';
import { ADMIN_SECURITY_SCHEME, adminTransaction, requestAdminCaller } from '../pipeline';
import { EVENT_OPERATION_IDS } from './operations';

/**
 * THE EVENT ROUTE OF THE ADMIN API (ADR-018 §3, ADR-019 Decisions 7 and 8,
 * ADR-020 §4, issue #539).
 *
 * `GET /admin/v1-rc.0/realms/{realmId}/events` answers one page of the
 * realm's events, oldest first, and the cursor to read on from. The read is
 * the shared one (`helpers/event-stream.ts`); this module is its HTTP shape.
 *
 * - The admin pipeline decides who may read which realm: a realm-local admin
 *   reads its own realm, and another realm needs a grant of the operator
 *   realm's (a realm the caller holds no grant on is answered as not found).
 *   It counts the call against the caller's budget, and audits it.
 * - The page holds the events as the event store keeps them, the envelope of
 *   `reference/events`: an admin event's diff with every secret masked, as it
 *   was written.
 * - `nextCursor` is never `null`, the one exception to the list shape of
 *   #506: a stream has no last page. The filters never move it.
 */

/** The path of a realm's events, as the admin listener routes it. */
const EVENTS_PATH = '/admin/v1-rc.0/realms/:realmId/events';

/** The most event types one read names. */
export const EVENT_TYPE_FILTER_MAX = 50;

const realmParams = z.object({ realmId: z.uuid() });

/** A query value that is given once or repeated: always a list. */
function repeated<Item extends z.ZodType>(item: Item, max: number) {
  return z.preprocess(
    (value) => (typeof value === 'string' ? [value] : value),
    z.array(item).min(1).max(max)
  );
}

/**
 * The read's query: `limit` and `cursor`, as every list takes them, and the
 * filters. A filter narrows the page; the cursor is the same whatever the
 * filters, so a reader may change them and read on.
 */
export const eventQuerySchema = pageQuerySchema.extend({
  cursor: z
    .string()
    .min(1)
    .max(PAGE_CURSOR_MAX_LENGTH)
    .optional()
    .describe(
      'Where to read from: the `nextCursor` of an earlier page of this realm; `earliest`, after the newest event deleted of the categories the read covers (the oldest event, when none has been deleted); or `latest`, for the events written after this call. Absent: `earliest`.'
    ),
  type: repeated(z.string().regex(EVENT_TYPE_PATTERN), EVENT_TYPE_FILTER_MAX)
    .optional()
    .describe(
      'Only events of this type, `urn:qauth:event:<name>:v<N>`. Repeat the parameter to read several types.'
    ),
  category: z.enum(EVENT_CATEGORIES).optional().describe('Only `user` or only `admin` events.'),
  subject: z
    .string()
    .min(1)
    .max(255)
    .optional()
    .describe("Only events about this subject: the envelope's `subject.id`."),
  client: z
    .string()
    .min(1)
    .max(255)
    .optional()
    .describe("Only events whose request came through this client: the envelope's `client.id`."),
  from: z.iso
    .datetime({ offset: true })
    .optional()
    .describe('Only events whose `time` is at or after this RFC 3339 time.'),
});

/**
 * One event, as the event store keeps it: the envelope of EVT-01, whose JSON
 * Schema is published apart from this document. Described here as an object
 * that names it, as the realm file is: the envelope is a format of its own,
 * whose ids are not all UUIDs (an actor's id may be a `client_id`), so the
 * family's id rule does not describe it.
 */
const eventItemSchema = z.record(z.string(), z.unknown()).meta({
  id: 'AdminEvent',
  description: `One event of the realm, as its envelope, whose JSON Schema is ${SCHEMA_BASE_URL}${ENVELOPE_SCHEMA_FILE}: id, type, time, realm, category, actor, subject, client, request and data. An admin event's data holds the diff of the change, every secret masked.`,
});

/** The page: the events, and the cursor to read on from, never `null`. */
const eventPageSchema = streamPageSchema(eventItemSchema).meta({
  id: 'AdminEventPage',
  description:
    'A page of the realm’s events, oldest first, and the cursor to read on from. nextCursor is never null: a page with no event still answers where to read on from.',
});

/** The filters of a read, from its query. */
function filtersOf(query: z.infer<typeof eventQuerySchema>): EventStreamFilters {
  return {
    ...(query.type === undefined ? {} : { types: query.type }),
    ...(query.category === undefined ? {} : { category: query.category }),
    ...(query.subject === undefined ? {} : { subjectId: query.subject }),
    ...(query.client === undefined ? {} : { clientId: query.client }),
    ...(query.from === undefined ? {} : { fromTime: Date.parse(query.from) }),
  };
}

/**
 * The event operation, from the registry the admin pipeline classifies
 * against. A registry without it, such as a test's, registers no route.
 */
function eventOperation(fastify: FastifyInstance): AdminOperation | undefined {
  return fastify.adminApi.registry.get(EVENT_OPERATION_IDS.list);
}

/** Register the event route behind the admin pipeline. */
export const eventRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operation = eventOperation(fastify);
  if (operation === undefined) return;

  typed.get(
    EVENTS_PATH,
    {
      config: { operation: operation.id },
      schema: {
        ...operationSchemaExtensions(operation),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Read the events of a realm',
        description:
          'Answers the realm’s events after the cursor, oldest first, in the order they can no longer change: an event whose transaction is still open is answered on a later call, never before a cursor already handed out. Read on with nextCursor, which is never null, also when no newer event exists yet. Delivery is at least once: an event keeps its id, so a reader drops one it has seen. A cursor that does not parse, or that another realm’s read answered, is refused (400 invalid_cursor). One older than an event retention has deleted is refused (410 cursor_expired): read again from earliest and accept the gap. The filters narrow a page and never move the cursor. One call looks at no more than 5000 events, so a filtered page may be short, or empty, while more events follow. User events are kept for less time than admin events, so an unfiltered read from earliest starts after the newest deleted user event; read with category=admin for the older admin events. It needs events.read.',
        'x-qauth-errors': [400, 401, 403, 404, 410],
        params: realmParams,
        querystring: eventQuerySchema,
        response: { 200: eventPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { limit, cursor } = request.query;
      const page = await readEventStream(
        request.server.repositories.events,
        { realmId, cursor, limit, filters: filtersOf(request.query) },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );
};
