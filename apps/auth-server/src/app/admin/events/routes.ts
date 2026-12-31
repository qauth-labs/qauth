import {
  ENVELOPE_SCHEMA_FILE,
  EVENT_CATEGORIES,
  EVENT_SEVERITIES,
  EVENT_TYPE_PATTERN,
  EVENT_TYPES,
  type EventCategory,
  SCHEMA_BASE_URL,
} from '@qauth-labs/shared-events';
import { boundedArray } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  PAGE_CURSOR_MAX_LENGTH,
  pageQuerySchema,
  pageSchema,
  streamPageSchema,
} from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { InvalidCursorError } from '../../helpers/api-request-errors';
import {
  type EventStreamFilters,
  type EventStreamPage,
  readEventStream,
} from '../../helpers/event-stream';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  adminTransaction,
  requestAdminCaller,
} from '../pipeline';
import { EVENT_OPERATION_IDS } from './operations';
import { openEventCursor, sealEventCursor } from './sealed-cursor';

/**
 * THE EVENT ROUTES OF THE ADMIN API (ADR-018 §3, ADR-019 Decisions 7 and 8,
 * ADR-020 §3 and §4, issues #539 and #706).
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
 *   #506: a stream has no last page. The filters never move it. It is the
 *   store's position, sealed for the realm (`sealed-cursor.ts`, #1868).
 * - The page is read in the route's `preHandler`, after the pipeline's stages
 *   and before the transaction the call's audit row commits in: the signer,
 *   which opens and seals the cursor, may be another host, and a handler waits
 *   on none while it holds its connection (`../handler-scope.ts`).
 */

/** The path of a realm's events, as the admin listener routes it. */
const EVENTS_PATH = '/admin/v1-rc.0/realms/:realmId/events';

/** The event types QAuth records (#706), under the realm the caller reads. */
const EVENT_TYPES_PATH = '/admin/v1-rc.0/realms/:realmId/event-types';

/** How long the realm keeps its events, and the oldest it holds (#706). */
const EVENT_RETENTION_PATH = '/admin/v1-rc.0/realms/:realmId/event-retention';

/** The cursors of the event type list carry this name. */
const EVENT_TYPE_LIST = 'admin.eventTypes';

/** The most event types one read names. */
export const EVENT_TYPE_FILTER_MAX = 50;

const realmParams = z.object({ realmId: pathIdSchema });

/** A query value that is given once or repeated: always a list. */
export function repeated<Item extends z.ZodType>(item: Item, max: number) {
  return z.preprocess(
    (value) => (typeof value === 'string' ? [value] : value),
    boundedArray(z.array(item).min(1), max)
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
  category: z
    .enum(EVENT_CATEGORIES)
    .optional()
    .describe('Only `user` or only `admin` events.'),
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
    .describe(
      "Only events whose request came through this client: the envelope's `client.id`."
    ),
  from: z.iso
    .datetime({ offset: true })
    .optional()
    .describe('Only events whose `time` is at or after this RFC 3339 time.'),
  to: z.iso
    .datetime({ offset: true })
    .optional()
    .describe(
      'Only events whose `time` is before this RFC 3339 time. With `from`, a range: `from` is in it, `to` is not.'
    ),
  actor: z
    .string()
    .min(1)
    .max(255)
    .optional()
    .describe(
      "Only events whose actor is this: the envelope's `actor.id`, such as a person's or an admin's account id, a client's `client_id` or an operator's operating-system user."
    ),
  ip: z
    .union([z.ipv4(), z.ipv6()])
    .optional()
    .describe(
      "Only events whose request came from this IP address: the envelope's `request.ip`, compared as an address, so every spelling of an IPv6 address matches. An IPv4-mapped IPv6 address is read in its IPv4 form, as events record it."
    ),
  target: z
    .string()
    .min(1)
    .max(255)
    .optional()
    .describe(
      'Only admin events about this target: the `data.target.id` of an admin change, such as a realm id or a `client_id`, or the `subject.id` of an admin event that names a subject, such as `user.disabled`. A user event never matches.'
    ),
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

/** Each call's page, read before its transaction and answered by its handler. */
const pages = new WeakMap<
  FastifyRequest,
  { readonly items: EventStreamPage['items']; readonly nextCursor: string }
>();

/**
 * The preHandler of `events.list`: open the cursor, read the page and seal
 * the position to read on from, with no database connection held while the
 * signer is asked.
 *
 * @throws {InvalidCursorError} on a cursor this realm's read did not answer
 * @throws {CursorExpiredError} on one older than an event retention deleted
 */
async function readEventPage(request: FastifyRequest): Promise<void> {
  const { server } = request;
  const realmId = requestAdminCaller(request).targetRealm.id;
  const query = request.query as z.infer<typeof eventQuerySchema>;
  const { items, nextPosition } = await readEventStream(
    server.repositories.events,
    {
      realmId,
      from: await openEventCursor(server, realmId, query.cursor),
      limit: query.limit,
      filters: filtersOf(query),
    }
  );
  pages.set(request, {
    items,
    nextCursor: await sealEventCursor(server, realmId, nextPosition),
  });
}

/**
 * An IP address as events record it (`eventRequest` in the event contract):
 * an IPv4-mapped IPv6 address in its IPv4 form, however it is spelled
 * (`::ffff:192.0.2.5`, `::ffff:c000:205`, `0:0:0:0:0:ffff:192.0.2.5`), and
 * any other in lower case; the read compares addresses, not their text.
 */
export function recordedAddress(ip: string): string {
  if (ip.includes(':')) {
    let host: string;
    try {
      // The URL standard writes an IPv6 address one way: compressed, lower case, hex groups.
      host = new URL(`http://[${ip}]/`).hostname;
    } catch {
      return ip.toLowerCase();
    }
    const mapped = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(host);
    if (mapped) {
      const high = Number.parseInt(mapped[1] as string, 16);
      const low = Number.parseInt(mapped[2] as string, 16);
      return [high >> 8, high & 0xff, low >> 8, low & 0xff].join('.');
    }
  }
  return ip.toLowerCase();
}

/** The filters of a read, from its query. */
export function filtersOf(
  query: z.infer<typeof eventQuerySchema>
): EventStreamFilters {
  return {
    ...(query.type === undefined ? {} : { types: query.type }),
    ...(query.category === undefined ? {} : { category: query.category }),
    ...(query.subject === undefined ? {} : { subjectId: query.subject }),
    ...(query.client === undefined ? {} : { clientId: query.client }),
    ...(query.from === undefined ? {} : { fromTime: Date.parse(query.from) }),
    ...(query.to === undefined ? {} : { toTime: Date.parse(query.to) }),
    ...(query.actor === undefined ? {} : { actorId: query.actor }),
    ...(query.ip === undefined ? {} : { requestIp: recordedAddress(query.ip) }),
    ...(query.target === undefined ? {} : { targetId: query.target }),
  };
}

/** The query of the event type list: a page, and the category to list. */
export const eventTypeQuerySchema = pageQuerySchema.extend({
  category: z
    .enum(EVENT_CATEGORIES)
    .optional()
    .describe(
      'Only the types of `user` events, or only those of `admin` events.'
    ),
});

/** One event type, as the event type list answers it (#706). */
const eventTypeSchema = z
  .object({
    type: z.string().meta({
      description:
        'The type, `urn:qauth:event:<name>:v<N>` or `:v<N>-rc.<M>`, as the events of the type carry it.',
    }),
    title: z.string().meta({
      description:
        'What happened, in a few readable words, such as `Signed in`: what an event viewer shows beside the type. No two types of different names share one.',
    }),
    description: z
      .string()
      .meta({ description: 'When QAuth emits it, in one or two sentences.' }),
    category: z.enum(EVENT_CATEGORIES).meta({
      description:
        "`user`: an end user's own activity. `admin`: an administrator's change.",
    }),
    severity: z.string().meta({
      'x-extensible-enum': [...EVENT_SEVERITIES],
      description:
        '`info`: normal operation. `warning`: a refusal or a failure someone may need to look at. `critical`: a security incident, or an emergency action an operator took.',
    }),
  })
  .meta({
    id: 'AdminEventType',
    description:
      'An event type QAuth records, from its registry, which https://docs.qauth.dev/reference/events/ lists.',
  });

/** The event types, in the registry's order: the order of the events page. */
const LISTED_EVENT_TYPES = EVENT_TYPES.map((definition) => ({
  type: definition.type,
  title: definition.title,
  description: definition.description,
  category: definition.category,
  severity: definition.severity,
}));

/**
 * The position after which a page of the event type list starts: after the
 * type its cursor names, among the types the page lists.
 *
 * @throws {InvalidCursorError} when the cursor does not parse, another list
 *   issued it, or it names no type of the list
 */
function eventTypeStart(
  types: readonly { readonly type: string }[],
  cursor: string | undefined
): number {
  if (cursor === undefined) return 0;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new InvalidCursorError();
  }
  const { l, i } = (parsed ?? {}) as { l?: unknown; i?: unknown };
  const index = types.findIndex((listed) => listed.type === i);
  if (l !== EVENT_TYPE_LIST || index < 0) throw new InvalidCursorError();
  return index + 1;
}

/** One category's retention, as `eventRetention.get` answers it (#706). */
const categoryRetentionSchema = (category: EventCategory) =>
  z.object({
    retentionDays: z.int().meta({
      description:
        category === 'user'
          ? 'How many days the realm keeps its user events before the retention job deletes them, once every delivery destination has finished them: the realm policy retention.userEventDays.'
          : 'How many days the realm keeps its admin events, never fewer than 90, before the retention job deletes the oldest of them: the realm policy retention.adminEventDays.',
    }),
    oldestEventTime: z.iso
      .datetime()
      .nullable()
      .meta({
        description: `The time of the oldest ${category} event the realm still holds, as an RFC 3339 time in UTC; null when it holds none.`,
      }),
  });

/** How long the realm keeps its events, and how far back they reach (#706). */
const eventRetentionSchema = z
  .object({
    user: categoryRetentionSchema('user'),
    admin: categoryRetentionSchema('admin'),
  })
  .meta({
    id: 'AdminEventRetention',
    description:
      'How long the realm keeps each category of its events, and the oldest event of each it still holds. A read from earliest starts after the newest event the retention deleted of the categories it covers, so it may not reach an older event the store still holds.',
  });

/** An epoch-millisecond time as RFC 3339 in UTC, or `null`. */
const isoTime = (time: number | null) =>
  time === null ? null : new Date(time).toISOString();

/**
 * An event operation, from the registry the admin pipeline classifies
 * against. A registry without it, such as a test's, registers no route.
 */
function eventOperation(
  fastify: FastifyInstance,
  id: (typeof EVENT_OPERATION_IDS)[keyof typeof EVENT_OPERATION_IDS]
): AdminOperation | undefined {
  return fastify.adminApi.registry.get(id);
}

/** Register the event routes behind the admin pipeline. */
export const eventRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const types = eventOperation(fastify, EVENT_OPERATION_IDS.listTypes);
  if (types !== undefined) {
    typed.get(
      EVENT_TYPES_PATH,
      {
        config: { operation: types.id },
        schema: {
          ...operationSchemaExtensions(types),
          'x-qauth-stability': 'experimental',
          security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
          summary: 'List the event types',
          description:
            "Every event type QAuth records, in the registry's order, one page at a time: its type, the readable title an event viewer shows beside it, when QAuth emits it, its category and its severity. The same for every realm: the registry is QAuth's, not a realm's. It needs events.read.",
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          querystring: eventTypeQuerySchema,
          response: { 200: pageSchema(eventTypeSchema) },
        },
      },
      async (request, reply) => {
        const { category, cursor, limit } = request.query;
        const listed =
          category === undefined
            ? LISTED_EVENT_TYPES
            : LISTED_EVENT_TYPES.filter((type) => type.category === category);
        const start = eventTypeStart(listed, cursor);
        const page = listed.slice(start, start + limit);
        const last = page.at(-1);
        reply.header('cache-control', 'no-store');
        return {
          items: page,
          nextCursor:
            last !== undefined && start + page.length < listed.length
              ? Buffer.from(
                  JSON.stringify({ l: EVENT_TYPE_LIST, i: last.type }),
                  'utf8'
                ).toString('base64url')
              : null,
        };
      }
    );
  }

  const retention = eventOperation(fastify, EVENT_OPERATION_IDS.getRetention);
  if (retention !== undefined) {
    typed.get(
      EVENT_RETENTION_PATH,
      {
        config: { operation: retention.id },
        schema: {
          ...operationSchemaExtensions(retention),
          'x-qauth-stability': 'experimental',
          security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
          summary: 'Read how long the realm keeps its events',
          description:
            'How many days the realm keeps its user events and its admin events (the realm policies retention.userEventDays and retention.adminEventDays), and the time of the oldest event of each it still holds. A read from earliest starts after the newest event the retention deleted of the categories it covers, so it may not reach an older event the store still holds. The retention job deletes only the oldest events, and only once the event routes have offered them; no operation changes or deletes an event. It needs events.read.',
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          response: { 200: eventRetentionSchema },
        },
      },
      async (request, reply) => {
        const realm = requestAdminCaller(request).targetRealm;
        const oldest = await request.server.repositories.events.oldestKept(
          realm.id,
          adminTransaction(request)
        );
        reply.header('cache-control', 'no-store');
        return {
          user: {
            retentionDays: realm.userEventRetentionDays,
            oldestEventTime: isoTime(oldest.user),
          },
          admin: {
            retentionDays: realm.adminEventRetentionDays,
            oldestEventTime: isoTime(oldest.admin),
          },
        };
      }
    );
  }

  const operation = eventOperation(fastify, EVENT_OPERATION_IDS.list);
  if (operation === undefined) return;

  typed.get(
    EVENTS_PATH,
    {
      config: { operation: operation.id },
      preHandler: readEventPage,
      schema: {
        ...operationSchemaExtensions(operation),
        'x-qauth-stability': 'experimental',
        // A DPoP-bound admin token (#520).
        security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
        summary: 'Read the events of a realm',
        description:
          'Answers the realm’s events after the cursor, oldest first, in the order they can no longer change: an event whose transaction is still open is answered on a later call, never before a cursor already handed out. Read on with nextCursor, which is never null, also when no newer event exists yet. Delivery is at least once: an event keeps its id, so a reader drops one it has seen. A cursor that does not parse, or that another realm’s read answered, is refused (400 invalid_cursor). One older than an event retention has deleted is refused (410 cursor_expired): read again from earliest and accept the gap. The filters narrow a page and never move the cursor. One call looks at no more than 5000 events, so a filtered page may be short, or empty, while more events follow. User events are kept for less time than admin events, so an unfiltered read from earliest starts after the newest deleted user event; read with category=admin for the older admin events. No operation changes or deletes an event: the admin events are the realm’s append-only log. It needs events.read.',
        // 503: the signer, which opens and seals the cursor, does not answer.
        'x-qauth-errors': [400, 401, 403, 404, 410, 503],
        params: realmParams,
        querystring: eventQuerySchema,
        response: { 200: eventPageSchema },
      },
    },
    async (request, reply) => {
      const page = pages.get(request);
      if (page === undefined) throw new Error('The events were not read');
      reply.header('cache-control', 'no-store');
      return page;
    }
  );
};
