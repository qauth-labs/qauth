/**
 * TEST SUPPORT: a realm's webhook subscriptions (#1509) as the fake operator
 * realm (`fake-operator-realm.ts`, through `fake-administration.ts`) answers
 * them: `webhooks.*` with their delivery history. The operator realm holds
 * three: one that gets every event and whose last delivery succeeded, one of
 * two event types whose last delivery is tried again and whose secret was
 * rotated, and one QAuth turned off after failures. Acme and Globex hold
 * none. The dates are fixed, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows. Every write is
 * a security operation. What the request's shape and its classification read
 * is refused before an approval is asked, and again once approved: a body it
 * does not take, a webhook the realm does not hold, If-Match missing or
 * naming an old version, event types of a category that is not listed, and a
 * changed destination the egress check refuses. What only its handler reads
 * is refused once approved: a new webhook's destination, a test or a second
 * delivery of a webhook that is off, and a delivery that is not finished. The
 * egress check knows a private address by its host's name and calls nothing.
 *
 * A signing secret is in the answer that makes it and nowhere else: the fake
 * keeps none. The sender is played by the reads: a queued delivery is tried
 * once it was read once, so a page that waits for an answer finds it at its
 * second read. A host under `.invalid` does not answer, one that starts with
 * `failing.` answers 500, one that starts with `slow.` is tried only once its
 * delivery was read {@link SLOW_READS} times, and every other one answers 200.
 * Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

import { createHash } from 'node:crypto';

import type { AdministrationRoute } from './fake-administration.ts';

type Category = 'user' | 'admin';

interface FakeSubscription {
  readonly id: string;
  readonly realmId: string;
  url: string;
  description: string | null;
  eventTypes: 'all' | readonly string[];
  categories: readonly Category[];
  enabled: boolean;
  disabledReason: string | null;
  previousSecretExpiresAt: string | null;
  failures: {
    consecutive: number;
    total: number;
    lastFailureAt: string | null;
  };
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeAttempt {
  readonly attempt: number;
  readonly result: 'delivered' | 'retry' | 'failed';
  readonly statusCode: number | null;
  readonly errorClass: string | null;
  readonly responseExcerpt: string | null;
  readonly startedAt: string;
  readonly finishedAt: string;
}

interface FakeDelivery {
  readonly id: string;
  readonly subscriptionId: string;
  readonly eventId: string;
  readonly eventType: string;
  status: 'pending' | 'delivered' | 'failed';
  attemptCount: number;
  nextAttemptAt: string | null;
  finishedAt: string | null;
  readonly createdAt: string;
  updatedAt: string;
  attempts: FakeAttempt[];
  /** Queued by this run and not tried yet: the sender tries it once it was read once. */
  due: boolean;
  /** How often it was read since it was queued. */
  reads?: number;
}

/** An event type of the catalog, as far as a webhook needs it. */
interface CatalogType {
  readonly type: string;
  readonly category: Category;
}

export interface FakeWebhooks {
  /** The webhook request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
}

export interface FakeWebhooksOptions {
  readonly operatorRealmId: string;
  readonly adminSubject: string;
  /** The published event types, as `eventTypes.list` answers them. */
  readonly catalog: readonly CatalogType[];
}

/** The operator realm's webhook that gets every event. */
export const MONITORING_WEBHOOK_ID = 'f8000000-0000-4000-8000-000000000001';
/** The operator realm's webhook of two event types, whose secret was rotated. */
export const CRM_WEBHOOK_ID = 'f8000000-0000-4000-8000-000000000002';
/** The operator realm's webhook QAuth turned off. */
export const FAILING_WEBHOOK_ID = 'f8000000-0000-4000-8000-000000000003';
/** The test event an admin sent that webhook when they added it. */
export const TESTED_EVENT_ID = 'f8200000-0000-4000-8000-000000000006';

/** What the admin API says of a destination its egress client refuses. */
export const DESTINATION_REFUSED =
  'url must name a host that resolves, and only to public addresses, unless the deployment egress allowlist opens it for this realm';

const TEST_EVENT = 'urn:qauth:event:webhook.test:v1-rc.0';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const CONSENT = 'urn:qauth:event:consent.granted:v1-rc.0';
const CHANGE = 'urn:qauth:event:admin.change_applied:v1-rc.0';

const DESCRIPTION_MAX = 500;
const OVERLAP_DEFAULT = 86_400;
const OVERLAP_MAX = 604_800;
const RESULTS = ['pending', 'delivered', 'failed'];
/** How often a delivery to a `slow.` host is read before the sender tries it: more than one page load does. */
const SLOW_READS = 8;
/** How long a failed delivery waits before its second attempt. */
const RETRY_MS = 30_000;

/** What the approval page calls each security operation of the webhooks. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'webhooks.create':
    'Add a webhook: the realm sends its events to the destination',
  'webhooks.update': 'Change a webhook',
  'webhooks.delete': 'Delete a webhook',
  'webhooks.rotateSecret': 'Rotate the signing secret of a webhook',
  'webhooks.test': 'Send a test event to a webhook',
  'webhooks.deliveries.redeliver': 'Send a webhook delivery again',
};

/** The approval page's title of a webhook operation, or `undefined`. */
export function webhooksTitleOf(operation: string): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation)
    ? SECURITY_TITLES[operation]
    : undefined;
}

const problem = (
  status: number,
  code: string,
  title: string,
  errors?: readonly { readonly pointer: string; readonly message: string }[]
): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-1509',
      ...(errors === undefined ? {} : { errors }),
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const conflict = () => problem(409, 'conflict', 'Conflict');
const unprocessable = (pointer: string, message: string) =>
  problem(422, 'unprocessable_content', 'Unprocessable Content', [
    { pointer, message },
  ]);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether the egress check refuses the host of `url`: a private address, or a name inside. */
function isRefused(url: string): boolean {
  const { hostname } = new URL(url);
  return (
    hostname === 'localhost' ||
    hostname.endsWith('.internal') ||
    /^(?:10|127|192\.168)\./.test(hostname)
  );
}

function versionRefusal(
  headers: Headers,
  held: FakeSubscription
): Response | undefined {
  const value = headers.get('if-match');
  if (value === null)
    return problem(428, 'precondition_required', 'Precondition Required');
  return value === etagOf(held)
    ? undefined
    : problem(412, 'precondition_failed', 'Precondition Failed');
}

const etagOf = (held: { readonly version: number }) =>
  `"${String(held.version)}"`;

/** The members of a create or a patch, or `undefined` when the admin API does not take one. */
function settingsOf(body: unknown): Record<string, unknown> | undefined {
  if (!isObject(body)) return undefined;
  const { url, description, eventTypes, categories, enabled, ...others } = body;
  if (Object.keys(others).length > 0) return undefined;
  if (url !== undefined) {
    if (typeof url !== 'string' || !URL.canParse(url) || url.includes('#'))
      return undefined;
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' || parsed.username !== '')
      return undefined;
  }
  if (
    description !== undefined &&
    description !== null &&
    (typeof description !== 'string' ||
      description === '' ||
      description.length > DESCRIPTION_MAX)
  ) {
    return undefined;
  }
  if (
    eventTypes !== undefined &&
    eventTypes !== 'all' &&
    !(Array.isArray(eventTypes) && eventTypes.length > 0)
  ) {
    return undefined;
  }
  if (
    categories !== undefined &&
    !(Array.isArray(categories) && categories.length > 0)
  ) {
    return undefined;
  }
  return enabled === undefined || typeof enabled === 'boolean'
    ? body
    : undefined;
}

export function createFakeWebhooks(options: FakeWebhooksOptions): FakeWebhooks {
  const { operatorRealmId, adminSubject, catalog } = options;
  const SEEDED = '2026-11-18T09:00:00.000Z';
  const subscriptions: FakeSubscription[] = [
    {
      id: MONITORING_WEBHOOK_ID,
      realmId: operatorRealmId,
      url: 'https://siem.example.com/hooks/qauth',
      description: 'Security monitoring',
      eventTypes: 'all',
      categories: ['user', 'admin'],
      enabled: true,
      disabledReason: null,
      previousSecretExpiresAt: null,
      failures: {
        consecutive: 0,
        total: 1,
        lastFailureAt: '2026-11-30T08:12:00.000Z',
      },
      version: 2,
      createdAt: SEEDED,
      updatedAt: '2026-11-20T10:00:00.000Z',
    },
    {
      id: CRM_WEBHOOK_ID,
      realmId: operatorRealmId,
      url: 'https://crm.example.com/qauth/events',
      description: null,
      eventTypes: [SIGNED_IN, CONSENT],
      categories: ['user'],
      enabled: true,
      disabledReason: null,
      previousSecretExpiresAt: '2026-12-06T10:30:00.000Z',
      failures: { consecutive: 0, total: 0, lastFailureAt: null },
      version: 3,
      createdAt: '2026-11-17T09:00:00.000Z',
      updatedAt: '2026-12-05T10:30:00.000Z',
    },
    {
      id: FAILING_WEBHOOK_ID,
      realmId: operatorRealmId,
      url: 'https://old.example.com/webhook',
      description: 'The old intranet',
      eventTypes: 'all',
      categories: ['admin'],
      enabled: false,
      disabledReason: 'consecutive_failures',
      previousSecretExpiresAt: null,
      failures: {
        consecutive: 10,
        total: 12,
        lastFailureAt: '2026-12-02T16:40:00.000Z',
      },
      version: 5,
      createdAt: '2026-11-16T09:00:00.000Z',
      updatedAt: '2026-12-02T16:40:00.000Z',
    },
  ];

  const attempt = (
    number: number,
    startedAt: string,
    outcome: Pick<FakeAttempt, 'result'> & Partial<FakeAttempt>
  ): FakeAttempt => ({
    attempt: number,
    statusCode: null,
    errorClass: null,
    responseExcerpt: null,
    startedAt,
    finishedAt: new Date(Date.parse(startedAt) + 120).toISOString(),
    ...outcome,
  });
  const delivered = (number: number, startedAt: string) =>
    attempt(number, startedAt, {
      result: 'delivered',
      statusCode: 200,
      responseExcerpt: 'ok',
    });
  const failed = (
    number: number,
    startedAt: string,
    result: 'retry' | 'failed'
  ) =>
    attempt(number, startedAt, {
      result,
      statusCode: 503,
      errorClass: 'http_status',
      responseExcerpt: '{"error":"maintenance"}',
    });
  /** The seeded deliveries, newest first. */
  const deliveries: FakeDelivery[] = [
    {
      id: 'f8100000-0000-4000-8000-000000000001',
      subscriptionId: MONITORING_WEBHOOK_ID,
      eventId: 'f8200000-0000-4000-8000-000000000001',
      eventType: SIGNED_IN,
      status: 'delivered',
      attemptCount: 1,
      nextAttemptAt: null,
      finishedAt: '2026-12-05T09:15:01.120Z',
      createdAt: '2026-12-05T09:15:00.000Z',
      updatedAt: '2026-12-05T09:15:01.120Z',
      attempts: [delivered(1, '2026-12-05T09:15:01.000Z')],
      due: false,
    },
    {
      id: 'f8100000-0000-4000-8000-000000000002',
      subscriptionId: MONITORING_WEBHOOK_ID,
      eventId: 'f8200000-0000-4000-8000-000000000002',
      eventType: CHANGE,
      status: 'delivered',
      attemptCount: 2,
      nextAttemptAt: null,
      finishedAt: '2026-12-04T11:20:31.120Z',
      createdAt: '2026-12-04T11:20:00.000Z',
      updatedAt: '2026-12-04T11:20:31.120Z',
      attempts: [
        failed(1, '2026-12-04T11:20:01.000Z', 'retry'),
        delivered(2, '2026-12-04T11:20:31.000Z'),
      ],
      due: false,
    },
    {
      id: 'f8100000-0000-4000-8000-000000000003',
      subscriptionId: MONITORING_WEBHOOK_ID,
      eventId: 'f8200000-0000-4000-8000-000000000003',
      eventType: SIGNED_IN,
      status: 'failed',
      attemptCount: 12,
      nextAttemptAt: null,
      finishedAt: '2026-11-30T08:12:00.120Z',
      createdAt: '2026-11-28T06:00:00.000Z',
      updatedAt: '2026-11-30T08:12:00.120Z',
      attempts: [
        attempt(11, '2026-11-30T02:12:00.000Z', {
          result: 'retry',
          errorClass: 'destination_timeout',
        }),
        failed(12, '2026-11-30T08:12:00.000Z', 'failed'),
      ],
      due: false,
    },
    {
      id: 'f8100000-0000-4000-8000-000000000004',
      subscriptionId: CRM_WEBHOOK_ID,
      eventId: 'f8200000-0000-4000-8000-000000000001',
      eventType: SIGNED_IN,
      status: 'pending',
      attemptCount: 1,
      nextAttemptAt: '2026-12-05T09:15:31.120Z',
      finishedAt: null,
      createdAt: '2026-12-05T09:15:00.000Z',
      updatedAt: '2026-12-05T09:15:01.120Z',
      attempts: [failed(1, '2026-12-05T09:15:01.000Z', 'retry')],
      due: false,
    },
    {
      id: 'f8100000-0000-4000-8000-000000000005',
      subscriptionId: FAILING_WEBHOOK_ID,
      eventId: 'f8200000-0000-4000-8000-000000000005',
      eventType: CHANGE,
      status: 'failed',
      attemptCount: 12,
      nextAttemptAt: null,
      finishedAt: '2026-12-02T16:40:00.000Z',
      createdAt: '2026-11-30T14:00:00.000Z',
      updatedAt: '2026-12-02T16:40:00.000Z',
      attempts: [
        attempt(12, '2026-12-02T16:39:50.000Z', {
          result: 'failed',
          errorClass: 'network',
        }),
      ],
      due: false,
    },
    {
      id: 'f8100000-0000-4000-8000-000000000006',
      subscriptionId: FAILING_WEBHOOK_ID,
      eventId: TESTED_EVENT_ID,
      eventType: TEST_EVENT,
      status: 'delivered',
      attemptCount: 1,
      nextAttemptAt: null,
      finishedAt: '2026-11-16T09:05:01.120Z',
      createdAt: '2026-11-16T09:05:00.000Z',
      updatedAt: '2026-11-16T09:05:01.120Z',
      attempts: [delivered(1, '2026-11-16T09:05:01.000Z')],
      due: false,
    },
  ];
  let secrets = 0;

  const find = (realmId: string, id: string | undefined) =>
    subscriptions.find((entry) => entry.realmId === realmId && entry.id === id);

  /** The subscription as a write answers it. */
  const view = (held: FakeSubscription) => {
    const { realmId: _realmId, ...shown } = held;
    return structuredClone({ ...shown, createdBy: adminSubject });
  };

  /** The subscription as a read answers it: with where its newest delivery stands. */
  const readView = (held: FakeSubscription) => {
    const last = deliveries.find((entry) => entry.subscriptionId === held.id);
    const latest = last?.attempts.at(-1);
    return {
      ...view(held),
      lastDelivery:
        last === undefined
          ? null
          : {
              status: last.status,
              statusCode: latest?.statusCode ?? null,
              errorClass: latest?.errorClass ?? null,
              updatedAt: last.updatedAt,
            },
    };
  };

  /** A new signing secret: another one every time, and never kept. */
  const newSecret = () => {
    secrets += 1;
    const bytes = createHash('sha256')
      .update(`fake webhook secret ${String(secrets)}`)
      .digest();
    return `whsec_${bytes.toString('base64')}`;
  };

  const touch = (held: FakeSubscription) => {
    held.version += 1;
    held.updatedAt = new Date().toISOString();
  };

  /** The sender: it tries every delivery of `held` that is due. A read calls it once it answered. */
  function send(held: FakeSubscription): void {
    for (const delivery of deliveries) {
      if (delivery.subscriptionId !== held.id || !delivery.due) continue;
      const { hostname } = new URL(held.url);
      delivery.reads = (delivery.reads ?? 0) + 1;
      if (hostname.startsWith('slow.') && delivery.reads < SLOW_READS) continue;
      delivery.due = false;
      const now = new Date().toISOString();
      const tried = hostname.endsWith('.invalid')
        ? attempt(1, now, { result: 'retry', errorClass: 'network' })
        : hostname.startsWith('failing.')
          ? attempt(1, now, {
              result: 'retry',
              statusCode: 500,
              errorClass: 'http_status',
              responseExcerpt: 'Internal Server Error',
            })
          : delivered(1, now);
      delivery.attempts = [...delivery.attempts, tried];
      delivery.attemptCount = 1;
      delivery.updatedAt = tried.finishedAt;
      const done = tried.result === 'delivered';
      delivery.status = done ? 'delivered' : 'pending';
      delivery.finishedAt = done ? tried.finishedAt : null;
      delivery.nextAttemptAt = done
        ? null
        : new Date(Date.parse(tried.finishedAt) + RETRY_MS).toISOString();
    }
  }

  /** What is wrong with the event types beside the categories, as the admin API names it. */
  function eventsRefusal(
    eventTypes: 'all' | readonly string[],
    categories: readonly string[]
  ): Response | undefined {
    if (eventTypes === 'all') return undefined;
    for (const [index, type] of eventTypes.entries()) {
      const pointer = `/eventTypes/${String(index)}`;
      const known = catalog.find((entry) => entry.type === type);
      if (known === undefined || type === TEST_EVENT) {
        return unprocessable(pointer, `${type} is not a registered event type`);
      }
      if (!categories.includes(known.category)) {
        return unprocessable(pointer, `list ${known.category} in categories`);
      }
    }
    return undefined;
  }

  const read = (
    operation: string,
    run: () => Response
  ): AdministrationRoute => ({
    operation,
    security: false,
    params: {},
    title: operation,
    run,
  });
  /** A security operation: `check` refuses before the approval, and again before `run`. */
  const security = (
    operation: string,
    params: Record<string, string>,
    check: () => Response | undefined,
    run: () => Response
  ): AdministrationRoute => ({
    operation,
    security: true,
    params,
    title: SECURITY_TITLES[operation] ?? operation,
    check,
    run: () => check() ?? run(),
  });

  /** A page of the history of `held`: the cursor is the index the page starts at. */
  function history(held: FakeSubscription, query: URLSearchParams): Response {
    const status = query.get('status');
    const types = query.getAll('eventType');
    const cursor = query.get('cursor');
    const limit = Number(query.get('limit') ?? '50');
    if (!(limit >= 1 && limit <= 200)) return badRequest();
    if (status !== null && !RESULTS.includes(status)) return badRequest();
    const start =
      cursor === null ? 0 : Number(/^d(\d+)$/.exec(cursor)?.[1] ?? Number.NaN);
    if (Number.isNaN(start))
      return problem(400, 'invalid_cursor', 'Bad Request');
    const matching = deliveries.filter(
      (entry) =>
        entry.subscriptionId === held.id &&
        (status === null || entry.status === status) &&
        (types.length === 0 || types.includes(entry.eventType))
    );
    const answer = json(200, {
      items: matching
        .slice(start, start + limit)
        .map(
          ({
            subscriptionId: _subscriptionId,
            due: _due,
            reads: _reads,
            ...shown
          }) => shown
        ),
      nextCursor:
        start + limit < matching.length ? `d${String(start + limit)}` : null,
    });
    send(held);
    return answer;
  }

  /** Queue an event for `held`, the newest of its deliveries. */
  function queue(held: FakeSubscription, eventType: string): FakeDelivery {
    const now = new Date().toISOString();
    const queued: FakeDelivery = {
      id: crypto.randomUUID(),
      subscriptionId: held.id,
      eventId: crypto.randomUUID(),
      eventType,
      status: 'pending',
      attemptCount: 0,
      nextAttemptAt: now,
      finishedAt: null,
      createdAt: now,
      updatedAt: now,
      attempts: [],
      due: true,
    };
    deliveries.unshift(queued);
    return queued;
  }

  function create(realmId: string, body: unknown): AdministrationRoute {
    const settings = settingsOf(body);
    const eventTypes = (settings?.['eventTypes'] ?? 'all') as
      | 'all'
      | readonly string[];
    const categories = (settings?.['categories'] ?? []) as readonly Category[];
    const check = () => {
      if (typeof settings?.['url'] !== 'string' || categories.length === 0)
        return badRequest();
      return eventsRefusal(eventTypes, categories) === undefined
        ? undefined
        : badRequest();
    };
    return security('webhooks.create', {}, check, () => {
      const url = new URL(settings?.['url'] as string).href;
      if (isRefused(url)) return unprocessable('/url', DESTINATION_REFUSED);
      const now = new Date().toISOString();
      const enabled = settings?.['enabled'] !== false;
      const added: FakeSubscription = {
        id: crypto.randomUUID(),
        realmId,
        url,
        description: (settings?.['description'] ?? null) as string | null,
        eventTypes,
        categories,
        enabled,
        disabledReason: enabled ? null : 'disabled_by_admin',
        previousSecretExpiresAt: null,
        failures: { consecutive: 0, total: 0, lastFailureAt: null },
        version: 1,
        createdAt: now,
        updatedAt: now,
      };
      subscriptions.unshift(added);
      return json(
        201,
        { ...view(added), secret: newSecret() },
        { etag: etagOf(added) }
      );
    });
  }

  function update(
    realmId: string,
    id: string,
    body: unknown,
    headers: Headers
  ) {
    const held = find(realmId, id);
    const patch = settingsOf(body);
    const check = () => {
      if (held === undefined) return missing();
      if (patch === undefined) return badRequest();
      const events = eventsRefusal(
        (patch['eventTypes'] ?? held.eventTypes) as 'all' | readonly string[],
        (patch['categories'] ?? held.categories) as readonly string[]
      );
      if (events !== undefined) return events;
      const url = patch['url'];
      if (
        typeof url === 'string' &&
        new URL(url).href !== held.url &&
        isRefused(url)
      ) {
        return unprocessable('/url', DESTINATION_REFUSED);
      }
      return versionRefusal(headers, held);
    };
    return security('webhooks.update', { subscriptionId: id }, check, () => {
      const changed = held as FakeSubscription;
      const { url, description, eventTypes, categories, enabled } = patch ?? {};
      if (url !== undefined) changed.url = new URL(url as string).href;
      if (description !== undefined)
        changed.description = description as string | null;
      if (eventTypes !== undefined)
        changed.eventTypes = eventTypes as 'all' | string[];
      if (categories !== undefined)
        changed.categories = categories as Category[];
      if (enabled !== undefined && enabled !== changed.enabled) {
        changed.enabled = enabled as boolean;
        changed.disabledReason = changed.enabled ? null : 'disabled_by_admin';
        if (changed.enabled)
          changed.failures = { ...changed.failures, consecutive: 0 };
      }
      touch(changed);
      return json(200, view(changed), { etag: etagOf(changed) });
    });
  }

  function rotate(realmId: string, id: string, body: unknown) {
    const held = find(realmId, id);
    const overlap = isObject(body)
      ? (body['overlapSeconds'] ?? OVERLAP_DEFAULT)
      : OVERLAP_DEFAULT;
    const check = () => {
      if (
        typeof overlap !== 'number' ||
        !(overlap >= 0 && overlap <= OVERLAP_MAX)
      ) {
        return badRequest();
      }
      return held === undefined ? missing() : undefined;
    };
    return security(
      'webhooks.rotateSecret',
      { subscriptionId: id },
      check,
      () => {
        const rotated = held as FakeSubscription;
        rotated.previousSecretExpiresAt =
          overlap === 0
            ? null
            : new Date(Date.now() + Number(overlap) * 1000).toISOString();
        touch(rotated);
        return json(
          200,
          { ...view(rotated), secret: newSecret() },
          { etag: etagOf(rotated) }
        );
      }
    );
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id, sub, deliveryId, action] = rest;
    if (resource !== 'webhooks') return undefined;
    if (id === undefined) {
      if (method === 'GET') {
        return read('webhooks.list', () =>
          json(200, {
            items: subscriptions
              .filter((entry) => entry.realmId === realmId)
              .map(readView),
            nextCursor: null,
          })
        );
      }
      return method === 'POST' ? create(realmId, body) : undefined;
    }
    const held = find(realmId, id);
    const params = { subscriptionId: id };
    const exists = () => (held === undefined ? missing() : undefined);
    if (sub === undefined) {
      if (method === 'GET') {
        return read('webhooks.get', () =>
          held === undefined
            ? missing()
            : json(200, readView(held), { etag: etagOf(held) })
        );
      }
      if (method === 'PATCH') return update(realmId, id, body, headers);
      if (method !== 'DELETE') return undefined;
      const check = () =>
        held === undefined ? missing() : versionRefusal(headers, held);
      return security('webhooks.delete', params, check, () => {
        subscriptions.splice(
          subscriptions.indexOf(held as FakeSubscription),
          1
        );
        return new Response(null, { status: 204 });
      });
    }
    if (sub === 'rotate-secret' && method === 'POST')
      return rotate(realmId, id, body);
    if (sub === 'test' && method === 'POST') {
      return security('webhooks.test', params, exists, () => {
        const tested = held as FakeSubscription;
        if (!tested.enabled) return conflict();
        return json(202, { eventId: queue(tested, TEST_EVENT).eventId });
      });
    }
    if (sub !== 'deliveries') return undefined;
    if (deliveryId === undefined && method === 'GET') {
      return read('webhooks.deliveries.list', () =>
        held === undefined ? missing() : history(held, query)
      );
    }
    if (deliveryId === undefined || action !== 'redeliver' || method !== 'POST')
      return undefined;
    const again = () =>
      deliveries.find(
        (entry) => entry.id === deliveryId && entry.subscriptionId === held?.id
      );
    const check = () =>
      exists() ?? (again() === undefined ? missing() : undefined);
    return security(
      'webhooks.deliveries.redeliver',
      { ...params, deliveryId },
      check,
      () => {
        const delivery = again() as FakeDelivery;
        if (held?.enabled !== true || delivery.status === 'pending')
          return conflict();
        const now = new Date().toISOString();
        Object.assign(delivery, {
          status: 'pending',
          attemptCount: 0,
          nextAttemptAt: now,
          finishedAt: null,
          updatedAt: now,
          due: true,
        } satisfies Partial<FakeDelivery>);
        return json(202, {
          deliveryId,
          eventId: delivery.eventId,
          nextAttemptAt: now,
        });
      }
    );
  }

  return { route };
}
