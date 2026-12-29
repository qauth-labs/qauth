import {
  AdminApiError,
  type AdminOperations,
  type AdminSchemas,
} from '@qauth-labs/admin';

import {
  failureOf,
  LIST_LIMIT,
  type ListFailure,
  type SecurityMap,
  securityOf,
} from './administration';
import {
  loadConsoleView,
  type RealmSummary,
  requireSignedIn,
} from './console-data';
import {
  cursorLostBy,
  cursorOf,
  EVENT_TYPE_PATTERN,
  eventTypesOf,
} from './events';
import { currentRequest } from './request-context';
import {
  DELIVERY_RESULTS,
  type DeliveryResult,
  isTestEventType,
  type WebhookTab,
} from './webhook-path';

/**
 * WHAT THE WEBHOOK SCREENS LOAD (#1509, ADR-020 §4, ADR-019 Decision 8), on
 * the server only:
 *
 * - The realm's webhook subscriptions (`webhooks.list`), each with where its
 *   newest delivery stands.
 * - One subscription (`webhooks.get`) with its version, which a change or a
 *   deletion names in `If-Match`, and the event types an admin may pick from
 *   (`eventTypes.list`, the published catalog).
 * - On its deliveries tab, its delivery history (`webhooks.deliveries.list`),
 *   newest first, narrowed by result and by event type. One call of the admin
 *   API looks at a bounded number of deliveries, so a narrowed page may be
 *   short, or empty, while more follow: the page reads on, a bounded number
 *   of calls ({@link readDeliveryPage}).
 * - After a test event was sent (`?test=<event id>`), its delivery. The
 *   sender makes the first attempt within a second or two, so the page waits
 *   for the answer a few seconds ({@link readTestDelivery}) and then says
 *   that it is still waiting.
 *
 * Every change is a security operation and runs through the step-up function.
 * No read answers a signing secret: the answers of `webhooks.create` and
 * `webhooks.rotateSecret` carry it once, to the page that ran them.
 */

/** The operations of the webhook screens: whether each is a security operation is the admin API document's word. */
export const WEBHOOK_OPERATIONS = [
  'webhooks.create',
  'webhooks.update',
  'webhooks.delete',
  'webhooks.rotateSecret',
  'webhooks.test',
  'webhooks.deliveries.redeliver',
] as const;

/** The most deliveries one page shows. */
export const DELIVERIES_PAGE_SIZE = 25;

/** The most calls one page of a narrowed history makes: each counts against the admin's rate limit. */
export const DELIVERY_READS_MAX = 3;

/** How many times a page reads a test event's delivery while it waits for the answer. */
export const TEST_READS_MAX = 6;

/** How long it waits between two of those reads, in milliseconds. */
const TEST_READ_PAUSE_MS = 1_000;

/** What a change on a webhook's page did, as the page loaded after it says (`?done=`). */
export type WebhookDone = 'created' | 'updated' | 'rotated' | 'redelivered';

const WEBHOOK_DONE: ReadonlySet<string> = new Set<WebhookDone>([
  'created',
  'updated',
  'rotated',
  'redelivered',
]);

/** The admin's view of the realm's webhooks. */
export type WebhooksView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly webhooks: readonly AdminSchemas.AdminWebhookSubscriptionRead[];
      /** The cursor of the next page, or `null` on the last. */
      readonly nextCursor: string | null;
      /** Whether this page is a later one, so an empty one is no empty realm. */
      readonly later: boolean;
      /** Whether the page loaded after a webhook was deleted. */
      readonly deleted: boolean;
    }
  | ListFailure;

/** What the page that adds a webhook needs. */
export type NewWebhookView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      /** The published event types; `null` when the admin cannot read them. */
      readonly types: readonly AdminSchemas.AdminEventType[] | null;
      readonly security: SecurityMap;
    }
  | ListFailure;

/** The filters of the delivery history, as the page's address holds them. */
export interface DeliveryFilters {
  readonly result: DeliveryResult | null;
  readonly type: string | null;
}

/** The delivery history of a webhook, as its deliveries tab shows it. */
export type DeliveriesPanel =
  | {
      readonly kind: 'shown';
      readonly deliveries: readonly AdminSchemas.AdminWebhookDelivery[];
      readonly filters: DeliveryFilters;
      /** The cursor this page read from; `null` for the newest deliveries. */
      readonly cursor: string | null;
      /** The cursor of the next, older page; `null` when there is none. */
      readonly nextCursor: string | null;
      /** Whether the page's cursor was not one the admin API handed out for this history. */
      readonly cursorLost: boolean;
    }
  | ListFailure;

/** The delivery of a test event the admin sent. */
export interface TestDelivery {
  readonly eventId: string;
  /** Its delivery; `null` when the history holds none for it, or could not be read. */
  readonly delivery: AdminSchemas.AdminWebhookDelivery | null;
}

/** The admin's view of one webhook. */
export type WebhookView =
  | {
      readonly kind: 'shown';
      readonly realm: RealmSummary;
      readonly webhook: AdminSchemas.AdminWebhookSubscriptionRead;
      /** Its version, which a change or a deletion names; `null` when the admin API gave none. */
      readonly etag: string | null;
      readonly tab: WebhookTab;
      /** The published event types; `null` when the admin cannot read them. */
      readonly types: readonly AdminSchemas.AdminEventType[] | null;
      /** The delivery history, on its tab alone. */
      readonly deliveries: DeliveriesPanel | null;
      /** The test event the page was opened for (`?test=`), on the deliveries tab. */
      readonly test: TestDelivery | null;
      readonly done: WebhookDone | null;
      readonly security: SecurityMap;
    }
  /** The realm has no webhook with this id: unknown, deleted, or another realm's. */
  | { readonly kind: 'not-found' }
  | ListFailure;

type Admin = Awaited<ReturnType<typeof requireSignedIn>>['admin'];
type DeliveryPage = AdminOperations['webhooks.deliveries.list']['data'];
type DeliveryQuery = NonNullable<
  AdminOperations['webhooks.deliveries.list']['request']['query']
>;
type ReadDeliveries = (query: DeliveryQuery) => Promise<DeliveryPage>;

/** A UUID, as the admin API names a webhook and an event. */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The realm's webhooks (`webhooks.list`), a page at a time. */
export async function loadWebhooks(): Promise<WebhooksView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const cursor = cursorOf(url?.searchParams.get('cursor'));
  try {
    const page = await admin.webhooks.list({
      path: { realmId: view.selected.id },
      query: { limit: LIST_LIMIT, ...(cursor === undefined ? {} : { cursor }) },
    });
    return {
      kind: 'shown',
      realm: view.selected,
      webhooks: page.data.items,
      nextCursor: page.data.nextCursor,
      later: cursor !== undefined,
      deleted: url?.searchParams.get('done') === 'deleted',
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the webhooks');
  }
}

/**
 * What the page that adds a webhook needs: the realm, and the event types. The webhooks are read
 * too, one of them, so an admin who may not see them is told so before the form and not after it.
 */
export async function loadNewWebhook(): Promise<NewWebhookView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  const realmId = view.selected.id;
  try {
    const [types] = await Promise.all([
      eventTypesOf(admin, realmId),
      admin.webhooks.list({ path: { realmId }, query: { limit: 1 } }),
    ]);
    return {
      kind: 'shown',
      realm: view.selected,
      types,
      security: securityOf(WEBHOOK_OPERATIONS),
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the webhooks');
  }
}

/** The filters in `params`: one the admin API would refuse is left out. */
export function deliveryFiltersOf(params: URLSearchParams): DeliveryFilters {
  const result = params.get('result');
  const type = params.get('type');
  return {
    result: DELIVERY_RESULTS.find((known) => known === result) ?? null,
    type: type !== null && EVENT_TYPE_PATTERN.test(type) ? type : null,
  };
}

/**
 * A page of the history from `cursor`, newest first. A narrowed call may answer fewer deliveries
 * than asked, or none, while more follow: the page reads on, up to {@link DELIVERY_READS_MAX}
 * calls, each for no more than it still lacks, and the next page goes on from there.
 */
export async function readDeliveryPage(
  read: ReadDeliveries,
  query: DeliveryQuery,
  cursor: string | undefined
): Promise<{
  readonly deliveries: AdminSchemas.AdminWebhookDelivery[];
  readonly nextCursor: string | null;
}> {
  const deliveries: AdminSchemas.AdminWebhookDelivery[] = [];
  let at = cursor;
  for (let call = 0; call < DELIVERY_READS_MAX; call += 1) {
    const page = await read({
      ...query,
      limit: DELIVERIES_PAGE_SIZE - deliveries.length,
      ...(at === undefined ? {} : { cursor: at }),
    });
    deliveries.push(...page.items);
    if (page.nextCursor === null) return { deliveries, nextCursor: null };
    at = page.nextCursor;
    if (deliveries.length >= DELIVERIES_PAGE_SIZE) break;
  }
  return { deliveries, nextCursor: at ?? null };
}

const pause = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * The delivery of the test event `eventId`, once its first attempt ended: while none has, the page
 * reads again, up to {@link TEST_READS_MAX} times, and then answers it as it stands. `null` when
 * the newest deliveries hold none for the event.
 */
export async function readTestDelivery(
  read: ReadDeliveries,
  eventId: string,
  /** The type of a test event, which narrows the read; left out when the catalog is not readable. */
  testType: string | undefined,
  wait: (ms: number) => Promise<void> = pause
): Promise<AdminSchemas.AdminWebhookDelivery | null> {
  for (let call = 1; ; call += 1) {
    const page = await read({
      limit: DELIVERIES_PAGE_SIZE,
      ...(testType === undefined ? {} : { eventType: [testType] }),
    });
    const delivery =
      page.items.find((entry) => entry.eventId === eventId) ?? null;
    const answered =
      delivery === null ||
      delivery.status !== 'pending' ||
      delivery.attempts.length > 0;
    if (answered || call >= TEST_READS_MAX) return delivery;
    await wait(TEST_READ_PAUSE_MS);
  }
}

/** The history on the deliveries tab, with the page's filters and cursor. */
async function deliveriesPanelOf(
  read: ReadDeliveries,
  params: URLSearchParams
): Promise<DeliveriesPanel> {
  const filters = deliveryFiltersOf(params);
  const cursor = cursorOf(params.get('cursor'));
  const shown = { kind: 'shown', filters, cursor: cursor ?? null } as const;
  try {
    const page = await readDeliveryPage(
      read,
      {
        ...(filters.result === null ? {} : { status: filters.result }),
        ...(filters.type === null ? {} : { eventType: [filters.type] }),
      },
      cursor
    );
    return { ...shown, ...page, cursorLost: false };
  } catch (error) {
    if (cursor !== undefined && cursorLostBy(error) !== null) {
      return { ...shown, deliveries: [], nextCursor: null, cursorLost: true };
    }
    return failureOf(
      error,
      'the console could not read the deliveries of the webhook'
    );
  }
}

/** One webhook of the realm (`webhooks.get`), and its history on its tab (`?tab=deliveries`). */
export async function loadWebhook(
  subscriptionId: string
): Promise<WebhookView> {
  const view = await loadConsoleView();
  if (!UUID_PATTERN.test(subscriptionId)) return { kind: 'not-found' };
  const { admin } = await requireSignedIn();
  const { url } = currentRequest();
  const params = url?.searchParams ?? new URLSearchParams();
  const path = { realmId: view.selected.id, subscriptionId };
  const tab: WebhookTab =
    params.get('tab') === 'deliveries' ? 'deliveries' : 'settings';
  const testId = params.get('test');
  const done = params.get('done');
  try {
    const [answer, types] = await Promise.all([
      admin.webhooks.get({ path }),
      eventTypesOf(admin, path.realmId),
    ]);
    const read = deliveriesOf(admin, path);
    const test =
      tab === 'deliveries' && testId !== null && UUID_PATTERN.test(testId)
        ? await testOf(read, testId.toLowerCase(), types)
        : null;
    return {
      kind: 'shown',
      realm: view.selected,
      webhook: answer.data,
      etag: answer.etag ?? null,
      tab,
      types,
      // Read after the test's answer, so the history shows it as the panel above it does.
      deliveries:
        tab === 'deliveries' ? await deliveriesPanelOf(read, params) : null,
      test,
      done:
        done !== null && WEBHOOK_DONE.has(done) ? (done as WebhookDone) : null,
      security: securityOf(WEBHOOK_OPERATIONS),
    };
  } catch (error) {
    // The realm selector offers only realms the admin reaches: a 404 here is the webhook's.
    if (error instanceof AdminApiError && error.status === 404)
      return { kind: 'not-found' };
    return failureOf(error, 'the console could not read the webhook');
  }
}

/** The history of the webhook `path` names, as `webhooks.deliveries.list` answers it. */
const deliveriesOf =
  (
    admin: Admin,
    path: { readonly realmId: string; readonly subscriptionId: string }
  ): ReadDeliveries =>
  async (query) =>
    (await admin.webhooks.deliveries.list({ path, query })).data;

/** The test event the page was opened for. A failed read is the history's to say, below it. */
async function testOf(
  read: ReadDeliveries,
  eventId: string,
  types: readonly AdminSchemas.AdminEventType[] | null
): Promise<TestDelivery> {
  const testType = types?.find((entry) => isTestEventType(entry.type))?.type;
  try {
    return {
      eventId,
      delivery: await readTestDelivery(read, eventId, testType),
    };
  } catch (error) {
    failureOf(
      error,
      'the console could not read the delivery of the test event'
    );
    return { eventId, delivery: null };
  }
}
