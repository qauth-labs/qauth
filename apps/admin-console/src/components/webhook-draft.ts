import type { AdminSchemas } from '@qauth-labs/admin';
import type { ChangeDirection } from '@qauth-labs/ui/interactive';

import { isHttpsAddress } from './identity-provider-draft';

/**
 * WHAT THE FORM OF A WEBHOOK HOLDS AND SENDS (#1509): its destination, what
 * it is for, the events it receives and whether it is on; what is wrong with
 * them; and the request a change makes of them, which names only what changed.
 *
 * An admin picks every event of the categories they tick, new types too, or
 * the event types they tick one by one. The admin API takes a category list
 * beside the types and refuses a type of a category that is not in it, so
 * with types picked the categories follow from them and the form asks for
 * none.
 */

type Webhook = AdminSchemas.AdminWebhookSubscription;
type EventType = AdminSchemas.AdminEventType;

/** An event category, as the admin API names it. */
export type WebhookCategory = Webhook['categories'][number];

/** The event categories, in the order the form shows them. */
export const WEBHOOK_CATEGORIES: readonly WebhookCategory[] = ['user', 'admin'];

/** The longest description the admin API takes. */
export const DESCRIPTION_MAX_LENGTH = 500;

/** What a description never holds: a control character. */
const CONTROL = /\p{Cc}/u;

/** What the form holds. */
export interface WebhookDraft {
  readonly url: string;
  readonly description: string;
  /** Every event type of {@link categories}, or the ones of {@link types}. */
  readonly every: boolean;
  readonly categories: readonly WebhookCategory[];
  readonly types: readonly string[];
  readonly enabled: boolean;
}

/** A new webhook's form: on, with no event type picked, so an admin says what is sent. */
export const NEW_WEBHOOK: WebhookDraft = {
  url: '',
  description: '',
  every: false,
  categories: ['user'],
  types: [],
  enabled: true,
};

/** The form of a stored webhook. */
export function webhookDraftOf(webhook: Webhook): WebhookDraft {
  const every = webhook.eventTypes === 'all';
  return {
    url: webhook.url,
    description: webhook.description ?? '',
    every,
    categories: [...webhook.categories],
    types: webhook.eventTypes === 'all' ? [] : [...webhook.eventTypes],
    enabled: webhook.enabled,
  };
}

/** `draft` as it is sent: no space around a typed value. */
export function trimmedWebhook(draft: WebhookDraft): WebhookDraft {
  return {
    ...draft,
    url: draft.url.trim(),
    description: draft.description.trim(),
  };
}

/** The fields of the form a problem or a refusal may name. */
export type WebhookField = 'url' | 'description' | 'events';

/** What is wrong with a field of the form. */
export type WebhookProblem = 'url' | 'description' | 'categories' | 'types';

/** What is wrong with the form, by field. `draft` is trimmed. */
export function webhookProblems(
  draft: WebhookDraft
): Partial<Readonly<Record<WebhookField, WebhookProblem>>> {
  return {
    ...(isHttpsAddress(draft.url) ? {} : { url: 'url' }),
    ...(draft.description.length > DESCRIPTION_MAX_LENGTH ||
    CONTROL.test(draft.description)
      ? { description: 'description' }
      : {}),
    ...(draft.every
      ? draft.categories.length === 0
        ? { events: 'categories' }
        : {}
      : draft.types.length === 0
        ? { events: 'types' }
        : {}),
  };
}

/** The field a refusal's JSON Pointer into the request's body names, or `null` for another. */
export function refusedFieldOf(pointer: string): WebhookField | null {
  switch (pointer.split('/')[1]) {
    case 'url':
      return 'url';
    case 'description':
      return 'description';
    case 'eventTypes':
    case 'categories':
      return 'events';
    default:
      return null;
  }
}

const sameMembers = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((entry) => b.includes(entry));

/** The event types and categories a request names. */
export interface WebhookEvents {
  readonly eventTypes: 'all' | readonly string[];
  readonly categories: readonly WebhookCategory[];
}

/**
 * The events `draft` asks for. With types picked, the categories are theirs, in the form's order;
 * `held`'s stay when the catalog does not say a picked type's.
 */
export function eventsOf(
  draft: WebhookDraft,
  catalog: readonly EventType[] | null,
  held: readonly WebhookCategory[] = []
): WebhookEvents {
  if (draft.every) {
    return {
      eventTypes: 'all',
      categories: WEBHOOK_CATEGORIES.filter((category) =>
        draft.categories.includes(category)
      ),
    };
  }
  const known = new Map(
    (catalog ?? []).map((entry) => [entry.type, entry.category])
  );
  const categories = new Set<WebhookCategory>();
  for (const type of draft.types) {
    const category = known.get(type);
    if (category === undefined)
      for (const stored of held) categories.add(stored);
    else categories.add(category);
  }
  return {
    eventTypes: [...draft.types],
    categories: WEBHOOK_CATEGORIES.filter((category) =>
      categories.has(category)
    ),
  };
}

/** The destination as the admin API stores it: its host in lower case, its path resolved. */
export const storedUrl = (url: string): string => new URL(url).href;

/** The body of `webhooks.create` for a form with no problem. */
export function webhookCreateBodyOf(
  draft: WebhookDraft,
  catalog: readonly EventType[] | null
): Record<string, unknown> {
  return {
    url: storedUrl(draft.url),
    ...(draft.description === '' ? {} : { description: draft.description }),
    ...eventsOf(draft, catalog),
    enabled: draft.enabled,
  };
}

/**
 * The patch of `webhooks.update` that makes `held` what a form with no problem says: only what
 * changed, so an empty one changes nothing. The categories stay as stored while the picked types
 * do, whatever the types' own are: nobody changed them.
 */
export function webhookPatchOf(
  held: Webhook,
  draft: WebhookDraft,
  catalog: readonly EventType[] | null
): Record<string, unknown> {
  const url = storedUrl(draft.url);
  const description = draft.description === '' ? null : draft.description;
  const before = webhookDraftOf(held);
  const sameTypes =
    before.every === draft.every && sameMembers(before.types, draft.types);
  const events = eventsOf(draft, catalog, held.categories);
  const sameCategories = draft.every
    ? sameMembers(held.categories, events.categories)
    : sameTypes || sameMembers(held.categories, events.categories);
  return {
    ...(url === held.url ? {} : { url }),
    ...(description === held.description ? {} : { description }),
    ...(sameTypes ? {} : { eventTypes: events.eventTypes }),
    ...(sameCategories ? {} : { categories: events.categories }),
    ...(draft.enabled === held.enabled ? {} : { enabled: draft.enabled }),
  };
}

/**
 * Which way a change of the events moves: more events sent loosens, fewer tightens. A change that
 * does both, or whose reach the catalog does not say, loosens: it is to be read with care.
 */
export function eventsDirection(
  before: WebhookEvents,
  after: WebhookEvents,
  catalog: readonly EventType[] | null
): ChangeDirection {
  const sent = (events: WebhookEvents): ReadonlySet<string> =>
    new Set(
      events.eventTypes === 'all'
        ? // Every type of a category, and the types it will hold later.
          events.categories.flatMap((category) => [
            `every ${category}`,
            ...(catalog ?? [])
              .filter((entry) => entry.category === category)
              .map((entry) => entry.type),
          ])
        : events.eventTypes
    );
  const was = sent(before);
  return [...sent(after)].every((type) => was.has(type))
    ? 'tightening'
    : 'loosening';
}
