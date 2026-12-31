import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  CopyField,
  Heading,
  Input,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import {
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useState,
} from 'react';
import { flushSync } from 'react-dom';

import type { ConsoleView } from '../server/console-data';
import {
  type DeliveryResult,
  isTestEventType,
  WEBHOOKS_PATH,
} from '../server/webhook-path';
import {
  type DescribedField,
  FocusedAlert,
  NativeCheckbox,
  type RefusedResult,
  useUtcTime,
} from './administration';
import { URL_MAX_LENGTH } from './identity-provider-draft';
import { Choice, TextField } from './scopes';
import { usersHref } from './users';
import {
  DESCRIPTION_MAX_LENGTH,
  eventsDirection,
  refusedFieldOf,
  trimmedWebhook,
  WEBHOOK_CATEGORIES,
  type WebhookCategory,
  type WebhookDraft,
  type WebhookEvents,
  type WebhookField,
  type WebhookProblem,
  webhookProblems,
} from './webhook-draft';

/**
 * THE WEBHOOK SCREENS (#1509, ADR-020 §4, ADR-019 Decision 8): the words, the
 * form and the one-time secret that `/webhooks`, `/webhooks/new` and
 * `/webhooks/<id>` share.
 *
 * Every change is a security operation: the page describes it as a diff
 * (`describedChange`) and runs it through the step-up. A destination the
 * admin API refuses says why on its field, before the approval is asked for a
 * change and after it for a new webhook, and the form keeps what was typed.
 *
 * The signing secret is in the answer of a creation and of a rotation alone.
 * {@link WebhookSecretDialog} shows it from the page's memory, in a dialog
 * nothing but its button closes, and {@link useAnsweredSecret} drops it as the
 * page is left; no diff, address or later page holds it.
 */

/** The documentation's guide to receiving webhooks. */
export const WEBHOOKS_DOCS = 'https://docs.qauth.dev/integrate/webhooks/';

type Webhook = AdminSchemas.AdminWebhookSubscription;
type EventType = AdminSchemas.AdminEventType;
type LastDelivery = AdminSchemas.AdminWebhookLastDelivery;

/** The links above a webhook's page: back to the list, and the guide. */
export function WebhooksNavigation({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  return (
    <p className="flex flex-wrap gap-x-4 gap-y-2">
      <Link href={usersHref(view, WEBHOOKS_PATH)}>
        {t('admin.webhooks.back')}
      </Link>
      <Link href={WEBHOOKS_DOCS}>{t('admin.webhooks.docs')}</Link>
    </p>
  );
}

/** A webhook's state in words: on, off, or turned off by QAuth after failures. */
export function webhookState(
  t: Translator['t'],
  webhook: Pick<Webhook, 'enabled' | 'disabledReason'>
): string {
  if (webhook.enabled) return t('admin.webhooks.state.on');
  return webhook.disabledReason === 'consecutive_failures'
    ? t('admin.webhooks.state.failing')
    : t('admin.webhooks.state.off');
}

/** Why an attempt failed, in words; a class the console does not know, as its code. */
export function failureText(
  t: Translator['t'],
  errorClass: string | null,
  statusCode: number | null
): string {
  switch (errorClass) {
    case 'http_status':
      return statusCode === null
        ? t('admin.webhooks.failure.status-unknown')
        : t('admin.webhooks.failure.status', { status: String(statusCode) });
    case 'destination_blocked':
    case 'url_refused':
      return t('admin.webhooks.failure.blocked');
    case 'redirect':
      return t('admin.webhooks.failure.redirect');
    case 'destination_timeout':
      return t('admin.webhooks.failure.timeout');
    case 'network':
      return t('admin.webhooks.failure.network');
    case 'response_too_large':
      return t('admin.webhooks.failure.too-large');
    case 'subscription_disabled':
      return t('admin.webhooks.failure.disabled');
    case null:
      return t('admin.webhooks.failure.unknown');
    default:
      return t('admin.webhooks.failure.other', { errorCode: errorClass });
  }
}

/** A delivery's result in words. */
export function resultName(t: Translator['t'], result: DeliveryResult): string {
  switch (result) {
    case 'delivered':
      return t('admin.webhooks.result.delivered');
    case 'failed':
      return t('admin.webhooks.result.failed');
    case 'pending':
      return t('admin.webhooks.result.pending');
  }
}

/** Where the newest delivery of a webhook stands, in words. */
export function useLastResult(): (last: LastDelivery | null) => string {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (last) => {
    if (last === null) return t('admin.webhooks.last.none');
    const at = time(last.updatedAt);
    if (last.status === 'delivered')
      return t('admin.webhooks.last.delivered', { time: at });
    const reason = failureText(t, last.errorClass, last.statusCode);
    if (last.status === 'failed')
      return t('admin.webhooks.last.failed', { time: at, reason });
    // No failure yet: a new delivery, or one that arrived and is sent again, whose status is of then.
    return last.errorClass === null
      ? t('admin.webhooks.last.queued', { time: at })
      : t('admin.webhooks.last.retrying', { time: at, reason });
  };
}

/** A category's name: whose activity its events are. */
export function categoryName(
  t: Translator['t'],
  category: WebhookCategory
): string {
  return category === 'user'
    ? t('admin.webhooks.category.user')
    : t('admin.webhooks.category.admin');
}

/** The events a webhook gets, in a few words: every one of its categories, or how many types. */
export function eventsSummary(
  t: Translator['t'],
  webhook: WebhookEvents
): string {
  if (webhook.eventTypes !== 'all') {
    return t('admin.webhooks.events.count', {
      count: webhook.eventTypes.length,
    });
  }
  if (webhook.categories.length > 1) return t('admin.webhooks.events.every');
  return webhook.categories[0] === 'admin'
    ? t('admin.webhooks.events.every-admin')
    : t('admin.webhooks.events.every-user');
}

/** The readable title of an event type; the type itself when the catalog does not hold it. */
export const titleOf = (
  catalog: readonly EventType[] | null,
  type: string
): string => catalog?.find((entry) => entry.type === type)?.title ?? type;

/** What a diff says of the events: every one of its categories, or the title of each type. */
function eventsLines(
  t: Translator['t'],
  events: WebhookEvents,
  catalog: readonly EventType[] | null
): string | string[] {
  return events.eventTypes === 'all'
    ? eventsSummary(t, events)
    : events.eventTypes
        .map((type) => titleOf(catalog, type))
        .sort((a, b) => a.localeCompare(b));
}

/**
 * The diff of a request on a webhook: the members `body` names, each before (`held`, `null` for a
 * new webhook) and after. The types and the categories are one line: together they say which events
 * are sent.
 */
export function useWebhookFields(): (
  held: Webhook | null,
  body: Record<string, unknown>,
  catalog: readonly EventType[] | null
) => DescribedField[] {
  const { t } = useTranslator();
  const onOff = (enabled: boolean) =>
    enabled ? t('admin.webhooks.state.on') : t('admin.webhooks.state.off');
  return (held, body, catalog) => {
    const fields: DescribedField[] = [];
    if (typeof body['url'] === 'string') {
      fields.push({
        path: 'url',
        label: t('admin.webhooks.field.url'),
        before: held?.url ?? null,
        after: body['url'],
        // The events go to another place, whose owner reads them.
        direction: 'loosening',
      });
    }
    if (Object.hasOwn(body, 'description')) {
      fields.push({
        path: 'description',
        label: t('admin.webhooks.field.description'),
        before: held?.description ?? null,
        after: body['description'],
        direction: 'neutral',
      });
    }
    if (
      Object.hasOwn(body, 'eventTypes') ||
      Object.hasOwn(body, 'categories')
    ) {
      const before: WebhookEvents = held ?? { eventTypes: [], categories: [] };
      const after = {
        eventTypes: body['eventTypes'] ?? before.eventTypes,
        categories: body['categories'] ?? before.categories,
      } as WebhookEvents;
      fields.push({
        path: 'eventTypes',
        label: t('admin.webhooks.field.events'),
        before: held === null ? null : eventsLines(t, before, catalog),
        after: eventsLines(t, after, catalog),
        direction: eventsDirection(before, after, catalog),
      });
    }
    if (typeof body['enabled'] === 'boolean') {
      fields.push({
        path: 'enabled',
        label: t('admin.webhooks.field.state'),
        before: held === null ? null : onOff(held.enabled),
        after: onOff(body['enabled']),
        direction: body['enabled'] ? 'loosening' : 'tightening',
      });
    }
    return fields;
  };
}

/** What the admin API said of a field it refused: its own words, which name no value. */
export type WebhookRefusals = Partial<Readonly<Record<WebhookField, string>>>;

/**
 * What the admin API refused of the form's last request, by field: `take` reads it from a refusal,
 * `edited` forgets a field's once the admin changes it, `clear` forgets all of it before the next
 * request.
 */
export function useWebhookRefusals(): {
  readonly refused: WebhookRefusals;
  readonly take: (result: RefusedResult) => void;
  readonly edited: (field: WebhookField) => void;
  readonly clear: () => void;
} {
  const [refused, setRefused] = useState<WebhookRefusals>({});
  // One identity for the page's life: the review reports a refusal again when `take` changes.
  const take = useCallback((result: RefusedResult) => {
    const found: Partial<Record<WebhookField, string>> = {};
    for (const { pointer, message } of result.issues ?? []) {
      const field = refusedFieldOf(pointer);
      if (field !== null) found[field] ??= message;
    }
    setRefused(found);
  }, []);
  const edited = useCallback(
    (field: WebhookField) =>
      setRefused((current) => ({ ...current, [field]: undefined })),
    []
  );
  const clear = useCallback(() => setRefused({}), []);
  return { refused, take, edited, clear };
}

type SetDraft = (change: Partial<WebhookDraft>) => void;

/**
 * The form of a webhook: its destination, what it is for, the events it gets and whether it is on.
 * `refused` is what the admin API said of the last request's fields, shown on each until it is
 * changed.
 */
export function WebhookForm({
  isNew,
  initial,
  catalog,
  locked,
  refused,
  onEdit,
  onReview,
}: {
  readonly isNew: boolean;
  readonly initial: WebhookDraft;
  /** The published event types; `null` when the admin cannot read them. */
  readonly catalog: readonly EventType[] | null;
  readonly locked: boolean;
  readonly refused: WebhookRefusals;
  /** The admin changed `field`: what was refused of it no longer stands. */
  readonly onEdit: (field: WebhookField) => void;
  /** Opens the review of `draft`; answers `false` when it changes nothing, which the form then says. */
  readonly onReview: (draft: WebhookDraft) => boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [draft, setDraft] = useState(initial);
  const [problems, setProblems] = useState<
    Partial<Record<WebhookField, WebhookProblem>>
  >({});
  const [unchanged, setUnchanged] = useState(false);
  const set = (field: WebhookField | null, change: Partial<WebhookDraft>) => {
    setDraft((current) => ({ ...current, ...change }));
    setUnchanged(false);
    if (field === null) return;
    setProblems((current) => ({ ...current, [field]: undefined }));
    onEdit(field);
  };

  const errorOf = (field: WebhookField): string | undefined => {
    switch (problems[field]) {
      case 'url':
        return t('admin.webhooks.problem.url');
      case 'description':
        return t('admin.webhooks.problem.description', {
          count: DESCRIPTION_MAX_LENGTH,
        });
      case 'types':
        return t('admin.webhooks.problem.types');
      case 'categories':
        return t('admin.webhooks.problem.categories');
      case undefined:
        return refused[field];
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (locked) return;
    const sent = trimmedWebhook(draft);
    const found = webhookProblems(sent);
    setProblems(found);
    if (Object.keys(found).length > 0) return;
    setUnchanged(!onReview(sent));
  };

  return (
    <form
      className="rounded-surface border-border flex flex-col gap-6 border p-4"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
      data-webhook-form
    >
      <Heading level={2} id={`${id}-heading`}>
        {isNew
          ? t('admin.webhooks.create.form')
          : t('admin.webhooks.update.form')}
      </Heading>
      <TextField
        id={`${id}-url`}
        label={t('admin.webhooks.field.url')}
        value={draft.url}
        onChange={(url) => set('url', { url })}
        maxLength={URL_MAX_LENGTH}
        help={t('admin.webhooks.url-help')}
        error={errorOf('url')}
        mono
      />
      <TextField
        id={`${id}-description`}
        label={t('admin.webhooks.field.description')}
        value={draft.description}
        onChange={(description) => set('description', { description })}
        maxLength={DESCRIPTION_MAX_LENGTH}
        help={t('admin.webhooks.description-help')}
        error={errorOf('description')}
      />
      <EventFields
        id={id}
        draft={draft}
        set={(change) => set('events', change)}
        catalog={catalog}
        error={errorOf('events')}
      />
      <NativeCheckbox
        checked={draft.enabled}
        onChange={(enabled) => set(null, { enabled })}
        description={t('admin.webhooks.enabled-help')}
      >
        {t('admin.webhooks.field.enabled')}
      </NativeCheckbox>
      {unchanged ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('admin.realm-roles.unchanged')}
        </p>
      ) : null}
      <div>
        <Button type="submit" disabled={locked}>
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

/** Which events the webhook gets: every one of a category, or the types picked from the catalog. */
function EventFields({
  id,
  draft,
  set,
  catalog,
  error,
}: {
  readonly id: string;
  readonly draft: WebhookDraft;
  readonly set: SetDraft;
  readonly catalog: readonly EventType[] | null;
  readonly error: string | undefined;
}) {
  const { t } = useTranslator();
  return (
    <fieldset
      className="flex min-w-0 flex-col gap-4"
      aria-describedby={error === undefined ? undefined : `${id}-events-error`}
      data-webhook-events
    >
      <legend className="text-foreground mb-2 font-semibold">
        {t('admin.webhooks.field.events')}
      </legend>
      {error === undefined ? null : (
        <p id={`${id}-events-error`} className="text-destructive text-sm">
          {error}
        </p>
      )}
      <Choice
        id={`${id}-events-picked`}
        name={`${id}-events`}
        checked={!draft.every}
        onChange={() => set({ every: false })}
      >
        {t('admin.webhooks.events.pick')}
      </Choice>
      <Choice
        id={`${id}-events-every`}
        name={`${id}-events`}
        checked={draft.every}
        onChange={() => set({ every: true })}
      >
        {t('admin.webhooks.events.pick-every')}
      </Choice>
      {draft.every ? (
        <div className="flex flex-col gap-3">
          {WEBHOOK_CATEGORIES.map((category) => (
            <NativeCheckbox
              key={category}
              checked={draft.categories.includes(category)}
              onChange={(checked) =>
                set({
                  categories: checked
                    ? [...draft.categories, category]
                    : draft.categories.filter((entry) => entry !== category),
                })
              }
              description={
                category === 'user'
                  ? t('admin.webhooks.category.user-help')
                  : t('admin.webhooks.category.admin-help')
              }
            >
              {categoryName(t, category)}
            </NativeCheckbox>
          ))}
        </div>
      ) : (
        <EventTypePicker
          id={id}
          picked={draft.types}
          onChange={(types) => set({ types })}
          catalog={catalog}
        />
      )}
    </fieldset>
  );
}

/**
 * The event types of the published catalog, by category, each a checkbox with its title and when
 * QAuth records it. They are about a hundred, so each category is closed until it is opened or a
 * search finds a type in it, and says how many of its types are picked; one a search hides stays
 * picked. A stored type the catalog does not hold (or every one, when the admin cannot read the catalog)
 * is listed by itself, so an admin can still take it away.
 */
function EventTypePicker({
  id,
  picked,
  onChange,
  catalog,
}: {
  readonly id: string;
  readonly picked: readonly string[];
  readonly onChange: (types: readonly string[]) => void;
  readonly catalog: readonly EventType[] | null;
}) {
  const { t } = useTranslator();
  const [query, setQuery] = useState('');
  // The types a webhook had when its page loaded and the catalog lacks: one taken away stays listed.
  const [initial] = useState(picked);
  const offered = useMemo(
    () => (catalog ?? []).filter((entry) => !isTestEventType(entry.type)),
    [catalog]
  );
  const unlisted = initial.filter(
    (type) => !offered.some((entry) => entry.type === type)
  );
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (text: string) =>
    words.every((word) => text.toLowerCase().includes(word));
  const shown = offered.filter((entry) =>
    matches(`${entry.title} ${entry.description} ${entry.type}`)
  );
  const toggle = (type: string, checked: boolean) =>
    onChange(
      checked ? [...picked, type] : picked.filter((entry) => entry !== type)
    );
  return (
    <div className="flex min-w-0 flex-col gap-3">
      {catalog === null ? (
        <Alert variant="info">{t('admin.webhooks.events.unreadable')}</Alert>
      ) : (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-type-search`}>
            {t('admin.webhooks.events.search')}
          </Label>
          <Input
            id={`${id}-type-search`}
            type="search"
            value={query}
            autoComplete="off"
            spellCheck={false}
            onChange={(event) => setQuery(event.target.value)}
            // Enter narrows nothing more: the form's Review is the button's.
            onKeyDown={(event) => {
              if (event.key === 'Enter') event.preventDefault();
            }}
            className="sm:max-w-96"
          />
        </div>
      )}
      <p
        role="status"
        className="text-muted-foreground text-sm"
        data-picked={picked.length}
      >
        {t('admin.webhooks.events.picked', { count: picked.length })}
        {words.length > 0 && shown.length === 0 ? (
          <> {t('admin.webhooks.events.no-match')}</>
        ) : null}
      </p>
      {unlisted.length === 0 ? null : (
        <TypeGroup
          name={t('admin.webhooks.events.stored')}
          types={unlisted.map((type) => ({
            type,
            title: type,
            description: undefined,
          }))}
          picked={picked}
          toggle={toggle}
          searching
        />
      )}
      {WEBHOOK_CATEGORIES.map((category) => {
        const types = shown.filter((entry) => entry.category === category);
        return types.length === 0 ? null : (
          <TypeGroup
            key={category}
            name={categoryName(t, category)}
            types={types}
            picked={picked}
            toggle={toggle}
            searching={words.length > 0}
          />
        );
      })}
    </div>
  );
}

/** One group of the type picker: closed until it is opened, and open while a search narrows it. */
function TypeGroup({
  name,
  types,
  picked,
  toggle,
  searching,
}: {
  readonly name: string;
  readonly types: readonly {
    readonly type: string;
    readonly title: string;
    readonly description: string | undefined;
  }[];
  readonly picked: readonly string[];
  readonly toggle: (type: string, checked: boolean) => void;
  readonly searching: boolean;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [opened, setOpened] = useState(false);
  const count = types.filter((entry) => picked.includes(entry.type)).length;
  return (
    <details
      open={searching || opened}
      onToggle={(event) => {
        // What a search opens closes with it: only the admin's own press is kept.
        if (!searching) setOpened(event.currentTarget.open);
      }}
      className="rounded-control border-border border p-3"
      data-type-group
    >
      <summary className="cursor-pointer text-sm">
        <span id={id} className="text-foreground font-semibold">
          {name}
        </span>{' '}
        <span className="text-muted-foreground">
          {t('admin.webhooks.events.of', { count, total: types.length })}
        </span>
      </summary>
      <fieldset
        aria-labelledby={id}
        className="flex min-w-0 flex-col gap-3 pt-3"
      >
        {types.map((entry) => (
          <NativeCheckbox
            key={entry.type}
            checked={picked.includes(entry.type)}
            onChange={(checked) => toggle(entry.type, checked)}
            {...(entry.description === undefined
              ? {}
              : { description: entry.description })}
          >
            {entry.title}
          </NativeCheckbox>
        ))}
      </fieldset>
    </details>
  );
}

/** A signing secret as the admin API answered it, once. */
export interface AnsweredSecret {
  readonly id: string;
  readonly secret: string;
  /** Until when the secret a rotation replaced signs too; `null` when it no longer does. */
  readonly previousSecretExpiresAt: string | null;
}

/** The secret in the answer of `webhooks.create` or `webhooks.rotateSecret`, or `null`. */
export function answeredSecretOf(data: unknown): AnsweredSecret | null {
  if (typeof data !== 'object' || data === null) return null;
  const { id, secret, previousSecretExpiresAt } = data as Record<
    string,
    unknown
  >;
  if (typeof id !== 'string' || typeof secret !== 'string') return null;
  return {
    id,
    secret,
    previousSecretExpiresAt:
      typeof previousSecretExpiresAt === 'string'
        ? previousSecretExpiresAt
        : null,
  };
}

/** What a page holds of the secret a change answered: `gone` once the page was left with it. */
export type HeldSecret =
  | { readonly kind: 'shown'; readonly answered: AnsweredSecret }
  | { readonly kind: 'unread' }
  | { readonly kind: 'gone' };

/**
 * The secret in the answer of a change, in this page's memory alone, and what takes it from that
 * answer. However the page is left, the secret goes first: a page the browser keeps for Back (its
 * back/forward cache) holds none.
 */
export function useAnsweredSecret(): [
  HeldSecret | null,
  (data: unknown) => void,
] {
  const [held, setHeld] = useState<HeldSecret | null>(null);
  const shown = held?.kind === 'shown';
  useEffect(() => {
    if (!shown) return;
    const forget = () => flushSync(() => setHeld({ kind: 'gone' }));
    window.addEventListener('pagehide', forget);
    return () => window.removeEventListener('pagehide', forget);
  }, [shown]);
  const take = useCallback((data: unknown) => {
    const answered = answeredSecretOf(data);
    setHeld(
      answered === null ? { kind: 'unread' } : { kind: 'shown', answered }
    );
  }, []);
  return [held, take];
}

/** Why the page shows no secret after a change that made one, with a link to `href`. */
export function SecretNotice({
  held,
  href,
  link,
}: {
  readonly held: HeldSecret | null;
  readonly href: string;
  readonly link: string;
}) {
  const { t } = useTranslator();
  if (held === null || held.kind === 'shown') return null;
  return held.kind === 'unread' ? (
    <FocusedAlert variant="error">
      {t('admin.webhooks.secret.unread')} <a href={href}>{link}</a>
    </FocusedAlert>
  ) : (
    <Alert variant="warning">
      {t('admin.webhooks.secret.gone')} <a href={href}>{link}</a>
    </Alert>
  );
}

/**
 * A webhook's signing secret, shown once, in a dialog Escape and the backdrop cannot close. After a
 * rotation it says how long the old secret stays valid. {@link useAnsweredSecret} holds the secret.
 */
export function WebhookSecretDialog({
  answered,
  rotated,
  onDone,
}: {
  readonly answered: AnsweredSecret;
  readonly rotated: boolean;
  readonly onDone: () => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (
    <Dialog
      title={
        rotated
          ? t('admin.webhooks.secret.rotated-title')
          : t('admin.webhooks.secret.new-title')
      }
      dismissible={false}
      onClose={onDone}
      footer={
        <Button type="button" onClick={onDone}>
          {t('ui.secret-reveal.done')}
        </Button>
      }
    >
      <Alert variant="warning">{t('admin.webhooks.secret.once')}</Alert>
      <CopyField
        label={t('admin.webhooks.field.secret')}
        value={answered.secret}
      />
      <Text size="sm">{t('admin.webhooks.secret.use')}</Text>
      {rotated ? (
        <p data-old-secret className="font-medium">
          {answered.previousSecretExpiresAt === null
            ? t('admin.webhooks.secret.old-stopped')
            : t('admin.webhooks.secret.old-until', {
                time: time(answered.previousSecretExpiresAt),
              })}
        </p>
      ) : null}
    </Dialog>
  );
}
