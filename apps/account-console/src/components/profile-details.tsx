import { isFullDate } from '@qauth-labs/shared-user-profile';
import {
  Alert,
  Button,
  FormField,
  Heading,
  Input,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';

import type { ActionResult } from '../server/account-actions';
import { ActionOutcome, useAccountAction } from './account-action';
import {
  type ConsoleProfile,
  type ConsoleProfileField,
  consoleProfileOf,
  detailsChangeOf,
  isChanged,
  isEditedHere,
  PROFILE_GROUPS_SHOWN,
  PROFILE_UPDATE_ACTION,
  type ProfileDetailsPreview,
  type Refusals,
  refusalsOf,
  textOf,
} from './profile-data';
import { useHydrated } from './sign-in-methods';

/**
 * THE PERSON'S DETAILS AND GROUPS (#698; ADR-020 fork E and §3): the fields of
 * the realm's profile schema and the groups, as `/profile` shows them.
 *
 * - The fields the person edits are a form, each with the control of its
 *   type, its mark when it is required, the realm's help text and its rule.
 *   Save checks what was changed with the realm's rules, says what is wrong
 *   under each field, and otherwise sends the changed values alone. The
 *   account API checks them again; its refusal is said under the field too.
 * - The page says whether the details are saved, not saved yet, or refused,
 *   and asks before the person leaves with changes not saved (the browser's
 *   own question: the console's links load whole pages).
 * - A profile that changed since the page loaded, in another browser or by an
 *   admin, is never overwritten: the page says to load it again.
 * - The fields an admin edits and the values the server verified are shown,
 *   with who sets them, and have no control. So are the groups, which only an
 *   admin changes; without any, there is no groups block.
 *
 * The form posts as JSON, by script, so no detail lands in a URL. The realm's
 * labels, help texts and group names are text it wrote, shown as text.
 */

/** The code of a change refused because the profile changed since it was read (HTTP 412). */
const CONFLICT = 'precondition_failed';

/** What the form says of its last save. */
type Said =
  | { readonly kind: 'saved' }
  /** Save was pressed with nothing changed: nothing was sent. */
  | { readonly kind: 'unchanged' }
  /** The page or the account API refused values: each is said under its field. */
  | { readonly kind: 'refused' }
  /** The profile changed since the page loaded. */
  | { readonly kind: 'conflict' }
  | { readonly kind: 'result'; readonly result: ActionResult };

const controlId = (name: string) => `profile-${name}`;

/** The text each field's control starts with. */
const textsOf = (
  fields: readonly ConsoleProfileField[]
): ReadonlyMap<string, string> =>
  new Map(fields.map((field) => [field.name, textOf(field)]));

/** The control of the field `name` in `form`. */
function controlOf(
  form: HTMLFormElement | null,
  name: string
): HTMLInputElement | HTMLSelectElement | undefined {
  const control = form?.elements.namedItem(controlId(name));
  return control instanceof HTMLInputElement ||
    control instanceof HTMLSelectElement
    ? control
    : undefined;
}

/** Ask before the page goes while `unsaved`: the browser words the question itself. */
function useLeaveWarning(
  unsaved: boolean,
  released: { readonly current: boolean }
): void {
  useEffect(() => {
    if (!unsaved) return;
    const warn = (event: BeforeUnloadEvent) => {
      if (!released.current) event.preventDefault();
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [unsaved, released]);
}

/** A native list with the text field's look (`Input` of `@qauth-labs/ui`). */
const SELECT_CLASS = [
  'rounded-control border-input bg-background text-foreground h-9 w-full min-w-0 border px-3 text-base md:text-sm',
  'focus-visible:border-ring',
  'aria-invalid:border-destructive aria-invalid:focus-visible:outline-destructive',
].join(' ');

/** The most characters a text field takes when the realm set no length rule. */
const TEXT_MAX_LENGTH = 255;

/** A full date written out in the page's language: it names a day, the same one everywhere. */
const dayText = (
  { formatDate }: Pick<Translator, 'formatDate'>,
  date: string
) => formatDate(new Date(date), { dateStyle: 'long', timeZone: 'UTC' });

/** The length rule of a text field, in words, when the realm set one. */
function ruleOf(
  t: Translator['t'],
  field: ConsoleProfileField
): string | undefined {
  if (field.type !== 'text') return undefined;
  const { minLength: min = 0, maxLength: max } = field;
  if (min > 1) return t('account.profile.details.rule.between', { min, max });
  return max < TEXT_MAX_LENGTH
    ? t('account.profile.details.rule.up-to', { max })
    : undefined;
}

/** Why a field was refused, in words. */
function refusalText(
  translator: Pick<Translator, 't' | 'formatDate'>,
  field: ConsoleProfileField,
  reason: string
): string {
  const { t } = translator;
  switch (reason) {
    case 'required':
      return field.type === 'choice'
        ? t('account.profile.details.refused.choice')
        : t('account.profile.details.refused.required');
    case 'too_short':
      return t('account.profile.details.refused.too-short', {
        min: field.minLength ?? 1,
      });
    case 'too_long':
      return t('account.profile.details.refused.too-long', {
        max: field.maxLength,
      });
    case 'invalid_format':
      if (field.type === 'date')
        return t('account.profile.details.refused.date');
      if (field.format === 'email')
        return t('account.profile.details.refused.email');
      if (field.format === 'url')
        return t('account.profile.details.refused.url');
      return t('account.profile.details.refused.text');
    case 'not_allowed':
      return field.type === 'date'
        ? dayRefusal(translator, field)
        : t('account.profile.details.refused.choice');
    default:
      return t('account.profile.details.refused.other');
  }
}

/** The days a date field takes, for one outside them. */
function dayRefusal(
  translator: Pick<Translator, 't' | 'formatDate'>,
  { min, max }: ConsoleProfileField
): string {
  const { t } = translator;
  if (min !== undefined && max !== undefined) {
    return t('account.profile.details.refused.day-between', {
      min: dayText(translator, min),
      max: dayText(translator, max),
    });
  }
  if (min !== undefined) {
    return t('account.profile.details.refused.day-from', {
      min: dayText(translator, min),
    });
  }
  if (max !== undefined) {
    return t('account.profile.details.refused.day-until', {
      max: dayText(translator, max),
    });
  }
  return t('account.profile.details.refused.date');
}

/** One field the person edits: its label, its control, why it was refused, the help text and the rule. */
function DetailField({
  field,
  text,
  refusal,
  pending,
  onText,
}: {
  readonly field: ConsoleProfileField;
  readonly text: string;
  readonly refusal: string | undefined;
  readonly pending: boolean;
  readonly onText: (text: string) => void;
}) {
  const { t, formatDate } = useTranslator();
  const id = controlId(field.name);
  const rule = ruleOf(t, field);
  const describedBy = [
    refusal === undefined ? undefined : `${id}-error`,
    field.help === undefined ? undefined : `${id}-help`,
    rule === undefined ? undefined : `${id}-rule`,
  ].filter((part) => part !== undefined);
  const control = {
    id,
    value: text,
    'data-profile-field': field.name,
    ...(field.required ? { 'aria-required': true } : {}),
    ...(describedBy.length === 0
      ? {}
      : { 'aria-describedby': describedBy.join(' ') }),
    ...(refusal === undefined ? {} : { 'aria-invalid': true }),
  } as const;
  const options = field.options ?? [];
  // A value the realm no longer offers stays chosen until the person picks another.
  const former =
    field.value !== null && !options.some(({ value }) => value === field.value)
      ? field.value
      : undefined;
  return (
    <FormField
      label={
        field.required
          ? t('account.profile.details.required', { label: field.label })
          : field.label
      }
      htmlFor={id}
    >
      {field.type === 'choice' ? (
        <select
          {...control}
          disabled={pending}
          onChange={(event) => onText(event.target.value)}
          className={SELECT_CLASS}
        >
          <option value="">{t('account.profile.details.choose')}</option>
          {former === undefined ? null : (
            <option value={former}>{former}</option>
          )}
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      ) : field.type === 'date' ? (
        <Input
          {...control}
          type="date"
          min={field.min}
          max={field.max}
          readOnly={pending}
          onChange={(event) => onText(event.target.value)}
        />
      ) : (
        <Input
          {...control}
          type="text"
          inputMode={field.format}
          readOnly={pending}
          onChange={(event) => onText(event.target.value)}
        />
      )}
      {refusal === undefined ? null : (
        <Text id={`${id}-error`} size="sm" className="text-destructive">
          {refusalText({ t, formatDate }, field, refusal)}
        </Text>
      )}
      {field.help === undefined ? null : (
        <Text
          id={`${id}-help`}
          size="sm"
          tone="muted"
          className="wrap-anywhere"
        >
          {field.help}
        </Text>
      )}
      {rule === undefined ? null : (
        <Text id={`${id}-rule`} size="sm" tone="muted">
          {rule}
        </Text>
      )}
    </FormField>
  );
}

/** What the form says of its last save, above its button. */
function DetailsOutcome({
  said,
  onReload,
}: {
  readonly said: Said;
  readonly onReload: () => void;
}) {
  const { t } = useTranslator();
  switch (said.kind) {
    case 'saved':
      return (
        <Alert variant="success">{t('account.profile.details.saved')}</Alert>
      );
    case 'unchanged':
      return (
        <Alert variant="info">{t('account.profile.details.unchanged')}</Alert>
      );
    case 'refused':
      return (
        <Alert
          variant="error"
          title={t('account.profile.details.refused.title')}
        >
          {t('account.profile.details.refused.body')}
        </Alert>
      );
    case 'conflict':
      return (
        <Alert
          variant="warning"
          title={t('account.profile.details.conflict.title')}
        >
          {t('account.profile.details.conflict.body')}{' '}
          <Link href="/profile" onClick={onReload}>
            {t('account.profile.details.conflict.reload')}
          </Link>
        </Alert>
      );
    case 'result':
      return <ActionOutcome result={said.result} />;
  }
}

interface ProfileDetailsFormProps {
  readonly profile: ConsoleProfile;
  readonly csrf: string;
  readonly preview?: ProfileDetailsPreview;
  /** The profile a save answered. */
  readonly onSaved: (profile: ConsoleProfile) => void;
}

/** The details the person edits, as a form; nothing when none are theirs to edit. */
export function ProfileDetailsForm(props: ProfileDetailsFormProps) {
  return props.profile.fields.some(isEditedHere) ? (
    <DetailsForm {...props} />
  ) : null;
}

/** The form itself: the `profile.update` action. */
function DetailsForm({
  profile,
  csrf,
  preview,
  onSaved,
}: ProfileDetailsFormProps) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const formRef = useRef<HTMLFormElement>(null);
  /** Set once the person chose to load the page again without what they typed. */
  const released = useRef(false);
  /** Whether the first refused field takes the focus once it is said. */
  const focusRefused = useRef(false);
  const headingId = useId();
  const fields = profile.fields.filter(isEditedHere);
  const [texts, setTexts] = useState<ReadonlyMap<string, string>>(
    () => new Map([...textsOf(fields), ...Object.entries(preview?.typed ?? {})])
  );
  const [refusals, setRefusals] = useState<Refusals>(() =>
    preview?.checked === true
      ? detailsChangeOf(fields, texts).refusals
      : new Map()
  );
  const [said, setSaid] = useState<Said | undefined>(() =>
    preview?.checked === true
      ? { kind: 'refused' }
      : preview?.said === undefined
        ? undefined
        : preview.said === 'failed'
          ? {
              kind: 'result',
              result: {
                kind: 'refused',
                status: 503,
                code: 'service_unavailable',
              },
            }
          : { kind: preview.said }
  );
  const pending = state.kind === 'running';
  const unsaved = fields.some((field) =>
    isChanged(field, texts.get(field.name) ?? '')
  );
  useLeaveWarning(unsaved, released);

  // What the person typed, or the browser put back, before the page's script ran.
  useEffect(() => {
    const form = formRef.current;
    setTexts(
      (held) =>
        new Map(
          [...held].map(([name, text]) => [
            name,
            controlOf(form, name)?.value ?? text,
          ])
        )
    );
  }, []);

  useEffect(() => {
    if (!focusRefused.current || refusals.size === 0) return;
    focusRefused.current = false;
    formRef.current
      ?.querySelector<HTMLElement>('[aria-invalid="true"]')
      ?.focus();
  }, [refusals]);

  const refuse = (refused: Refusals) => {
    focusRefused.current = true;
    setRefusals(refused);
    setSaid({ kind: 'refused' });
  };

  const onText = (name: string, text: string) => {
    setTexts((held) => new Map(held).set(name, text));
    setRefusals((held) => {
      if (!held.has(name)) return held;
      const rest = new Map(held);
      rest.delete(name);
      return rest;
    });
    setSaid((held) =>
      held?.kind === 'saved' || held?.kind === 'unchanged' ? undefined : held
    );
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending) return;
    const change = detailsChangeOf(fields, texts);
    // A date typed in part reads as empty: the control alone knows.
    const partial = fields.filter(
      ({ name }) => controlOf(formRef.current, name)?.validity.badInput === true
    );
    if (partial.length > 0 || change.refusals.size > 0) {
      refuse(
        new Map([
          ...change.refusals,
          ...partial.map(({ name }) => [name, 'invalid_format'] as const),
        ])
      );
      return;
    }
    setRefusals(new Map());
    if (Object.keys(change.fields).length === 0) {
      setSaid({ kind: 'unchanged' });
      return;
    }
    setSaid(undefined);
    void run(PROFILE_UPDATE_ACTION, {
      etag: profile.etag,
      fields: change.fields,
    }).then((result) => {
      const answered =
        result.kind === 'done' ? (result.data as ConsoleProfile) : undefined;
      const saved = consoleProfileOf(answered, answered?.etag);
      if (saved !== undefined) {
        setTexts(textsOf(saved.fields.filter(isEditedHere)));
        setSaid({ kind: 'saved' });
        onSaved(saved);
        return;
      }
      if (result.kind === 'refused') {
        const refused = refusalsOf(result.fieldErrors);
        if (fields.some(({ name }) => refused.has(name))) {
          refuse(refused);
          return;
        }
        if (result.code === CONFLICT) {
          setSaid({ kind: 'conflict' });
          return;
        }
      }
      setSaid({ kind: 'result', result });
    });
  };

  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
      data-profile-details=""
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.details.heading')}
      </Heading>
      <noscript>
        <p>{t('account.profile.details.needs-script')}</p>
      </noscript>
      {/*
        Posted by script, as JSON: without it the form posts to the action
        route, which takes JSON alone, so no detail lands in a URL.
      */}
      <form
        ref={formRef}
        method="post"
        action="/actions/account"
        onSubmit={onSubmit}
        noValidate
        className="flex flex-col gap-4"
      >
        {fields.map((field) => (
          <DetailField
            key={field.name}
            field={field}
            text={texts.get(field.name) ?? ''}
            refusal={refusals.get(field.name)}
            pending={pending}
            onText={(text) => onText(field.name, text)}
          />
        ))}
        {said === undefined ? null : (
          <DetailsOutcome
            said={said}
            onReload={() => {
              released.current = true;
            }}
          />
        )}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <Button type="submit" disabled={!hydrated} loading={pending}>
            {t('account.profile.details.save')}
          </Button>
          <div role="status">
            {unsaved && !pending ? (
              <Text size="sm" data-profile-unsaved="">
                {t('account.profile.details.unsaved')}
              </Text>
            ) : null}
          </div>
        </div>
      </form>
    </section>
  );
}

/**
 * A value as text: a choice by its label, a day written out. What a date field
 * holds that is no full date, such as a wallet's bare year, is shown as it is
 * stored: read as a day, it would name one nobody gave.
 */
function valueText(translator: Translator, field: ConsoleProfileField): string {
  if (field.value === null) return translator.t('account.profile.fixed.none');
  if (field.type === 'choice') {
    return (
      field.options?.find(({ value }) => value === field.value)?.label ??
      field.value
    );
  }
  if (field.type === 'date' && isFullDate(field.value)) {
    return dayText(translator, field.value);
  }
  return field.value;
}

/** The details the person sees and cannot edit here: an admin's fields, and the verified values. */
export function FixedDetails({
  profile,
}: {
  readonly profile: ConsoleProfile;
}) {
  const translator = useTranslator();
  const { t } = translator;
  const headingId = useId();
  const fields = profile.fields.filter((field) => !isEditedHere(field));
  if (fields.length === 0) return null;
  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
      data-profile-fixed=""
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.fixed.heading')}
      </Heading>
      <Text tone="muted">{t('account.profile.fixed.intro')}</Text>
      <KeyValueList
        aria-labelledby={headingId}
        items={fields.map((field) => ({
          key: field.name,
          label: field.label,
          value: (
            <div className="flex flex-col gap-1">
              <span data-profile-value={field.name}>
                {valueText(translator, field)}
              </span>
              {field.verified ? (
                <Text as="span" size="sm" tone="muted">
                  {t('account.profile.fixed.verified')}
                </Text>
              ) : null}
              {field.help === undefined ? null : (
                <Text as="span" size="sm" tone="muted">
                  {field.help}
                </Text>
              )}
            </div>
          ),
        }))}
      />
    </section>
  );
}

/** The groups the person belongs to, by name: only an admin changes them. Nothing without any. */
export function ProfileGroups({
  groups,
}: {
  readonly groups: ConsoleProfile['groups'];
}) {
  const { t } = useTranslator();
  const headingId = useId();
  if (groups.length === 0) return null;
  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
      data-profile-groups=""
    >
      <Heading level={2} id={headingId}>
        {t('account.profile.groups.heading')}
      </Heading>
      <Text tone="muted">{t('account.profile.groups.intro')}</Text>
      <ul
        aria-labelledby={headingId}
        className="flex list-disc flex-col gap-1 ps-5"
      >
        {groups.map((group) => (
          <li key={group.id} className="wrap-anywhere">
            {group.name}
          </li>
        ))}
      </ul>
      {groups.length < PROFILE_GROUPS_SHOWN ? null : (
        <Text size="sm" tone="muted">
          {t('account.profile.groups.first', { count: PROFILE_GROUPS_SHOWN })}
        </Text>
      )}
    </section>
  );
}
