import {
  isFullDate,
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_MAX_FIELDS,
  PROFILE_VALUE_MAX_LENGTH,
  type ProfileField,
  profileValueProblem,
} from '@qauth-labs/shared-user-profile';

/**
 * WHAT THE PROFILE'S DETAILS AND GROUPS SHOW AND SEND (#698; ADR-020 fork E
 * and §3), for the page and the console's server alike: the profile as the
 * account API answers it (`account.profile.get`), the input and the answer of
 * the page's one action, the check of a value before it is sent, and the
 * states the checks' build shows. No server code: the page's own bundle
 * imports it.
 *
 * The page's check is the server's own (`profileValueProblem` of
 * `@qauth-labs/shared-user-profile`), over the rules the read answers, so a
 * value it lets through is refused only for what changed meanwhile. The
 * account API checks every value again and has the last word.
 */

/** One field, as the account contract's `ProfileField` states it. */
export interface ConsoleProfileField {
  readonly name: string;
  readonly label: string;
  readonly help?: string;
  /** `other` stands for a type this console does not know: it is shown, never edited. */
  readonly type: ProfileField['type'] | 'other';
  readonly required: boolean;
  /** Whether the person may change it: an admin's field and a verified one are not theirs. */
  readonly editable: boolean;
  /** Whether the server verified the value, such as from a wallet's credential. */
  readonly verified: boolean;
  readonly minLength?: number;
  readonly maxLength: number;
  readonly format?: 'email' | 'url';
  /** For a date: the first and the last day the field takes, as `YYYY-MM-DD`. */
  readonly min?: string;
  readonly max?: string;
  readonly options?: readonly {
    readonly value: string;
    readonly label: string;
  }[];
  readonly value: string | null;
}

/** The person's profile: the account contract's `Profile`, with the `ETag` a change names. */
export interface ConsoleProfile {
  readonly etag: string;
  readonly fields: readonly ConsoleProfileField[];
  readonly groups: readonly { readonly id: string; readonly name: string }[];
}

/** The action that saves the details the person changed: `account.profile.update`. */
export const PROFILE_UPDATE_ACTION = 'profile.update';

/** The most groups the account API lists: with as many, there may be more. */
export const PROFILE_GROUPS_SHOWN = 200;

/** The most UTF-16 units a value the page sends has: 255 characters, each a surrogate pair at most. */
const VALUE_MAX_UNITS = 2 * PROFILE_VALUE_MAX_LENGTH;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isText = (value: unknown): value is string => typeof value === 'string';

/** `value` when it is a whole number from `least` up, else `undefined`. */
const wholeFrom = (least: number, value: unknown): number | undefined =>
  typeof value === 'number' && Number.isInteger(value) && value >= least
    ? value
    : undefined;

const dayOf = (value: unknown): string | undefined =>
  isText(value) && isFullDate(value) ? value : undefined;

/** A strong entity tag, as the account API answers one. */
const isEntityTag = (value: unknown): value is string =>
  isText(value) && value.length <= 200 && /^"[\x21\x23-\x7e]*"$/.test(value);

/** The choices of a `choice` field, or `undefined` when they are not a list of values and labels. */
function optionsOf(value: unknown): ConsoleProfileField['options'] {
  if (!Array.isArray(value)) return undefined;
  const options = value.flatMap((option: unknown) =>
    isRecord(option) && isText(option['value']) && isText(option['label'])
      ? [{ value: option['value'], label: option['label'] }]
      : []
  );
  return options.length === value.length && options.length > 0
    ? options
    : undefined;
}

/** A field of the account API's answer, or `undefined` for one the contract refuses. */
function fieldOf(value: unknown): ConsoleProfileField | undefined {
  if (!isRecord(value)) return undefined;
  const { name, label, help, required, editable, verified, format } = value;
  const held = value['value'];
  const maxLength = wholeFrom(1, value['maxLength']);
  if (
    !isText(name) ||
    !PROFILE_FIELD_NAME_PATTERN.test(name) ||
    !isText(label) ||
    !isText(value['type']) ||
    typeof required !== 'boolean' ||
    typeof editable !== 'boolean' ||
    maxLength === undefined ||
    !(held === null || isText(held))
  ) {
    return undefined;
  }
  const options = optionsOf(value['options']);
  const type =
    value['type'] === 'text' || value['type'] === 'date'
      ? value['type']
      : value['type'] === 'choice' && options !== undefined
        ? 'choice'
        : 'other';
  const minLength = wholeFrom(1, value['minLength']);
  const min = dayOf(value['min']);
  const max = dayOf(value['max']);
  return {
    name,
    label,
    ...(isText(help) ? { help } : {}),
    type,
    required,
    editable,
    verified: verified === true,
    ...(minLength === undefined ? {} : { minLength }),
    maxLength,
    ...(format === 'email' || format === 'url' ? { format } : {}),
    ...(min === undefined ? {} : { min }),
    ...(max === undefined ? {} : { max }),
    ...(options === undefined ? {} : { options }),
    value: held,
  };
}

/** The account API's `Profile` under its `ETag`, or `undefined` when it is not what the contract states. */
export function consoleProfileOf(
  value: unknown,
  etag: unknown
): ConsoleProfile | undefined {
  if (!isRecord(value) || !isEntityTag(etag)) return undefined;
  const { fields, groups } = value;
  if (
    !Array.isArray(fields) ||
    fields.length > PROFILE_MAX_FIELDS ||
    !Array.isArray(groups)
  ) {
    return undefined;
  }
  const read = fields.map(fieldOf);
  const belongsTo = groups.map((group: unknown) =>
    isRecord(group) && isText(group['id']) && isText(group['name'])
      ? { id: group['id'], name: group['name'] }
      : undefined
  );
  if (read.includes(undefined) || belongsTo.includes(undefined))
    return undefined;
  return {
    etag,
    fields: read as ConsoleProfileField[],
    groups: belongsTo as { id: string; name: string }[],
  };
}

/** Whether the page has a control for the field: the person's to change, of a type the console knows. */
export function isEditedHere(
  field: ConsoleProfileField
): field is ConsoleProfileField & { readonly type: ProfileField['type'] } {
  return field.editable && field.type !== 'other';
}

/** The field as the shared check of a value reads it: the read's rules, back as validators. */
function schemaFieldOf(
  field: ConsoleProfileField & { readonly type: ProfileField['type'] }
): ProfileField {
  const validators: ProfileField['validators'][number][] = [];
  switch (field.type) {
    case 'text':
      validators.push({
        kind: 'length',
        min: field.minLength ?? 0,
        max: field.maxLength,
      });
      if (field.format !== undefined) validators.push({ kind: field.format });
      break;
    case 'date':
      validators.push({
        kind: 'dateRange',
        min: field.min ?? null,
        max: field.max ?? null,
      });
      break;
    case 'choice':
      validators.push({
        kind: 'options',
        options: (field.options ?? []).map(({ value, label }) => ({
          value,
          label,
        })),
      });
      break;
  }
  return {
    name: field.name,
    label: field.label,
    help: field.help ?? null,
    type: field.type,
    required: field.required,
    editor: 'user',
    validators,
  };
}

/** What a field holds once typed `text` is saved: the text without the spaces around it, `null` for none. */
export function valueOfText(text: string): string | null {
  const trimmed = text.trim();
  return trimmed === '' ? null : trimmed;
}

/**
 * The text a field's control shows for the value it holds. A value from
 * before the realm changed the field, such as one that is no day in a date
 * field, has none: the control shows nothing, and the value stays until the
 * person enters another.
 */
export function textOf(field: ConsoleProfileField): string {
  if (field.value === null) return '';
  if (field.type === 'date') return isFullDate(field.value) ? field.value : '';
  return field.value.replaceAll(/[\r\n]/g, '');
}

/** Whether `text` differs from what the field's control showed first: only then is it a change to save. */
export const isChanged = (field: ConsoleProfileField, text: string): boolean =>
  valueOfText(text) !== valueOfText(textOf(field));

/** Why a field was refused, by its name: the account contract's field error reasons. */
export type Refusals = ReadonlyMap<string, string>;

/** What a form would save: the changed values by field name, and the fields that refuse theirs. */
export interface DetailsChange {
  readonly fields: Readonly<Record<string, string | null>>;
  readonly refusals: Refusals;
}

/**
 * Check a form of the fields edited here before it is sent, `texts` holding
 * the text of each: every changed value, and every required field with none.
 * A field left as it is is not checked again: a rule the realm made stricter
 * since does not hold the person's other changes back.
 */
export function detailsChangeOf(
  fields: readonly ConsoleProfileField[],
  texts: ReadonlyMap<string, string>
): DetailsChange {
  const change: Record<string, string | null> = {};
  const refusals = new Map<string, string>();
  for (const field of fields.filter(isEditedHere)) {
    const text = texts.get(field.name) ?? '';
    const value = valueOfText(text);
    const changed = isChanged(field, text);
    if (!changed && !(field.required && value === null)) continue;
    const problem = profileValueProblem(schemaFieldOf(field), value);
    if (problem !== undefined) refusals.set(field.name, problem);
    else if (changed) change[field.name] = value;
  }
  return { fields: change, refusals };
}

/** The fields a refused change names (`/fields/<name>`), each with its reason. */
export function refusalsOf(
  errors:
    | readonly { readonly pointer: string; readonly reason: string }[]
    | undefined
): Refusals {
  const refusals = new Map<string, string>();
  for (const { pointer, reason } of errors ?? []) {
    const name = /^\/fields\/([^/]+)$/.exec(pointer)?.[1];
    if (name !== undefined && PROFILE_FIELD_NAME_PATTERN.test(name))
      refusals.set(name, reason);
  }
  return refusals;
}

/** What the page sends to save its details: the version it read, and the changed values. */
export interface ProfileUpdateInput {
  readonly etag: string;
  readonly fields: Readonly<Record<string, string | null>>;
}

/**
 * The action's input, checked: the `ETag`, and one to 64 values under names a
 * field may have. What a value may be is the account API's to say.
 */
export function profileUpdateInputOf(
  value: unknown
): ProfileUpdateInput | undefined {
  if (!isRecord(value) || Object.keys(value).length !== 2) return undefined;
  const { etag, fields } = value;
  if (!isEntityTag(etag) || !isRecord(fields)) return undefined;
  const entries = Object.entries(fields);
  if (entries.length === 0 || entries.length > PROFILE_MAX_FIELDS)
    return undefined;
  for (const [name, held] of entries) {
    if (!PROFILE_FIELD_NAME_PATTERN.test(name)) return undefined;
    if (held === null) continue;
    if (!isText(held) || held.length === 0 || held.length > VALUE_MAX_UNITS)
      return undefined;
  }
  return {
    etag,
    fields: Object.fromEntries(entries) as ProfileUpdateInput['fields'],
  };
}

// ── The states the checks' build shows ─────────────────────────────

/** The text of each field a state of the checks shows typed, not saved. */
type Typed = Readonly<Record<string, string>>;

/** What the page's details show at first, with nothing sent, in the checks' build alone. */
export interface ProfileDetailsPreview {
  readonly typed?: Typed;
  readonly said?: 'saved' | 'unchanged' | 'conflict' | 'failed';
  /** Check the typed text at once, as a press of Save does. */
  readonly checked?: boolean;
}

/** A realm with no field of its own, and a person in no group. */
export const PREVIEW_NO_DETAILS: ConsoleProfile = {
  etag: '"none"',
  fields: [],
  groups: [],
};

/**
 * The states of the person's own details the checks' build shows by
 * `?state=` on `/profile` (`components/section-route.tsx`), over the fake
 * realm's profile: a change not saved, one refused by the page's own check
 * (a field emptied, a value too short, no web address, a day too late), one
 * just saved, a save with nothing changed, one the profile changed under, and
 * one the account API could not make.
 */
export const DETAILS_PREVIEWS = {
  unsaved: { typed: { nickname: 'Countess' } },
  refused: {
    typed: {
      nickname: '',
      pronunciation: 'a',
      website: 'example',
      birthdate: '2030-01-01',
    },
    checked: true,
  },
  saved: { said: 'saved' },
  unchanged: { said: 'unchanged' },
  conflict: { typed: { nickname: 'Countess' }, said: 'conflict' },
  failed: { typed: { nickname: 'Countess' }, said: 'failed' },
} as const satisfies Record<string, ProfileDetailsPreview>;

export type DetailsPreview = keyof typeof DETAILS_PREVIEWS;
