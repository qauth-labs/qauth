import {
  DISPLAY_NAME_FIELD,
  IMPORTED_PROFILE_SOURCE,
  isDisplayText,
  isFullDate,
  lengthOf,
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_SOURCES,
  PROFILE_VALUE_MAX_LENGTH,
  type ProfileEditor,
  type ProfileEditorSource,
  type ProfileField,
  type ProfileSource,
} from './schema';

/**
 * THE ONE CHECK OF A PROFILE VALUE (ADR-020 fork E, issue #697). The admin
 * API's edit of an account, the account API's profile update, the ceremony's
 * profile completion and the consoles' forms all run
 * {@link validateProfileChange} over the realm's schema, so a value one of
 * them accepts, the others accept, and a field only an admin edits is refused
 * on the person's path and the other way round.
 */

/**
 * Why a value was refused: the account API's field error reasons
 * (`FIELD_ERROR_REASONS` of `@qauth-labs/shared-account-contract`).
 *
 * - `required`: a required field was emptied.
 * - `unknown`: the schema holds no such field.
 * - `read_only`: the field is the other party's to edit.
 * - `too_short`, `too_long`: the value's length is outside its bounds.
 * - `invalid_format`: not text of one line, not a date, not a mail address
 *   or URL as the field asks.
 * - `not_allowed`: a choice outside the options, a date outside the range.
 */
export type ProfileValueReason =
  | 'required'
  | 'unknown'
  | 'read_only'
  | 'too_short'
  | 'too_long'
  | 'invalid_format'
  | 'not_allowed';

/** A mail address: a local part, `@`, and a domain of at least two labels. */
const EMAIL_PATTERN = /^[^\s@<>]{1,64}@[^\s@.<>]+(?:\.[^\s@.<>]+)+$/u;

/** Whether `value` is an `http` or `https` URL with a host and no user info, written as such. */
function isWebUrl(value: string): boolean {
  if (!/^https?:\/\//i.test(value)) return false;
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === ''
    );
  } catch {
    return false;
  }
}

/**
 * Whether a person reading `value` sees something: a letter, a digit, a sign
 * or a symbol. Characters Unicode has a reader ignore, the blank Braille cell
 * and a mark with nothing to sit on show nothing by themselves, though some
 * names hold them beside a letter (a variation selector, in Japanese).
 */
function showsSomething(value: string): boolean {
  return /[\p{L}\p{N}\p{P}\p{S}]/u.test(
    value.replaceAll(/[\p{Default_Ignorable_Code_Point}\u2800]/gu, '')
  );
}

/**
 * What is wrong with `value` as `field`'s value, or `undefined` when it may be
 * stored. `null` is no value, which only a required field refuses. Who may
 * edit the field is {@link validateProfileChange}'s check, not this one's: the
 * admin console's preview runs this alone.
 */
export function profileValueProblem(
  field: ProfileField,
  value: string | null
): ProfileValueReason | undefined {
  if (value === null) return field.required ? 'required' : undefined;
  if (typeof value !== 'string') return 'invalid_format';
  const length = lengthOf(value);
  if (length > PROFILE_VALUE_MAX_LENGTH) return 'too_long';
  if (!isDisplayText(value, PROFILE_VALUE_MAX_LENGTH)) return 'invalid_format';
  if (field.type === 'date' && !isFullDate(value)) return 'invalid_format';
  if (field.name === DISPLAY_NAME_FIELD && !showsSomething(value))
    return 'invalid_format';
  for (const validator of field.validators) {
    switch (validator.kind) {
      case 'length':
        if (length < validator.min) return 'too_short';
        if (length > validator.max) return 'too_long';
        break;
      case 'email':
        if (!EMAIL_PATTERN.test(value)) return 'invalid_format';
        break;
      case 'url':
        if (!isWebUrl(value)) return 'invalid_format';
        break;
      case 'dateRange':
        if (validator.min !== null && value < validator.min)
          return 'not_allowed';
        if (validator.max !== null && value > validator.max)
          return 'not_allowed';
        break;
      case 'options':
        if (!validator.options.some((option) => option.value === value))
          return 'not_allowed';
        break;
    }
  }
  // A choice field with no options accepts nothing: the schema's own check refuses one.
  if (
    field.type === 'choice' &&
    !field.validators.some((v) => v.kind === 'options')
  ) {
    return 'not_allowed';
  }
  return undefined;
}

/**
 * The text a field stores for `text`: a display name in Unicode
 * Normalization Form C (#1094), so one name typed on two systems is one text
 * in every token; any other field's text as it came. A value is checked in the
 * form it is stored in, so its length counts the characters a person sees.
 */
export function storedProfileText(
  field: Pick<ProfileField, 'name'>,
  text: string
): string {
  return field.name === DISPLAY_NAME_FIELD ? text.normalize('NFC') : text;
}

/** One refused member of a change: the field's name and why. */
export interface ProfileChangeError {
  readonly field: string;
  readonly reason: ProfileValueReason;
}

/** What {@link validateProfileChange} found. */
export interface ProfileChange {
  /** The new values, by field name, `null` for an emptied one: only when `errors` is empty. */
  readonly values: Readonly<Record<string, string | null>>;
  /** Every refused member, in the order of the change. */
  readonly errors: readonly ProfileChangeError[];
}

/**
 * Check a change of an account's profile values, a JSON Merge Patch (RFC
 * 7396) by field name: a string sets the value, in the form the field stores
 * it in ({@link storedProfileText}); `null` or an empty string empties it. `editor` is who sends it: the person (`user`) or an admin
 * (`admin`).
 *
 * A member is refused when the schema holds no field of its name
 * (`unknown`), when the field is the other party's to edit (`read_only`),
 * or when its value is refused ({@link profileValueProblem}). The change is
 * whole or nothing: the caller stores `values` only when `errors` is empty.
 */
export function validateProfileChange(
  fields: readonly ProfileField[],
  change: Readonly<Record<string, unknown>>,
  editor: ProfileEditor
): ProfileChange {
  const byName = new Map(fields.map((field) => [field.name, field]));
  const values: Record<string, string | null> = {};
  const errors: ProfileChangeError[] = [];
  for (const name of Object.keys(change)) {
    const field = PROFILE_FIELD_NAME_PATTERN.test(name)
      ? byName.get(name)
      : undefined;
    if (field === undefined) {
      errors.push({ field: name, reason: 'unknown' });
      continue;
    }
    if (field.editor !== editor) {
      errors.push({ field: name, reason: 'read_only' });
      continue;
    }
    const raw = change[name];
    if (raw !== null && typeof raw !== 'string') {
      errors.push({ field: name, reason: 'invalid_format' });
      continue;
    }
    const value =
      raw === null || raw === '' ? null : storedProfileText(field, raw);
    const reason = profileValueProblem(field, value);
    if (reason === undefined) values[name] = value;
    else errors.push({ field: name, reason });
  }
  return { values: errors.length === 0 ? values : {}, errors };
}

/** The `user_attributes.source` a value `editor` writes is stored under. */
export function profileSourceOf(editor: ProfileEditor): ProfileEditorSource {
  return PROFILE_SOURCES[editor];
}

const PROFILE_SOURCE_SET: ReadonlySet<string> = new Set([
  ...Object.values(PROFILE_SOURCES),
  IMPORTED_PROFILE_SOURCE,
]);

/** Whether `source` is one a profile value is held under: an editor's, or an import's. */
export function isProfileSource(source: string): source is ProfileSource {
  return PROFILE_SOURCE_SET.has(source);
}

/** One `user_attributes` row of an account, as a profile read takes it. */
export interface ProfileAttributeRow {
  readonly key: string;
  readonly source: string;
  readonly value: string;
}

/** A field's value on an account, and who last edited it, or that an import wrote it. */
export interface ProfileValue {
  readonly value: string | null;
  /** The source of the row that holds it, `null` with no value. */
  readonly source: ProfileSource | null;
}

/**
 * The value of `field` among an account's attribute rows: the row of the
 * field's editor's source, or, when the editor changed since the value was
 * written, the other editor's row, or, when nobody has edited it here, the row
 * an import wrote (#1343). A write keeps one of the three
 * (`apps/auth-server`, `helpers/user-profile.ts`), so two are there only
 * after a store failed between its two statements, which one transaction
 * prevents. Rows of any other source (an upstream provider's, a wallet's)
 * are never a profile value.
 */
export function profileValueOf(
  field: Pick<ProfileField, 'name' | 'editor'>,
  rows: readonly ProfileAttributeRow[]
): ProfileValue {
  const own = profileSourceOf(field.editor);
  let other: ProfileAttributeRow | undefined;
  for (const row of rows) {
    if (row.key !== field.name || !isProfileSource(row.source)) continue;
    if (row.source === own) return { value: row.value, source: own };
    if (other === undefined || other.source === IMPORTED_PROFILE_SOURCE)
      other = row;
  }
  return other === undefined
    ? { value: null, source: null }
    : { value: other.value, source: other.source as ProfileSource };
}

/**
 * What a token may say of `field` for an account (#703, #1094): the row the
 * field's editor now wrote, or the one an import brought while nobody has
 * edited the field here. A value the other editor wrote before the realm gave
 * the field to this one is not this one's word, so no token says it, though
 * the profile screens show it until the editor writes one
 * ({@link profileValueOf}). A row of any other source, such as a provider's or
 * a wallet's, is never read.
 */
export function assertedProfileValue(
  field: Pick<ProfileField, 'name' | 'editor'>,
  rows: readonly ProfileAttributeRow[]
): string | undefined {
  const rowOf = (source: ProfileSource) =>
    rows.find((row) => row.key === field.name && row.source === source);
  return (
    rowOf(profileSourceOf(field.editor)) ?? rowOf(IMPORTED_PROFILE_SOURCE)
  )?.value;
}

/**
 * The required fields `editor` may fill that hold no value: what a profile
 * completion step asks for (ADR-020 Appendix, `login-update-profile`).
 */
export function missingRequiredFields(
  fields: readonly ProfileField[],
  values: Readonly<Record<string, string | null | undefined>>,
  editor: ProfileEditor
): ProfileField[] {
  return fields.filter(
    (field) =>
      field.required &&
      field.editor === editor &&
      // Own members only: a field may be named `constructor`.
      (!Object.hasOwn(values, field.name) ||
        values[field.name] === null ||
        values[field.name] === undefined)
  );
}

/**
 * Check a profile form an `editor` sent whole (ADR-020 Appendix, "Profile
 * completion"): the text of each field it named, as
 * {@link validateProfileChange} checks a change, spaces at either end removed
 * first. A field the form left out keeps the value it has, so a required one
 * of the editor's is refused (`required`) when it has none in `current`.
 *
 * Every refused member is named once: the form's own first, then the
 * required fields it left out, in the schema's order.
 */
export function validateProfileForm(
  fields: readonly ProfileField[],
  current: Readonly<Record<string, string | null | undefined>>,
  form: Readonly<Record<string, string>>,
  editor: ProfileEditor
): ProfileChange {
  const change = Object.fromEntries(
    Object.entries(form).map(([name, value]) => [name, value.trim()])
  );
  const { values, errors } = validateProfileChange(fields, change, editor);
  const leftOut = missingRequiredFields(fields, current, editor)
    .filter((field) => !Object.hasOwn(change, field.name))
    .map((field): ProfileChangeError => ({
      field: field.name,
      reason: 'required',
    }));
  return leftOut.length === 0
    ? { values, errors }
    : { values: {}, errors: [...errors, ...leftOut] };
}
