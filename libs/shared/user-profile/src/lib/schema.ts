/**
 * THE USER PROFILE SCHEMA (ADR-020 fork E, issue #697): the fields a realm's
 * accounts have beyond their identifiers, each with its type, its
 * validators, whether it is required and who may edit it, the person
 * (`user`) or an admin (`admin`).
 *
 * The realm keeps the schema as a realm policy (`userProfile.fields`,
 * `@qauth-labs/server-realm-policy`), so the realm file carries it. The values
 * are `user_attributes` rows (ADR-002), one per field and account, whose
 * `source` says who last edited the value ({@link PROFILE_SOURCES}), or that an
 * import wrote it ({@link IMPORTED_PROFILE_SOURCE}). They are
 * written unverified: claim resolution reads only verified rows, so a profile
 * value reaches no token unless a mapper exposes it, which is a security
 * operation of its own (ADR-020 fork E). The person's display name is the one
 * exception ({@link DISPLAY_NAME_FIELD}, #1094).
 *
 * This library is plain TypeScript with no dependency, so the auth server,
 * the ceremony app, the account console and the admin console all check a
 * value with the same function ({@link validateProfileChange}).
 */

/**
 * A field's name: lower camelCase, at most 64 characters, as the account
 * API's `ProfileField.name` writes it. It is the `attr_key` of the field's
 * `user_attributes` rows.
 */
export const PROFILE_FIELD_NAME_PATTERN = /^[a-z][a-zA-Z0-9]{0,63}$/;

/**
 * How a value is asked for and checked, as the account API's
 * `ProfileField.type` names it: one line of text (`text`), an RFC 3339 full
 * date (`date`), or one of the field's options (`choice`).
 */
export const PROFILE_FIELD_TYPES = Object.freeze([
  'text',
  'date',
  'choice',
] as const);
export type ProfileFieldType = (typeof PROFILE_FIELD_TYPES)[number];

/** Who may edit a field's value: the person, or an admin of the realm. */
export const PROFILE_EDITORS = Object.freeze(['user', 'admin'] as const);
export type ProfileEditor = (typeof PROFILE_EDITORS)[number];

/**
 * The `user_attributes.source` a value is written under, by who edited it:
 * `self_reported` for the person, as the password provider writes the
 * address a person gives, and `admin_reported` for an admin. Both are
 * reserved: no sign-in method plugin may take either as its type
 * (`RESERVED_AUTH_METHOD_TYPES` of `@qauth-labs/plugin-sdk`), since a method
 * writes its attributes under its type.
 */
export const PROFILE_SOURCES = Object.freeze({
  user: 'self_reported',
  admin: 'admin_reported',
} as const);
/** The source a value is written under when somebody edits it. */
export type ProfileEditorSource = (typeof PROFILE_SOURCES)[ProfileEditor];

/**
 * The `user_attributes.source` of a value `db:import-users` brought from
 * another identity provider (#1343): nobody has edited it here yet. The
 * first edit, by either editor, replaces the row with one of the editor's
 * source (`user_attributes_set_profile_value`, migration 0123). Reserved, as
 * the two of {@link PROFILE_SOURCES} are.
 */
export const IMPORTED_PROFILE_SOURCE = 'imported';

/** Every source a profile value is held under. */
export type ProfileSource =
  | ProfileEditorSource
  | typeof IMPORTED_PROFILE_SOURCE;

/** The validators a field may have, by kind. */
export const PROFILE_VALIDATOR_KINDS = Object.freeze([
  'length',
  'email',
  'url',
  'dateRange',
  'options',
] as const);
export type ProfileValidatorKind = (typeof PROFILE_VALIDATOR_KINDS)[number];

/**
 * The validators each type takes. A `choice` field has exactly one
 * `options` validator, which lists its values; `email` and `url` exclude each
 * other. No validator takes a regular expression: a pattern an admin writes
 * would run on the server against every value a person sends, and one that
 * backtracks could hold the process (ReDoS).
 */
export const PROFILE_VALIDATORS_OF_TYPE: Readonly<
  Record<ProfileFieldType, readonly ProfileValidatorKind[]>
> = Object.freeze({
  text: Object.freeze(['length', 'email', 'url'] as const),
  date: Object.freeze(['dateRange'] as const),
  choice: Object.freeze(['options'] as const),
});

/** The most fields a realm's profile has: the account API's `Profile.fields` holds 64. */
export const PROFILE_MAX_FIELDS = 64;

/** The longest value, in characters: the account API's profile value holds 255. */
export const PROFILE_VALUE_MAX_LENGTH = 255;

/** The longest label of a field or an option. */
export const PROFILE_LABEL_MAX_LENGTH = 64;

/** The longest help text of a field. */
export const PROFILE_HELP_MAX_LENGTH = 280;

/** The most options a `choice` field has. */
export const PROFILE_MAX_OPTIONS = 64;

/** An option's stored value, as the account API's `ProfileField.options[].value` writes it. */
export const PROFILE_OPTION_VALUE_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;

/** An RFC 3339 full date, `YYYY-MM-DD`; {@link isFullDate} also checks it names a day. */
export const PROFILE_DATE_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

/**
 * Hangul filler characters: letters by category, but they render as nothing,
 * so a value made of them looks blank.
 */
const FILLERS = '\\u115F\\u1160\\u3164\\uFFA0';

/**
 * A display value, as the account and Interaction API contracts write it
 * (`DISPLAY_TEXT_PATTERN`): no `<` or `>`, no character of the Unicode
 * category Other (controls, bidirectional overrides, zero-width spaces), no
 * line or paragraph separator and no Hangul filler; spaces only between other
 * characters. A label, a help text and every value follow it.
 */
export const PROFILE_DISPLAY_TEXT_PATTERN = `^[^<>\\p{C}\\p{Z}${FILLERS}](?:[^<>\\p{C}\\p{Zl}\\p{Zp}${FILLERS}]*[^<>\\p{C}\\p{Z}${FILLERS}])?$`;

const DISPLAY_TEXT = new RegExp(PROFILE_DISPLAY_TEXT_PATTERN, 'u');

/** Whether `value` is display text of at most `max` characters. */
export function isDisplayText(value: unknown, max: number): value is string {
  return (
    typeof value === 'string' &&
    lengthOf(value) <= max &&
    DISPLAY_TEXT.test(value)
  );
}

/** The length of `value` in characters (code points), as a person counts them. */
export function lengthOf(value: string): number {
  let count = 0;
  for (const _ of value) count += 1;
  return count;
}

/**
 * The claims the server sets itself (ADR-020 fork E): no profile field takes
 * one's name, in any spelling ({@link isServerSetClaim}). A field's values are
 * `user_attributes` rows under its name, and claim resolution reads some of
 * these keys (the address of `email`); a field of that name would write a row
 * the server reads as its own. The issue's list, with the access token's own
 * claims beside it (`aud`, `client_name`, `token_use`) and `tree_id`.
 * Migration 0113's write function holds the same list, folded, and its test
 * compares the two: a name added here takes a migration of the function.
 */
export const SERVER_SET_CLAIMS = Object.freeze([
  'iss',
  'sub',
  'aud',
  'exp',
  'iat',
  'nbf',
  'jti',
  'sid',
  'tree_id',
  'act',
  'cnf',
  'client_id',
  'client_name',
  'scope',
  'token_use',
  'amr',
  'acr',
  'auth_time',
  'nonce',
  'azp',
  'at_hash',
  'c_hash',
  'email',
  'email_verified',
] as const);

/** A name as {@link isServerSetClaim} compares it: lower case, without `_`. */
const folded = (name: string) => name.toLowerCase().replaceAll('_', '');

const SERVER_SET: ReadonlySet<string> = new Set(SERVER_SET_CLAIMS.map(folded));

/**
 * Whether `name` names a claim the server sets itself, in any spelling: case
 * and `_` are ignored, so `emailVerified`, `authTime` and `clientId` are
 * refused like `email_verified`, `auth_time` and `client_id`.
 */
export function isServerSetClaim(name: string): boolean {
  return SERVER_SET.has(folded(name));
}

/** One value a `choice` field accepts, with its label. */
export interface ProfileOption {
  readonly value: string;
  readonly label: string;
}

/**
 * A validator of a field's value.
 *
 * - `length`: a `text` value has `min` to `max` characters.
 * - `email`: a `text` value is a mail address.
 * - `url`: a `text` value is an `http` or `https` URL with a host and no
 *   user info.
 * - `dateRange`: a `date` value is on or after `min` and on or before `max`;
 *   `null` sets no bound.
 * - `options`: a `choice` value is one of `options`.
 */
export type ProfileValidator =
  | { readonly kind: 'length'; readonly min: number; readonly max: number }
  | { readonly kind: 'email' }
  | { readonly kind: 'url' }
  | {
      readonly kind: 'dateRange';
      readonly min: string | null;
      readonly max: string | null;
    }
  | { readonly kind: 'options'; readonly options: readonly ProfileOption[] };

/** One field of a realm's profile schema, as the realm policy stores it. */
export interface ProfileField {
  readonly name: string;
  /** What a form calls the field. */
  readonly label: string;
  /** One or two sentences a form shows under the field, or `null`. */
  readonly help: string | null;
  readonly type: ProfileFieldType;
  /** Whether every account must hold a value. */
  readonly required: boolean;
  /** Who may edit the value. The other party reads it. */
  readonly editor: ProfileEditor;
  readonly validators: readonly ProfileValidator[];
}

/**
 * The field that holds a person's display name (#1094): what its editor wrote
 * in it is the OIDC `name` claim (OpenID Connect Core §5.1), which the server
 * releases under the `profile` scope. It has the name an upstream provider's
 * `name` claim is mapped to as well, so a first sign-in through one starts its
 * form with that name.
 *
 * It is the one field a token reads without a mapper. Every other rule of a
 * field is its own too: a realm renames its label, bounds it, requires it,
 * gives it to an admin to edit, or removes it.
 */
export const DISPLAY_NAME_FIELD = 'name';

/** The longest display name a new realm takes, in characters. */
export const DISPLAY_NAME_MAX_LENGTH = 100;

/**
 * The display name as a new realm's profile schema has it, its first field
 * and its only one: the person gives it, and need not. A realm that sets
 * `required` asks each account that has no name at its next sign-in.
 */
export const DEFAULT_DISPLAY_NAME_FIELD = Object.freeze({
  name: DISPLAY_NAME_FIELD,
  label: 'Name',
  help: 'The apps you sign in to may show it to other people.',
  type: 'text',
  required: false,
  editor: 'user',
  validators: Object.freeze([
    Object.freeze({
      kind: 'length',
      min: 1,
      max: DISPLAY_NAME_MAX_LENGTH,
    } as const),
  ]),
} as const) satisfies ProfileField;

/** Whether `editor` may edit `field`'s value. */
export function canEdit(
  field: Pick<ProfileField, 'editor'>,
  editor: ProfileEditor
): boolean {
  return field.editor === editor;
}

/** The options of a `choice` field; none for another type. */
export function optionsOf(
  field: Pick<ProfileField, 'validators'>
): readonly ProfileOption[] {
  for (const validator of field.validators) {
    if (validator.kind === 'options') return validator.options;
  }
  return [];
}

/**
 * The longest value a field takes: its `length` validator's `max`, or
 * {@link PROFILE_VALUE_MAX_LENGTH}.
 */
export function maxLengthOf(
  field: Pick<ProfileField, 'type' | 'validators'>
): number {
  if (field.type === 'date') return 10;
  if (field.type === 'choice') {
    return Math.max(
      1,
      ...optionsOf(field).map((option) => option.value.length)
    );
  }
  for (const validator of field.validators) {
    if (validator.kind === 'length') return validator.max;
  }
  return PROFILE_VALUE_MAX_LENGTH;
}

/** Whether `value` is an RFC 3339 full date that names a day of the calendar. */
export function isFullDate(value: unknown): value is string {
  if (typeof value !== 'string' || !PROFILE_DATE_PATTERN.test(value))
    return false;
  const [year, month, day] = value.split('-').map(Number) as [
    number,
    number,
    number,
  ];
  if (year < 1 || month < 1 || month > 12 || day < 1) return false;
  const date = new Date(Date.UTC(2000, month - 1, day));
  date.setUTCFullYear(year);
  return date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}
