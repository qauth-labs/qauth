import {
  isDisplayText,
  isFullDate,
  isServerSetClaim,
  PROFILE_EDITORS,
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_FIELD_TYPES,
  PROFILE_HELP_MAX_LENGTH,
  PROFILE_LABEL_MAX_LENGTH,
  PROFILE_MAX_FIELDS,
  PROFILE_MAX_OPTIONS,
  PROFILE_OPTION_VALUE_PATTERN,
  PROFILE_VALIDATOR_KINDS,
  PROFILE_VALIDATORS_OF_TYPE,
  PROFILE_VALUE_MAX_LENGTH,
  type ProfileField,
  type ProfileFieldType,
} from './schema';

/**
 * WHAT IS WRONG WITH A PROFILE SCHEMA (#697): every rule a realm's
 * `userProfile.fields` must meet, as one function. The realm policy's type
 * refuses a schema it finds a problem in, and the admin console shows the
 * problems as the admin edits, before the preview.
 */

/** Why a schema, or one of its fields, is refused. */
export type ProfileSchemaProblemCode =
  | 'not_a_list'
  | 'too_many_fields'
  | 'not_a_field'
  | 'unknown_member'
  | 'invalid_name'
  | 'reserved_name'
  | 'duplicate_name'
  | 'invalid_label'
  | 'invalid_help'
  | 'invalid_type'
  | 'invalid_required'
  | 'invalid_editor'
  | 'not_a_validator'
  | 'unknown_validator'
  | 'validator_not_for_type'
  | 'validator_repeated'
  | 'formats_conflict'
  | 'invalid_length'
  | 'invalid_date_range'
  | 'options_missing'
  | 'invalid_options'
  | 'duplicate_option';

/** One problem: where it is (a path into the list) and why. */
export interface ProfileSchemaProblem {
  /** The path into the list of fields: `[2, 'validators', 0, 'max']`. */
  readonly path: readonly (string | number)[];
  readonly code: ProfileSchemaProblemCode;
  /** The problem in English words, for the admin API's answer. */
  readonly message: string;
}

const MESSAGES: Readonly<Record<ProfileSchemaProblemCode, string>> = {
  not_a_list: 'is a list of fields',
  too_many_fields: `has at most ${PROFILE_MAX_FIELDS} fields`,
  not_a_field:
    'is a field: an object with a name, label, help, type, required, editor and validators',
  unknown_member: 'is not a member of a field or a validator',
  invalid_name:
    'is a field name: lower camelCase, a letter first, at most 64 characters',
  reserved_name:
    'names a claim the server sets itself, which no profile field may take',
  duplicate_name: 'names a field another field already names, in any case',
  invalid_label: `is one line of text of at most ${PROFILE_LABEL_MAX_LENGTH} characters`,
  invalid_help: `is one line of text of at most ${PROFILE_HELP_MAX_LENGTH} characters, or null`,
  invalid_type: `is one of ${PROFILE_FIELD_TYPES.join(', ')}`,
  invalid_required: 'is true or false',
  invalid_editor: `is one of ${PROFILE_EDITORS.join(', ')}`,
  not_a_validator: 'is a validator: an object with its kind',
  unknown_validator: `is one of ${PROFILE_VALIDATOR_KINDS.join(', ')}`,
  validator_not_for_type: 'is a validator the field type does not take',
  validator_repeated: 'is a validator of a kind the field already has',
  formats_conflict:
    'asks for a mail address and a URL at once, which no value is',
  invalid_length: `is a length of 0 to ${PROFILE_VALUE_MAX_LENGTH} characters, a minimum no greater than a maximum of at least 1`,
  invalid_date_range:
    'is a range of full dates (YYYY-MM-DD) or null, its start no later than its end',
  options_missing: 'is a choice field, which lists its options',
  invalid_options: `lists 1 to ${PROFILE_MAX_OPTIONS} options, each a value of letters, digits, _, . and - and a label`,
  duplicate_option: 'lists an option value twice',
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const FIELD_MEMBERS: ReadonlySet<string> = new Set([
  'name',
  'label',
  'help',
  'type',
  'required',
  'editor',
  'validators',
]);

const VALIDATOR_MEMBERS: Readonly<Record<string, ReadonlySet<string>>> = {
  length: new Set(['kind', 'min', 'max']),
  email: new Set(['kind']),
  url: new Set(['kind']),
  dateRange: new Set(['kind', 'min', 'max']),
  options: new Set(['kind', 'options']),
};

const isInteger = (value: unknown, min: number, max: number): value is number =>
  typeof value === 'number' &&
  Number.isInteger(value) &&
  value >= min &&
  value <= max;

/**
 * The problems of `fields`, a realm's `userProfile.fields`, in the order of
 * the list; none when the schema may be saved.
 */
export function profileSchemaProblems(fields: unknown): ProfileSchemaProblem[] {
  const problems: ProfileSchemaProblem[] = [];
  const add = (
    path: readonly (string | number)[],
    code: ProfileSchemaProblemCode
  ) => problems.push({ path, code, message: MESSAGES[code] });
  if (!Array.isArray(fields)) {
    add([], 'not_a_list');
    return problems;
  }
  if (fields.length > PROFILE_MAX_FIELDS) add([], 'too_many_fields');
  const names = new Map<string, number>();
  fields.forEach((field: unknown, index) => {
    if (!isRecord(field)) {
      add([index], 'not_a_field');
      return;
    }
    for (const member of Object.keys(field)) {
      if (!FIELD_MEMBERS.has(member)) add([index, member], 'unknown_member');
    }
    const { name, label, help, type, required, editor, validators } = field;
    if (typeof name !== 'string' || !PROFILE_FIELD_NAME_PATTERN.test(name)) {
      add([index, 'name'], 'invalid_name');
    } else if (isServerSetClaim(name)) {
      add([index, 'name'], 'reserved_name');
    } else if (names.has(name.toLowerCase())) {
      add([index, 'name'], 'duplicate_name');
    } else {
      names.set(name.toLowerCase(), index);
    }
    if (!isDisplayText(label, PROFILE_LABEL_MAX_LENGTH) || label === '') {
      add([index, 'label'], 'invalid_label');
    }
    if (
      help !== null &&
      (!isDisplayText(help, PROFILE_HELP_MAX_LENGTH) || help === '')
    ) {
      add([index, 'help'], 'invalid_help');
    }
    const knownType = (PROFILE_FIELD_TYPES as readonly unknown[]).includes(
      type
    );
    if (!knownType) add([index, 'type'], 'invalid_type');
    if (typeof required !== 'boolean')
      add([index, 'required'], 'invalid_required');
    if (!(PROFILE_EDITORS as readonly unknown[]).includes(editor)) {
      add([index, 'editor'], 'invalid_editor');
    }
    if (!Array.isArray(validators)) {
      add([index, 'validators'], 'not_a_validator');
      return;
    }
    validatorProblems(
      validators,
      knownType ? (type as ProfileFieldType) : null,
      [index, 'validators'],
      add
    );
  });
  return problems;
}

/** The problems of one field's validators, for a field of `type` (`null` when it has none). */
function validatorProblems(
  validators: readonly unknown[],
  type: ProfileFieldType | null,
  path: readonly (string | number)[],
  add: (
    path: readonly (string | number)[],
    code: ProfileSchemaProblemCode
  ) => void
): void {
  const seen = new Set<string>();
  validators.forEach((validator: unknown, index) => {
    const at = [...path, index];
    if (!isRecord(validator) || typeof validator['kind'] !== 'string') {
      add(at, 'not_a_validator');
      return;
    }
    const kind = validator['kind'];
    const members = Object.hasOwn(VALIDATOR_MEMBERS, kind)
      ? VALIDATOR_MEMBERS[kind]
      : undefined;
    if (members === undefined) {
      add([...at, 'kind'], 'unknown_validator');
      return;
    }
    for (const member of Object.keys(validator)) {
      if (!members.has(member)) add([...at, member], 'unknown_member');
    }
    if (
      type !== null &&
      !(PROFILE_VALIDATORS_OF_TYPE[type] as readonly string[]).includes(kind)
    ) {
      add([...at, 'kind'], 'validator_not_for_type');
    }
    if (seen.has(kind)) add([...at, 'kind'], 'validator_repeated');
    seen.add(kind);
    switch (kind) {
      case 'length': {
        const { min, max } = validator;
        if (
          !isInteger(min, 0, PROFILE_VALUE_MAX_LENGTH) ||
          !isInteger(max, 1, PROFILE_VALUE_MAX_LENGTH) ||
          min > max
        ) {
          add(at, 'invalid_length');
        }
        break;
      }
      case 'dateRange': {
        const { min, max } = validator;
        const bound = (value: unknown) => value === null || isFullDate(value);
        if (
          !bound(min) ||
          !bound(max) ||
          (typeof min === 'string' && typeof max === 'string' && min > max)
        ) {
          add(at, 'invalid_date_range');
        }
        break;
      }
      case 'options':
        optionProblems(validator['options'], [...at, 'options'], add);
        break;
      default:
        break;
    }
  });
  if (seen.has('email') && seen.has('url')) add(path, 'formats_conflict');
  if (type === 'choice' && !seen.has('options')) add(path, 'options_missing');
}

function optionProblems(
  options: unknown,
  path: readonly (string | number)[],
  add: (
    path: readonly (string | number)[],
    code: ProfileSchemaProblemCode
  ) => void
): void {
  if (
    !Array.isArray(options) ||
    options.length === 0 ||
    options.length > PROFILE_MAX_OPTIONS
  ) {
    add(path, 'invalid_options');
    return;
  }
  const values = new Set<string>();
  options.forEach((option: unknown, index) => {
    if (
      !isRecord(option) ||
      Object.keys(option).some(
        (member) => member !== 'value' && member !== 'label'
      ) ||
      typeof option['value'] !== 'string' ||
      !PROFILE_OPTION_VALUE_PATTERN.test(option['value']) ||
      !isDisplayText(option['label'], PROFILE_LABEL_MAX_LENGTH) ||
      option['label'] === ''
    ) {
      add([...path, index], 'invalid_options');
      return;
    }
    if (values.has(option['value']))
      add([...path, index, 'value'], 'duplicate_option');
    values.add(option['value']);
  });
}

/** Whether `fields` is a profile schema with no problem. */
export function isProfileSchema(fields: unknown): fields is ProfileField[] {
  return profileSchemaProblems(fields).length === 0;
}
