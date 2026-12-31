import {
  DEFAULT_DISPLAY_NAME_FIELD,
  PROFILE_DATE_PATTERN,
  PROFILE_DISPLAY_TEXT_PATTERN,
  PROFILE_EDITORS,
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_FIELD_TYPES,
  PROFILE_HELP_MAX_LENGTH,
  PROFILE_LABEL_MAX_LENGTH,
  PROFILE_MAX_FIELDS,
  PROFILE_MAX_OPTIONS,
  PROFILE_OPTION_VALUE_PATTERN,
  PROFILE_VALUE_MAX_LENGTH,
  profileSchemaProblems,
} from '@qauth-labs/shared-user-profile';
import { boundedArray } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const displayText = (maxLength: number) =>
  z
    .string()
    .min(1)
    .max(maxLength)
    .regex(new RegExp(PROFILE_DISPLAY_TEXT_PATTERN, 'u'), {
      message: 'is one line of plain text, with no markup or control character',
    });

const fullDate = z
  .string()
  .regex(PROFILE_DATE_PATTERN, { message: 'is a full date, YYYY-MM-DD' });

/**
 * One validator of a field (`ProfileValidator` of `@qauth-labs/shared-user-profile`).
 * A plain union (`anyOf`), not a discriminated one (`oneOf`), which the admin
 * SDK's generator does not type: each member's `kind` literal tells them
 * apart all the same.
 */
const validatorSchema = z.union([
  z.strictObject({
    kind: z.literal('length'),
    min: z.number().int().min(0).max(PROFILE_VALUE_MAX_LENGTH),
    max: z.number().int().min(1).max(PROFILE_VALUE_MAX_LENGTH),
  }),
  z.strictObject({ kind: z.literal('email') }),
  z.strictObject({ kind: z.literal('url') }),
  z.strictObject({
    kind: z.literal('dateRange'),
    min: fullDate.nullable(),
    max: fullDate.nullable(),
  }),
  z.strictObject({
    kind: z.literal('options'),
    options: boundedArray(
      z
        .array(
          z.strictObject({
            value: z.string().regex(PROFILE_OPTION_VALUE_PATTERN, {
              message: 'is 1 to 64 letters, digits, _, . and -',
            }),
            label: displayText(PROFILE_LABEL_MAX_LENGTH),
          })
        )
        .min(1),
      PROFILE_MAX_OPTIONS
    ),
  }),
]);

/**
 * One field of the schema (`ProfileField` of `@qauth-labs/shared-user-profile`),
 * which the admin API's read of an account repeats with the field's value.
 */
export const USER_PROFILE_FIELD_SCHEMA = z.strictObject({
  name: z.string().regex(PROFILE_FIELD_NAME_PATTERN, {
    message:
      'is a field name: lower camelCase, a letter first, at most 64 characters',
  }),
  label: displayText(PROFILE_LABEL_MAX_LENGTH),
  help: displayText(PROFILE_HELP_MAX_LENGTH).nullable(),
  type: z.enum(PROFILE_FIELD_TYPES),
  required: z.boolean(),
  editor: z.enum(PROFILE_EDITORS),
  validators: boundedArray(z.array(validatorSchema), 5),
});

/**
 * The user profile schema (`userProfile`, ADR-020 fork E, issue #697): the
 * fields a realm's accounts have beyond their identifiers, in the order a form
 * shows them, each with its type, its validators, whether it is required and
 * who may edit it.
 *
 * The type above holds each member's shape; the rules that read across
 * members (a name no other field takes and no server-set claim's, validators
 * the type takes, a range whose start is no later than its end) are
 * `profileSchemaProblems` of `@qauth-labs/shared-user-profile`, which the
 * admin console runs too, so the console and the server refuse the same
 * schema.
 *
 * A new realm starts with one field, the person's display name (#1094): the
 * person gives it, and need not. Its value is the `name` claim, which the
 * server releases under the `profile` scope as it does the first and last name
 * an admin gave the account; making it required asks each account that has no
 * name for one. A realm from before the default keeps the schema it had, with
 * no field (`DISPLAY_NAME_FIELD_UPGRADE`).
 *
 * No other field reaches a token by itself: claim resolution reads only
 * verified attributes, and profile values are written unverified, so another
 * field reaches a token only through a mapper, a security operation of its own
 * (ADR-020 fork E, ADM-18). Neither way is stricter (`opaque`), and every
 * change is a write (`qauth:admin:write`), as an admin's change of an account's
 * first and last name is: a name is what a person is called, and nothing is
 * decided by it. Removing a field keeps its stored values: the
 * `user_attributes` rows stay until the account goes, and a field added again
 * under the name reads them.
 */
export const USER_PROFILE_POLICY_GROUP = {
  fields: policyField(
    boundedArray(
      z.array(USER_PROFILE_FIELD_SCHEMA),
      PROFILE_MAX_FIELDS
    ).superRefine((fields, context) => {
      for (const problem of profileSchemaProblems(fields)) {
        context.addIssue({
          code: 'custom',
          path: [...problem.path],
          message: problem.message,
        });
      }
    }),
    {
      seedEnv: null,
      default: [
        {
          ...DEFAULT_DISPLAY_NAME_FIELD,
          validators: DEFAULT_DISPLAY_NAME_FIELD.validators.map(
            (validator) => ({ ...validator })
          ),
        },
      ],
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The fields a realm’s accounts have beyond their identifiers, each with its type, its validators, whether it is required and whether the person or an admin edits it.',
        link: groupDocsLink('userProfile'),
      },
    }
  ),
} as const;
