import {
  array,
  closedEnum,
  closedObject,
  displayText,
  type JsonSchema,
  map,
  object,
} from '../schema-kit';
import { defineStep } from '../step-definition';
import { accountIdentifier } from './shared';
import { EXAMPLE_REDIRECT } from './sign-in';

/** The most fields a realm's user profile schema holds. */
const MAX_FIELDS = 64;

/** A profile field's name: lower camelCase, as the realm's profile schema and the account API write it. */
const fieldName = (description: string): JsonSchema => ({
  type: 'string',
  maxLength: 64,
  pattern: '^[a-z][a-zA-Z0-9]{0,63}$',
  description,
});

/** An RFC 3339 full date. */
const fullDate = (description: string): JsonSchema => ({
  type: 'string',
  maxLength: 10,
  pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$',
  description,
});

const profileField = object(
  {
    name: fieldName(
      'The field’s name: the member of `values` that answers it.'
    ),
    label: displayText('realm', 64, 'What the form calls the field.'),
    help: displayText(
      'realm',
      280,
      'One or two sentences the form shows with the field. Absent when the realm wrote none.'
    ),
    type: closedEnum(
      ['text', 'date', 'choice'],
      'How the value is asked for: one line of text, a date, or one of `options`.'
    ),
    required: {
      type: 'boolean',
      description:
        'Whether every account must hold a value. A field that is not required can be left empty.',
    },
    min_length: {
      type: 'integer',
      minimum: 0,
      maximum: 255,
      description:
        'For a `text` field with a length rule: the fewest characters a value has, in code points.',
    },
    max_length: {
      type: 'integer',
      minimum: 1,
      maximum: 255,
      description:
        'For a `text` field: the most characters a value has, in code points.',
    },
    format: closedEnum(
      ['email', 'url'],
      'For a `text` field whose value is a mail address or an `http` or `https` URL. It is a value of the profile, never an address QAuth verifies or sends to.'
    ),
    min: fullDate(
      'For a `date` field with a range: the first day it takes, `YYYY-MM-DD`.'
    ),
    max: fullDate(
      'For a `date` field with a range: the last day it takes, `YYYY-MM-DD`.'
    ),
    options: array(
      object(
        {
          value: {
            type: 'string',
            minLength: 1,
            maxLength: 64,
            pattern: '^[A-Za-z0-9_.-]{1,64}$',
            description: 'The value an answer carries.',
          },
          label: displayText('realm', 64, 'What the form shows for it.'),
        },
        ['value', 'label']
      ),
      1,
      64,
      'For a `choice` field: the values it takes, in the order the form lists them.'
    ),
  },
  ['name', 'label', 'type', 'required'],
  'One field of the realm’s user profile schema that the person edits.'
);

/**
 * The user profile step (#1506; ADR-020 fork E): sign-up, the first sign-in
 * through an upstream provider and profile completion share it. Only the
 * Interaction API serves it.
 */
export const profile = defineStep({
  name: 'profile',
  transports: ['interaction'],
  summary:
    'Asks for the details the realm’s user profile schema has the person fill in.',
  description:
    'The fields of the realm’s user profile schema that the person edits (ADR-020 fork E), with the values the account already has. `purpose` says why the page is shown: at sign-up, once the account is created; at the first sign-in through an upstream provider, with the values that provider sent; at a later sign-in, after every factor it needs, when a required field has no value; or because an admin asked for it (the `complete_profile` required action). A field only an admin edits is never listed. The answer gives each field’s value by name; a form post sends each as `values.<name>`. Every value is checked by the server with the realm’s own validators, and the change is stored whole or not at all: a refusal comes back with `profile_rejected` and, in `rejected`, each refused field with a code that says why. A required field needs a value; any other field can be left empty. An accepted value is stored as what the person said about themselves, unverified: it verifies no address, and it never finds, links or matches an account. The account exists by the time this step is shown, so a person who leaves is asked again at the next sign-in while a required field has no value. The authorization challenge endpoint serves no such step and answers `redirect_to_web`. Works without JavaScript.',
  params: object(
    {
      purpose: closedEnum(
        ['sign_up', 'first_upstream', 'requested', 'missing'],
        'Why the details are asked for, so one screen can say so. `sign_up`: the person just created the account. `first_upstream`: an upstream provider’s sign-in just created it. `requested`: an admin asked for it. `missing`: a required field has no value.'
      ),
      fields: array(
        profileField,
        0,
        MAX_FIELDS,
        'The fields to show, in the realm’s order, as its schema is at this read. Empty when the realm took the last of them away while the step was open: an answer with no values goes on.'
      ),
      rejected: array(
        object(
          {
            field: fieldName(
              'The refused field, as the answer named it. One that `fields` does not list is not the person’s to edit, or is not in the realm’s schema.'
            ),
            code: closedEnum(
              [
                'required',
                'unknown',
                'read_only',
                'too_short',
                'too_long',
                'invalid_format',
                'not_allowed',
              ],
              'Why. `required`: it needs a value. `unknown`: the schema has no such field. `read_only`: only an admin edits it. `too_short`, `too_long`: outside its length. `invalid_format`: not the text, date, mail address or URL it takes. `not_allowed`: not one of its options, or a day outside its range.'
            ),
          },
          ['field', 'code']
        ),
        1,
        MAX_FIELDS,
        'After a refused answer: every refused field, and why.'
      ),
    },
    ['purpose', 'fields']
  ),
  personal: object(
    {
      identifier: accountIdentifier,
      values: map(
        fieldName('A field’s name.'),
        displayText('account', 255, 'The field’s value.'),
        MAX_FIELDS,
        'What is known of the fields, by name: the account’s own values, else what an upstream provider sent, or, after a refused answer, what the person typed. A field with no value is absent, and so is a typed value this contract’s display rule refuses.'
      ),
    },
    ['values'],
    'Who the details are about, and the values the form starts with.'
  ),
  answer: closedObject(
    {
      values: map(
        fieldName('A field’s name.'),
        {
          type: 'string',
          maxLength: 1024,
          description:
            'The value; spaces at either end are removed. In JSON, an empty string empties the field. One longer than the field takes is refused with `too_long`.',
        },
        MAX_FIELDS,
        'The values by field name. A field left out keeps the value it has. In a form post each is a member of its own, `values.<name>`, and a blank one counts as left out: a page without JavaScript cannot show the value the account has, so it must not empty it.'
      ),
    },
    []
  ),
  errors: ['profile_rejected'],
  amr: [],
  example: {
    params: {
      purpose: 'missing',
      fields: [
        {
          name: 'department',
          label: 'Department',
          help: 'The team you work in.',
          type: 'choice',
          required: true,
          options: [
            { value: 'sales', label: 'Sales' },
            { value: 'support', label: 'Support' },
          ],
        },
        {
          name: 'nickname',
          label: 'Nickname',
          type: 'text',
          required: false,
          max_length: 40,
        },
      ],
      rejected: [{ field: 'department', code: 'required' }],
    },
    error: 'profile_rejected',
    answer: { values: { department: 'sales', nickname: 'Ali' } },
    personal: { identifier: 'alice@example.com', values: { nickname: 'Ali' } },
    next: { redirect: EXAMPLE_REDIRECT },
  },
});
