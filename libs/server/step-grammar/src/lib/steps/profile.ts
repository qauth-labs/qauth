import { z } from 'zod';

import { defineStep } from '../grammar';
import {
  array,
  closedEnum,
  displayText,
  integer,
  map,
  matching,
  object,
} from '../zod-kit';
import { accountIdentifier } from './shared';

/** The most fields a realm's user profile schema holds. */
const MAX_FIELDS = 64;

/** A profile field's name: lower camelCase, as the realm's profile schema writes it. */
const fieldName = (description: string) =>
  matching(z.string().max(64), '^[a-z][a-zA-Z0-9]{0,63}$').meta({
    description,
  });

/** An RFC 3339 full date. */
const fullDate = (description: string) =>
  matching(z.string().max(10), '^[0-9]{4}-[0-9]{2}-[0-9]{2}$').meta({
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
    ).optional(),
    type: closedEnum(
      ['text', 'date', 'choice'],
      'How the value is asked for: one line of text, a date, or one of `options`.'
    ),
    required: z.boolean().meta({
      description:
        'Whether every account must hold a value. A field that is not required can be left empty.',
    }),
    min_length: integer(
      0,
      255,
      'For a `text` field with a length rule: the fewest characters a value has, in code points.'
    ).optional(),
    max_length: integer(
      1,
      255,
      'For a `text` field: the most characters a value has, in code points.'
    ).optional(),
    format: closedEnum(
      ['email', 'url'],
      'For a `text` field whose value is a mail address or an `http` or `https` URL. It is a value of the profile, never an address QAuth verifies or sends to.'
    ).optional(),
    min: fullDate(
      'For a `date` field with a range: the first day it takes, `YYYY-MM-DD`.'
    ).optional(),
    max: fullDate(
      'For a `date` field with a range: the last day it takes, `YYYY-MM-DD`.'
    ).optional(),
    options: array(
      object({
        value: matching(
          z.string().min(1).max(64),
          '^[A-Za-z0-9_.-]{1,64}$'
        ).meta({
          description: 'The value an answer carries.',
        }),
        label: displayText('realm', 64, 'What the form shows for it.'),
      }),
      1,
      64,
      'For a `choice` field: the values it takes, in the order the form lists them.'
    ).optional(),
  },
  'One field of the realm’s user profile schema that the person edits.'
);

/** Why the profile step is shown, in the order the engine picks one. */
export const PROFILE_PURPOSES = Object.freeze([
  'sign_up',
  'first_upstream',
  'requested',
  'missing',
] as const);

export const profile = defineStep({
  name: 'profile',
  transports: ['interaction'],
  params: object({
    purpose: closedEnum(
      PROFILE_PURPOSES,
      'Why the details are asked for, so one screen can say so. `sign_up`: the person just created the account. `first_upstream`: an upstream provider’s sign-in just created it. `requested`: an admin asked for it. `missing`: a required field has no value.'
    ),
    fields: array(
      profileField,
      0,
      MAX_FIELDS,
      'The fields to show, in the realm’s order, as its schema is at this read. Empty when the realm took the last of them away while the step was open: an answer with no values goes on.'
    ),
    rejected: array(
      object({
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
      }),
      1,
      MAX_FIELDS,
      'After a refused answer: every refused field, and why.'
    ).optional(),
  }),
  personal: object(
    {
      identifier: accountIdentifier.optional(),
      values: map(
        fieldName('A field’s name.'),
        displayText('account', 255, 'The field’s value.'),
        MAX_FIELDS,
        'What is known of the fields, by name: the account’s own values, else what an upstream provider sent, or, after a refused answer, what the person typed. A field with no value is absent, and so is a typed value this contract’s display rule refuses.'
      ),
    },
    'Who the details are about, and the values the form starts with.'
  ),
  answer: object({
    values: map(
      fieldName('A field’s name.'),
      z.string().max(1024).meta({
        description:
          'The value; spaces at either end are removed. In JSON, an empty string empties the field. One longer than the field takes is refused with `too_long`.',
      }),
      MAX_FIELDS,
      'The values by field name. A field left out keeps the value it has. In a form post each is a member of its own, `values.<name>`, and a blank one counts as left out: a page without JavaScript cannot show the value the account has, so it must not empty it.'
    ).optional(),
  }),
  errors: ['profile_rejected'],
  amr: [],
});
