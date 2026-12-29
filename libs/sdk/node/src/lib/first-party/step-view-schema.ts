import { FIRST_PARTY_STEPS, type StepName, WIRE_ERRORS } from './steps.js';

/**
 * The JSON Schema of `StepView` (#717, ADR-017 Decision 13), for the app that
 * renders it: a mobile codebase generates its types from it. Published as
 * `https://docs.qauth.dev/first-party/v1-rc.0/step-view.json`, which a test
 * holds equal to this constant.
 */

type Schema = Readonly<Record<string, unknown>>;

const closed = (
  properties: Record<string, Schema>,
  optional: readonly string[] = []
): Schema => ({
  type: 'object',
  properties,
  required: Object.keys(properties).filter((name) => !optional.includes(name)),
  additionalProperties: false,
});

const integer = (
  minimum: number,
  maximum: number,
  description?: string
): Schema => ({
  type: 'integer',
  minimum,
  maximum,
  ...(description === undefined ? {} : { description }),
});

const challenge: Schema = {
  type: 'string',
  pattern: '^[A-Za-z0-9_-]{22,128}$',
};
const timeout = integer(1000, 600_000, 'Milliseconds.');

/** The members of each step beside `type`; `captcha` has two shapes. */
const MEMBERS: Record<
  StepName,
  readonly (readonly [Record<string, Schema>, readonly string[]])[]
> = {
  identifier: [[{}, []]],
  password: [[{}, []]],
  email_code: [
    [
      {
        purpose: { enum: ['verify_account', 'recovery', 'confirm_sign_in'] },
        length: { enum: [6, 8], description: 'How many digits the code has.' },
        expiresIn: integer(1, 86_400, 'Seconds the code stays valid.'),
        resendAfter: integer(
          0,
          3600,
          'Seconds until another code may be asked for.'
        ),
      },
      [],
    ],
  ],
  new_password: [
    [
      {
        purpose: { enum: ['register', 'reset', 'update_required'] },
        minLength: integer(1, 256),
        maxLength: integer(1, 256),
        cause: { enum: ['breached', 'admin', 'user_report'] },
        reasons: {
          type: 'array',
          items: { enum: ['too_short', 'too_long', 'blocklisted', 'too_weak'] },
          maxItems: 4,
        },
      },
      ['cause', 'reasons'],
    ],
  ],
  password_reset: [[{}, []]],
  captcha: [
    [{ provider: { const: 'pow' }, challenge, difficulty: integer(1, 32) }, []],
    [
      {
        provider: { const: 'hosted' },
        name: { type: 'string', pattern: '^[a-z][a-z0-9_-]{0,31}$' },
        siteKey: { type: 'string', pattern: '^[A-Za-z0-9._-]{1,256}$' },
      },
      [],
    ],
  ],
  webauthn_get: [
    [
      {
        options: closed(
          {
            challenge,
            rpId: { type: 'string', minLength: 1, maxLength: 253 },
            timeout,
            userVerification: { const: 'required' },
          },
          ['timeout']
        ),
      },
      [],
    ],
  ],
  webauthn_create: [
    [
      {
        optional: {
          type: 'boolean',
          description: 'Whether the person may decline.',
        },
        options: closed(
          {
            challenge,
            rp: closed({
              id: { type: 'string', minLength: 1, maxLength: 253 },
              name: { type: 'string', minLength: 1, maxLength: 64 },
            }),
            pubKeyCredParams: {
              type: 'array',
              items: closed({
                type: { const: 'public-key' },
                alg: { type: 'integer' },
              }),
              minItems: 1,
              maxItems: 8,
            },
            timeout,
            authenticatorSelection: closed({
              residentKey: { const: 'required' },
              userVerification: { const: 'required' },
            }),
            attestation: { const: 'none' },
          },
          ['timeout']
        ),
      },
      [],
    ],
  ],
  totp: [
    [
      { length: { enum: [6], description: 'How many digits the code has.' } },
      [],
    ],
  ],
};

const stepSchemas = (name: StepName): Schema[] =>
  MEMBERS[name].map(([members, optional]) =>
    closed({ type: { const: name }, ...members }, optional)
  );

const viewSchemas = (name: StepName): Schema[] =>
  MEMBERS[name].map(([members, optional]) =>
    closed(
      {
        type: { const: name },
        ...members,
        alternatives: {
          type: 'array',
          items: { $ref: '#/$defs/step' },
          description:
            'The steps the person may choose in place of this one, preferred first.',
        },
        error: {
          enum: [...WIRE_ERRORS[name], 'invalid_format'],
          description: 'Why the last answer was not accepted.',
        },
      },
      [...optional, 'error']
    )
  );

/**
 * The JSON Schema (draft 2020-12) of {@link StepView}.
 *
 * @experimental
 */
export const STEP_VIEW_JSON_SCHEMA: Schema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'https://docs.qauth.dev/first-party/v1-rc.0/step-view.json',
  title: 'StepView',
  description:
    'Experimental. What a first-party app shows next: one step, with only what its screen needs, the steps the person may choose in its place, and why the last answer was not accepted (ADR-017 Decision 13).',
  oneOf: FIRST_PARTY_STEPS.flatMap(viewSchemas),
  $defs: { step: { oneOf: FIRST_PARTY_STEPS.flatMap(stepSchemas) } },
};
