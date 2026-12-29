/**
 * The steps of a first-party sign-in as a screen needs them (#717, ADR-017
 * Decision 13): `StepView`, one variant per step the authorization challenge
 * endpoint may serve, read from the wire of ADR-017 Decision 3, and
 * `StepAnswer`, what the app sends back. Everything read here came from the
 * network, and everything answered here from an app, so both are checked.
 */

/** The steps the authorization challenge endpoint may serve, in the grammar's order. */
const STEP_NAMES = [
  'identifier',
  'password',
  'email_code',
  'new_password',
  'password_reset',
  'captcha',
  'webauthn_get',
  'webauthn_create',
  'totp',
] as const;

/**
 * The name of a step an app can show.
 *
 * @experimental
 */
export type StepName = (typeof STEP_NAMES)[number];

/**
 * Every step this SDK knows.
 *
 * @experimental
 */
export const FIRST_PARTY_STEPS: readonly StepName[] = Object.freeze([
  ...STEP_NAMES,
]);

/** The name of `step` on the wire. The version is a release candidate until QAuth 1.0.0 (ADR-018 §5). */
export const stepUrn = (step: StepName): string =>
  `urn:qauth:ia:${step}:v1-rc.0`;

const NAME_OF_URN: ReadonlyMap<string, StepName> = new Map(
  STEP_NAMES.map((name) => [stepUrn(name), name])
);

/** Whether `value` names a step this SDK knows. */
export const isStepName = (value: unknown): value is StepName =>
  typeof value === 'string' &&
  (STEP_NAMES as readonly string[]).includes(value);

/**
 * Asks for the email address.
 *
 * @experimental
 */
export interface IdentifierStep {
  readonly type: 'identifier';
}

/**
 * Asks for the password, and for the email address when the app has not given one yet.
 *
 * @experimental
 */
export interface PasswordStep {
  readonly type: 'password';
}

/**
 * Asks for the code that was mailed.
 *
 * @experimental
 */
export interface EmailCodeStep {
  readonly type: 'email_code';
  /** Why the code was sent: to verify the account, to recover it, or to confirm the sign-in. */
  readonly purpose: 'verify_account' | 'recovery' | 'confirm_sign_in';
  /** How many digits the code has. */
  readonly length: 6 | 8;
  /** How many seconds the code stays valid. */
  readonly expiresIn: number;
  /** How many seconds until another code may be asked for. */
  readonly resendAfter: number;
}

/**
 * Asks for a new password.
 *
 * @experimental
 */
export interface NewPasswordStep {
  readonly type: 'new_password';
  /** For a new account, a reset, or an update that is due. */
  readonly purpose: 'register' | 'reset' | 'update_required';
  readonly minLength: number;
  readonly maxLength: number;
  /** For `update_required`: why it is due, when the server still knows. */
  readonly cause?: 'breached' | 'admin' | 'user_report';
  /** After a refused password: why the policy refused it. */
  readonly reasons?: readonly PasswordRejection[];
}

/**
 * Why a password policy refused a new password.
 *
 * @experimental
 */
export type PasswordRejection =
  | 'too_short'
  | 'too_long'
  | 'blocklisted'
  | 'too_weak';

/**
 * Starts a password reset: a link beside another step, or the step itself.
 *
 * @experimental
 */
export interface PasswordResetStep {
  readonly type: 'password_reset';
}

/**
 * A bot challenge: the server's own proof of work, or a hosted provider's.
 *
 * @experimental
 */
export type CaptchaStep =
  | {
      readonly type: 'captcha';
      readonly provider: 'pow';
      /** The puzzle; the Interaction API reference states the rule its answer follows. */
      readonly challenge: string;
      readonly difficulty: number;
    }
  | {
      readonly type: 'captcha';
      readonly provider: 'hosted';
      /** The name the operator gave the provider. */
      readonly name: string;
      readonly siteKey: string;
    };

/**
 * Asks for a passkey.
 *
 * @experimental
 */
export interface WebauthnGetStep {
  readonly type: 'webauthn_get';
  /** WebAuthn request options in their JSON form, for the platform's passkey API. */
  readonly options: {
    readonly challenge: string;
    readonly rpId: string;
    readonly timeout?: number;
    readonly userVerification: 'required';
  };
}

/**
 * Offers or asks to create a passkey.
 *
 * @experimental
 */
export interface WebauthnCreateStep {
  readonly type: 'webauthn_create';
  /** Whether the person may decline. */
  readonly optional: boolean;
  /**
   * WebAuthn creation options in their JSON form, as the server sends them to
   * a backend: without `user` and `excludeCredentials`, which are personal data.
   */
  readonly options: {
    readonly challenge: string;
    readonly rp: { readonly id: string; readonly name: string };
    readonly pubKeyCredParams: readonly {
      readonly type: 'public-key';
      readonly alg: number;
    }[];
    readonly timeout?: number;
    readonly authenticatorSelection: {
      readonly residentKey: 'required';
      readonly userVerification: 'required';
    };
    readonly attestation: 'none';
  };
}

/**
 * Asks for the code of an authenticator app.
 *
 * @experimental
 */
export interface TotpStep {
  readonly type: 'totp';
  /** How many digits the code has. */
  readonly length: 6;
}

/**
 * One step, with only what its screen needs.
 *
 * @experimental
 */
export type Step =
  | IdentifierStep
  | PasswordStep
  | EmailCodeStep
  | NewPasswordStep
  | PasswordResetStep
  | CaptchaStep
  | WebauthnGetStep
  | WebauthnCreateStep
  | TotpStep;

/** The errors the server gives each step: closed sets (ADR-017 Decision 3). */
export const WIRE_ERRORS = {
  identifier: [],
  password: ['invalid_credentials'],
  email_code: ['invalid_credentials', 'code_expired'],
  new_password: ['password_rejected'],
  password_reset: [],
  captcha: ['captcha_failed'],
  webauthn_get: ['invalid_credentials'],
  webauthn_create: ['invalid_credentials'],
  totp: ['invalid_credentials'],
} as const satisfies Record<StepName, readonly string[]>;

/**
 * Why the last answer to a step was not accepted. `invalid_format` is the
 * SDK's own: the answer cannot be right as it is written (a code with a letter
 * in it, an address with no `@`), so it was not sent and cost no attempt. The
 * others are the server's.
 *
 * @experimental
 */
export type StepErrorOf<N extends StepName> =
  | (typeof WIRE_ERRORS)[N][number]
  | 'invalid_format';

/**
 * What an app shows next: the step, the steps the person may choose in its
 * place, and why the last answer was not accepted, if it was not. It is plain
 * JSON with no handle and no secret, so a backend may send it to its app as it
 * is (`STEP_VIEW_JSON_SCHEMA`).
 *
 * @experimental
 */
export type StepView = {
  [N in StepName]: Extract<Step, { type: N }> & {
    /** The steps the person may choose in place of this one, preferred first. */
    readonly alternatives: readonly Step[];
    readonly error?: StepErrorOf<N>;
  };
}[StepName];

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** A mark for wire data that has not its step's shape; {@link readStepView} answers `undefined` for it. */
class Malformed extends Error {}

function text(value: unknown, pattern: RegExp): string {
  if (typeof value !== 'string' || !pattern.test(value)) throw new Malformed();
  return value;
}

function integer(value: unknown, min: number, max: number): number {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Malformed();
  }
  return value;
}

function oneOf<const T extends string | number | boolean>(
  value: unknown,
  values: readonly T[]
): T {
  if (!values.includes(value as T)) throw new Malformed();
  return value as T;
}

function objectAt(value: unknown): Record<string, unknown> {
  if (!isObject(value)) throw new Malformed();
  return value;
}

const CHALLENGE = /^[A-Za-z0-9_-]{22,128}$/;
const HOST = /^[a-z0-9.-]{1,253}$/;
const RP_NAME = /^[^<>\p{C}]{1,64}$/u;
/** Text the server shows people: no control character, no angle bracket, no space at either end. */
const DISPLAY_TEXT =
  /^[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0](?:[^<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]*[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0])?$/u;

/** `params` of `name` as a {@link Step}. Members this SDK does not know are left out. */
function readStep(name: StepName, params: Record<string, unknown>): Step {
  switch (name) {
    case 'identifier':
    case 'password':
    case 'password_reset':
      return { type: name };
    case 'email_code':
      return {
        type: name,
        purpose: oneOf(params['purpose'], [
          'verify_account',
          'recovery',
          'confirm_sign_in',
        ]),
        length: oneOf(params['length'], [6, 8]),
        expiresIn: integer(params['expires_in'], 1, 86_400),
        resendAfter: integer(params['resend_after'], 0, 3600),
      };
    case 'new_password': {
      const { cause, reasons } = params;
      if (
        reasons !== undefined &&
        (!Array.isArray(reasons) || reasons.length > 4)
      ) {
        throw new Malformed();
      }
      return {
        type: name,
        purpose: oneOf(params['purpose'], [
          'register',
          'reset',
          'update_required',
        ]),
        minLength: integer(params['min_length'], 1, 256),
        maxLength: integer(params['max_length'], 1, 256),
        ...(cause === undefined
          ? {}
          : { cause: oneOf(cause, ['breached', 'admin', 'user_report']) }),
        ...(reasons === undefined
          ? {}
          : {
              reasons: reasons.map((reason) =>
                oneOf(reason, [
                  'too_short',
                  'too_long',
                  'blocklisted',
                  'too_weak',
                ])
              ),
            }),
      };
    }
    case 'captcha':
      return oneOf(params['provider'], ['pow', 'hosted']) === 'pow'
        ? {
            type: name,
            provider: 'pow',
            challenge: text(params['challenge'], CHALLENGE),
            difficulty: integer(params['difficulty'], 1, 32),
          }
        : {
            type: name,
            provider: 'hosted',
            name: text(params['name'], /^[a-z][a-z0-9_-]{0,31}$/),
            siteKey: text(params['site_key'], /^[A-Za-z0-9._-]{1,256}$/),
          };
    case 'webauthn_get':
      return {
        type: name,
        options: {
          challenge: text(params['challenge'], CHALLENGE),
          rpId: text(params['rpId'], HOST),
          ...readTimeout(params['timeout']),
          userVerification: oneOf(params['userVerification'], ['required']),
        },
      };
    case 'webauthn_create': {
      const options = objectAt(params['options']);
      const rp = objectAt(options['rp']);
      const selection = objectAt(options['authenticatorSelection']);
      const algorithms = options['pubKeyCredParams'];
      if (
        !Array.isArray(algorithms) ||
        algorithms.length === 0 ||
        algorithms.length > 8
      ) {
        throw new Malformed();
      }
      return {
        type: name,
        optional: oneOf(params['optional'], [true, false]),
        options: {
          challenge: text(options['challenge'], CHALLENGE),
          rp: { id: text(rp['id'], HOST), name: text(rp['name'], RP_NAME) },
          pubKeyCredParams: algorithms.map((entry) => ({
            type: oneOf(objectAt(entry)['type'], ['public-key']),
            alg: integer(objectAt(entry)['alg'], -65_535, 65_535),
          })),
          ...readTimeout(options['timeout']),
          authenticatorSelection: {
            residentKey: oneOf(selection['residentKey'], ['required']),
            userVerification: oneOf(selection['userVerification'], [
              'required',
            ]),
          },
          attestation: oneOf(options['attestation'], ['none']),
        },
      };
    }
    case 'totp':
      return { type: name, length: oneOf(params['digits'], [6]) };
  }
}

const readTimeout = (value: unknown): { timeout?: number } =>
  value === undefined ? {} : { timeout: integer(value, 1000, 600_000) };

/** The members of a `403 insufficient_authorization` body that say what the app shows next. */
export interface OfferedSteps {
  readonly interaction_type_required?: unknown;
  readonly qauth_interaction_types_offered?: unknown;
  readonly qauth_interaction_params?: unknown;
  readonly qauth_interaction_error?: unknown;
}

/** The {@link StepView} of `body`, or `undefined` when it has not the wire's shape. */
export function readStepView(body: OfferedSteps): StepView | undefined {
  const offered = body.qauth_interaction_types_offered;
  const params = body.qauth_interaction_params;
  const refused = body.qauth_interaction_error;
  if (
    !Array.isArray(offered) ||
    offered.length === 0 ||
    offered.length > 16 ||
    offered[0] !== body.interaction_type_required ||
    new Set(offered).size !== offered.length ||
    !isObject(params)
  ) {
    return undefined;
  }
  try {
    const steps = offered.map((urn: unknown) => {
      const name = typeof urn === 'string' ? NAME_OF_URN.get(urn) : undefined;
      if (name === undefined || !Object.hasOwn(params, urn as string))
        throw new Malformed();
      return readStep(name, objectAt(params[urn as string]));
    });
    const [current, ...alternatives] = steps as [Step, ...Step[]];
    return {
      ...current,
      alternatives,
      ...(refused === undefined
        ? {}
        : {
            error: oneOf(
              refused,
              WIRE_ERRORS[current.type] as readonly string[]
            ),
          }),
    } as StepView;
  } catch (error) {
    if (error instanceof Malformed) return undefined;
    throw error;
  }
}

/** The step `name` of `view`: its own, or one of its alternatives. */
export function offeredStep(view: StepView, name: StepName): Step | undefined {
  return view.type === name
    ? view
    : view.alternatives.find((step) => step.type === name);
}

/**
 * An answer to a step of the last {@link StepView}: its own, or an alternative
 * the person chose.
 *
 * @experimental
 */
export type StepAnswer =
  | { readonly type: 'identifier'; readonly identifier: string }
  | {
      readonly type: 'password';
      readonly password: string;
      /** The email address, only when the sign-in started without one. */
      readonly identifier?: string;
    }
  | { readonly type: 'email_code'; readonly code: string }
  /** Asks for a new code, once `resendAfter` has passed. */
  | { readonly type: 'email_code'; readonly resend: true }
  | { readonly type: 'new_password'; readonly newPassword: string }
  | {
      readonly type: 'password_reset';
      /** The email address, only when the sign-in started without one. */
      readonly identifier?: string;
    }
  /** The solved proof of work, or the hosted provider's token. */
  | { readonly type: 'captcha'; readonly token: string }
  /** The platform's authentication response, as its JSON object or that object as a string. */
  | { readonly type: 'webauthn_get'; readonly response: string | object }
  /** The platform's registration response, and a name for the passkey. */
  | {
      readonly type: 'webauthn_create';
      readonly response: string | object;
      readonly nickname?: string;
    }
  /** Declines an optional passkey. */
  | { readonly type: 'webauthn_create'; readonly decline: true }
  | { readonly type: 'totp'; readonly code: string };

/** What {@link encodeAnswer} makes of an answer. */
export type EncodedAnswer =
  | { readonly fields: Readonly<Record<string, string>> }
  /** The person's input cannot be right as written: show the step again. */
  | {
      readonly refused: 'invalid_format';
      readonly reasons?: readonly PasswordRejection[];
    }
  /** The answer has not its step's shape: the app's mistake. */
  | { readonly refused: 'invalid_answer' };

/**
 * The email syntax the server reads an identifier with. The shared vectors
 * hold the two together: a looser one here would send a mistyped address,
 * which ends the sign-in.
 */
const IDENTIFIER =
  /^(?:[A-Za-z0-9_'+-]+\.)*[A-Za-z0-9_'+-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$/;

/**
 * `value` as an address the server takes (ADR-017 Decision 3): an email
 * address of at most 254 bytes, without the spaces a keyboard leaves around it.
 */
export function readIdentifierInput(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  // All of it is ASCII, so its length is its bytes.
  return trimmed.length <= 254 && IDENTIFIER.test(trimmed)
    ? trimmed
    : undefined;
}

/** The longest password the server reads, in UTF-16 code units. */
export const MAX_PASSWORD_LENGTH = 256;

/** Whether `value` is a password the server would read: never empty, never longer than it takes. */
export const isPasswordInput = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length > 0 &&
  value.length <= MAX_PASSWORD_LENGTH;

const NOT_AN_ANSWER: EncodedAnswer = { refused: 'invalid_answer' };
const BAD_FORMAT: EncodedAnswer = { refused: 'invalid_format' };

/**
 * `value` without the `optional` members that are `null`, as some platform
 * libraries write an absent one: the server takes a member of its type or none.
 */
function withoutNulls(
  value: Record<string, unknown>,
  optional: readonly string[]
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(value).filter(
      ([name, member]) => member !== null || !optional.includes(name)
    )
  );
}

const isAbsentOrString = (value: unknown): boolean =>
  value === undefined || typeof value === 'string';

/**
 * A WebAuthn response as the one form field that carries it: JSON of at most
 * `max` characters, with the members the server's schema requires, and the
 * optional ones of their type or left out.
 */
function webauthnField(
  response: unknown,
  required: readonly string[],
  max: number
): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      typeof response === 'string' ? response : JSON.stringify(response)
    );
  } catch {
    return undefined;
  }
  if (!isObject(parsed) || !isObject(parsed['response'])) return undefined;
  const inner = withoutNulls(parsed['response'], ['userHandle', 'transports']);
  const value = withoutNulls({ ...parsed, response: inner }, [
    'authenticatorAttachment',
  ]);
  const { transports } = inner;
  const json = JSON.stringify(value);
  return json.length <= max &&
    typeof value['id'] === 'string' &&
    typeof value['rawId'] === 'string' &&
    value['type'] === 'public-key' &&
    isObject(value['clientExtensionResults']) &&
    required.every((member) => typeof inner[member] === 'string') &&
    isAbsentOrString(value['authenticatorAttachment']) &&
    isAbsentOrString(inner['userHandle']) &&
    (transports === undefined ||
      (Array.isArray(transports) &&
        transports.every((entry) => typeof entry === 'string')))
    ? json
    : undefined;
}

/**
 * The form fields that answer `step`. A malformed answer ends the sign-in at
 * the server (ADR-017 Decision 3), so nothing that would be one is sent:
 * what a person mistyped is `invalid_format`, anything else `invalid_answer`.
 */
export function encodeAnswer(step: Step, answer: StepAnswer): EncodedAnswer {
  const input = answer as unknown as Record<string, unknown>;
  switch (step.type) {
    case 'identifier': {
      if (typeof input['identifier'] !== 'string') return NOT_AN_ANSWER;
      const identifier = readIdentifierInput(input['identifier']);
      return identifier === undefined
        ? BAD_FORMAT
        : { fields: { login_hint: identifier } };
    }
    case 'password':
    case 'password_reset': {
      const fields: Record<string, string> = {};
      if (step.type === 'password') {
        if (typeof input['password'] !== 'string') return NOT_AN_ANSWER;
        if (!isPasswordInput(input['password'])) return BAD_FORMAT;
        fields['password'] = input['password'];
      }
      if (input['identifier'] !== undefined) {
        if (typeof input['identifier'] !== 'string') return NOT_AN_ANSWER;
        const identifier = readIdentifierInput(input['identifier']);
        if (identifier === undefined) return BAD_FORMAT;
        fields['login_hint'] = identifier;
      }
      return { fields };
    }
    case 'email_code': {
      if (input['resend'] === true && input['code'] === undefined)
        return { fields: {} };
      return codeField(input['code'], step.length, input['resend']);
    }
    case 'totp':
      return codeField(input['code'], step.length, undefined);
    case 'new_password': {
      const password = input['newPassword'];
      if (typeof password !== 'string') return NOT_AN_ANSWER;
      if (password === '')
        return { refused: 'invalid_format', reasons: ['too_short'] };
      if (!isPasswordInput(password))
        return { refused: 'invalid_format', reasons: ['too_long'] };
      return { fields: { new_password: password } };
    }
    case 'captcha': {
      const token = input['token'];
      return typeof token === 'string' && /^[!-~]{1,4096}$/.test(token)
        ? { fields: { captcha_token: token } }
        : NOT_AN_ANSWER;
    }
    case 'webauthn_get': {
      const response = webauthnField(
        input['response'],
        ['clientDataJSON', 'authenticatorData', 'signature'],
        8192
      );
      return response === undefined
        ? NOT_AN_ANSWER
        : { fields: { webauthn_response: response } };
    }
    case 'webauthn_create': {
      if (input['decline'] === true) {
        return step.optional && input['response'] === undefined
          ? { fields: {} }
          : NOT_AN_ANSWER;
      }
      const response = webauthnField(
        input['response'],
        ['clientDataJSON', 'attestationObject'],
        16_384
      );
      if (response === undefined) return NOT_AN_ANSWER;
      const nickname = input['nickname'];
      if (nickname === undefined)
        return { fields: { webauthn_response: response } };
      if (typeof nickname !== 'string') return NOT_AN_ANSWER;
      const name = nickname.trim();
      return name.length <= 64 && DISPLAY_TEXT.test(name)
        ? { fields: { webauthn_response: response, nickname: name } }
        : BAD_FORMAT;
    }
  }
}

/** The `otp` field of a code of `length` digits, without the spaces people type between them. */
function codeField(
  code: unknown,
  length: number,
  resend: unknown
): EncodedAnswer {
  if (typeof code !== 'string' || resend !== undefined) return NOT_AN_ANSWER;
  const digits = code.replace(/\s/g, '');
  return digits.length === length && /^[0-9]+$/.test(digits)
    ? { fields: { otp: digits } }
    : BAD_FORMAT;
}
