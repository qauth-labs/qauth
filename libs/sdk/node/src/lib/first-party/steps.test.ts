import { describe, expect, it } from 'vitest';

import {
  encodeAnswer,
  readStepView,
  type Step,
  type StepAnswer,
  stepUrn,
} from './steps';

/**
 * The steps of a first-party sign-in (#717): what is read from the wire, and
 * what is sent back. The shared vectors (`first-party/challenge-response`,
 * `first-party/challenge-request`) hold the shape of every step; these tests
 * hold what is refused on either side.
 */

const offer = (
  steps: Record<string, unknown>,
  more: Record<string, unknown> = {}
) => {
  const urns = Object.keys(steps).map((name) => `urn:qauth:ia:${name}:v1-rc.0`);
  return {
    interaction_type_required: urns[0],
    qauth_interaction_types_offered: urns,
    qauth_interaction_params: Object.fromEntries(
      Object.values(steps).map((params, index) => [urns[index], params])
    ),
    ...more,
  };
};

const EMAIL_CODE = {
  purpose: 'recovery',
  length: 6,
  expires_in: 600,
  resend_after: 60,
};

describe('readStepView', () => {
  it('reads the required step, its alternatives in order, and the error', () => {
    expect(
      readStepView(
        offer(
          { password: {}, webauthn_get_x: {} },
          {
            qauth_interaction_types_offered: [
              stepUrn('password'),
              stepUrn('password_reset'),
            ],
            qauth_interaction_params: {
              [stepUrn('password')]: { extra: 'left out' },
              [stepUrn('password_reset')]: {},
            },
            qauth_interaction_error: 'invalid_credentials',
          }
        )
      )
    ).toEqual({
      type: 'password',
      alternatives: [{ type: 'password_reset' }],
      error: 'invalid_credentials',
    });
  });

  it.each([
    ['no step', {}],
    ['a step this SDK does not know', offer({ consent: {} })],
    ['an unknown version of a step', offer({ 'password:v2': {} })],
    [
      'a required step that is not the first',
      offer({ password: {} }, { interaction_type_required: 'x' }),
    ],
    [
      'a step with no params',
      offer({ password: {} }, { qauth_interaction_params: {} }),
    ],
    ['params that are no object', offer({ password: [] })],
    [
      'an error of another step',
      offer({ password: {} }, { qauth_interaction_error: 'code_expired' }),
    ],
    [
      'a code length out of range',
      offer({ email_code: { ...EMAIL_CODE, length: 7 } }),
    ],
    [
      'an unknown purpose',
      offer({ email_code: { ...EMAIL_CODE, purpose: 'other' } }),
    ],
    [
      'a wait that is no integer',
      offer({ email_code: { ...EMAIL_CODE, resend_after: '60' } }),
    ],
    ['an unknown provider', offer({ captcha: { provider: 'other' } })],
    [
      'a passkey challenge that is not base64url',
      offer({ webauthn_get: { challenge: '<script>' } }),
    ],
  ])('is undefined for %s', (_, body) => {
    expect(readStepView(body)).toBeUndefined();
  });

  it('is undefined for a step offered twice', () => {
    const body = offer({ password: {} });
    const twice = [stepUrn('password'), stepUrn('password')];
    expect(
      readStepView({ ...body, qauth_interaction_types_offered: twice })
    ).toBeUndefined();
  });
});

const CEREMONY = {
  challenge: 'c'.repeat(43),
  rpId: 'example.com',
  userVerification: 'required',
};
const GET: Step = { type: 'webauthn_get', options: CEREMONY as never };
const CREATE: Step = {
  type: 'webauthn_create',
  optional: true,
  options: {} as never,
};
const RESPONSE = {
  id: 'id',
  rawId: 'id',
  type: 'public-key',
  clientExtensionResults: {},
  response: {
    clientDataJSON: 'a',
    authenticatorData: 'b',
    signature: 'c',
    attestationObject: 'd',
  },
};

describe('encodeAnswer', () => {
  const encode = (step: Step, answer: Record<string, unknown>) =>
    encodeAnswer(step, answer as unknown as StepAnswer);
  const code: Step = {
    type: 'email_code',
    purpose: 'recovery',
    length: 6,
    expiresIn: 600,
    resendAfter: 60,
  };
  const newPassword: Step = {
    type: 'new_password',
    purpose: 'reset',
    minLength: 15,
    maxLength: 128,
  };

  it.each<[string, Step, Record<string, unknown>, Record<string, string>]>([
    [
      'an address, trimmed',
      { type: 'identifier' },
      { identifier: ' a@b.example ' },
      { login_hint: 'a@b.example' },
    ],
    [
      'a password, as typed',
      { type: 'password' },
      { password: ' p ' },
      { password: ' p ' },
    ],
    [
      'a password with the address',
      { type: 'password' },
      { password: 'p', identifier: 'a@b.example' },
      { password: 'p', login_hint: 'a@b.example' },
    ],
    [
      'a code, without its spaces',
      code,
      { code: '123 456' },
      { otp: '123456' },
    ],
    ['a new code asked for', code, { resend: true }, {}],
    [
      'an authenticator code',
      { type: 'totp', length: 6 },
      { code: '000000' },
      { otp: '000000' },
    ],
    [
      'a new password',
      newPassword,
      { newPassword: 'short' },
      { new_password: 'short' },
    ],
    ['the reset link', { type: 'password_reset' }, {}, {}],
    [
      'a passkey response',
      GET,
      { response: RESPONSE },
      { webauthn_response: JSON.stringify(RESPONSE) },
    ],
    [
      'a passkey response as text',
      GET,
      { response: JSON.stringify(RESPONSE) },
      { webauthn_response: JSON.stringify(RESPONSE) },
    ],
    [
      'a new passkey with its name',
      CREATE,
      { response: RESPONSE, nickname: ' Phone ' },
      { webauthn_response: JSON.stringify(RESPONSE), nickname: 'Phone' },
    ],
    ['a passkey declined', CREATE, { decline: true }, {}],
    [
      'a passkey response without the members a platform left null',
      GET,
      {
        response: {
          ...RESPONSE,
          authenticatorAttachment: null,
          response: { ...RESPONSE.response, userHandle: null },
        },
      },
      { webauthn_response: JSON.stringify(RESPONSE) },
    ],
  ])('sends %s', (_, step, answer, fields) => {
    expect(encode(step, answer)).toEqual({ fields });
  });

  it.each<[string, Step, Record<string, unknown>]>([
    ['an address without @', { type: 'identifier' }, { identifier: 'someone' }],
    [
      'an address over 254 bytes',
      { type: 'identifier' },
      { identifier: `${'a'.repeat(245)}@b.example` },
    ],
    [
      'an address without a top-level domain',
      { type: 'identifier' },
      { identifier: 'a@gmail' },
    ],
    [
      'an address not in ASCII',
      { type: 'password' },
      { password: 'p', identifier: 'josé@b.example' },
    ],
    ['an empty password', { type: 'password' }, { password: '' }],
    [
      'a password over 256 characters',
      { type: 'password' },
      { password: 'x'.repeat(257) },
    ],
    ['a code of another length', code, { code: '12345678' }],
    ['a code with a letter', { type: 'totp', length: 6 }, { code: '12345a' }],
    [
      'a passkey name with markup',
      CREATE,
      { response: RESPONSE, nickname: '<b>' },
    ],
  ])('shows the step again for %s', (_, step, answer) => {
    expect(encode(step, answer)).toEqual({ refused: 'invalid_format' });
  });

  it('says what is wrong with a new password that cannot be sent', () => {
    expect(encode(newPassword, { newPassword: '' })).toEqual({
      refused: 'invalid_format',
      reasons: ['too_short'],
    });
    expect(encode(newPassword, { newPassword: 'x'.repeat(257) })).toEqual({
      refused: 'invalid_format',
      reasons: ['too_long'],
    });
  });

  it.each<[string, Step, Record<string, unknown>]>([
    ['no password', { type: 'password' }, {}],
    ['no address', { type: 'identifier' }, {}],
    ['a code and a resend at once', code, { code: '123456', resend: true }],
    [
      'a captcha token with a space',
      { type: 'captcha', provider: 'pow', challenge: 'x', difficulty: 1 },
      { token: 'a b' },
    ],
    ['a passkey response that is not JSON', GET, { response: '{' }],
    [
      'a passkey response without its signature',
      GET,
      { response: { ...RESPONSE, response: {} } },
    ],
    [
      'a passkey response with a member of another type',
      GET,
      { response: { ...RESPONSE, authenticatorAttachment: 1 } },
    ],
    [
      'a passkey response over 8192 characters',
      GET,
      { response: { ...RESPONSE, id: 'x'.repeat(8192) } },
    ],
    [
      'a required passkey declined',
      { ...CREATE, optional: false } as Step,
      { decline: true },
    ],
    [
      'a decline with a response',
      CREATE,
      { decline: true, response: RESPONSE },
    ],
  ])('refuses %s as the app’s mistake', (_, step, answer) => {
    expect(encode(step, answer)).toEqual({ refused: 'invalid_answer' });
  });
});
