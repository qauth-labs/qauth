import { STEP_URNS, StepAnswerError } from '@qauth-labs/server-step-grammar';
import { describe, expect, it } from 'vitest';

import {
  fipaChallenge,
  fipaOfferedSteps,
  fipaServedSteps,
  fipaStepNameOf,
  isFipaServedStep,
  readFipaAnswer,
  readInteractionTypesSupported,
} from './fipa-transport';
import type { StoredStep } from './interaction-transport';

/**
 * The FiPA endpoint's side of the step grammar (#665, ADR-017 Decision 3):
 * the client's listing, the steps it negotiates, the 403 an offer becomes
 * and the answers a later round may give.
 */

const PASSWORD = STEP_URNS.password;
const PASSWORD_RESET = STEP_URNS.password_reset;
const EMAIL_CODE = STEP_URNS.email_code;
const IDENTIFIER = STEP_URNS.identifier;
const ISSUER = 'https://auth.example.com';
const HANDLE = 'A'.repeat(43);

/** The password step with the reset path beside it, as a sign-in offers it. */
const PASSWORD_OFFER: StoredStep = {
  name: PASSWORD,
  params: {},
  alternatives: [PASSWORD_RESET],
};

describe('readInteractionTypesSupported', () => {
  it('reads comma-separated URNs, trimmed, each once, empty entries dropped', () => {
    expect(
      readInteractionTypesSupported(` ${PASSWORD} ,,${EMAIL_CODE},${PASSWORD}`)
    ).toEqual([PASSWORD, EMAIL_CODE]);
    expect(readInteractionTypesSupported('')).toEqual([]);
  });

  it('keeps an unknown URN, which nothing offers', () => {
    expect(readInteractionTypesSupported('urn:example:unknown')).toEqual([
      'urn:example:unknown',
    ]);
    expect(fipaServedSteps(['urn:example:unknown'])).toEqual([]);
  });

  it('refuses more than 16 entries or 1024 bytes (ADR-017 Decision 3)', () => {
    const entries = (count: number) =>
      Array.from({ length: count }, (_, index) => `urn:x:${index}`).join(',');
    expect(readInteractionTypesSupported(entries(16))).toHaveLength(16);
    expect(readInteractionTypesSupported(entries(17))).toBeNull();
    expect(readInteractionTypesSupported('a'.repeat(1024))).toEqual([
      'a'.repeat(1024),
    ]);
    expect(readInteractionTypesSupported('a'.repeat(1025))).toBeNull();
    // Bytes of UTF-8, not characters.
    expect(readInteractionTypesSupported('é'.repeat(513))).toBeNull();
  });
});

describe('the steps a listing negotiates', () => {
  it('serves only the FiPA steps the client listed, in grammar order', () => {
    expect(
      fipaServedSteps([EMAIL_CODE, PASSWORD, STEP_URNS.recovery_code])
    ).toEqual(['password', 'email_code']);
    expect(isFipaServedStep([PASSWORD], PASSWORD)).toBe(true);
    expect(isFipaServedStep([PASSWORD], EMAIL_CODE)).toBe(false);
    // A recovery code is redeemed only on the hosted pages.
    expect(
      isFipaServedStep([STEP_URNS.recovery_code], STEP_URNS.recovery_code)
    ).toBe(false);
  });

  it('names a FiPA step by its URN, and nothing else', () => {
    expect(fipaStepNameOf(PASSWORD)).toBe('password');
    expect(fipaStepNameOf(STEP_URNS.recovery_code)).toBeUndefined();
    expect(fipaStepNameOf('password')).toBeUndefined();
  });
});

describe('fipaChallenge', () => {
  it('answers a listed step 403 insufficient_authorization with the handle, iss and no prose', () => {
    const response = fipaChallenge(
      { current: { step: 'password', params: {} }, alternatives: [] } as never,
      {
        issuer: ISSUER,
        newAuthSession: () => HANDLE,
        interactionTypesSupported: [PASSWORD],
      }
    );
    expect(response).toEqual({
      status: 403,
      body: {
        error: 'insufficient_authorization',
        iss: ISSUER,
        auth_session: HANDLE,
        interaction_type_required: PASSWORD,
        qauth_interaction_types_offered: [PASSWORD],
        qauth_interaction_params: { [PASSWORD]: {} },
      },
    });
    expect(JSON.stringify(response)).not.toContain('error_description');
  });

  it('sends a client that did not list the required step to a browser, minting no handle', () => {
    let minted = 0;
    const response = fipaChallenge(
      {
        current: { step: 'identifier', params: {} },
        alternatives: [],
      } as never,
      {
        issuer: ISSUER,
        newAuthSession: () => {
          minted += 1;
          return HANDLE;
        },
        interactionTypesSupported: [PASSWORD],
      }
    );
    expect(response).toEqual({
      status: 403,
      body: { error: 'redirect_to_web', iss: ISSUER },
    });
    expect(minted).toBe(0);
  });
});

describe('the answers a later round may give', () => {
  it('lists the steps the last 403 offered, those the client listed alone', () => {
    expect(
      fipaOfferedSteps(PASSWORD_OFFER, [PASSWORD, PASSWORD_RESET])
    ).toEqual([PASSWORD, PASSWORD_RESET]);
    expect(fipaOfferedSteps(PASSWORD_OFFER, [PASSWORD])).toEqual([PASSWORD]);
    // That 403 sent the client to a browser: nothing may be answered.
    expect(
      fipaOfferedSteps({ name: IDENTIFIER, params: {}, alternatives: [] }, [
        PASSWORD,
      ])
    ).toEqual([]);
  });

  it('reads an answer to an offered step, taking only its own fields', () => {
    const read = readFipaAnswer(
      PASSWORD_OFFER,
      [PASSWORD, PASSWORD_RESET],
      PASSWORD,
      {
        password: 'correct horse',
        client_assertion: 'eyJ…',
        auth_session: HANDLE,
      }
    );
    expect(read).toMatchObject({
      step: 'password',
      answer: { password: 'correct horse' },
    });
  });

  it('refuses a step the last 403 did not name, and a malformed answer', () => {
    const refusal = (fn: () => unknown) => {
      try {
        fn();
      } catch (error) {
        return error instanceof StepAnswerError ? error.code : error;
      }
      return undefined;
    };
    // Offered, but the client did not list it.
    expect(
      refusal(() =>
        readFipaAnswer(PASSWORD_OFFER, [PASSWORD], PASSWORD_RESET, {
          login_hint: 'a@b.co',
        })
      )
    ).toBe('not_offered');
    expect(
      refusal(() =>
        readFipaAnswer(PASSWORD_OFFER, [PASSWORD], EMAIL_CODE, { otp: '1' })
      )
    ).toBe('not_offered');
    expect(
      refusal(() => readFipaAnswer(PASSWORD_OFFER, [PASSWORD], PASSWORD, {}))
    ).toBe('invalid_answer');
  });
});
