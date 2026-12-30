import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import {
  IDENTIFIER_STEP,
  type InteractionRecord,
  SELECT_ACCOUNT_STEP,
} from './interaction-record';
import {
  ADD_ACCOUNT_STEP,
  checkSwitchAnswer,
  offeredSwitchSignals,
  switchSignalOf,
  withSwitchAlternatives,
} from './interaction-switch';

/**
 * THE USER SWITCH'S SIGNALS (#619): the rules on records built here;
 * `interaction.test.ts` drives them through the interaction store, and
 * `interaction-api.test.ts` through the answer route.
 */

const REALM_ID = '22222222-2222-4222-8222-222222222222';

/** An authorization record at the password step, the transaction holding an identifier. */
function record(overrides: Record<string, unknown> = {}): InteractionRecord {
  return {
    v: 2,
    ref: '6f1c2c39-9c2a-4c55-9a5c-1d1f6b1b2b0e',
    realmId: REALM_ID,
    purpose: 'authorization',
    request: {
      response_type: 'code',
      client_id: 'notes-app',
      redirect_uri: 'https://notes.example.com/callback',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
      code_challenge_method: 'S256',
      scope: 'openid',
    },
    step: { name: stepUrn('password'), params: {}, alternatives: [] },
    personal: {},
    transaction: { amr: [] },
    carriedSession: {
      userId: '11111111-1111-4111-8111-111111111111',
      sid: 'sid-1',
    },
    flowBinding: 'b'.repeat(43),
    csrfKey: 'k'.repeat(43),
    signInTransaction: {
      v: 1,
      realmId: REALM_ID,
      clientId: 'notes-app',
      createdAt: 1,
      identifier: 'alice@example.com',
      verified: [],
    },
    revision: 1,
    createdAt: 1,
    expiresAt: 2,
    ...overrides,
  } as unknown as InteractionRecord;
}

describe('the switch signals (#619)', () => {
  it('reads the signal an answer’s type names', () => {
    expect(switchSignalOf(IDENTIFIER_STEP)).toBe('identifier');
    expect(switchSignalOf(ADD_ACCOUNT_STEP)).toBe('add_account');
    expect(switchSignalOf(stepUrn('password'))).toBeUndefined();
    expect(switchSignalOf(undefined)).toBeUndefined();
  });

  it('adds "Not you?" then "Use another account" after the step’s own alternatives', () => {
    const step = withSwitchAlternatives(
      record({
        step: {
          name: stepUrn('password'),
          params: {},
          alternatives: [stepUrn('webauthn_get')],
        },
      })
    );
    expect(step.alternatives).toEqual([
      stepUrn('webauthn_get'),
      IDENTIFIER_STEP,
      ADD_ACCOUNT_STEP,
    ]);
  });

  it('never lists more than fifteen alternatives', () => {
    const fourteen = Array.from(
      { length: 14 },
      (_, index) => `urn:qauth:ia:x${index}:v1-rc.0`
    );
    const step = withSwitchAlternatives(
      record({
        step: { name: stepUrn('password'), params: {}, alternatives: fourteen },
      })
    );
    expect(step.alternatives).toEqual([...fourteen, IDENTIFIER_STEP]);
  });

  it('offers nothing beside the bot challenge, which the step grammar offers alone (#643)', () => {
    const challenge = record({
      step: { name: stepUrn('captcha'), params: {}, alternatives: [] },
    });
    expect(withSwitchAlternatives(challenge).alternatives).toEqual([]);
    expect(
      withSwitchAlternatives({
        ...challenge,
        transaction: {
          userId: '11111111-1111-4111-8111-111111111111',
          amr: ['pwd'],
        },
      }).alternatives
    ).toEqual([]);
  });

  it('offers nothing beside a passkey creation, where identifier is a sign-up’s email path (#655)', () => {
    const owed = record({
      step: { name: stepUrn('webauthn_create'), params: {}, alternatives: [] },
      transaction: {
        userId: '11111111-1111-4111-8111-111111111111',
        amr: ['pwd'],
      },
    });
    expect(withSwitchAlternatives(owed).alternatives).toEqual([]);
    expect(offeredSwitchSignals(owed)).toEqual([]);
  });

  it('offers nothing on a sign-in to link an upstream account (#670)', () => {
    const linking = record({
      upstreamLink: { state: 'requested', provider: 'oidc_corp' },
    });
    expect(withSwitchAlternatives(linking).alternatives).toEqual([]);
  });

  it('reads "Use another account" beside the account chooser as the switch, when it lists it', () => {
    const chooser = record({
      step: {
        name: SELECT_ACCOUNT_STEP,
        params: {},
        alternatives: [IDENTIFIER_STEP],
      },
    });
    expect(offeredSwitchSignals(chooser)).toEqual(['identifier']);
    expect(withSwitchAlternatives(chooser).alternatives).toEqual([
      IDENTIFIER_STEP,
    ]);
  });

  it('reads an identifier beside a passkey-first round as no switch: the transaction holds none yet', () => {
    const passkeyFirst = record({
      step: {
        name: stepUrn('webauthn_get'),
        params: {},
        alternatives: [IDENTIFIER_STEP],
      },
      signInTransaction: {
        v: 1,
        realmId: REALM_ID,
        clientId: 'notes-app',
        createdAt: 1,
        verified: [],
      },
      carriedSession: undefined,
    });
    expect(offeredSwitchSignals(passkeyFirst)).toEqual([]);
  });

  it('offers both beside a consent, carried in or after a sign-in in the interaction (#629)', () => {
    const consent = { name: stepUrn('consent'), params: {}, alternatives: [] };
    const signedIn = {
      userId: '11111111-1111-4111-8111-111111111111',
      amr: ['pwd'],
    };
    expect(
      withSwitchAlternatives(
        record({
          step: consent,
          transaction: signedIn,
          signInTransaction: null,
        })
      ).alternatives
    ).toEqual([IDENTIFIER_STEP, ADD_ACCOUNT_STEP]);
    expect(
      withSwitchAlternatives(
        record({
          step: consent,
          transaction: signedIn,
          signInTransaction: null,
          carriedSession: undefined,
        })
      ).alternatives
    ).toEqual([IDENTIFIER_STEP, ADD_ACCOUNT_STEP]);
  });

  it('offers "Not you?" beside a step after a sign-in, and "Use another account" only when it was asked for again', () => {
    const later = {
      step: { name: stepUrn('totp_setup'), params: {}, alternatives: [] },
      transaction: {
        userId: '11111111-1111-4111-8111-111111111111',
        amr: ['pwd'],
      },
      signInTransaction: null,
    };
    expect(withSwitchAlternatives(record(later)).alternatives).toEqual([
      IDENTIFIER_STEP,
      ADD_ACCOUNT_STEP,
    ]);
    expect(
      withSwitchAlternatives(record({ ...later, carriedSession: undefined }))
        .alternatives
    ).toEqual([IDENTIFIER_STEP]);
  });

  it('offers nothing beside a consent of a registration (prompt=create)', () => {
    const consent = {
      step: { name: stepUrn('consent'), params: {}, alternatives: [] },
      transaction: {
        userId: '11111111-1111-4111-8111-111111111111',
        amr: ['pwd'],
      },
      signInTransaction: null,
    };
    expect(
      withSwitchAlternatives(
        record({
          ...consent,
          request: { ...record().request, prompt: 'create' },
        })
      ).alternatives
    ).toEqual([]);
  });

  it('reads only the signals the step lists as offered', () => {
    expect(offeredSwitchSignals(record())).toEqual([]);
    const written = record();
    const step = withSwitchAlternatives(written);
    expect(offeredSwitchSignals({ ...written, step })).toEqual([
      'identifier',
      'add_account',
    ]);
  });

  describe('a switch answer’s members', () => {
    it('takes type and csrf, and for identifier a login_hint', () => {
      expect(() =>
        checkSwitchAnswer({ type: ADD_ACCOUNT_STEP, csrf: 'c' }, 'add_account')
      ).not.toThrow();
      expect(() =>
        checkSwitchAnswer(
          { type: IDENTIFIER_STEP, csrf: 'c', login_hint: 'a@x' },
          'identifier'
        )
      ).not.toThrow();
    });

    it.each([
      [
        'a login_hint beside add_account',
        { type: ADD_ACCOUNT_STEP, csrf: 'c', login_hint: 'a' },
        'add_account',
      ],
      [
        'a login_hint that is no string',
        { type: IDENTIFIER_STEP, csrf: 'c', login_hint: 7 },
        'identifier',
      ],
      [
        'another member',
        { type: IDENTIFIER_STEP, csrf: 'c', password: 'p' },
        'identifier',
      ],
      ['an array', [], 'identifier'],
    ] as const)('refuses %s', (_, fields, via) => {
      expect(() => checkSwitchAnswer(fields, via)).toThrow(
        expect.objectContaining({ statusCode: 400 })
      );
    });
  });
});
