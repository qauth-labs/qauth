import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import type { InteractionRecord } from './interaction-record';
import { mayOfferWallet } from './wallet-steps';

/** An authorization request's sign-in at `step`, before anyone is named. */
function record(
  step: string,
  alternatives: string[],
  more: object = {}
): InteractionRecord {
  return {
    purpose: 'authorization',
    request: { client_id: 'app' },
    transaction: { amr: [] },
    signInTransaction: { id: 'transaction' },
    step: {
      name: stepUrn(step),
      params: {},
      alternatives: alternatives.map(stepUrn),
    },
    ...more,
  } as unknown as InteractionRecord;
}

describe('mayOfferWallet (#620, #1504)', () => {
  it.each([
    ['the identifier step', 'identifier', []],
    [
      'the passkey-first step with the identifier beside it',
      'webauthn_get',
      ['identifier'],
    ],
    [
      'the passkey-first step of a realm that asks for no address',
      'webauthn_get',
      [],
    ],
    [
      'the upstream providers, where no address leads to a factor',
      'upstream',
      [],
    ],
  ])('stands beside %s', (_, step, alternatives) => {
    expect(mayOfferWallet(record(step, alternatives))).toBe(true);
  });

  it.each([
    [
      'a passkey asked of an account that is named',
      { identifier: 'ada@example.com' },
    ],
    [
      'a passkey asked of an account that proved a factor',
      { subject: 'user-1' },
    ],
    ['a registration', { flow: 'register' }],
  ])('never stands beside %s', (_, transaction) => {
    for (const step of ['webauthn_get', 'upstream', 'identifier']) {
      expect(
        mayOfferWallet(record(step, [], { signInTransaction: transaction }))
      ).toBe(false);
    }
  });

  it('never stands beside a step of an upstream link, a set-up or another step', () => {
    expect(
      mayOfferWallet(
        record('upstream', [], { upstreamLink: { state: 'signing_in' } })
      )
    ).toBe(false);
    expect(
      mayOfferWallet(
        record('webauthn_get', [], {
          request: { qauth_action: 'setup_passkey' },
        })
      )
    ).toBe(false);
    expect(mayOfferWallet(record('password', ['identifier']))).toBe(false);
  });
});
