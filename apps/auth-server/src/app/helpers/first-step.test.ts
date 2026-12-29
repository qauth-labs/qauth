import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import { withoutIdentifierStep } from './first-step';

const IDENTIFIER = stepUrn('identifier');
const UPSTREAM = stepUrn('upstream');
const WALLET = stepUrn('wallet');
const REGISTER = stepUrn('register');
const PROVIDERS = {
  providers: [{ provider: 'oidc_corp', name: 'Example Corp' }],
};

/** The first step of a realm that allows neither a password nor a passkey (#1504). */
describe('withoutIdentifierStep', () => {
  it('puts the upstream providers in the place of the identifier, the rest beside them', () => {
    expect(
      withoutIdentifierStep({
        name: IDENTIFIER,
        params: {},
        alternatives: [UPSTREAM, REGISTER, WALLET],
        alternativeParams: { [UPSTREAM]: PROVIDERS },
      })
    ).toEqual({
      name: UPSTREAM,
      params: PROVIDERS,
      alternatives: [REGISTER, WALLET],
    });
  });

  it('puts the wallet there when no provider is offered', () => {
    expect(
      withoutIdentifierStep({
        name: IDENTIFIER,
        params: {},
        alternatives: [WALLET],
      })
    ).toEqual({ name: WALLET, params: {}, alternatives: [] });
  });

  it('leaves an identifier step nothing can stand in for, and every other step', () => {
    expect(
      withoutIdentifierStep({
        name: IDENTIFIER,
        params: {},
        alternatives: [REGISTER],
      })
    ).toBeNull();
    expect(
      withoutIdentifierStep({
        name: stepUrn('password'),
        params: {},
        alternatives: [UPSTREAM],
        alternativeParams: { [UPSTREAM]: PROVIDERS },
      })
    ).toBeNull();
  });
});
