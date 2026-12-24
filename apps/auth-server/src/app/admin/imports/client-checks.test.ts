import { describe, expect, it } from 'vitest';

import { signInAfter } from './client-checks';
import type { ImportChange } from './plan';

/** The realm's sign-in policy before the import. */
const BEFORE = {
  methods: ['password', 'passkey'],
  mfa: 'optional',
  passkeyFirst: false,
  stepUp: { freshSignInSeconds: 300 },
} as const satisfies Parameters<typeof signInAfter>[0];

const change = (section: string, path: string, after: unknown) =>
  ({ section, key: null, path, op: 'update', before: null, after }) as unknown as ImportChange;

describe('the sign-in policy an import leaves the realm with (#1511)', () => {
  it('is the stored one when the import leaves the policies alone', () => {
    expect(signInAfter(BEFORE, { changes: [change('clients', 'signIn.mfa', 'required')] })).toEqual(
      BEFORE
    );
  });

  it('holds each member the import changes, and the stored value of the others', () => {
    expect(
      signInAfter(BEFORE, {
        changes: [
          change('policies', 'signIn.mfa', 'required'),
          change('policies', 'signIn.stepUp.freshSignInSeconds', 60),
        ],
      })
    ).toEqual({ ...BEFORE, mfa: 'required', stepUp: { freshSignInSeconds: 60 } });
    expect(
      signInAfter(BEFORE, {
        changes: [
          change('policies', 'signIn.methods', ['passkey']),
          change('policies', 'signIn.passkeyFirst', true),
        ],
      })
    ).toEqual({ ...BEFORE, methods: ['passkey'], passkeyFirst: true });
  });
});
