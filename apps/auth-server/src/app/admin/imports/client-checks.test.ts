import { describe, expect, it } from 'vitest';

import { filePointerOf, signInAfter } from './client-checks';
import type { ImportChange } from './plan';

/** The realm's sign-in policy before the import. */
const BEFORE = {
  methods: ['password', 'passkey'],
  mfa: 'optional',
  passkeyFirst: false,
  stepUp: { freshSignInSeconds: 300 },
} as const satisfies Parameters<typeof signInAfter>[0];

const change = (section: string, path: string, after: unknown) =>
  ({
    section,
    key: null,
    path,
    op: 'update',
    before: null,
    after,
  }) as unknown as ImportChange;

describe('the sign-in policy an import leaves the realm with (#1511)', () => {
  it('is the stored one when the import leaves the policies alone', () => {
    expect(
      signInAfter(BEFORE, {
        changes: [change('clients', 'signIn.mfa', 'required')],
      })
    ).toEqual(BEFORE);
  });

  it('holds each member the import changes, and the stored value of the others', () => {
    expect(
      signInAfter(BEFORE, {
        changes: [
          change('policies', 'signIn.mfa', 'required'),
          change('policies', 'signIn.stepUp.freshSignInSeconds', 60),
        ],
      })
    ).toEqual({
      ...BEFORE,
      mfa: 'required',
      stepUp: { freshSignInSeconds: 60 },
    });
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

describe('where a refused member of a client is in the file (#1511)', () => {
  it.each([
    ['/signInPolicy/methods', 'sign_in_policy/methods'],
    ['/signInPolicy/mfa', 'sign_in_policy/mfa'],
    ['/signInPolicy/passkeyFirst', 'sign_in_policy/passkey_first'],
    [
      '/signInPolicy/stepUp/freshSignInSeconds',
      'sign_in_policy/step_up/fresh_sign_in_seconds',
    ],
    ['/redirectUris/1', 'redirect_uris/1'],
  ])('names %s by the member the file has', (pointer, member) => {
    expect(filePointerOf(pointer, 2)).toBe(`/file/clients/2/${member}`);
  });

  it('names the client itself for a member no file has', () => {
    expect(filePointerOf('/developerId', 2)).toBe('/file/clients/2');
  });
});
