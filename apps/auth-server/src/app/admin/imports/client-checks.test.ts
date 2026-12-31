import { realmFileClientSchema } from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { filePointerOf, filePointersOf, signInAfter } from './client-checks';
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

  it('counts an item of a list as the file lists it, not as it is stored (#1851)', () => {
    const pointerOf = filePointersOf(
      realmFileClientSchema.parse({
        client_id: 'app',
        name: 'App',
        grant_types: ['authorization_code'],
        // Stored in code unit order, each once: a, b, c.
        redirect_uris: [
          'https://c.example.com',
          'https://a.example.com',
          'https://c.example.com',
          'https://b.example.com',
        ],
        sign_in_policy: { methods: ['password', 'passkey'] },
      }),
      2
    );
    expect(
      [0, 1, 2, 3].map((item) => pointerOf(`/redirectUris/${item}`))
    ).toEqual([
      '/file/clients/2/redirect_uris/1',
      '/file/clients/2/redirect_uris/3',
      '/file/clients/2/redirect_uris/0',
      // No item is stored there: the pointer as it is.
      '/file/clients/2/redirect_uris/3',
    ]);
    expect(pointerOf('/redirectUris')).toBe('/file/clients/2/redirect_uris');
    expect(pointerOf('/signInPolicy/mfa')).toBe(
      '/file/clients/2/sign_in_policy/mfa'
    );
    expect(pointerOf('/developerId')).toBe('/file/clients/2');
  });
});
