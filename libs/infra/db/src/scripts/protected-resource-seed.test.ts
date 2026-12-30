import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import type { ProtectedResourceSettings } from '../lib/repositories/protected-resources.repository';
import { resourceChanges, settingsOf } from './protected-resource-seed';

/**
 * What a `resources` entry of the seed manifest writes and reports (#1087).
 * What it writes against real Postgres is held by
 * `protected-resource-seed.integration.test.ts`.
 */
describe('settingsOf', () => {
  it('writes any_client as an open resource with no list, and a list as it is', () => {
    const scopes = [{ scope: 'files:read', text: { en: 'Read your files' } }];
    expect(
      settingsOf({
        resource: 'https://r.example',
        scopes,
        clients: 'any_client',
      })
    ).toEqual({
      scopes: [
        {
          scope: 'files:read',
          text: { en: 'Read your files' },
          sensitive: false,
        },
      ],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
    });
    expect(
      settingsOf({ resource: 'https://r.example', scopes, clients: ['app'] })
    ).toMatchObject({
      anyClient: false,
      clientIds: ['app'],
    });
  });

  it("writes the entry's access-token algorithm, and the realm's own when it names none (#1177)", () => {
    const scopes = [{ scope: 'files:read', text: { en: 'Read your files' } }];
    expect(
      settingsOf({
        resource: 'https://r.example',
        scopes,
        clients: 'any_client',
        access_token_signing_alg: 'RS256',
      }).accessTokenSigningAlg
    ).toBe('RS256');
    expect(
      settingsOf({
        resource: 'https://r.example',
        scopes,
        clients: 'any_client',
      }).accessTokenSigningAlg
    ).toBeNull();
  });
});

describe('resourceChanges', () => {
  const before: ProtectedResourceSettings = {
    scopes: [
      {
        scope: 'files:read',
        text: { en: 'Read', tr: 'Oku' },
        sensitive: false,
      },
      { scope: 'files:write', text: { en: 'Write' }, sensitive: true },
    ],
    anyClient: false,
    clientIds: ['b', 'a'],
    accessTokenSigningAlg: null,
  };

  it('names nothing when the entry holds what is stored, whatever the order of its texts', () => {
    const same: ProtectedResourceSettings = {
      ...before,
      scopes: [
        {
          scope: 'files:read',
          text: { tr: 'Oku', en: 'Read' },
          sensitive: false,
        },
        defined(before.scopes[1]),
      ],
      clientIds: ['a', 'b'],
    };
    expect(resourceChanges(before, same)).toEqual([]);
  });

  it('names every scope added, changed or removed, and a widening of who may ask', () => {
    const after: ProtectedResourceSettings = {
      scopes: [
        {
          scope: 'files:read',
          text: { en: 'Read your files' },
          sensitive: false,
        },
        { scope: 'files:share', text: { en: 'Share' }, sensitive: false },
      ],
      anyClient: true,
      clientIds: [],
      accessTokenSigningAlg: null,
    };
    expect(resourceChanges(before, after)).toEqual([
      'scope changed: files:read',
      'scope added: files:share',
      'scope removed: files:write',
      'open to: a, b -> any client',
    ]);
  });

  it('names a change of who may ask that reads like the words for it', () => {
    const open: ProtectedResourceSettings = {
      ...before,
      anyClient: true,
      clientIds: [],
    };
    const named: ProtectedResourceSettings = {
      ...before,
      clientIds: ['any client'],
    };
    expect(resourceChanges(open, named)).toEqual([
      'open to: any client -> any client',
    ]);
    const joined: ProtectedResourceSettings = {
      ...before,
      clientIds: ['a, b'],
    };
    expect(resourceChanges(before, joined)).toEqual(['open to: a, b -> a, b']);
  });

  it('names every scope and who may ask for a new registration', () => {
    expect(resourceChanges(undefined, before)).toEqual([
      'scope added: files:read',
      'scope added: files:write',
      'open to: a, b',
    ]);
  });

  it('names the access-token algorithm a registration asks for, and each change of it (#1177)', () => {
    const rsa: ProtectedResourceSettings = {
      ...before,
      accessTokenSigningAlg: 'RS256',
    };
    expect(resourceChanges(undefined, rsa)).toEqual([
      'scope added: files:read',
      'scope added: files:write',
      'open to: a, b',
      'access tokens: RS256',
    ]);
    expect(resourceChanges(before, rsa)).toEqual([
      "access tokens: the realm's own algorithm -> RS256",
    ]);
    expect(resourceChanges(rsa, before)).toEqual([
      "access tokens: RS256 -> the realm's own algorithm",
    ]);
    expect(resourceChanges(rsa, { ...rsa })).toEqual([]);
  });

  it('names a name or a status only when the entry states it, and keeps a stored one otherwise (#605)', () => {
    const stored: ProtectedResourceSettings = {
      ...before,
      name: 'Files',
      status: 'disabled',
    };
    expect(resourceChanges(stored, { ...before })).toEqual([]);
    expect(
      resourceChanges(stored, { ...before, name: 'Files', status: 'disabled' })
    ).toEqual([]);
    expect(
      resourceChanges(stored, { ...before, name: 'Drive', status: 'approved' })
    ).toEqual(['name: Files -> Drive', 'status: disabled -> approved']);
    expect(
      resourceChanges(undefined, {
        ...before,
        name: 'Files',
        status: 'pending',
      })
    ).toEqual([
      'scope added: files:read',
      'scope added: files:write',
      'open to: a, b',
      'name: Files',
      'status: pending',
    ]);
  });
});
