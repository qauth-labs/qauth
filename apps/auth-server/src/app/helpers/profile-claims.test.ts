import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileAttributeRow,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import { describe, expect, it, vi } from 'vitest';

import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import { joinedNameOf } from './account-name';
import {
  displayNameOf,
  PROFILE_SCOPE,
  resolveProfileClaimsForScopes,
} from './profile-claims';

const ADA = { firstName: 'Ada', lastName: 'Lovelace' };
const NAMELESS = { firstName: null, lastName: null };
const REALM = testRealm({ id: 'realm-1' });

const row = (
  source: string,
  value: string,
  key = 'name'
): ProfileAttributeRow => ({
  key,
  source,
  value,
});

describe('joinedNameOf', () => {
  it.each([
    ['both parts', ADA, 'Ada Lovelace'],
    ['the first name only', { firstName: 'Ada', lastName: null }, 'Ada'],
    [
      'the last name only',
      { firstName: undefined, lastName: 'Lovelace' },
      'Lovelace',
    ],
  ])('joins %s', (_label, user, expected) => {
    expect(joinedNameOf(user)).toBe(expected);
  });

  it.each([
    ['both parts null', NAMELESS],
    ['both parts absent', {}],
    ['both parts blank', { firstName: '  ', lastName: '' }],
  ])('returns undefined for %s, never an empty string', (_label, user) => {
    expect(joinedNameOf(user)).toBeUndefined();
  });
});

describe('displayNameOf (#1094)', () => {
  const FIELD: ProfileField = DEFAULT_DISPLAY_NAME_FIELD;

  it('is what the person gave, before the first and last name an admin gave', () => {
    const rows = [
      row('self_reported', 'Countess Ada'),
      row('self_reported', 'Ada', 'nickname'),
    ];
    expect(displayNameOf(ADA, [FIELD], rows)).toBe('Countess Ada');
    expect(displayNameOf(NAMELESS, [FIELD], rows)).toBe('Countess Ada');
  });

  it('is the first and last name where the field holds nothing, or the realm has no such field', () => {
    expect(displayNameOf(ADA, [FIELD], [])).toBe('Ada Lovelace');
    expect(displayNameOf(ADA, [], [row('self_reported', 'Countess Ada')])).toBe(
      'Ada Lovelace'
    );
    expect(displayNameOf(NAMELESS, [FIELD], [])).toBeUndefined();
  });

  it('is an imported value until the field is edited here, and an admin’s where an admin edits it', () => {
    expect(displayNameOf(NAMELESS, [FIELD], [row('imported', 'Ada K.')])).toBe(
      'Ada K.'
    );
    const admins: ProfileField = { ...FIELD, editor: 'admin' };
    const rows = [
      row('self_reported', 'Queen of Everything'),
      row('admin_reported', 'Ada King'),
    ];
    expect(displayNameOf(NAMELESS, [admins], rows)).toBe('Ada King');
    // The person's word from before the admin took the field over is not the admin's.
    expect(displayNameOf(NAMELESS, [admins], rows.slice(0, 1))).toBeUndefined();
  });

  it('is never a value an upstream provider or a wallet sent and nobody confirmed', () => {
    const rows = [
      row('oidc_corp', 'A. Lovelace'),
      row('wallet', 'Augusta Ada King'),
    ];
    expect(displayNameOf(NAMELESS, [FIELD], rows)).toBeUndefined();
  });
});

describe('resolveProfileClaimsForScopes', () => {
  /** A server whose realm has the default profile schema, and whose account holds `rows`. */
  function serverWith(
    rows: ProfileAttributeRow[] = [],
    fields?: ProfileField[]
  ) {
    const listForAccount = vi.fn(async () => rows);
    const server = {
      policyStore: testPolicyStore(
        {},
        fields === undefined ? {} : { userProfile: { fields: fields as never } }
      ),
      repositories: { userAttributes: { listForAccount } },
    };
    return { server: server as never, listForAccount };
  }
  const claims = (
    account: object,
    scopes: Iterable<string>,
    at: ReturnType<typeof serverWith> = serverWith()
  ) =>
    resolveProfileClaimsForScopes(
      at.server,
      REALM,
      { id: 'user-1', ...account },
      scopes
    );

  it('names the profile scope as OIDC Core §5.4 does', () => {
    expect(PROFILE_SCOPE).toBe('profile');
  });

  it('releases name when the profile scope was granted', async () => {
    expect(await claims(ADA, ['openid', 'profile'])).toEqual({
      name: 'Ada Lovelace',
    });
    const own = serverWith([row('self_reported', 'Countess Ada')]);
    expect(await claims(ADA, ['openid', 'profile'], own)).toEqual({
      name: 'Countess Ada',
    });
    expect(own.listForAccount).toHaveBeenCalledWith(REALM.id, 'user-1');
  });

  it('accepts any iterable of scopes, a Set included', async () => {
    expect(await claims(ADA, new Set(['profile']))).toEqual({
      name: 'Ada Lovelace',
    });
  });

  it('reads no attribute in a realm without the field', async () => {
    const at = serverWith([row('self_reported', 'Countess Ada')], []);
    expect(await claims(ADA, ['profile'], at)).toEqual({
      name: 'Ada Lovelace',
    });
    expect(at.listForAccount).not.toHaveBeenCalled();
  });

  it.each([
    ['openid alone', ['openid']],
    ['openid email', ['openid', 'email']],
    ['no scope at all', []],
    // Scope tokens are case-sensitive (RFC 6749 §3.3).
    ['a differently cased scope', ['openid', 'Profile']],
  ])(
    'releases nothing under %s, whatever the user has stored',
    async (_label, scopes) => {
      const at = serverWith([row('self_reported', 'Countess Ada')]);
      const released = await claims(ADA, scopes, at);
      expect(released).toEqual({});
      expect('name' in released).toBe(false);
      expect(at.listForAccount).not.toHaveBeenCalled();
    }
  );

  it('omits name under the profile scope when the user has none stored', async () => {
    const released = await claims(NAMELESS, ['profile']);
    expect(released).toEqual({});
    // Absent, not undefined-valued: spreading the result must add no key.
    expect('name' in released).toBe(false);
  });
});
