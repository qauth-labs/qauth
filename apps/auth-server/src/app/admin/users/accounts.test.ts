import { describe, expect, it } from 'vitest';

import {
  type AccountState,
  accountStateVersion,
  adminUserCredentialSchema,
  adminUsersOf,
  contactAddressOf,
  type ReadAccount,
  readAccount,
} from './accounts';

/**
 * The contact address the admin API reads of an account (ADR-020 §3), by
 * the rule the account API's `users_own_contact_address` keeps (#690): the
 * password's address, else the address of its set-up or reset link, else
 * the self-reported `email` attribute the person proved with a mailed code.
 * The rows come from fakes of the repositories `readAccount` reads.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const USER = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71';
const CREATED = Date.UTC(2026, 10, 1);

const PASSWORD_CREDENTIAL = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e74';

interface Rows {
  readonly password?: string;
  /** The format of its password's hash, while it is an imported one (#1342). */
  readonly importedFormat?: string;
  readonly invitation?: string | null;
  readonly attributes?: readonly {
    key: string;
    source: string;
    value: string;
    verified: boolean;
    expiresAt: number | null;
  }[];
}

const USER_ROW = {
  id: USER,
  realmId: REALM,
  enabled: true,
  firstName: 'Ada',
  lastName: 'Lovelace',
  isServiceAccount: false,
  operatorVerifiedAt: null,
  notValidBefore: null,
  createdAt: CREATED,
  updatedAt: CREATED,
  lastLoginAt: null,
};

/** The repositories the reads use, over an account that holds `rows`. */
function serverOf(rows: Rows) {
  return {
    repositories: {
      users: {
        findById: async () => USER_ROW,
        findInvitations: async () =>
          rows.invitation === undefined
            ? []
            : [
                {
                  userId: USER,
                  address: rows.invitation,
                  delivery: rows.invitation === null ? 'copy' : 'mail',
                  createdAt: CREATED,
                  expiresAt: CREATED + 86_400_000,
                  usedAt: CREATED + 1_000,
                },
              ],
      },
      userCredentials: {
        listSummariesByUserIds: async () => [
          rows.password === undefined
            ? {
                id: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e73',
                userId: USER,
                providerType: 'webauthn',
                isPrimary: true,
                disabledAt: null,
                createdAt: CREATED,
                identifier: 'cGFzc2tleQ',
              }
            : {
                id: PASSWORD_CREDENTIAL,
                userId: USER,
                providerType: 'password',
                isPrimary: true,
                disabledAt: null,
                createdAt: CREATED,
                identifier: rows.password,
              },
        ],
        findImportedHashFormats: async () =>
          new Map(
            rows.importedFormat === undefined
              ? []
              : [[PASSWORD_CREDENTIAL, rows.importedFormat]]
          ),
      },
      serviceAccounts: { findByUser: async () => undefined },
      adminGrants: { listByUser: async () => [] },
      userRecoveryCodes: { currentSet: async () => undefined },
      userAttributes: {
        listForAccount: async () => (rows.attributes ?? []).map((row) => row),
      },
    },
  } as never;
}

const readOf = (rows: Rows): Promise<ReadAccount> =>
  readAccount(serverOf(rows), REALM, USER);

/** The state `readAccount` builds of an account that holds `rows`. */
const stateOf = async (rows: Rows): Promise<AccountState> =>
  (await readOf(rows)).state;

const PROVED = {
  key: 'email',
  source: 'self_reported',
  value: 'proved@example.com',
  verified: true,
  expiresAt: null,
};

describe('the contact address the admin API reads (ADR-020 §3, #690)', () => {
  it('is the password’s address for an account with one, whatever else it holds', async () => {
    const state = await stateOf({
      password: 'ada@example.com',
      invitation: 'link@example.com',
      attributes: [PROVED],
    });
    expect(contactAddressOf(state)).toBe('ada@example.com');
    // The proved address is no part of a password account's state.
    expect(state).not.toHaveProperty('provedAddress');
  });

  it('is the link’s address for an account without a password, before the address the person proved', async () => {
    expect(
      contactAddressOf(
        await stateOf({ invitation: 'link@example.com', attributes: [PROVED] })
      )
    ).toBe('link@example.com');
  });

  it('is the address the person proved once no link names one', async () => {
    expect(contactAddressOf(await stateOf({ attributes: [PROVED] }))).toBe(
      'proved@example.com'
    );
    // A link copied to pass on names no address.
    expect(
      contactAddressOf(
        await stateOf({ invitation: null, attributes: [PROVED] })
      )
    ).toBe('proved@example.com');
  });

  it('takes no address the person did not prove, nor one that expired, nor another source’s', async () => {
    for (const attribute of [
      { ...PROVED, verified: false },
      { ...PROVED, expiresAt: Date.now() - 1_000 },
      { ...PROVED, source: 'admin_reported' },
      { ...PROVED, key: 'phone_number' },
    ]) {
      const state = await stateOf({ attributes: [attribute] });
      expect(contactAddressOf(state), JSON.stringify(attribute)).toBeNull();
      expect(state).not.toHaveProperty('provedAddress');
    }
  });

  it('leaves the version of an account without a proved address as it was', async () => {
    const without = await stateOf({ invitation: 'link@example.com' });
    const withProved = await stateOf({
      invitation: 'link@example.com',
      attributes: [PROVED],
    });
    expect(accountStateVersion(withProved)).not.toBe(
      accountStateVersion(without)
    );
    const rest: Record<string, unknown> = { ...withProved };
    delete rest['provedAddress'];
    expect(accountStateVersion(rest as unknown as AccountState)).toBe(
      accountStateVersion(without)
    );
  });
});

describe('the imported password hash the admin API reads (#1342)', () => {
  const imported = {
    password: 'ada@example.com',
    importedFormat: 'pbkdf2-sha256',
  };

  it('is named by its format on the password, in the list and in the read', async () => {
    const { user } = await readOf(imported);
    const [listed] = await adminUsersOf(serverOf(imported), REALM, [
      USER_ROW as never,
    ]);
    for (const account of [user, listed]) {
      expect(account?.credentials).toEqual([
        expect.objectContaining({
          id: PASSWORD_CREDENTIAL,
          type: 'password',
          importedHashFormat: 'pbkdf2-sha256',
        }),
      ]);
      expect(
        adminUserCredentialSchema.safeParse(account?.credentials[0]).success
      ).toBe(true);
    }
  });

  it('is null once a sign-in replaced it, and for a credential of another type', async () => {
    for (const rows of [{ password: 'ada@example.com' }, {}]) {
      const { user } = await readOf(rows);
      expect(user.credentials).toEqual([
        expect.objectContaining({ importedHashFormat: null }),
      ]);
    }
  });

  it('is no part of the account’s version: a sign-in must not refuse an admin’s change', async () => {
    expect(accountStateVersion(await stateOf(imported))).toBe(
      accountStateVersion(await stateOf({ password: 'ada@example.com' }))
    );
  });
});
