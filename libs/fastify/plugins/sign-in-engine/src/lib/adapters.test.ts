import { createHmac, hkdfSync } from 'node:crypto';

import {
  createSignInEngine,
  type SignInAuditRecord,
} from '@qauth-labs/server-sign-in-engine';
import {
  FakeDirectory,
  fakeIdentifierDigest,
  FakePasswords,
  FakePolicy,
  passwordAccount,
} from '@qauth-labs/server-sign-in-engine/src/testing/fakes';
import { STEP_URNS } from '@qauth-labs/server-step-grammar';
import { getEventType } from '@qauth-labs/shared-events';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  type AccountDirectoryRepositories,
  createRepositoryAccountDirectory,
} from './account-directory';
import {
  type AddressVerifierRepositories,
  createRepositoryAddressVerifier,
} from './address-verifier';
import { signInAuditEvent, WRONG_TOTP_CODE } from './audit-events';
import {
  type BreachCheckResult,
  createRealmBreachCheck,
} from './breached-passwords';
import { signInEnginePlugin } from './fastify-plugin-sign-in-engine';
import {
  createCookieSecretEmailCodeDigest,
  createCookieSecretIdentifierDigest,
  createDerivedKeyEmailCodeDigest,
  createDerivedKeyIdentifierDigest,
  EMAIL_CODE_HMAC_LABEL,
  END_USER_IP_HMAC_LABEL,
  IDENTIFIER_HMAC_LABEL,
} from './identifier-digest';
import {
  createRepositoryPasswordUpdates,
  type PasswordUpdateRepositories,
  type ReplacedPassword,
} from './password-updates';
import { createArgon2PasswordVerifier } from './password-verifier';

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const OTHER_REALM = '0199fa20-0000-7000-8000-00000000bbbb';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const IDENTIFIER = 'alice@example.com';

function stubStores(
  overrides: Partial<{
    credential: Record<string, unknown> | undefined;
    user:
      | {
          id: string;
          enabled: boolean;
          operatorVerifiedAt?: number | null;
          claimedAt?: number | null;
        }
      | undefined;
    passkeys: {
      realmId: string;
      disabledAt?: number | null;
      newUntil?: number | null;
    }[];
    upstreams: Record<string, unknown>[];
    grants: unknown[];
    disabledAt: number | null;
    actions: string[];
    /** The `source` of each row of `actions`, by index; `admin` where none is named. */
    actionSources: string[];
    /** Whether the password credential created the account (#641); it did when absent. */
    primary: boolean;
  }> = {}
) {
  const state = {
    credential: { password_hash: 'hash', email_verified: true } as
      | Record<string, unknown>
      | undefined,
    primary: true,
    user: { id: USER, enabled: true } as
      | {
          id: string;
          enabled: boolean;
          operatorVerifiedAt?: number | null;
          claimedAt?: number | null;
        }
      | undefined,
    passkeys: [] as {
      realmId: string;
      disabledAt?: number | null;
      newUntil?: number | null;
    }[],
    upstreams: [] as Record<string, unknown>[],
    grants: [] as unknown[],
    disabledAt: null as number | null,
    actions: [] as string[],
    actionSources: [] as string[],
    ...overrides,
  };
  const calls: string[] = [];
  const repos: AccountDirectoryRepositories = {
    userCredentials: {
      findByRealmProviderSub: async (realmId, providerType, externalSub) => {
        calls.push(`credential:${realmId}:${providerType}:${externalSub}`);
        return state.credential === undefined
          ? undefined
          : {
              id: 'cred-1',
              userId: USER,
              realmId,
              providerType,
              credentialData: state.credential,
              disabledAt: state.disabledAt,
              isPrimary: state.primary,
            };
      },
      findAllByUserId: async (userId) => {
        calls.push(`all:${userId}`);
        return [
          ...(state.credential === undefined
            ? []
            : [
                {
                  id: 'cred-1',
                  userId,
                  realmId: REALM,
                  providerType: 'password',
                  externalSub: IDENTIFIER,
                  credentialData: state.credential,
                  disabledAt: state.disabledAt,
                },
              ]),
          ...state.passkeys.map((passkey, index) => ({
            id: `passkey-${index}`,
            userId,
            realmId: passkey.realmId,
            providerType: 'webauthn',
            credentialData: {},
            disabledAt: passkey.disabledAt ?? null,
            newUntil: passkey.newUntil ?? null,
          })),
          ...state.upstreams.map((upstream, index) => ({
            id: `upstream-${index}`,
            userId,
            realmId: REALM,
            providerType: 'oidc_corp',
            credentialData: upstream,
            disabledAt: null,
          })),
        ];
      },
    },
    users: {
      findById: async (realmId, id) => {
        calls.push(`user:${realmId}:${id}`);
        return state.user;
      },
    },
    adminGrants: {
      listLive: async (realmId, userId) => {
        calls.push(`grants:${realmId}:${userId}`);
        return state.grants;
      },
    },
    userRequiredActions: {
      listForUser: async (realmId, userId) => {
        calls.push(`actions:${realmId}:${userId}`);
        return state.actions.map((action, index) => ({
          action,
          source: state.actionSources[index] ?? 'admin',
        }));
      },
    },
  };
  return { repos, calls };
}

const log = () => ({
  error: vi.fn<(details: Record<string, unknown>, message: string) => void>(),
});

describe('the repository account directory', () => {
  it('names no account when the identifier has no password credential in the realm', async () => {
    const { repos, calls } = stubStores({ credential: undefined });
    const directory = createRepositoryAccountDirectory(repos, log());
    expect(await directory.findByIdentifier(REALM, IDENTIFIER)).toBeNull();
    expect(calls).toEqual([`credential:${REALM}:password:${IDENTIFIER}`]);
  });

  it('reads only the credential and the user before the password is checked', async () => {
    const { repos, calls } = stubStores({
      passkeys: [{ realmId: REALM }],
      grants: [{}],
    });
    const directory = createRepositoryAccountDirectory(repos, log());
    expect(await directory.findByIdentifier(REALM, IDENTIFIER)).toEqual({
      userId: USER,
      enabled: true,
      verified: true,
      addressProved: true,
      unclaimed: false,
      password: { disabled: false, hash: 'hash' },
    });
    expect(calls).toEqual([
      `credential:${REALM}:password:${IDENTIFIER}`,
      `user:${REALM}:${USER}`,
    ]);
  });

  it('reads every factor and the admin grants of the user a factor proved', async () => {
    const { repos } = stubStores({
      passkeys: [{ realmId: REALM }, { realmId: OTHER_REALM }],
      grants: [{ grant: {} }],
    });
    const directory = createRepositoryAccountDirectory(repos, log());
    expect(await directory.findByUserId(REALM, USER)).toEqual({
      userId: USER,
      enabled: true,
      admin: true,
      verified: true,
      addressProved: true,
      // A passkey of another realm's row is not this account's.
      factors: [
        { type: 'password', disabled: false },
        { type: 'passkey', disabled: false, credentialId: 'passkey-0' },
      ],
      requiredActions: [],
      // The address a sign-in a passkey proved goes on with (#651).
      identifier: IDENTIFIER,
    });
    const { repos: none } = stubStores({ user: undefined });
    expect(
      await createRepositoryAccountDirectory(none, log()).findByUserId(
        REALM,
        USER
      )
    ).toBeNull();
  });

  it('names each passkey, with the end of its window while it has one (#1064)', async () => {
    const { repos } = stubStores({
      passkeys: [
        { realmId: REALM, newUntil: 1_800_000_000_000 },
        { realmId: REALM },
      ],
    });
    const account = await createRepositoryAccountDirectory(
      repos,
      log()
    ).findByUserId(REALM, USER);
    expect(
      account?.factors.filter((factor) => factor.type === 'passkey')
    ).toEqual([
      {
        type: 'passkey',
        disabled: false,
        credentialId: 'passkey-0',
        newUntil: 1_800_000_000_000,
      },
      { type: 'passkey', disabled: false, credentialId: 'passkey-1' },
    ]);
  });

  it('reads the pending required actions of the proved account (#635)', async () => {
    const { repos, calls } = stubStores({
      actions: [
        'update_password',
        'setup_mfa',
        'no_such_action',
        'update_password',
      ],
    });
    const errors = log();
    const account = await createRepositoryAccountDirectory(
      repos,
      errors
    ).findByUserId(REALM, USER);
    expect(account?.requiredActions).toEqual(['update_password', 'setup_mfa']);
    expect(calls).toContain(`actions:${REALM}:${USER}`);
    // An action the engine does not know is reported, never a reason to drop the others.
    expect(errors.error).toHaveBeenCalledWith(
      { userId: USER },
      'unknown required action on a user'
    );
    // None is read before a factor proved the account.
    const before = stubStores({ actions: ['update_password'] });
    await createRepositoryAccountDirectory(
      before.repos,
      log()
    ).findByIdentifier(REALM, IDENTIFIER);
    expect(before.calls.some((call) => call.startsWith('actions:'))).toBe(
      false
    );
  });

  it('names who asked for the password update, from its first row (#645)', async () => {
    const read = async (actions: string[], actionSources: string[]) =>
      createRepositoryAccountDirectory(
        stubStores({ actions, actionSources }).repos,
        log()
      ).findByUserId(REALM, USER);
    expect(
      (await read(['update_password'], ['user_report']))?.updatePasswordSource
    ).toBe('user_report');
    expect(
      (await read(['setup_mfa', 'update_password'], ['user_report', 'admin']))
        ?.updatePasswordSource
    ).toBe('admin');
    // A source the engine does not know names none; the action still counts.
    const unknown = await read(['update_password'], ['someone_else']);
    expect(unknown?.requiredActions).toEqual(['update_password']);
    expect(unknown).not.toHaveProperty('updatePasswordSource');
    // No update asked for: no source.
    expect(await read(['setup_mfa'], ['admin'])).not.toHaveProperty(
      'updatePasswordSource'
    );
  });

  it('reads the proved account as unverified while its password credential is (#638)', async () => {
    const unverified = stubStores({
      credential: { password_hash: 'hash', email_verified: false },
    });
    expect(
      await createRepositoryAccountDirectory(
        unverified.repos,
        log()
      ).findByUserId(REALM, USER)
    ).toMatchObject({ verified: false });
    const unreadable = stubStores({ credential: { password_hash: 42 } });
    expect(
      await createRepositoryAccountDirectory(
        unreadable.repos,
        log()
      ).findByUserId(REALM, USER)
    ).toMatchObject({ verified: false });
    // A passkey-only account has no address to prove.
    const passkeyOnly = stubStores({
      credential: undefined,
      passkeys: [{ realmId: REALM }],
    });
    expect(
      await createRepositoryAccountDirectory(
        passkeyOnly.repos,
        log()
      ).findByUserId(REALM, USER)
    ).toMatchObject({ verified: true });
  });

  it('reads an account an operator verified as verified, its unconfirmed address as unproved (#1052)', async () => {
    const operatorVerified = stubStores({
      credential: { password_hash: 'hash', email_verified: false },
      user: { id: USER, enabled: true, operatorVerifiedAt: 1_800_000_000_000 },
    });
    const directory = createRepositoryAccountDirectory(
      operatorVerified.repos,
      log()
    );
    // The gate reads `verified`; a reset reads `addressProved`.
    expect(await directory.findByIdentifier(REALM, IDENTIFIER)).toMatchObject({
      verified: true,
      addressProved: false,
    });
    expect(await directory.findByUserId(REALM, USER)).toMatchObject({
      verified: true,
      addressProved: false,
    });
  });

  it('reads an account its password created, neither its address nor itself verified, as unclaimed (#641)', async () => {
    const read = async (overrides: Parameters<typeof stubStores>[0]) =>
      createRepositoryAccountDirectory(
        stubStores(overrides).repos,
        log()
      ).findByIdentifier(REALM, IDENTIFIER);
    const unproved = { password_hash: 'hash', email_verified: false };
    expect(await read({ credential: unproved })).toMatchObject({
      verified: false,
      unclaimed: true,
    });
    // Its address proved, an operator's verification, a password added to an
    // account something else created, or data that cannot be read: never.
    expect(await read({})).toMatchObject({ unclaimed: false });
    expect(
      await read({
        credential: unproved,
        user: {
          id: USER,
          enabled: true,
          operatorVerifiedAt: 1_800_000_000_000,
        },
      })
    ).toMatchObject({ unclaimed: false });
    // An address proved before an admin changed it: a reset does not reach it,
    // and no mailbox ends it.
    expect(
      await read({
        credential: unproved,
        user: { id: USER, enabled: true, claimedAt: 1_800_000_000_000 },
      })
    ).toMatchObject({
      verified: false,
      addressProved: false,
      unclaimed: false,
    });
    expect(await read({ credential: unproved, primary: false })).toMatchObject({
      verified: false,
      unclaimed: false,
    });
    expect(await read({ credential: { password_hash: 42 } })).toMatchObject({
      unclaimed: false,
    });
  });

  it("reads an upstream provider's account as its credential's verified says (#639)", async () => {
    const read = async (upstream: Record<string, unknown>) =>
      createRepositoryAccountDirectory(
        stubStores({ credential: undefined, upstreams: [upstream] }).repos,
        log()
      ).findByUserId(REALM, USER);
    expect(
      await read({
        kind: 'upstream',
        iss: 'https://idp.example',
        verified: true,
      })
    ).toMatchObject({ verified: true, factors: [] });
    expect(await read({ kind: 'upstream', verified: false })).toMatchObject({
      verified: false,
    });
    // Malformed: not verified.
    expect(await read({ kind: 'upstream' })).toMatchObject({ verified: false });
  });

  it('reports a disabled, unverified account as such', async () => {
    const { repos } = stubStores({
      credential: { password_hash: 'hash', email_verified: false },
      user: { id: USER, enabled: false },
    });
    expect(
      await createRepositoryAccountDirectory(repos, log()).findByIdentifier(
        REALM,
        IDENTIFIER
      )
    ).toMatchObject({ enabled: false, verified: false });
  });

  it("carries the credential's normalisation marker to the password step (#634)", async () => {
    const { repos } = stubStores({
      credential: {
        password_hash: 'hash',
        email_verified: true,
        password_normalization: 'nfc',
      },
    });
    expect(
      await createRepositoryAccountDirectory(repos, log()).findByIdentifier(
        REALM,
        IDENTIFIER
      )
    ).toMatchObject({
      password: { disabled: false, hash: 'hash', normalization: 'nfc' },
    });

    // A credential from before the marker has none.
    const { repos: legacy } = stubStores({});
    const account = await createRepositoryAccountDirectory(
      legacy,
      log()
    ).findByIdentifier(REALM, IDENTIFIER);
    expect(account?.password).not.toHaveProperty('normalization');
  });

  it('gives an unreadable credential no hash, and logs it without its data', async () => {
    const { repos } = stubStores({ credential: { password_hash: 42 } });
    const logger = log();
    const account = await createRepositoryAccountDirectory(
      repos,
      logger
    ).findByIdentifier(REALM, IDENTIFIER);
    expect(account).toMatchObject({
      verified: false,
      password: { disabled: false, hash: null },
    });
    expect(logger.error).toHaveBeenCalledWith(
      { credentialId: 'cred-1' },
      expect.any(String)
    );
  });

  it('ignores a disabled mark while the hard action is unarmed, and says so', async () => {
    const { repos } = stubStores({ disabledAt: 1_793_491_200_000 });
    const armed = vi.fn(async () => false);
    const directory = createRepositoryAccountDirectory(repos, log(), {
      hardActionArmed: armed,
    });
    expect(await directory.findByIdentifier(REALM, IDENTIFIER)).toMatchObject({
      password: { disabled: false, hash: 'hash', ignoredMark: true },
    });
    expect(armed).toHaveBeenCalledWith(REALM);
    expect(await directory.findByUserId(REALM, USER)).toMatchObject({
      factors: [{ type: 'password', disabled: false }],
    });
    // With no arming at all, never armed.
    expect(
      await createRepositoryAccountDirectory(repos, log()).findByIdentifier(
        REALM,
        IDENTIFIER
      )
    ).toMatchObject({ password: { disabled: false, ignoredMark: true } });
  });

  it('honours a passkey’s mark whatever the arming: its assertions are refused (#651)', async () => {
    const { repos } = stubStores({
      passkeys: [{ realmId: REALM, disabledAt: 1 }],
    });
    const armed = vi.fn(async () => false);
    const directory = createRepositoryAccountDirectory(repos, log(), {
      hardActionArmed: armed,
    });
    expect(await directory.findByUserId(REALM, USER)).toMatchObject({
      factors: [
        { type: 'password', disabled: false },
        { type: 'passkey', disabled: true },
      ],
    });
    // The arming is the password ladder's: an unmarked password asks nothing.
    expect(armed).not.toHaveBeenCalled();
  });

  it('names no identifier for an account with no password credential (#651)', async () => {
    const { repos } = stubStores({
      credential: undefined,
      passkeys: [{ realmId: REALM }],
    });
    const account = await createRepositoryAccountDirectory(
      repos,
      log()
    ).findByUserId(REALM, USER);
    expect(account).not.toHaveProperty('identifier');
  });

  it('makes a marked credential unusable while armed, and still bound', async () => {
    const { repos } = stubStores({
      disabledAt: 1_793_491_200_000,
      passkeys: [{ realmId: REALM }, { realmId: REALM, disabledAt: 1 }],
    });
    const directory = createRepositoryAccountDirectory(repos, log(), {
      hardActionArmed: async () => true,
    });
    const candidate = await directory.findByIdentifier(REALM, IDENTIFIER);
    expect(candidate?.password).toEqual({ disabled: true, hash: 'hash' });
    expect(await directory.findByUserId(REALM, USER)).toMatchObject({
      factors: [
        { type: 'password', disabled: true },
        { type: 'passkey', disabled: false },
        { type: 'passkey', disabled: true },
      ],
    });
  });

  it('asks whether the hard action is armed only for a marked credential, and fails closed', async () => {
    const armed = vi.fn(async () => {
      throw new Error('settings unreadable');
    });
    const { repos } = stubStores();
    await createRepositoryAccountDirectory(repos, log(), {
      hardActionArmed: armed,
    }).findByIdentifier(REALM, IDENTIFIER);
    expect(armed).not.toHaveBeenCalled();
    const { repos: marked } = stubStores({ disabledAt: 1 });
    await expect(
      createRepositoryAccountDirectory(marked, log(), {
        hardActionArmed: armed,
      }).findByIdentifier(REALM, IDENTIFIER)
    ).rejects.toThrow('settings unreadable');
  });

  it('names no account for a credential without a users row', async () => {
    const { repos } = stubStores({ user: undefined });
    const logger = log();
    expect(
      await createRepositoryAccountDirectory(repos, logger).findByIdentifier(
        REALM,
        IDENTIFIER
      )
    ).toBeNull();
    expect(logger.error).toHaveBeenCalledWith(
      { credentialId: 'cred-1' },
      expect.any(String)
    );
  });
});

describe('the Argon2id password verifier', () => {
  function hasher() {
    return {
      hashPassword: vi.fn(async (password: string) => `hash:${password}`),
      verifyPassword: vi.fn(
        async (hash: string, plain: string) => hash === `hash:${plain}`
      ),
    };
  }

  it('verifies against the stored hash', async () => {
    const argon = hasher();
    const verifier = createArgon2PasswordVerifier(argon, log());
    expect(await verifier.verify('hash:right', 'right')).toBe(true);
    expect(await verifier.verify('hash:right', 'wrong')).toBe(false);
  });

  it('runs one verification against a dummy hash it made once, of a secret nobody holds', async () => {
    const argon = hasher();
    const verifier = createArgon2PasswordVerifier(argon, log());
    await verifier.verifyDecoy('guess-1');
    await verifier.verifyDecoy('guess-2');
    expect(argon.hashPassword).toHaveBeenCalledTimes(1);
    const [secret] = defined(argon.hashPassword.mock.calls[0]);
    expect(secret).toMatch(/^[0-9a-f]{64}$/);
    expect(argon.verifyPassword.mock.calls).toEqual([
      [`hash:${secret}`, 'guess-1', { queue: 'sign_in' }],
      [`hash:${secret}`, 'guess-2', { queue: 'sign_in' }],
    ]);
  });

  it('fails alike for an account and for none when the sign-in queue is full', async () => {
    const argon = hasher();
    const verifier = createArgon2PasswordVerifier(argon, log());
    await verifier.verify('hash:right', 'right');
    expect(argon.verifyPassword).toHaveBeenLastCalledWith(
      'hash:right',
      'right',
      {
        queue: 'sign_in',
      }
    );
    const full = Object.assign(new Error('The Argon2 queue is full'), {
      name: 'Argon2QueueFullError',
    });
    argon.verifyPassword.mockRejectedValue(full);
    const busy = { name: 'PasswordCheckBusyError', cause: full };
    await expect(verifier.verify('hash:right', 'right')).rejects.toMatchObject(
      busy
    );
    await expect(verifier.verifyDecoy('guess')).rejects.toMatchObject(busy);
    // Any other failure stays what it is.
    const broken = new Error('argon2 failed');
    argon.verifyPassword.mockRejectedValue(broken);
    await expect(verifier.verify('hash:right', 'right')).rejects.toBe(broken);
  });

  it('swallows a failure to make the dummy hash, and still spends one Argon2id computation on that miss', async () => {
    const argon = hasher();
    argon.hashPassword.mockRejectedValueOnce(new Error('argon2 failed'));
    const logger = log();
    const verifier = createArgon2PasswordVerifier(argon, logger);
    await expect(verifier.verifyDecoy('guess')).resolves.toBeUndefined();
    expect(logger.error).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(logger.error.mock.calls)).not.toContain('guess');
    // The miss made a new dummy hash in place of the verification it owed.
    expect(argon.hashPassword).toHaveBeenCalledTimes(2);
    expect(argon.verifyPassword).not.toHaveBeenCalled();
    // The next miss verifies against it, making none.
    await verifier.verifyDecoy('guess');
    expect(argon.hashPassword).toHaveBeenCalledTimes(2);
    expect(argon.verifyPassword).toHaveBeenCalledTimes(1);
  });

  it('logs a second failure to make the dummy hash, and tries again on the next miss', async () => {
    const argon = hasher();
    argon.hashPassword.mockRejectedValueOnce(new Error('argon2 failed'));
    argon.hashPassword.mockRejectedValueOnce(new Error('argon2 failed again'));
    const logger = log();
    const verifier = createArgon2PasswordVerifier(argon, logger);
    await expect(verifier.verifyDecoy('guess')).resolves.toBeUndefined();
    expect(logger.error).toHaveBeenCalledTimes(2);
    await verifier.verifyDecoy('guess');
    expect(argon.hashPassword).toHaveBeenCalledTimes(3);
    expect(argon.verifyPassword).toHaveBeenCalledTimes(1);
  });

  it('fails the dummy verification as the real one fails, so an outage tells no account apart', async () => {
    const argon = hasher();
    argon.verifyPassword.mockRejectedValue(new Error('thread pool gone'));
    const verifier = createArgon2PasswordVerifier(argon, log());
    await expect(verifier.verify('hash:x', 'x')).rejects.toThrow(
      'thread pool gone'
    );
    await expect(verifier.verifyDecoy('x')).rejects.toThrow('thread pool gone');
  });
});

describe('the identifier HMAC', () => {
  const secret = Buffer.from('the realm cookie secret, 32 bytes');

  function signer() {
    return {
      getCookieSecrets: vi.fn(async () => ({
        current: { kid: 'cookie-1', secret: Buffer.from(secret) },
        previous: {
          kid: 'cookie-0',
          secret: Buffer.from('the retired cookie secret'),
        },
      })),
    };
  }

  it('is HMAC-SHA-256 under a key derived from the realm cookie secret, over realm and identifier', async () => {
    const source = signer();
    const digest = createCookieSecretIdentifierDigest(source);
    const value = await digest({ realmId: REALM, identifier: IDENTIFIER });
    const key = Buffer.from(
      hkdfSync('sha256', secret, Buffer.alloc(0), IDENTIFIER_HMAC_LABEL, 32)
    );
    expect(value).toBe(
      createHmac('sha256', key)
        .update(`${REALM}\u0000${IDENTIFIER}`)
        .digest('base64url')
    );
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(source.getCookieSecrets).toHaveBeenCalledWith('web', REALM);
    // Both secrets the signer handed over are wiped once used.
    const handed = await defined(source.getCookieSecrets.mock.results[0]).value;
    expect(handed.current.secret.every((byte: number) => byte === 0)).toBe(
      true
    );
    expect(handed.previous.secret.every((byte: number) => byte === 0)).toBe(
      true
    );
  });

  it('is neither a cookie signature under the same secret nor the same in two realms', async () => {
    const digest = createCookieSecretIdentifierDigest(signer());
    const value = await digest({ realmId: REALM, identifier: IDENTIFIER });
    expect(value).not.toBe(
      createHmac('sha256', secret).update(IDENTIFIER).digest('base64url')
    );
    // The key is not the cookie signature of the label under the same secret.
    const signedLabel = createHmac('sha256', secret)
      .update(IDENTIFIER_HMAC_LABEL)
      .digest();
    expect(value).not.toBe(
      createHmac('sha256', signedLabel)
        .update(`${REALM}\u0000${IDENTIFIER}`)
        .digest('base64url')
    );
    expect(
      await digest({ realmId: OTHER_REALM, identifier: IDENTIFIER })
    ).not.toBe(value);
    expect(
      await digest({ realmId: REALM, identifier: 'bob@example.com' })
    ).not.toBe(value);
  });

  it('derives the end-user IP key under a label of its own, as the signer’s local caller', async () => {
    const source = signer();
    const ipDigest = createCookieSecretIdentifierDigest(
      source,
      'local',
      END_USER_IP_HMAC_LABEL
    );
    const value = await ipDigest({ realmId: REALM, identifier: '203.0.113.7' });
    const key = Buffer.from(
      hkdfSync('sha256', secret, Buffer.alloc(0), END_USER_IP_HMAC_LABEL, 32)
    );
    expect(value).toBe(
      createHmac('sha256', key)
        .update(`${REALM}\u0000203.0.113.7`)
        .digest('base64url')
    );
    expect(source.getCookieSecrets).toHaveBeenCalledWith('local', REALM);
    expect(value).not.toBe(
      await createCookieSecretIdentifierDigest(signer())({
        realmId: REALM,
        identifier: '203.0.113.7',
      })
    );
  });
});

describe('the digests over a derived key (#497)', () => {
  const secret = Buffer.from('the realm cookie secret, 32 bytes');
  const cookieSource = () => ({
    getCookieSecrets: vi.fn(async () => ({
      current: { kid: 'cookie-1', secret: Buffer.from(secret) },
      previous: null,
    })),
  });
  const derivedSource = () => {
    const handed: Buffer[] = [];
    return {
      handed,
      derivedKey: vi.fn(async (_realmId: string, label: string) => {
        const key = Buffer.from(
          hkdfSync('sha256', secret, Buffer.alloc(0), label, 32)
        );
        handed.push(key);
        return key;
      }),
    };
  };

  it('equal the digests made from the cookie secret itself, label for label', async () => {
    for (const label of [IDENTIFIER_HMAC_LABEL, END_USER_IP_HMAC_LABEL]) {
      const source = derivedSource();
      const derived = await createDerivedKeyIdentifierDigest(
        source,
        label
      )({
        realmId: REALM,
        identifier: IDENTIFIER,
      });
      expect(derived).toBe(
        await createCookieSecretIdentifierDigest(
          cookieSource(),
          'local',
          label
        )({
          realmId: REALM,
          identifier: IDENTIFIER,
        })
      );
      expect(source.derivedKey).toHaveBeenCalledWith(REALM, label);
      // The key handed over is wiped once used.
      expect(source.handed[0]?.every((byte) => byte === 0)).toBe(true);
    }
    const source = derivedSource();
    const code = { realmId: REALM, salt: 's'.repeat(22), code: '012345' };
    expect(await createDerivedKeyEmailCodeDigest(source)(code)).toBe(
      await createCookieSecretEmailCodeDigest(cookieSource())(code)
    );
    expect(source.derivedKey).toHaveBeenCalledWith(
      REALM,
      EMAIL_CODE_HMAC_LABEL
    );
  });
});

describe('the email-code HMAC (#638)', () => {
  const secret = Buffer.from('the realm cookie secret, 32 bytes');
  const signer = () => ({
    getCookieSecrets: vi.fn(async () => ({
      current: { kid: 'cookie-1', secret: Buffer.from(secret) },
      previous: null,
    })),
  });

  it('is HMAC-SHA-256 under a key of its own label, over realm, salt and code', async () => {
    const source = signer();
    const digest = createCookieSecretEmailCodeDigest(source);
    const value = await digest({
      realmId: REALM,
      salt: 's'.repeat(22),
      code: '012345',
    });
    const key = Buffer.from(
      hkdfSync('sha256', secret, Buffer.alloc(0), EMAIL_CODE_HMAC_LABEL, 32)
    );
    expect(value).toBe(
      createHmac('sha256', key)
        .update(`${REALM}\u0000${'s'.repeat(22)}\u0000012345`)
        .digest('base64url')
    );
    expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(source.getCookieSecrets).toHaveBeenCalledWith('web', REALM);
    const handed = await defined(source.getCookieSecrets.mock.results[0]).value;
    expect(handed.current.secret.every((byte: number) => byte === 0)).toBe(
      true
    );
    // Another salt, another code or another realm is another digest.
    const again = createCookieSecretEmailCodeDigest(signer());
    expect(
      await again({ realmId: REALM, salt: 't'.repeat(22), code: '012345' })
    ).not.toBe(value);
    expect(
      await again({ realmId: REALM, salt: 's'.repeat(22), code: '012346' })
    ).not.toBe(value);
    expect(
      await again({
        realmId: OTHER_REALM,
        salt: 's'.repeat(22),
        code: '012345',
      })
    ).not.toBe(value);
  });
});

describe('the repository address verifier (#638)', () => {
  function stubWrites(
    overrides: Partial<{
      credential: { id: string; userId: string } | undefined;
      user: { id: string; enabled: boolean } | undefined;
      attribute: unknown;
      upstreams: readonly {
        id: string;
        realmId: string;
        credentialData: Record<string, unknown>;
      }[];
      attributes: readonly { attrKey: string; attrValue: string }[];
    }> = {}
  ) {
    const state = {
      credential: { id: 'cred-1', userId: USER } as
        | { id: string; userId: string }
        | undefined,
      user: { id: USER, enabled: true } as
        | { id: string; enabled: boolean }
        | undefined,
      attribute: { verified: true } as unknown,
      upstreams: [
        {
          id: 'up-1',
          realmId: REALM,
          credentialData: { kind: 'upstream', verified: false },
        },
      ] as readonly {
        id: string;
        realmId: string;
        credentialData: Record<string, unknown>;
      }[],
      attributes: [
        { attrKey: 'email', attrValue: 'Alice@Example.com' },
      ] as readonly {
        attrKey: string;
        attrValue: string;
      }[],
      ...overrides,
    };
    const calls: string[] = [];
    const repos: AddressVerifierRepositories<string> = {
      userCredentials: {
        findByRealmProviderSub: async (
          realmId,
          providerType,
          externalSub,
          tx
        ) => {
          calls.push(
            `credential:${realmId}:${providerType}:${externalSub}:${tx}`
          );
          return state.credential;
        },
        setEmailVerified: async (id, tx) => {
          calls.push(`setEmailVerified:${id}:${tx}`);
        },
        findAllByUserIdAndType: async (userId, providerType, tx) => {
          calls.push(`upstreams:${userId}:${providerType}:${tx}`);
          return state.upstreams;
        },
        updateCredentialData: async (id, credentialData, tx) => {
          calls.push(
            `updateCredentialData:${id}:${JSON.stringify(credentialData)}:${tx}`
          );
        },
      },
      users: {
        findById: async (realmId, id, tx) => {
          calls.push(`user:${realmId}:${id}:${tx}`);
          return state.user;
        },
      },
      userAttributes: {
        findByUserIdAndSource: async (userId, source, tx) => {
          calls.push(`attributes:${userId}:${source}:${tx}`);
          return state.attributes;
        },
        setVerified: async (userId, source, attrKey, verified, tx) => {
          calls.push(
            `attribute:${userId}:${source}:${attrKey}:${verified}:${tx}`
          );
          return state.attribute;
        },
        setProved: async (userId, source, attrKey, proof, tx) => {
          calls.push(
            `proved:${userId}:${source}:${attrKey}:${JSON.stringify(proof)}:${tx}`
          );
          return state.attribute;
        },
      },
    };
    const transaction = async <T>(work: (tx: string) => Promise<T>) =>
      work('tx-1');
    const warn = vi.fn();
    return {
      verifier: createRepositoryAddressVerifier(repos, transaction, { warn }),
      calls,
      warn,
    };
  }
  const input = { realmId: REALM, userId: USER, identifier: IDENTIFIER };

  it('marks the credential and the email attribute verified, in one transaction', async () => {
    const { verifier, calls, warn } = stubWrites();
    expect(await verifier.markVerified(input)).toEqual({ kind: 'verified' });
    expect(calls).toEqual([
      `credential:${REALM}:password:${IDENTIFIER}:tx-1`,
      `user:${REALM}:${USER}:tx-1`,
      'setEmailVerified:cred-1:tx-1',
      `attribute:${USER}:self_reported:email:true:tx-1`,
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("writes nothing for another user's address, an unknown one, or a disabled user", async () => {
    for (const [overrides, reason] of [
      [
        { credential: { id: 'cred-2', userId: 'someone-else' } },
        'subject_mismatch',
      ],
      [{ credential: undefined }, 'subject_mismatch'],
      [{ user: undefined }, 'subject_mismatch'],
      [{ user: { id: USER, enabled: false } }, 'account_disabled'],
    ] as const) {
      const { verifier, calls } = stubWrites(overrides);
      expect(await verifier.markVerified(input)).toEqual({
        kind: 'refused',
        reason,
      });
      expect(calls.filter((call) => !/^(credential|user):/.test(call))).toEqual(
        []
      );
    }
  });

  it("marks an upstream provider's credential and its email attribute verified (#639)", async () => {
    const { verifier, calls } = stubWrites();
    expect(
      await verifier.markVerified({ ...input, upstream: 'oidc_corp' })
    ).toEqual({
      kind: 'verified',
    });
    expect(calls).toEqual([
      `upstreams:${USER}:oidc_corp:tx-1`,
      `user:${REALM}:${USER}:tx-1`,
      `attributes:${USER}:oidc_corp:tx-1`,
      'updateCredentialData:up-1:{"kind":"upstream","verified":true}:tx-1',
      `proved:${USER}:oidc_corp:email:{"addressProved":true}:tx-1`,
    ]);
  });

  it("writes nothing for an upstream account whose address is not the provider's, or in another realm (#639)", async () => {
    for (const [overrides, reason] of [
      [
        {
          attributes: [{ attrKey: 'email', attrValue: 'mallory@example.com' }],
        },
        'subject_mismatch',
      ],
      [{ attributes: [] }, 'subject_mismatch'],
      [
        {
          upstreams: [
            {
              id: 'up-1',
              realmId: OTHER_REALM,
              credentialData: { kind: 'upstream', verified: false },
            },
          ],
        },
        'subject_mismatch',
      ],
      [{ user: { id: USER, enabled: false } }, 'account_disabled'],
    ] as const) {
      const { verifier, calls } = stubWrites(overrides);
      expect(
        await verifier.markVerified({ ...input, upstream: 'oidc_corp' })
      ).toEqual({
        kind: 'refused',
        reason,
      });
      expect(
        calls.filter((call) => /^(updateCredentialData|attribute):/.test(call))
      ).toEqual([]);
    }
  });

  it('reports a missing attribute row and verifies all the same', async () => {
    const { verifier, warn } = stubWrites({ attribute: undefined });
    expect(await verifier.markVerified(input)).toEqual({ kind: 'verified' });
    expect(warn).toHaveBeenCalledWith({ userId: USER }, expect.any(String));
  });
});

describe('the realm breach check (#635)', () => {
  it('asks the checker with the realm setting and maps every result', async () => {
    const calls: unknown[] = [];
    const results: BreachCheckResult[] = [
      { kind: 'off' },
      { kind: 'listed', source: 'local' },
      { kind: 'not_listed', source: 'k_anonymity' },
      { kind: 'failed', source: 'k_anonymity', reason: 'lookup_blocked' },
    ];
    let next = 0;
    const check = createRealmBreachCheck({
      checker: {
        check: async (input) => {
          calls.push(input);
          return results[next++] ?? { kind: 'off' };
        },
      },
      settingOf: async (realmId) => ({
        source: 'k_anonymity',
        name: `name-of-${realmId}`,
      }),
    });
    const verdicts = [];
    for (let index = 0; index < results.length; index += 1) {
      verdicts.push(await check.check({ realmId: REALM, password: 'pw' }));
    }
    expect(verdicts).toEqual([
      { kind: 'off' },
      { kind: 'listed' },
      { kind: 'not_listed' },
      { kind: 'failed', failure: 'lookup_blocked' },
    ]);
    expect(calls[0]).toEqual({
      source: 'k_anonymity',
      password: 'pw',
      realm: `name-of-${REALM}`,
    });
  });

  it('throws when the realm cannot be read, which the engine counts as a failed check', async () => {
    const check = createRealmBreachCheck({
      checker: { check: async () => ({ kind: 'off' }) },
      settingOf: async () => {
        throw new Error('no such realm');
      },
    });
    await expect(
      check.check({ realmId: REALM, password: 'pw' })
    ).rejects.toThrow('no such realm');
  });
});

describe('the repository password updates (#635)', () => {
  function stubUpdates(
    overrides: Partial<{
      credential:
        | {
            id: string;
            userId: string;
            credentialData: Record<string, unknown>;
          }
        | undefined;
      user: { id: string; enabled: boolean } | undefined;
      signInStands: () => Promise<boolean>;
    }> = {}
  ) {
    const state = {
      credential: {
        id: 'cred-1',
        userId: USER,
        credentialData: { password_hash: 'old-hash', email_verified: true },
      } as
        | {
            id: string;
            userId: string;
            credentialData: Record<string, unknown>;
          }
        | undefined,
      user: { id: USER, enabled: true } as
        | { id: string; enabled: boolean }
        | undefined,
      ...overrides,
    };
    const calls: string[] = [];
    const written: Record<string, unknown>[] = [];
    const repos: PasswordUpdateRepositories<string> = {
      userCredentials: {
        findByRealmProviderSub: async (
          realmId,
          providerType,
          externalSub,
          tx
        ) => {
          calls.push(
            `credential:${realmId}:${providerType}:${externalSub}:${tx}`
          );
          return state.credential;
        },
        updatePassword: async (
          realmId,
          id,
          data,
          tx,
          { expectedPasswordHash }
        ) => {
          calls.push(`update:${realmId}:${id}:${tx}`);
          if (
            state.credential?.credentialData['password_hash'] !==
            expectedPasswordHash
          ) {
            return undefined;
          }
          written.push(data);
          return { id };
        },
      },
      users: {
        findById: async (realmId, id, tx) => {
          calls.push(`user:${realmId}:${id}:${tx}`);
          return state.user;
        },
        endSetupLink: async (realmId, userId, tx) => {
          calls.push(`link:${realmId}:${userId}:${tx}`);
        },
      },
      userRequiredActions: {
        remove: async (realmId, userId, action, tx) => {
          calls.push(`remove:${realmId}:${userId}:${action}:${tx}`);
          return true;
        },
      },
    };
    const transaction = async <T>(work: (tx: string) => Promise<T>) => {
      const outcome = await work('tx-1');
      calls.push('commit');
      return outcome;
    };
    const hash = vi.fn(async (password: string) => `hash(${password})`);
    const recorded = vi.fn(
      async ({ userId, clientId }: ReplacedPassword, tx: string) => {
        calls.push(`recorded:${userId}:${clientId}:${tx}`);
      }
    );
    const committed = vi.fn(async ({ userId }: ReplacedPassword) => {
      calls.push(`committed:${userId}`);
      return { endedBefore: 1_000 };
    });
    const updates = createRepositoryPasswordUpdates(
      repos,
      transaction,
      {
        minLength: async () => 15,
        check: async ({ password }) => ({
          kind: 'accepted',
          password,
          normalization: 'nfc',
        }),
        hash,
        verify: async (stored, password) => stored === `hash(${password})`,
      },
      {
        signInStands: overrides.signInStands ?? (async () => true),
        recorded,
        committed,
      }
    );
    return { updates, calls, written, hash, recorded, committed, state };
  }
  const input = {
    realmId: REALM,
    clientId: 'native-app',
    userId: USER,
    identifier: IDENTIFIER,
    password: 'a new password of some length',
    normalization: 'nfc' as const,
    startedAt: 500,
  };

  it('writes the new hash, clears the mark and the required action and records it, in one transaction, then tells of it', async () => {
    const { updates, calls, written, hash } = stubUpdates();
    expect(await updates.replace(input)).toEqual({
      kind: 'replaced',
      endedBefore: 1_000,
    });
    expect(hash).toHaveBeenCalledWith(input.password);
    expect(calls).toEqual([
      `credential:${REALM}:password:${IDENTIFIER}:undefined`,
      `credential:${REALM}:password:${IDENTIFIER}:tx-1`,
      `user:${REALM}:${USER}:tx-1`,
      `update:${REALM}:cred-1:tx-1`,
      `remove:${REALM}:${USER}:update_password:tx-1`,
      `link:${REALM}:${USER}:tx-1`,
      `recorded:${USER}:native-app:tx-1`,
      'commit',
      `committed:${USER}`,
    ]);
    expect(written).toEqual([
      {
        password_hash: `hash(${input.password})`,
        email_verified: true,
        password_normalization: 'nfc',
        // When the password was set (#1107).
        password_set_at: expect.any(Number),
      },
    ]);
  });

  it('refuses, writing nothing, when the password changed while the new one was hashed', async () => {
    const { updates, written, hash, state, committed } = stubUpdates();
    hash.mockImplementationOnce(async (password) => {
      state.credential = {
        id: 'cred-1',
        userId: USER,
        credentialData: { password_hash: 'another-hash', email_verified: true },
      };
      return `hash(${password})`;
    });
    expect(await updates.replace(input)).toEqual({
      kind: 'refused',
      reason: 'reset_since',
    });
    expect(written).toEqual([]);
    expect(committed).not.toHaveBeenCalled();
  });

  it('refuses, before any hashing, a sign-in that a change ended', async () => {
    const { updates, written, hash } = stubUpdates({
      signInStands: async () => false,
    });
    expect(await updates.replace(input)).toEqual({
      kind: 'refused',
      reason: 'reset_since',
    });
    expect(hash).not.toHaveBeenCalled();
    expect(written).toEqual([]);
  });

  it("writes nothing for another user's credential, none, or a disabled user", async () => {
    for (const [overrides, reason] of [
      [
        {
          credential: {
            id: 'cred-2',
            userId: 'someone-else',
            credentialData: {},
          },
        },
        'subject_mismatch',
      ],
      [{ credential: undefined }, 'subject_mismatch'],
      [{ user: undefined }, 'subject_mismatch'],
      [{ user: { id: USER, enabled: false } }, 'account_disabled'],
    ] as const) {
      const { updates, written, calls } = stubUpdates(overrides);
      expect(await updates.replace(input)).toEqual({ kind: 'refused', reason });
      expect(written).toEqual([]);
      expect(
        calls.filter((call) => !/^(credential|user):|^commit$/.test(call))
      ).toEqual([]);
    }
  });

  it("knows the password a credential holds, and never another user's", async () => {
    const credentialData = {
      password_hash: 'hash(held)',
      email_verified: true,
    };
    const own = stubUpdates({
      credential: { id: 'cred-1', userId: USER, credentialData },
    });
    expect(await own.updates.isCurrent({ ...input, password: 'held' })).toBe(
      true
    );
    expect(await own.updates.isCurrent({ ...input, password: 'other' })).toBe(
      false
    );
    const foreign = stubUpdates({
      credential: { id: 'cred-2', userId: 'someone-else', credentialData },
    });
    expect(
      await foreign.updates.isCurrent({ ...input, password: 'held' })
    ).toBe(false);
  });

  it('tells of nothing when the change could not be recorded', async () => {
    const { updates, recorded, committed } = stubUpdates();
    recorded.mockRejectedValueOnce(new Error('no event'));
    await expect(updates.replace(input)).rejects.toThrow('no event');
    expect(committed).not.toHaveBeenCalled();
  });

  it('throws, writing nothing, for a credential whose data cannot be read', async () => {
    const { updates, written } = stubUpdates({
      credential: {
        id: 'cred-1',
        userId: USER,
        credentialData: { password_hash: 42 },
      },
    });
    await expect(updates.replace(input)).rejects.toThrow(
      /malformed credential_data/
    );
    expect(written).toEqual([]);
  });

  it('reads the policy through the given reader', async () => {
    const { updates } = stubUpdates();
    expect(await updates.minLength(REALM)).toBe(15);
    expect(
      await updates.check({
        realmId: REALM,
        identifier: IDENTIFIER,
        password: 'x',
      })
    ).toEqual({
      kind: 'accepted',
      password: 'x',
      normalization: 'nfc',
    });
  });
});

describe('audit events', () => {
  const HMAC = 'h'.repeat(43);

  it('maps every record onto a registered event its schema accepts', () => {
    const records: SignInAuditRecord[] = [
      { outcome: 'passed', step: 'identifier', identifierHmac: HMAC },
      { outcome: 'passed', step: 'password', userId: USER },
      {
        outcome: 'refused',
        step: 'password',
        reason: 'invalid_credentials',
        identifierHmac: HMAC,
      },
      {
        outcome: 'refused',
        step: 'password',
        reason: 'account_disabled',
        identifierHmac: HMAC,
      },
      {
        outcome: 'refused',
        step: 'password',
        reason: 'account_not_verified',
        userId: USER,
      },
      {
        outcome: 'refused',
        step: 'password',
        reason: 'locked_out',
        identifierHmac: HMAC,
      },
      {
        outcome: 'ended',
        step: 'identifier',
        reason: 'subject_mismatch',
        identifierHmac: HMAC,
      },
      {
        outcome: 'ended',
        step: 'password',
        reason: 'subject_mismatch',
        userId: USER,
      },
      { outcome: 'passed', step: 'email_code', userId: USER },
      {
        outcome: 'refused',
        step: 'email_code',
        reason: 'invalid_code',
        userId: USER,
      },
      {
        outcome: 'refused',
        step: 'email_code',
        reason: 'code_expired',
        userId: USER,
      },
      {
        outcome: 'refused',
        step: 'email_code',
        reason: 'locked_out',
        userId: USER,
      },
      {
        outcome: 'refused',
        step: 'email_code',
        reason: 'send_capped',
        userId: USER,
      },
      {
        outcome: 'ended',
        step: 'email_code',
        reason: 'code_burned',
        userId: USER,
      },
      { outcome: 'passed', step: 'new_password', userId: USER },
      {
        outcome: 'refused',
        step: 'new_password',
        reason: 'password_rejected',
        userId: USER,
      },
      {
        outcome: 'refused',
        step: 'new_password',
        reason: 'password_breached',
        userId: USER,
      },
      {
        outcome: 'unchecked',
        step: 'password',
        reason: 'breach_check_failed',
        failure: 'lookup_failed',
        userId: USER,
      },
      {
        outcome: 'unchecked',
        step: 'new_password',
        reason: 'breach_check_failed',
        failure: 'list_not_loaded',
        userId: USER,
      },
    ];
    for (const record of records) {
      const event = signInAuditEvent(record);
      const definition = getEventType(event.type);
      expect(definition, event.type).toBeDefined();
      expect(
        definition?.data.safeParse(event.data).success,
        JSON.stringify(record)
      ).toBe(true);
      expect(event.userId).toBe(record.userId ?? null);
    }
    expect(signInAuditEvent(defined(records[0]))).toEqual({
      type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
      data: { step: STEP_URNS.identifier, identifierHmac: HMAC },
      userId: null,
    });
    expect(signInAuditEvent(defined(records[4]))).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'password',
        reason: 'account_not_verified',
        step: STEP_URNS.password,
      },
      userId: USER,
    });
    // A breach-list check that could not be made (#635).
    expect(signInAuditEvent(defined(records[17]))).toEqual({
      type: 'urn:qauth:event:user.password_breach_check_failed:v1-rc.0',
      data: { step: STEP_URNS.password, reason: 'lookup_failed' },
      userId: USER,
    });
    expect(signInAuditEvent(defined(records[15]))).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'password',
        reason: 'password_rejected',
        step: STEP_URNS.new_password,
      },
      userId: USER,
    });
  });

  it('maps the bot challenge’s records: a pass, and a refusal as captcha_failed (#643)', () => {
    const passed = signInAuditEvent({
      outcome: 'passed',
      step: 'captcha',
      identifierHmac: HMAC,
    });
    const refused = signInAuditEvent({
      outcome: 'refused',
      step: 'captcha',
      reason: 'captcha_failed',
      identifierHmac: HMAC,
    });
    expect(passed).toEqual({
      type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
      data: { step: STEP_URNS.captcha, identifierHmac: HMAC },
      userId: null,
    });
    expect(refused).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'password',
        reason: 'captcha_failed',
        identifierHmac: HMAC,
        step: STEP_URNS.captcha,
      },
      userId: null,
    });
    for (const event of [passed, refused]) {
      expect(getEventType(event.type)?.data.safeParse(event.data).success).toBe(
        true
      );
    }
  });

  it('maps the switches between a sign-in and a registration as the password flows’ (#1079)', () => {
    for (const step of ['register', 'sign_in'] as const) {
      const passed = signInAuditEvent({ outcome: 'passed', step });
      const refused = signInAuditEvent({
        outcome: 'refused',
        step,
        reason: 'invalid_answer',
      });
      expect(passed).toEqual({
        type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
        data: { step: STEP_URNS[step] },
        userId: null,
      });
      expect(refused).toEqual({
        type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
        data: {
          method: 'password',
          reason: 'invalid_answer',
          step: STEP_URNS[step],
        },
        userId: null,
      });
      for (const event of [passed, refused]) {
        expect(
          getEventType(event.type)?.data.safeParse(event.data).success
        ).toBe(true);
      }
    }
  });

  it('maps the recovery codes’ records as the password sign-in’s (#649)', () => {
    const refused = signInAuditEvent({
      outcome: 'refused',
      step: 'recovery_code',
      reason: 'invalid_credentials',
      userId: USER,
    });
    const passed = signInAuditEvent({
      outcome: 'passed',
      step: 'recovery_codes',
      userId: USER,
    });
    expect(refused).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'password',
        reason: 'invalid_credentials',
        step: STEP_URNS.recovery_code,
      },
      userId: USER,
    });
    expect(passed).toEqual({
      type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
      data: { step: STEP_URNS.recovery_codes },
      userId: USER,
    });
    for (const event of [passed, refused]) {
      expect(getEventType(event.type)?.data.safeParse(event.data).success).toBe(
        true
      );
    }
  });

  it('maps the profile details’ records: an answer, and a refused value (#1506)', () => {
    const passed = signInAuditEvent({
      outcome: 'passed',
      step: 'profile',
      userId: USER,
    });
    const refused = signInAuditEvent({
      outcome: 'refused',
      step: 'profile',
      reason: 'profile_rejected',
      userId: USER,
    });
    expect(passed).toEqual({
      type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
      data: { step: STEP_URNS.profile },
      userId: USER,
    });
    expect(refused).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'password',
        reason: 'profile_rejected',
        step: STEP_URNS.profile,
      },
      userId: USER,
    });
    for (const event of [passed, refused]) {
      expect(getEventType(event.type)?.data.safeParse(event.data).success).toBe(
        true
      );
    }
  });

  it('names the refused step, so a wrong TOTP code is told from a wrong password (#689)', () => {
    const totp = signInAuditEvent({
      outcome: 'refused',
      step: 'totp',
      reason: 'invalid_credentials',
      userId: USER,
    });
    const password = signInAuditEvent({
      outcome: 'refused',
      step: 'password',
      reason: 'invalid_credentials',
      userId: USER,
    });
    expect(totp.data).toEqual({
      method: 'password',
      reason: 'invalid_credentials',
      step: 'urn:qauth:ia:totp:v1-rc.0',
    });
    expect(password.data).toEqual({
      method: 'password',
      reason: 'invalid_credentials',
      step: 'urn:qauth:ia:password:v1-rc.0',
    });
    // The security log's rule for a wrong second factor holds the first alone.
    expect(totp.data).toMatchObject(WRONG_TOTP_CODE);
    expect(password.data).not.toMatchObject(WRONG_TOTP_CODE);
    for (const event of [totp, password]) {
      expect(getEventType(event.type)?.data.safeParse(event.data).success).toBe(
        true
      );
    }
  });

  it('maps a passkey’s records to the passkey method, and its enrolment’s to the password’s (#651)', () => {
    const assertion = signInAuditEvent({
      outcome: 'refused',
      step: 'webauthn_get',
      reason: 'invalid_credentials',
    });
    const enrolment = signInAuditEvent({
      outcome: 'refused',
      step: 'webauthn_create',
      reason: 'invalid_credentials',
      userId: USER,
    });
    const bound = signInAuditEvent({
      outcome: 'passed',
      step: 'webauthn_create',
      userId: USER,
    });
    expect(assertion).toEqual({
      type: 'urn:qauth:event:user.sign_in_failed:v1-rc.0',
      data: {
        method: 'passkey',
        reason: 'invalid_credentials',
        step: STEP_URNS.webauthn_get,
      },
      userId: null,
    });
    expect(enrolment.data).toEqual({
      method: 'password',
      reason: 'invalid_credentials',
      step: STEP_URNS.webauthn_create,
    });
    expect(bound).toEqual({
      type: 'urn:qauth:event:user.sign_in_step_passed:v1-rc.0',
      data: { step: STEP_URNS.webauthn_create },
      userId: USER,
    });
    for (const event of [assertion, enrolment, bound]) {
      expect(getEventType(event.type)?.data.safeParse(event.data).success).toBe(
        true
      );
    }
  });

  it('refuses a step it has no sign-in method for', () => {
    expect(() =>
      signInAuditEvent({
        outcome: 'refused',
        step: 'select_account',
        reason: 'invalid_credentials',
        userId: USER,
      })
    ).toThrow(/no sign-in method/);
  });

  it('carries no password or identifier from a run of the engine', async () => {
    const records: SignInAuditRecord[] = [];
    const engine = createSignInEngine({
      accounts: new FakeDirectory(
        new Map([
          [IDENTIFIER, passwordAccount(USER, 'right password')],
          [
            'carol@example.com',
            passwordAccount(USER, 'right password', { enabled: false }),
          ],
        ])
      ),
      passwords: new FakePasswords(),
      policy: new FakePolicy(),
      identifierDigest: fakeIdentifierDigest,
      requireVerifiedAccount: true,
      clock: { now: () => 0, sleep: async () => undefined },
    });
    const context = (loginHint: string) => ({
      realm: { id: REALM },
      client: { id: 'client' },
      loginHint,
      audit: async (record: SignInAuditRecord) => void records.push(record),
    });
    for (const identifier of [
      IDENTIFIER,
      'carol@example.com',
      'nobody@example.com',
    ]) {
      for (const password of ['right password', 'wrong password']) {
        await engine.advance(
          null,
          { step: STEP_URNS.password, fields: { password } },
          context(identifier)
        );
      }
    }
    const events = JSON.stringify(records.map(signInAuditEvent));
    for (const secret of [
      'right password',
      'wrong password',
      'alice',
      'carol',
      'nobody',
      '@example',
    ]) {
      expect(events).not.toContain(secret);
    }
  });
});

describe('the plugin', () => {
  it('decorates the server with one engine built from its options', async () => {
    const app = Fastify();
    await app.register(signInEnginePlugin, {
      accounts: new FakeDirectory(
        new Map([[IDENTIFIER, passwordAccount(USER, 'pw')]])
      ),
      passwords: new FakePasswords(),
      policy: new FakePolicy(),
      identifierDigest: fakeIdentifierDigest,
      requireVerifiedAccount: true,
      clock: { now: () => 0, sleep: async () => undefined },
    });
    await app.ready();
    const result = await app.signInEngine.advance(
      null,
      {
        step: STEP_URNS.password,
        fields: { password: 'pw', login_hint: IDENTIFIER },
      },
      {
        realm: { id: REALM },
        client: { id: 'client' },
        audit: async () => undefined,
      }
    );
    expect(result).toMatchObject({
      kind: 'complete',
      signIn: { subject: USER, amr: ['pwd'] },
    });
    await app.close();
  });

  const dependencies = () => ({
    accounts: new FakeDirectory(
      new Map([[IDENTIFIER, passwordAccount(USER, 'pw')]])
    ),
    passwords: new FakePasswords(),
    policy: new FakePolicy(),
    identifierDigest: fakeIdentifierDigest,
    requireVerifiedAccount: true,
  });
  const ladder = {
    reserve: async () => ({
      kind: 'reserved' as const,
      settle: async () => ({ ceilingReached: false }),
    }),
  };
  const limits = {
    round: async () => ({ kind: 'continue' as const }),
    reserve: async () => ({
      kind: 'reserved' as const,
      settle: async () => undefined,
    }),
  };
  const passwordHardAction = {
    ceilingReached: async () => undefined,
    ceilingWhileDisabled: async () => undefined,
    clearIgnoredMark: async () => undefined,
  };

  it('refuses to build a production engine without a ladder, so no password is guessed without limit', async () => {
    const app = Fastify();
    await expect(
      (async () => {
        await app.register(signInEnginePlugin, {
          ...dependencies(),
          production: true,
        });
        await app.ready();
      })()
    ).rejects.toThrow(/ladder hook/);

    const withLadder = Fastify();
    await withLadder.register(signInEnginePlugin, {
      ...dependencies(),
      hooks: { ladder, limits },
      passwordHardAction,
      production: true,
    });
    await expect(withLadder.ready()).resolves.toBeDefined();
    await withLadder.close();
  });

  it('refuses to build a production engine without the password hard action', async () => {
    const app = Fastify();
    await expect(
      (async () => {
        await app.register(signInEnginePlugin, {
          ...dependencies(),
          hooks: { ladder, limits },
          production: true,
        });
        await app.ready();
      })()
    ).rejects.toThrow(/hard action/);
  });

  it('refuses to build a production engine without the round limits, so no IP tries every account', async () => {
    const app = Fastify();
    await expect(
      (async () => {
        await app.register(signInEnginePlugin, {
          ...dependencies(),
          hooks: { ladder },
          passwordHardAction,
          production: true,
        });
        await app.ready();
      })()
    ).rejects.toThrow(/limits hook/);
  });

  it('reads production from NODE_ENV when the option is absent', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    try {
      const app = Fastify();
      await expect(
        (async () => {
          await app.register(signInEnginePlugin, dependencies());
          await app.ready();
        })()
      ).rejects.toThrow(/ladder hook/);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
