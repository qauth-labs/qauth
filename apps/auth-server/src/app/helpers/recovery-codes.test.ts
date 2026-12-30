import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { EngineMailer, MailRealm } from './engine-mail';
import { EVENT_CLIENT_ID_MAX_LENGTH } from './interaction-record';
import {
  createServerRecoveryCodes,
  RECOVERY_CODES_FAILED_ALERT,
} from './recovery-codes';
import { roundOvertaken } from './sign-in-round-start';
import { emitUserEvent } from './user-events';

vi.mock('./sign-in-round-start', () => ({
  roundOvertaken: vi.fn(async () => false),
}));
vi.mock('./user-events', () => ({
  emitUserEvent: vi.fn(async () => undefined),
}));

const REALM_ID = 'realm-1';
const USER_ID = 'user-1';
const CLIENT_ID = 'notes-app';
const ADDRESS = 'owner@example.test';
const REALM = { id: REALM_ID, name: 'default' } as unknown as MailRealm;
const REQUEST = { id: 'request-1' } as unknown as FastifyRequest;
const TX = 'the-transaction';
/** The one unused code of the account, as typed and as stored. */
const TYPED = 'ABCD EFGH-ijkl-MNOP';
const NORMALIZED = 'abcdefghijklmnop';
const USED_URN = 'urn:qauth:event:user.recovery_code_used:v1-rc.0';
const FAILED_URN = 'urn:qauth:event:user.recovery_codes_failed:v1-rc.0';

/**
 * The auth server's recovery codes (#649): the engine's port over
 * `user_recovery_codes` and the password hasher, and the three notices.
 */
describe('the server recovery codes (#649)', () => {
  let repos: {
    status: ReturnType<typeof vi.fn>;
    findUnused: ReturnType<typeof vi.fn>;
    replaceSet: ReturnType<typeof vi.fn>;
    markUsed: ReturnType<typeof vi.fn>;
  };
  let ownContactAddress: ReturnType<typeof vi.fn>;
  let listCredentials: ReturnType<typeof vi.fn>;
  let mailer: {
    sendUncounted: ReturnType<typeof vi.fn>;
    recoveryCodesFailed: ReturnType<typeof vi.fn>;
  };
  let logError: ReturnType<typeof vi.fn>;
  let securityNotices: { inc: ReturnType<typeof vi.fn> };
  let request: FastifyRequest | undefined;

  beforeEach(() => {
    vi.mocked(emitUserEvent).mockClear();
    repos = {
      status: vi.fn(async () => ({ issued: true, unused: 9, confirmed: true })),
      findUnused: vi.fn(async () => [
        { id: 'code-1', codeHash: `h:${NORMALIZED}` },
      ]),
      replaceSet: vi.fn(async (): Promise<string | null> => 'set-1'),
      markUsed: vi.fn(async () => true),
    };
    ownContactAddress = vi.fn(async (): Promise<string | null> => ADDRESS);
    listCredentials = vi.fn(async () => [
      { realmId: REALM_ID, providerType: 'email', externalSub: ADDRESS },
      {
        realmId: REALM_ID,
        providerType: 'webauthn',
        externalSub: 'credential-1',
      },
    ]);
    mailer = {
      sendUncounted: vi.fn(),
      recoveryCodesFailed: vi.fn(async () => true),
    };
    logError = vi.fn();
    securityNotices = { inc: vi.fn() };
    request = REQUEST;
  });

  const build = () =>
    createServerRecoveryCodes(
      {
        repositories: {
          userRecoveryCodes: repos,
          userCredentials: {
            findAllByUserId: listCredentials,
            lockUser: async () => true,
          },
          users: { ownContactAddress },
        },
        metrics: { securityNotices },
        db: {
          transaction: async (work: (tx: string) => Promise<unknown>) =>
            work(TX),
        },
        passwordHasher: {
          hashPassword: async (code: string) => `h:${code}`,
          verifyPassword: async (hash: string, code: string) =>
            hash === `h:${code}`,
        },
        log: { error: logError },
      } as unknown as FastifyInstance,
      {
        mailer: mailer as unknown as EngineMailer,
        realmOf: async () => REALM,
        requestOf: () => request,
      }
    );

  const redeem = (clientId = CLIENT_ID) =>
    build().redeem({
      realmId: REALM_ID,
      userId: USER_ID,
      clientId,
      code: TYPED,
    });

  it('gives a sign-in no set once a change ended it while its round ran', async () => {
    vi.mocked(roundOvertaken).mockResolvedValueOnce(true);
    await expect(
      build().issue({ realmId: REALM_ID, userId: USER_ID })
    ).resolves.toBe('reset_since');
    expect(repos.replaceSet).not.toHaveBeenCalled();
  });

  it('commits the use and its event with the take, then mails how many codes are left', async () => {
    await expect(redeem()).resolves.toEqual({ kind: 'redeemed' });

    expect(repos.markUsed).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM_ID,
        userId: USER_ID,
        id: 'code-1',
      }),
      TX
    );
    expect(emitUserEvent).toHaveBeenCalledWith(
      REQUEST,
      USED_URN,
      { remaining: 9 },
      {
        tx: TX,
        realmId: REALM_ID,
        userId: USER_ID,
        clientId: CLIENT_ID,
        actor: 'user',
      }
    );
    expect(mailer.sendUncounted).toHaveBeenCalledWith(REALM, ADDRESS, {
      template: 'recovery_code_used',
      unusedCodes: 9,
    });
  });

  it('records no client id the event cannot hold', async () => {
    await redeem('c'.repeat(EVENT_CLIENT_ID_MAX_LENGTH + 1));

    expect(vi.mocked(emitUserEvent).mock.calls[0]?.[3]).toMatchObject({
      clientId: null,
    });
  });

  it('takes nothing outside the request that asked: the take and its event commit together', async () => {
    request = undefined;
    // The transaction runs the take and the event: a throw in it is the
    // round's refusal, and no mail follows.
    await expect(redeem()).rejects.toThrow(/outside the request/);
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('mails nobody when the account has no contact address, and a failed notice changes no redemption', async () => {
    ownContactAddress.mockResolvedValueOnce(null);
    await expect(redeem()).resolves.toEqual({ kind: 'redeemed' });
    expect(ownContactAddress).toHaveBeenCalledWith(REALM_ID, USER_ID);
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
    // The security log has the entry all the same, and the metric says why no mail went.
    expect(emitUserEvent).toHaveBeenCalledTimes(1);
    expect(securityNotices.inc).toHaveBeenCalledExactlyOnceWith({
      notice: 'recovery_code_used',
      result: 'no_address',
    });

    ownContactAddress.mockRejectedValueOnce(new Error('database down'));
    await expect(redeem()).resolves.toEqual({ kind: 'redeemed' });
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
    expect(logError).toHaveBeenCalledWith(
      expect.objectContaining({
        realmId: REALM_ID,
        template: 'recovery_code_used',
      }),
      'an account changed, but its security notice failed'
    );
  });

  it('mails the regenerated notice after the new set is stored', async () => {
    const { codes } = await build().regenerate({
      realmId: REALM_ID,
      userId: USER_ID,
    });

    expect(codes).toHaveLength(10);
    expect(repos.replaceSet).toHaveBeenCalledTimes(1);
    const stored = repos.replaceSet.mock.calls[0]?.[0] as {
      codeHashes: string[];
    };
    // Only the hashes are stored, never a code as shown.
    for (const code of codes) expect(stored.codeHashes).not.toContain(code);
    expect(mailer.sendUncounted).toHaveBeenCalledWith(REALM, ADDRESS, {
      template: 'recovery_codes_regenerated',
    });
    expect(repos.replaceSet.mock.invocationCallOrder[0]).toBeLessThan(
      mailer.sendUncounted.mock.invocationCallOrder[0] as number
    );
  });

  it('stores no lookup digest for an account with an address (#655)', async () => {
    await build().regenerate({ realmId: REALM_ID, userId: USER_ID });

    expect(listCredentials).toHaveBeenCalledWith(USER_ID);
    expect(repos.replaceSet.mock.calls[0]?.[0]).not.toHaveProperty(
      'lookupDigests'
    );
  });

  it('stores a lookup digest per code for an account whose credentials are passkeys (#655)', async () => {
    listCredentials.mockResolvedValue([
      {
        realmId: REALM_ID,
        providerType: 'webauthn',
        externalSub: 'credential-1',
      },
      // Another realm's credential does not count, and an enterprise ID-JAG
      // subject's link (#432) signs nothing in.
      { realmId: 'realm-2', providerType: 'email', externalSub: ADDRESS },
      {
        realmId: REALM_ID,
        providerType: 'oidc_https://idp.example.com',
        externalSub: 'e-1',
      },
    ]);
    const { codes } = await build().regenerate({
      realmId: REALM_ID,
      userId: USER_ID,
    });

    const stored = repos.replaceSet.mock.calls[0]?.[0] as {
      lookupDigests: string[];
    };
    expect(stored.lookupDigests).toHaveLength(codes.length);
    expect(new Set(stored.lookupDigests).size).toBe(codes.length);
    for (const digest of stored.lookupDigests)
      expect(digest).toMatch(/^argon2id\$/);
  });

  it('at the ceiling tells the user, the operator and the security log, once a day', async () => {
    await build().ceilingReached({ realmId: REALM_ID, userId: USER_ID });

    expect(mailer.recoveryCodesFailed).toHaveBeenCalledWith({
      realm: REALM,
      userId: USER_ID,
    });
    expect(logError).toHaveBeenCalledWith(
      { realmId: REALM_ID, userId: USER_ID },
      RECOVERY_CODES_FAILED_ALERT
    );
    expect(emitUserEvent).toHaveBeenCalledWith(
      REQUEST,
      FAILED_URN,
      {},
      { realmId: REALM_ID, userId: USER_ID, actor: 'user' }
    );

    // The day's notice is claimed already: the run's later failures add nothing.
    mailer.recoveryCodesFailed.mockResolvedValueOnce(false);
    logError.mockClear();
    vi.mocked(emitUserEvent).mockClear();
    await build().ceilingReached({ realmId: REALM_ID, userId: USER_ID });
    expect(logError).not.toHaveBeenCalled();
    expect(emitUserEvent).not.toHaveBeenCalled();
  });

  it('alerts the operator whatever becomes of the address, which only the mail reads', async () => {
    ownContactAddress.mockRejectedValue(new Error('database down'));

    await build().ceilingReached({ realmId: REALM_ID, userId: USER_ID });

    expect(ownContactAddress).not.toHaveBeenCalled();
    expect(logError).toHaveBeenCalledWith(
      { realmId: REALM_ID, userId: USER_ID },
      RECOVERY_CODES_FAILED_ALERT
    );
    expect(emitUserEvent).toHaveBeenCalledTimes(1);
  });
});

describe('the recovery-code lookup digest (#655)', () => {
  it('is the same for a code in one realm, and differs across realms and codes', async () => {
    const { recoveryCodeLookupDigest, recoveryCodeLookupSalt } =
      await import('./recovery-codes');
    const code = 'abcdefghijklmnop';
    const first = await recoveryCodeLookupDigest('realm-1', code);

    expect(first).toMatch(/^argon2id\$m=19456,t=2,p=1\$/);
    await expect(recoveryCodeLookupDigest('realm-1', code)).resolves.toBe(
      first
    );
    await expect(recoveryCodeLookupDigest('realm-2', code)).resolves.not.toBe(
      first
    );
    await expect(
      recoveryCodeLookupDigest('realm-1', 'bcdefghijklmnopa')
    ).resolves.not.toBe(first);
    expect(recoveryCodeLookupSalt('realm-1')).toHaveLength(16);
  });
});
