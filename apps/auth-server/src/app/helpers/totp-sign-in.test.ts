import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { EngineMailer, MailRealm } from './engine-mail';
import { roundOvertaken } from './sign-in-round-start';
import {
  createServerTotp,
  totpCipher,
  totpSecretContext,
} from './totp-sign-in';
import { emitUserEvent } from './user-events';

vi.mock('./sign-in-round-start', () => ({
  roundOvertaken: vi.fn(async () => false),
}));
vi.mock('./user-events', () => ({
  emitUserEvent: vi.fn(async () => 'event-id'),
}));
// The realm's window for a factor bound after a password-only sign-in (#1064).
vi.mock('./new-factor-window', () => ({
  newFactorWindowIn: async () => 7 * 86_400_000,
}));

/** The request the engine's round runs for. */
const REQUEST = { id: 'request-1' } as unknown as FastifyRequest;

const REALM_ID = 'realm-1';
const USER_ID = 'user-1';
const CLIENT_ID = 'notes-app';
const ADDRESS = 'owner@example.test';
const REALM = {
  id: REALM_ID,
  issuer: 'https://id.example.test/realms/one',
} as MailRealm;
const TX = 'the-transaction';

/**
 * The auth server's TOTPs (#653): the signer's `data_at_rest` key under an
 * account-bound context, the hard action's arming, and the notices.
 */
describe('the server TOTPs (#653)', () => {
  let signer: {
    encrypt: ReturnType<typeof vi.fn>;
    decrypt: ReturnType<typeof vi.fn>;
  };
  let credentials: Record<string, ReturnType<typeof vi.fn>>;
  let mailer: {
    sendUncounted: ReturnType<typeof vi.fn>;
    secondFactorFailed: ReturnType<typeof vi.fn>;
  };
  let recoveryStatus: ReturnType<
    typeof vi.fn<
      (input: {
        realmId: string;
        userId: string;
      }) => Promise<{ issued: boolean; unused: number; confirmed: boolean }>
    >
  >;
  let resetAccount: ReturnType<
    typeof vi.fn<
      (input: {
        realmId: string;
        userId: string;
        factor: 'totp' | 'recovery_code';
      }) => Promise<void>
    >
  >;
  let logError: ReturnType<typeof vi.fn>;
  let ownContactAddress: ReturnType<typeof vi.fn>;
  let emit: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    signer = {
      encrypt: vi.fn(async () => 'v1.sealed'),
      // A sealed secret opens to 160 bits, as the engine checks.
      decrypt: vi.fn(async () => Buffer.alloc(20, 7)),
    };
    credentials = {
      findAllByUserIdAndType: vi.fn(async () => []),
      findByRealmProviderSub: vi.fn(async () => undefined),
      findAllByUserId: vi.fn(async () => []),
      lockUser: vi.fn(async () => true),
      acceptTotpStep: vi.fn(async () => true),
      upsertTotp: vi.fn(async () => ({ id: 'row-1' })),
      setDisabledAt: vi.fn(async () => ({
        id: 'row-1',
        realmId: REALM_ID,
        userId: USER_ID,
      })),
    };
    mailer = {
      sendUncounted: vi.fn(),
      secondFactorFailed: vi.fn(async () => true),
    };
    recoveryStatus = vi.fn(async () => ({
      issued: true,
      unused: 0,
      confirmed: true,
    }));
    resetAccount = vi.fn(async () => undefined);
    logError = vi.fn();
    ownContactAddress = vi.fn(async (): Promise<string | null> => ADDRESS);
    emit = vi.fn(async () => 'event-id');
  });

  const fastify = () =>
    ({
      signer,
      repositories: {
        userCredentials: credentials,
        users: {
          findById: vi.fn(async () => ({ id: USER_ID, enabled: true })),
          ownContactAddress,
        },
        events: { emit },
      },
      metrics: { securityNotices: { inc: vi.fn() } },
      db: {
        transaction: async (work: (tx: string) => Promise<unknown>) => work(TX),
      },
      log: { error: logError },
    }) as unknown as FastifyInstance;

  const build = (passkeys = false) =>
    createServerTotp(fastify(), {
      mailer: mailer as unknown as EngineMailer,
      realmOf: async () => REALM,
      recoveryCodes: { status: recoveryStatus },
      ladder: { resetAccount },
      passkeys,
      requestOf: () => REQUEST,
    });

  /** Drive the ceiling through the service: the store holds one enabled TOTP. */
  const reachCeiling = async (passkeys = false) => {
    await build(passkeys).ceilingReached({
      realmId: REALM_ID,
      userId: USER_ID,
    });
  };

  it('seals and opens a secret as the api role, under a context bound to the account', async () => {
    const cipher = totpCipher(fastify());
    const secret = new Uint8Array([9, 9, 9]);
    await expect(
      cipher.seal({ realmId: REALM_ID, userId: USER_ID, secret })
    ).resolves.toBe('v1.sealed');
    expect(signer.encrypt).toHaveBeenCalledWith('api', {
      realmId: REALM_ID,
      plaintext: secret,
      context: `totp-secret:${REALM_ID}:${USER_ID}`,
    });
    expect(totpSecretContext(REALM_ID, USER_ID)).toBe(
      `totp-secret:${REALM_ID}:${USER_ID}`
    );

    const plain = Buffer.from([1, 2, 3]);
    signer.decrypt.mockResolvedValueOnce(plain);
    const opened = await cipher.open({
      realmId: REALM_ID,
      userId: USER_ID,
      sealed: 'v1.sealed',
    });
    expect(Array.from(opened)).toEqual([1, 2, 3]);
    // The signer's buffer is overwritten once the secret is copied out.
    expect(Array.from(plain)).toEqual([0, 0, 0]);
    expect(signer.decrypt).toHaveBeenCalledWith('api', {
      realmId: REALM_ID,
      ciphertext: 'v1.sealed',
      context: `totp-secret:${REALM_ID}:${USER_ID}`,
    });
  });

  it('shows the host of the realm’s issuer in the authenticator app', async () => {
    const started = await build().start({
      realmId: REALM_ID,
      userId: USER_ID,
      identifier: ADDRESS,
    });
    expect(new URL(started.display.otpauthUri).searchParams.get('issuer')).toBe(
      'id.example.test'
    );
    // What the transaction holds is the signer's ciphertext, never the secret.
    expect(started.sealed).toBe('v1.sealed');
  });

  it('binds nothing once a change ended the sign-in while the round ran, asked under the account’s lock', async () => {
    vi.mocked(roundOvertaken).mockResolvedValueOnce(true);
    await expect(
      build().bind({
        realmId: REALM_ID,
        userId: USER_ID,
        clientId: CLIENT_ID,
        sealed: 'v1.sealed',
        step: 7,
      })
    ).resolves.toEqual({ kind: 'refused', reason: 'reset_since' });
    expect(credentials['lockUser']).toHaveBeenCalledWith(REALM_ID, USER_ID, TX);
    expect(credentials['upsertTotp']).not.toHaveBeenCalled();
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('ends the counter’s run after a binding, then mails the "added" notice', async () => {
    await expect(
      build().bind({
        realmId: REALM_ID,
        userId: USER_ID,
        clientId: CLIENT_ID,
        sealed: 'v1.sealed',
        step: 7,
      })
    ).resolves.toEqual({ kind: 'bound', credentialId: 'row-1' });

    expect(resetAccount).toHaveBeenCalledWith({
      realmId: REALM_ID,
      userId: USER_ID,
      factor: 'totp',
    });
    expect(mailer.sendUncounted).toHaveBeenCalledWith(REALM, ADDRESS, {
      template: 'totp_added',
    });
    // The binding's record went into its transaction (#844).
    expect(emitUserEvent).toHaveBeenCalledWith(
      REQUEST,
      'urn:qauth:event:user.credential_added:v1-rc.0',
      { type: 'totp', credentialId: 'row-1', authenticator: 'app' },
      { tx: TX, realmId: REALM_ID, userId: USER_ID, actor: 'user' }
    );

    // A reset that fails is reported, and the notice still goes.
    resetAccount.mockRejectedValueOnce(new Error('redis down'));
    await build().bind({
      realmId: REALM_ID,
      userId: USER_ID,
      clientId: CLIENT_ID,
      sealed: 'v1.sealed',
      step: 8,
    });
    expect(logError).toHaveBeenCalledWith(
      expect.objectContaining({ step: 'the TOTP counter reset' }),
      expect.any(String)
    );
    expect(mailer.sendUncounted).toHaveBeenCalledTimes(2);
  });

  it('names a new binding through its caller, in the binding’s transaction (#1109)', async () => {
    const nameNewBinding = vi.fn(async () => true);
    const named = () =>
      createServerTotp(fastify(), {
        mailer: mailer as unknown as EngineMailer,
        realmOf: async () => REALM,
        recoveryCodes: { status: recoveryStatus },
        ladder: { resetAccount },
        passkeys: false,
        requestOf: () => REQUEST,
        nameNewBinding,
      });
    const binding = {
      realmId: REALM_ID,
      userId: USER_ID,
      clientId: CLIENT_ID,
      sealed: 'v1.sealed',
    };

    await expect(
      named().bind({ ...binding, step: 7, isNew: true })
    ).resolves.toEqual({
      kind: 'bound',
      credentialId: 'row-1',
    });
    expect(nameNewBinding).toHaveBeenCalledWith(
      REQUEST,
      { realmId: REALM_ID, userId: USER_ID, credentialId: 'row-1' },
      TX
    );

    // One no session names rolls back: the transaction throws.
    nameNewBinding.mockResolvedValueOnce(false);
    await expect(
      named().bind({ ...binding, step: 8, isNew: true })
    ).rejects.toThrow();

    // A binding that is not new is named nowhere, nor is one at a sign-in.
    nameNewBinding.mockClear();
    await named().bind({ ...binding, step: 10 });
    await build().bind({ ...binding, step: 11, isNew: true });
    expect(nameNewBinding).not.toHaveBeenCalled();
  });

  it('disables at the ceiling with an unused recovery code, then mails the notice', async () => {
    recoveryStatus.mockResolvedValueOnce({
      issued: true,
      unused: 3,
      confirmed: true,
    });
    await reachCeiling();

    expect(credentials['setDisabledAt']).toHaveBeenCalledWith(
      REALM_ID,
      'totp',
      USER_ID,
      expect.any(Number),
      TX,
      undefined
    );
    expect(mailer.sendUncounted).toHaveBeenCalledWith(REALM, ADDRESS, {
      template: 'second_factor_disabled',
    });
    // Its event, in the mark's transaction, names no actor (#693).
    expect(emit).toHaveBeenCalledExactlyOnceWith(TX, {
      type: 'urn:qauth:event:user.credential_disabled:v1-rc.0',
      realm: REALM_ID,
      subject: { type: 'user', id: USER_ID },
      data: { type: 'totp', credentialId: 'row-1' },
    });
  });

  it('disables nothing without another way in', async () => {
    // A set nobody confirmed was never seen for sure: it is no way back.
    recoveryStatus.mockResolvedValue({
      issued: true,
      unused: 10,
      confirmed: false,
    });
    await reachCeiling();
    recoveryStatus.mockResolvedValue({
      issued: true,
      unused: 0,
      confirmed: true,
    });
    await reachCeiling();
    // A passkey counts only while passkey sign-in is on.
    defined(credentials['findAllByUserIdAndType']).mockResolvedValue([
      { realmId: REALM_ID, disabledAt: null },
    ]);
    await reachCeiling(false);

    expect(credentials['setDisabledAt']).not.toHaveBeenCalled();
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
  });

  it('counts a usable passkey of the realm as another second factor while passkey sign-in is on', async () => {
    defined(credentials['findAllByUserIdAndType']).mockResolvedValueOnce([
      { realmId: 'realm-2', disabledAt: null },
      { realmId: REALM_ID, disabledAt: 1_700_000_000_000 },
    ]);
    await reachCeiling(true);
    expect(credentials['setDisabledAt']).not.toHaveBeenCalled();

    defined(credentials['findAllByUserIdAndType']).mockResolvedValueOnce([
      { realmId: REALM_ID, disabledAt: null },
    ]);
    await reachCeiling(true);
    expect(credentials['findAllByUserIdAndType']).toHaveBeenLastCalledWith(
      USER_ID,
      'webauthn'
    );
    expect(credentials['setDisabledAt']).toHaveBeenCalledTimes(1);
  });

  it('mails no second disabled notice for a TOTP marked already', async () => {
    recoveryStatus.mockResolvedValue({
      issued: true,
      unused: 3,
      confirmed: true,
    });
    defined(credentials['setDisabledAt']).mockResolvedValueOnce(undefined);
    await reachCeiling();
    expect(mailer.sendUncounted).not.toHaveBeenCalled();
    expect(emit).not.toHaveBeenCalled();
  });

  it('claims the wrong-code notice per account, whose address the mailer reads', async () => {
    await build().failedAfterPassword({
      realmId: REALM_ID,
      userId: USER_ID,
      clientId: CLIENT_ID,
    });
    expect(mailer.secondFactorFailed).toHaveBeenCalledExactlyOnceWith({
      realm: REALM,
      userId: USER_ID,
    });
  });
});
