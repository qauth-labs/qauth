import type {
  KnownEndUserIp,
  MailPassBinding,
  SendCapDecision,
  SendCapRequest,
  SendCapStore,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import {
  type CappedMailerDependencies,
  createCappedMailer,
  type MailAccount,
  SEND_CEILING_ALERT,
} from './engine-mail';

const REALM = {
  id: '9a1f6a1e-5a5b-4c1a-9a7e-3d1c1c2b0a01',
  issuer: 'https://auth.example.com',
};
const ADDRESS = 'owner@example.com';
const OWNER_ID = '0199fa20-5e1a-7000-8000-00000000000a';
const PASS = 'P'.repeat(43);
const CODE_MAIL = {
  template: 'code',
  purpose: 'recovery',
  code: '12345678',
  expiresInSeconds: 600,
} as const;

/** A request whose client address is `ip`, as `ladderEndUserIp` reads it. */
const requestFrom = (ip?: string) => ({ ip }) as unknown as FastifyRequest;

interface Harness {
  readonly deps: CappedMailerDependencies;
  readonly reserved: SendCapRequest[];
  readonly claims: string[];
  readonly sent: { to: string; mail: unknown; baseUrl: string }[];
  readonly errors: { details: Record<string, unknown>; message: string }[];
  /** The background tasks that rejected, by their label, with the error's message. */
  readonly failed: { label: string; message: string }[];
  /** Run every background task started so far; a rejection lands in `failed`, as the real tasks log it. */
  settle(): Promise<void>;
}

function harness(
  options: {
    decision?: SendCapDecision;
    account?: MailAccount;
    known?: KnownEndUserIp;
    claim?: boolean;
    /** The transport refuses every mail, as the providers do: an answer, not a throw. */
    transportRefuses?: boolean;
  } = {}
): Harness {
  const reserved: SendCapRequest[] = [];
  const claims: string[] = [];
  const sent: Harness['sent'] = [];
  const errors: Harness['errors'] = [];
  const failed: Harness['failed'] = [];
  const tasks: { task: () => Promise<unknown>; label: string }[] = [];
  const caps: SendCapStore = {
    async reserve(request) {
      reserved.push(request);
      return options.decision ?? { kind: 'send', passUsed: false };
    },
    async mintPass(
      binding: Omit<MailPassBinding, 'passHash'> & { realmId: string }
    ) {
      claims.push(`mint:${binding.flow}:${binding.addressHmac}`);
      return PASS;
    },
    async peekPass() {
      return undefined;
    },
    async spendPass(realmId, passHash) {
      claims.push(`spend:${realmId}:${passHash}`);
    },
    async claimNotice(input) {
      claims.push(`claim:${input.kind}:${input.addressHmac}`);
      return options.claim ?? true;
    },
    async releaseNotice(input) {
      claims.push(`release:${input.kind}:${input.addressHmac}`);
    },
  };
  const deps: CappedMailerDependencies = {
    caps,
    digests: {
      identifierDigest: async ({ identifier }) => `id-${identifier.length}`,
      ipDigest: async ({ identifier }) => `ip-${identifier.replace(/\W/g, '')}`,
    },
    knownIpOf: vi.fn(
      async () => options.known ?? { inRealm: false, toAccount: false }
    ),
    accountOf: vi.fn(async () => options.account),
    realmOf: async (realmId) => (realmId === REALM.id ? REALM : undefined),
    mail: {
      sendEngineMail: vi.fn(async (_realmId, to, mail, context) => {
        if (options.transportRefuses === true) {
          return { success: false, error: `550 mailbox ${to} unavailable` };
        }
        sent.push({ to, mail, baseUrl: context.baseUrl });
        return { success: true, messageId: 'm' };
      }),
      canSend: vi.fn(async () => true),
    },
    recordCeiling: vi.fn(async () => 'event-id'),
    noticeAddressOf: vi.fn(async (): Promise<string | undefined> => ADDRESS),
    unsent: vi.fn(),
    tasks: { run: (task, label) => void tasks.push({ task, label }) },
    log: {
      error: (details, message) => void errors.push({ details, message }),
    },
    mockSends: true,
  };
  return {
    deps,
    reserved,
    claims,
    sent,
    errors,
    failed,
    async settle() {
      while (tasks.length > 0) {
        const { task, label } = tasks.shift() as (typeof tasks)[number];
        await task().catch((error: unknown) =>
          failed.push({
            label,
            message: error instanceof Error ? error.message : String(error),
          })
        );
      }
    },
  };
}

describe('the engine mail and its send caps (#637)', () => {
  it('mails a code once the caps let it through, after the answer, from the realm’s issuer', async () => {
    const h = harness();
    const mailer = createCappedMailer(h.deps);

    const outcome = await mailer.sendCode(requestFrom('192.0.2.7'), {
      realm: REALM,
      address: ADDRESS,
      mail: CODE_MAIL,
      flow: 'reset',
    });

    expect(outcome).toEqual({ kind: 'accepted', passUsed: false });
    // Dispatched in the background: nothing is sent before the caller answers.
    expect(h.sent).toEqual([]);
    await h.settle();
    expect(h.sent).toEqual([
      { to: ADDRESS, mail: CODE_MAIL, baseUrl: REALM.issuer },
    ]);
    expect(h.reserved).toEqual([
      {
        realmId: REALM.id,
        addressHmac: `id-${ADDRESS.length}`,
        endUserIpHmac: 'ip-192027',
        knownIp: false,
        knownNetwork: false,
        afterFirstFactor: false,
      },
    ]);
  });

  it('answers a quiet drop and an address with no mail exactly as a send', async () => {
    const quiet = harness({ decision: { kind: 'quiet' } });
    const unknown = harness();
    const sent = harness();
    const input = { realm: REALM, address: ADDRESS, flow: 'reset' as const };

    const outcomes = [
      await createCappedMailer(quiet.deps).sendCode(requestFrom('192.0.2.7'), {
        ...input,
        mail: CODE_MAIL,
      }),
      await createCappedMailer(unknown.deps).sendCode(
        requestFrom('192.0.2.7'),
        input
      ),
      await createCappedMailer(sent.deps).sendCode(requestFrom('192.0.2.7'), {
        ...input,
        mail: CODE_MAIL,
      }),
    ];
    await Promise.all([quiet.settle(), unknown.settle(), sent.settle()]);

    expect(
      new Set(outcomes.map((outcome) => JSON.stringify(outcome))).size
    ).toBe(1);
    expect(quiet.sent).toEqual([]);
    expect(unknown.sent).toEqual([]);
    expect(sent.sent).toHaveLength(1);
    // The address with no mail still counts.
    expect(unknown.reserved).toHaveLength(1);
  });

  it('answers a refused tier with its Retry-After, and alerts the operator at the ceiling by HMAC only', async () => {
    const h = harness({
      decision: {
        kind: 'refused',
        tier: 'ceiling',
        retryAfterMs: 3_600_001,
        alert: true,
      },
      account: { userId: OWNER_ID, enabled: true, verified: true },
    });

    const outcome = await createCappedMailer(h.deps).sendCode(
      requestFrom('192.0.2.7'),
      {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      }
    );

    expect(outcome).toEqual({ kind: 'capped', retryAfterSeconds: 3601 });
    expect(h.errors).toEqual([
      {
        details: { realmId: REALM.id, addressHmac: `id-${ADDRESS.length}` },
        message: SEND_CEILING_ALERT,
      },
    ]);
    expect(JSON.stringify(h.errors)).not.toContain(ADDRESS);
    await h.settle();
    // The code is not sent; the ceiling notice is, with a reset pass.
    expect(h.claims).toEqual([
      `claim:send_ceiling:id-${ADDRESS.length}`,
      `mint:reset:id-${ADDRESS.length}`,
    ]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: {
          template: 'send_ceiling',
          flow: 'reset',
          pass: PASS,
          passExpiresInSeconds: 86_400,
        },
        baseUrl: REALM.issuer,
      },
    ]);
    // The account's security log has it too (#693).
    expect(h.deps.recordCeiling).toHaveBeenCalledExactlyOnceWith({
      realmId: REALM.id,
      userId: OWNER_ID,
    });
  });

  it('records the ceiling for an enabled account alone, whatever becomes of the mail (#693)', async () => {
    const cases = [
      [{ userId: OWNER_ID, enabled: true, verified: false }, 1],
      [{ userId: OWNER_ID, enabled: false, verified: true }, 0],
      [undefined, 0],
    ] as const;
    for (const [account, recorded] of cases) {
      const h = harness({
        decision: {
          kind: 'refused',
          tier: 'ceiling',
          retryAfterMs: 1000,
          alert: true,
        },
        transportRefuses: true,
        ...(account === undefined ? {} : { account }),
      });
      await createCappedMailer(h.deps).sendCode(requestFrom('192.0.2.7'), {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      });
      await h.settle();
      expect(h.deps.recordCeiling).toHaveBeenCalledTimes(recorded);
    }
  });

  it('alerts once: a later refusal at the ceiling only tries the notice', async () => {
    const h = harness({
      decision: {
        kind: 'refused',
        tier: 'ceiling',
        retryAfterMs: 1000,
        alert: false,
      },
      account: { userId: OWNER_ID, enabled: true, verified: true },
      claim: false,
    });

    await createCappedMailer(h.deps).sendCode(requestFrom('192.0.2.7'), {
      realm: REALM,
      address: ADDRESS,
      mail: CODE_MAIL,
      flow: 'reset',
    });
    await h.settle();

    expect(h.errors).toEqual([]);
    // The day's notice was claimed already: no pass, no mail.
    expect(h.claims).toEqual([`claim:send_ceiling:id-${ADDRESS.length}`]);
    expect(h.sent).toEqual([]);
    // Nor is the security log's entry written twice.
    expect(h.deps.recordCeiling).not.toHaveBeenCalled();
  });

  it.each([
    [
      'an address with no account at a registration start',
      undefined,
      'register',
      'register',
    ],
    [
      'an address with no account at a reset start',
      undefined,
      'reset',
      undefined,
    ],
    [
      'a disabled account',
      { userId: OWNER_ID, enabled: false, verified: true },
      'reset',
      undefined,
    ],
    [
      'an existing account at a registration start',
      { userId: OWNER_ID, enabled: true, verified: false },
      'register',
      'reset',
    ],
  ] as const)(
    'sends the ceiling notice to %s as it should',
    async (_label, account, flow, pass) => {
      const h = harness({
        decision: {
          kind: 'refused',
          tier: 'ceiling',
          retryAfterMs: 1000,
          alert: true,
        },
        ...(account === undefined ? {} : { account }),
      });

      await createCappedMailer(h.deps).sendCode(requestFrom('192.0.2.7'), {
        realm: REALM,
        address: ADDRESS,
        flow,
      });
      await h.settle();

      if (pass === undefined) {
        // No recipient: the day's notice is not used up.
        expect(h.claims).toEqual([]);
        expect(h.sent).toEqual([]);
      } else {
        expect(h.claims).toContain(`mint:${pass}:id-${ADDRESS.length}`);
        expect(h.sent.map((sent) => sent.mail)).toEqual([
          {
            template: 'send_ceiling',
            flow: pass,
            pass: PASS,
            passExpiresInSeconds: 86_400,
          },
        ]);
      }
    }
  );

  it('sends no notice and raises no alert at any other tier', async () => {
    for (const tier of [
      'end_user_ip',
      'client',
      'after_first_factor',
      'address_client',
    ] as const) {
      const h = harness({
        decision: { kind: 'refused', tier, retryAfterMs: 2500, alert: false },
        account: { userId: OWNER_ID, enabled: true, verified: true },
      });
      const outcome = await createCappedMailer(h.deps).sendCode(
        requestFrom('192.0.2.7'),
        {
          realm: REALM,
          address: ADDRESS,
          mail: CODE_MAIL,
          flow: 'reset',
        }
      );
      await h.settle();
      expect(outcome).toEqual({ kind: 'capped', retryAfterSeconds: 3 });
      expect(h.claims).toEqual([]);
      expect(h.sent).toEqual([]);
      expect(h.errors).toEqual([]);
    }
  });

  it('exempts a known IP only for a verified, enabled account', async () => {
    const own = { inRealm: true, toAccount: true };
    const shared = { inRealm: true, toAccount: false };
    const none = { inRealm: false, toAccount: false };
    const cases: [KnownEndUserIp, MailAccount | undefined, boolean][] = [
      [own, { userId: OWNER_ID, enabled: true, verified: true }, true],
      [own, { userId: OWNER_ID, enabled: true, verified: false }, false],
      [own, { userId: OWNER_ID, enabled: false, verified: true }, false],
      [own, undefined, false],
      [shared, { userId: OWNER_ID, enabled: true, verified: true }, false],
      [none, { userId: OWNER_ID, enabled: true, verified: true }, false],
    ];
    for (const [known, account, exempt] of cases) {
      const h = harness({
        known,
        ...(account === undefined ? {} : { account }),
      });
      await createCappedMailer(h.deps).sendCode(requestFrom('192.0.2.7'), {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      });
      expect(h.reserved[0]?.knownIp).toBe(exempt);
      expect(h.reserved[0]?.knownNetwork).toBe(known.inRealm);
      // The account is read for every address from a known network, and for none elsewhere.
      expect(vi.mocked(h.deps.accountOf).mock.calls.length).toBe(
        known.inRealm ? 1 : 0
      );
    }
  });

  it('mails the owner the ceiling’s notice for a code dropped without a 429', async () => {
    for (const tier of ['ceiling', 'address_client'] as const) {
      const alert = tier === 'ceiling';
      const h = harness({
        decision: { kind: 'quiet', tier, alert },
        account: { userId: OWNER_ID, enabled: true, verified: true },
      });
      const outcome = await createCappedMailer(h.deps).sendCode(
        requestFrom('192.0.2.7'),
        {
          realm: REALM,
          address: ADDRESS,
          mail: CODE_MAIL,
          flow: 'reset',
        }
      );
      await h.settle();
      expect(outcome).toEqual({ kind: 'accepted', passUsed: false });
      expect(h.sent.map((entry) => entry.mail)).toEqual([
        expect.objectContaining({ template: 'send_ceiling', pass: PASS }),
      ]);
      expect(h.errors).toHaveLength(alert ? 1 : 0);
      expect(h.deps.recordCeiling).toHaveBeenCalledTimes(alert ? 1 : 0);
    }
  });

  it('keys no IP when the request carries no client address, and asks for no known IP', async () => {
    const h = harness({ known: { inRealm: true, toAccount: true } });
    await createCappedMailer(h.deps).sendCode(requestFrom(undefined), {
      realm: REALM,
      address: ADDRESS,
      mail: CODE_MAIL,
      flow: 'reset',
    });

    expect(h.reserved[0]).not.toHaveProperty('endUserIpHmac');
    expect(h.reserved[0]?.knownIp).toBe(false);
    expect(h.deps.knownIpOf).not.toHaveBeenCalled();
  });

  it('hands the caps the FiPA client, the asserted IP, the first factor and the pass', async () => {
    const h = harness({ decision: { kind: 'send', passUsed: true } });
    const outcome = await createCappedMailer(h.deps).sendCode(
      requestFrom('192.0.2.7'),
      {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
        fipaClientId: 'first-party-app',
        endUserIp: '198.51.100.4',
        afterFirstFactor: true,
        passHash: 'h'.repeat(43),
      }
    );

    expect(outcome).toEqual({ kind: 'accepted', passUsed: true });
    expect(h.reserved[0]).toEqual({
      realmId: REALM.id,
      addressHmac: `id-${ADDRESS.length}`,
      endUserIpHmac: 'ip-198511004',
      clientKey: 'first-party-app',
      knownIp: false,
      knownNetwork: false,
      afterFirstFactor: true,
      passHash: 'h'.repeat(43),
    });
  });

  it('mails the page a pass opened only for the pass’s own address, and spends the pass (#637)', async () => {
    const h = harness({ decision: { kind: 'send', passUsed: true } });
    const mailer = createCappedMailer(h.deps);
    const bound = `id-${ADDRESS.length}`;

    // Another address: answered as one that gets no mail; nothing counted or sent.
    const other = await mailer.sendCode(requestFrom('192.0.2.7'), {
      realm: REALM,
      address: 'someone-else-entirely@example.com',
      mail: CODE_MAIL,
      flow: 'register',
      passHash: 'h'.repeat(43),
      passAddressHmac: bound,
    });
    expect(other).toEqual({ kind: 'accepted', passUsed: false });
    expect(h.reserved).toEqual([]);

    // Its own address goes to the caps with the pass.
    const own = await mailer.sendCode(requestFrom('192.0.2.7'), {
      realm: REALM,
      address: ADDRESS,
      mail: CODE_MAIL,
      flow: 'register',
      passHash: 'h'.repeat(43),
      passAddressHmac: bound,
    });
    expect(own).toEqual({ kind: 'accepted', passUsed: true });
    expect(h.reserved).toHaveLength(1);
    await h.settle();
    expect(h.sent.map((mail) => mail.to)).toEqual([ADDRESS]);

    await mailer.spendPass(REALM.id, 'h'.repeat(43));
    expect(h.claims).toEqual([`spend:${REALM.id}:${'h'.repeat(43)}`]);
  });

  it('fails closed when the caps cannot decide', async () => {
    const h = harness();
    h.deps.caps.reserve = async () => {
      throw new Error('send caps: reserve timed out');
    };
    await expect(
      createCappedMailer(h.deps).sendCode(requestFrom('192.0.2.7'), {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      })
    ).rejects.toThrow(/timed out/);
    await h.settle();
    expect(h.sent).toEqual([]);
  });

  it('counts only mail with a code, and never holds back mail without one', async () => {
    const h = harness();
    const mailer = createCappedMailer(h.deps);

    await expect(
      mailer.sendCode(requestFrom('192.0.2.7'), {
        realm: REALM,
        address: ADDRESS,
        mail: { template: 'account_exists' } as never,
        flow: 'register',
      })
    ).rejects.toThrow(/carries a code/);
    expect(() => mailer.sendUncounted(REALM, ADDRESS, CODE_MAIL)).toThrow(
      /send caps/
    );

    mailer.sendUncounted(REALM, ADDRESS, { template: 'password_changed' });
    await h.settle();
    expect(h.reserved).toEqual([]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: { template: 'password_changed' },
        baseUrl: REALM.issuer,
      },
    ]);
  });

  it('sends the password-disabled notice once a day, with a reset pass', async () => {
    const h = harness();
    const notices = createCappedMailer(h.deps).passwordDisabledNotices;

    await expect(
      notices.passwordDisabled({
        realmId: REALM.id,
        userId: 'u',
        identifier: ADDRESS,
      })
    ).resolves.toBe(true);

    expect(h.claims).toEqual([
      `claim:password_disabled:id-${ADDRESS.length}`,
      `mint:reset:id-${ADDRESS.length}`,
    ]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: {
          template: 'password_disabled',
          pass: PASS,
          passExpiresInSeconds: 86_400,
        },
        baseUrl: REALM.issuer,
      },
    ]);

    const claimed = harness({ claim: false });
    // Not sent by this call, and it says so: the caller records no notice.
    await expect(
      createCappedMailer(claimed.deps).passwordDisabledNotices.passwordDisabled(
        {
          realmId: REALM.id,
          userId: 'u',
          identifier: ADDRESS,
        }
      )
    ).resolves.toBe(false);
    expect(claimed.sent).toEqual([]);
  });

  it('tells the owner of an address somebody asked to change to once a day, with no pass', async () => {
    const h = harness();
    createCappedMailer(h.deps).addressChangeTaken(REALM, ADDRESS);
    expect(h.claims).toEqual([]);
    await h.settle();
    expect(h.claims).toEqual([
      `claim:address_change_taken:id-${ADDRESS.length}`,
    ]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: { template: 'account_exists', attempt: 'address_change' },
        baseUrl: REALM.issuer,
      },
    ]);
    expect(h.reserved).toEqual([]);

    const claimed = harness({ claim: false });
    createCappedMailer(claimed.deps).addressChangeTaken(REALM, ADDRESS);
    await claimed.settle();
    expect(claimed.sent).toEqual([]);

    // A mail that did not leave gives the day's claim back.
    const refused = harness({ transportRefuses: true });
    createCappedMailer(refused.deps).addressChangeTaken(REALM, ADDRESS);
    await refused.settle();
    expect(refused.claims).toEqual([
      `claim:address_change_taken:id-${ADDRESS.length}`,
      `release:address_change_taken:id-${ADDRESS.length}`,
    ]);
  });

  it('sends the recovery codes’ 100-failures notice once a day per account, with no pass (#649)', async () => {
    const h = harness();
    const mailer = createCappedMailer(h.deps);
    const USER = '0199fa20-5e1a-7000-8000-000000000001';

    expect(
      await mailer.recoveryCodesFailed({ realm: REALM, userId: USER })
    ).toBe(true);
    await h.settle();
    // Keyed on the account's own HMAC, not its address's.
    expect(h.claims).toEqual([
      `claim:recovery_codes_failed:id-${`user:${USER}`.length}`,
    ]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: { template: 'recovery_codes_failed' },
        baseUrl: REALM.issuer,
      },
    ]);

    // The day's notice went: no mail, and the caller raises no second alert.
    const claimed = harness({ claim: false });
    expect(
      await createCappedMailer(claimed.deps).recoveryCodesFailed({
        realm: REALM,
        userId: USER,
      })
    ).toBe(false);
    await claimed.settle();
    expect(claimed.sent).toEqual([]);

    // An account without an address: the claim still counts, nothing is mailed.
    const silent = harness();
    vi.mocked(silent.deps.noticeAddressOf).mockResolvedValueOnce(undefined);
    expect(
      await createCappedMailer(silent.deps).recoveryCodesFailed({
        realm: REALM,
        userId: USER,
      })
    ).toBe(true);
    await silent.settle();
    expect(silent.sent).toEqual([]);
    expect(silent.deps.unsent).toHaveBeenCalledExactlyOnceWith(
      'recovery_codes_failed',
      'no_address'
    );
    expect(h.deps.unsent).not.toHaveBeenCalled();
    expect(claimed.deps.unsent).not.toHaveBeenCalled();
    expect(claimed.deps.noticeAddressOf).not.toHaveBeenCalled();
  });

  it('claims a once-a-day notice whose address cannot be read, and counts it as failed', async () => {
    const h = harness();
    vi.mocked(h.deps.noticeAddressOf).mockRejectedValueOnce(
      new Error('database down')
    );

    // The caller still learns of the claim: it alerts the operator on it.
    expect(
      await createCappedMailer(h.deps).recoveryCodesFailed({
        realm: REALM,
        userId: '0199fa20-5e1a-7000-8000-000000000003',
      })
    ).toBe(true);
    await h.settle();

    expect(h.sent).toEqual([]);
    expect(h.deps.unsent).toHaveBeenCalledExactlyOnceWith(
      'recovery_codes_failed',
      'failed'
    );
    expect(h.failed).toEqual([
      {
        label: 'the recovery-codes-failed notice was not sent',
        message: 'database down',
      },
    ]);
  });

  it('sends the wrong-second-factor notice once a day per account, apart from the recovery codes’ (#653)', async () => {
    const h = harness();
    const mailer = createCappedMailer(h.deps);
    const USER = '0199fa20-5e1a-7000-8000-000000000002';

    expect(
      await mailer.secondFactorFailed({ realm: REALM, userId: USER })
    ).toBe(true);
    await h.settle();
    // Its own kind on the account's HMAC: the recovery codes' notice keeps its own day.
    expect(h.claims).toEqual([
      `claim:second_factor_failed:id-${`user:${USER}`.length}`,
    ]);
    expect(h.sent).toEqual([
      {
        to: ADDRESS,
        mail: { template: 'second_factor_failed' },
        baseUrl: REALM.issuer,
      },
    ]);

    const claimed = harness({ claim: false });
    expect(
      await createCappedMailer(claimed.deps).secondFactorFailed({
        realm: REALM,
        userId: USER,
      })
    ).toBe(false);
    await claimed.settle();
    expect(claimed.sent).toEqual([]);
  });

  it('gives the day’s password-disabled notice back and rejects when the transport refuses it', async () => {
    const h = harness({ transportRefuses: true });

    const told = createCappedMailer(
      h.deps
    ).passwordDisabledNotices.passwordDisabled({
      realmId: REALM.id,
      userId: 'u',
      identifier: ADDRESS,
    });

    // The rejection is what raises the hard action's alert; it names no address.
    await expect(told).rejects.toThrow(
      'the mail transport refused the message'
    );
    await told.catch((error: Error) =>
      expect(error.message).not.toContain(ADDRESS)
    );
    expect(h.claims).toEqual([
      `claim:password_disabled:id-${ADDRESS.length}`,
      `mint:reset:id-${ADDRESS.length}`,
      `release:password_disabled:id-${ADDRESS.length}`,
    ]);
  });

  it('gives the ceiling notice’s claim back when it does not go out, so the next refusal tries again', async () => {
    const h = harness({
      decision: {
        kind: 'refused',
        tier: 'ceiling',
        retryAfterMs: 1000,
        alert: true,
      },
      account: { userId: OWNER_ID, enabled: true, verified: true },
      transportRefuses: true,
    });

    const outcome = await createCappedMailer(h.deps).sendCode(
      requestFrom('192.0.2.7'),
      {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      }
    );
    await h.settle();

    expect(outcome).toEqual({ kind: 'capped', retryAfterSeconds: 1 });
    expect(h.claims).toEqual([
      `claim:send_ceiling:id-${ADDRESS.length}`,
      `mint:reset:id-${ADDRESS.length}`,
      `release:send_ceiling:id-${ADDRESS.length}`,
    ]);
    expect(h.failed).toEqual([
      {
        label: 'the send-ceiling notice was not sent',
        message: 'engine mail: the mail transport refused the message',
      },
    ]);
  });

  it('logs a mailed code the transport refused, after the same answer', async () => {
    const h = harness({ transportRefuses: true });

    const outcome = await createCappedMailer(h.deps).sendCode(
      requestFrom('192.0.2.7'),
      {
        realm: REALM,
        address: ADDRESS,
        mail: CODE_MAIL,
        flow: 'reset',
      }
    );
    await h.settle();

    expect(outcome).toEqual({ kind: 'accepted', passUsed: false });
    expect(h.failed.map((failure) => failure.label)).toEqual([
      'a mailed code was not sent',
    ]);
  });

  it('asks the realm’s transport whether the notice can go out, a mock counting only outside production', async () => {
    const h = harness();
    expect(
      await createCappedMailer(h.deps).passwordDisabledNotices.canSend(REALM.id)
    ).toBe(true);
    expect(h.deps.mail.canSend).toHaveBeenCalledWith(REALM.id, {
      mockSends: true,
    });

    const production = harness();
    await createCappedMailer({
      ...production.deps,
      mockSends: false,
    }).passwordDisabledNotices.canSend(REALM.id);
    expect(production.deps.mail.canSend).toHaveBeenCalledWith(REALM.id, {
      mockSends: false,
    });
  });

  it('refuses a password-disabled notice for a realm that is gone', async () => {
    const h = harness();
    await expect(
      createCappedMailer(h.deps).passwordDisabledNotices.passwordDisabled({
        realmId: '00000000-0000-4000-8000-000000000000',
        userId: 'u',
        identifier: ADDRESS,
      })
    ).rejects.toThrow(/gone/);
    expect(h.claims).toEqual([]);
  });
});
