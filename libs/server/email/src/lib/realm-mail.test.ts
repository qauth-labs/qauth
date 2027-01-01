import nodemailer from 'nodemailer';
import { describe, expect, it, vi } from 'vitest';

import type { EmailOptions, EmailProvider } from '../types';
import type { MailStoredLogo } from './engine-mail/brand';
import type { NoticeSwitches } from './engine-mail/notices';
import {
  createEmailProvider,
  formatMailbox,
  type MailTransport,
} from './provider-factory';
import { MockEmailProvider } from './providers/mock.provider';
import { ResendEmailProvider } from './providers/resend.provider';
import { SmtpEmailProvider } from './providers/smtp.provider';
import {
  createRealmMailService,
  type RealmMailBrand,
  type RealmMailRead,
  type RealmMailSecretPath,
  type RealmMailSettings,
  RealmMailUnavailableError,
} from './realm-mail';

vi.mock('nodemailer', () => ({
  default: { createTransport: vi.fn(() => ({ sendMail: vi.fn() })) },
}));

const REALM_A = '0190a6d4-5b8e-7c3a-9f12-3b4c5d6e7f80';
const REALM_B = '0190a6d4-5b8e-7c3a-9f12-3b4c5d6e7f81';
const PASSWORD_A = 'realm-a-smtp-password-never-shown';
const PASSWORD_B = 'realm-b-smtp-password-never-shown';
const LINK = { baseUrl: 'https://auth.example.com' };
/** A mail with no data of its own. */
const MAIL = { template: 'password_changed' } as const;

const MOCK: RealmMailSettings = {
  provider: 'mock',
  fromAddress: 'no-reply@example.com',
  fromName: 'QAuth',
  smtp: { host: null, port: null, secure: true, user: null },
};

function smtp(host: string): RealmMailSettings {
  return {
    provider: 'smtp',
    fromAddress: `no-reply@${host}`,
    fromName: 'Example',
    smtp: { host, port: 2525, secure: false, user: 'mailer' },
  };
}

/** What a read says of a realm that set no brand, no switch and no console address. */
const PLAIN = {
  brand: { name: null, footer: null, colors: null },
  notices: { newDevice: true, newAgentGrant: true, recoveryCodesFailed: true },
  accountConsole: false,
  logo: async () => undefined,
} satisfies Omit<RealmMailRead, 'version' | 'mail' | 'secretOf'>;

/** A realm the source reads: its settings, counter and secrets, each changeable. */
interface FakeRealm {
  version: number;
  mail: RealmMailSettings;
  secrets: Partial<Record<RealmMailSecretPath, string>>;
  brand?: RealmMailBrand;
  notices?: NoticeSwitches;
  accountConsole?: boolean;
  logo?: () => Promise<MailStoredLogo | undefined>;
}

function fakeSource(realms: Record<string, FakeRealm>) {
  const secretReads: { realmId: string; path: RealmMailSecretPath }[] = [];
  const source = {
    read: vi.fn(async (realmId: string): Promise<RealmMailRead | undefined> => {
      const realm = realms[realmId];
      if (realm === undefined) return undefined;
      return {
        ...PLAIN,
        ...(realm.brand === undefined ? {} : { brand: realm.brand }),
        ...(realm.notices === undefined ? {} : { notices: realm.notices }),
        ...(realm.accountConsole === undefined
          ? {}
          : { accountConsole: realm.accountConsole }),
        ...(realm.logo === undefined ? {} : { logo: realm.logo }),
        version: realm.version,
        mail: structuredClone(realm.mail),
        secretOf: async (path) => {
          secretReads.push({ realmId, path });
          return realm.secrets[path];
        },
      };
    }),
  };
  return { source, secretReads };
}

/** A provider per transport built, recording the transport and every mail it sends. */
function recordingProviders() {
  const built: { transport: MailTransport; sent: EmailOptions[] }[] = [];
  const createProvider = vi.fn((transport: MailTransport): EmailProvider => {
    const entry = { transport, sent: [] as EmailOptions[] };
    built.push(entry);
    return {
      async sendEmail(mail) {
        entry.sent.push(mail);
        return { success: true, messageId: `sent-${built.length}` };
      },
    };
  });
  return { built, createProvider };
}

describe('createEmailProvider', () => {
  it('builds each transport QAuth sends through', async () => {
    expect(createEmailProvider({ provider: 'mock' })).toBeInstanceOf(
      MockEmailProvider
    );
    expect(
      createEmailProvider({ provider: 'resend', apiKey: 're_key' })
    ).toBeInstanceOf(ResendEmailProvider);
    const provider = createEmailProvider(
      {
        provider: 'smtp',
        host: 'smtp.example.com',
        port: 587,
        secure: false,
        user: 'mailer',
        password: PASSWORD_A,
      },
      {
        allowPlaintext: false,
        allowedHosts: new Set(),
        lookup: async () => [{ address: '93.184.216.34' }],
      }
    );
    expect(provider).toBeInstanceOf(SmtpEmailProvider);
    // The transport is built for each mail, to the address checked then.
    await provider.sendEmail({
      to: 'user@example.com',
      from: 'no-reply@example.com',
      subject: 'Hi',
      text: 'Body',
    });
    expect(nodemailer.createTransport).toHaveBeenLastCalledWith(
      expect.objectContaining({
        options: expect.objectContaining({
          host: '93.184.216.34',
          servername: 'smtp.example.com',
          port: 587,
          secure: false,
          requireTLS: true,
          auth: { user: 'mailer', pass: PASSWORD_A },
        }),
      })
    );
  });
});

describe('formatMailbox', () => {
  it('writes the sender name before the address', () => {
    expect(formatMailbox('QAuth', 'no-reply@example.com')).toBe(
      'QAuth <no-reply@example.com>'
    );
    expect(formatMailbox('Example Corp', 'a@example.com')).toBe(
      'Example Corp <a@example.com>'
    );
  });

  it('gives the address alone when there is no name', () => {
    expect(formatMailbox('', 'a@example.com')).toBe('a@example.com');
    expect(formatMailbox(null, 'a@example.com')).toBe('a@example.com');
    expect(formatMailbox('   ', 'a@example.com')).toBe('a@example.com');
  });

  it('quotes a name a phrase cannot hold, so it never adds an address or a header', () => {
    expect(formatMailbox('Example, Inc.', 'a@example.com')).toBe(
      '"Example, Inc." <a@example.com>'
    );
    expect(formatMailbox('Evil <x@evil.example>', 'a@example.com')).toBe(
      '"Evil <x@evil.example>" <a@example.com>'
    );
    expect(formatMailbox('Say "hi" \\ there', 'a@example.com')).toBe(
      '"Say \\"hi\\" \\\\ there" <a@example.com>'
    );
    expect(formatMailbox('Line\r\nBcc: x@evil.example', 'a@example.com')).toBe(
      '"Line  Bcc: x@evil.example" <a@example.com>'
    );
  });
});

describe('createRealmMailService (#529)', () => {
  it('sends each realm through its own transport, from its own sender', async () => {
    const { source } = fakeSource({
      [REALM_A]: {
        version: 1,
        mail: smtp('smtp-a.example.com'),
        secrets: { 'mail.smtp.password': PASSWORD_A },
      },
      [REALM_B]: {
        version: 1,
        mail: smtp('smtp-b.example.com'),
        secrets: { 'mail.smtp.password': PASSWORD_B },
      },
    });
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    await service.sendEngineMail(REALM_B, 'b@example.com', MAIL, LINK);

    expect(built.map((entry) => entry.transport)).toEqual([
      {
        provider: 'smtp',
        host: 'smtp-a.example.com',
        port: 2525,
        secure: false,
        user: 'mailer',
        password: PASSWORD_A,
      },
      {
        provider: 'smtp',
        host: 'smtp-b.example.com',
        port: 2525,
        secure: false,
        user: 'mailer',
        password: PASSWORD_B,
      },
    ]);
    expect(built[0]?.sent.map((mail) => [mail.to, mail.from])).toEqual([
      ['a@example.com', 'Example <no-reply@smtp-a.example.com>'],
    ]);
    expect(built[1]?.sent.map((mail) => [mail.to, mail.from])).toEqual([
      ['b@example.com', 'Example <no-reply@smtp-b.example.com>'],
    ]);
  });

  it('names each realm’s mail after its sender, and carries QAuth’s mark only under QAuth’s name', async () => {
    const { source } = fakeSource({
      [REALM_A]: {
        version: 1,
        mail: { ...MOCK, fromName: 'delur.io' },
        secrets: {},
      },
      [REALM_B]: { version: 1, mail: MOCK, secrets: {} },
    });
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    await service.sendEngineMail(
      REALM_A,
      'a@example.com',
      { template: 'account_exists' },
      LINK
    );
    await service.sendEngineMail(REALM_B, 'b@example.com', MAIL, LINK);

    const [changed, exists] = built[0]?.sent ?? [];
    for (const mail of [changed, exists]) {
      // A dot is not an atom character, so the phrase is quoted (RFC 5322).
      expect(mail?.from).toBe('"delur.io" <no-reply@example.com>');
      expect(mail?.html).toContain('delur.io');
      expect(mail?.html).not.toContain('QAuth');
      expect(mail?.text).not.toContain('QAuth');
      expect(mail?.html).not.toContain('cid:');
      expect(mail?.inlineImages).toEqual([]);
    }
    expect(changed?.text).toContain('This email was sent by delur.io');

    const qauth = built[1]?.sent[0];
    expect(qauth?.html).toContain('cid:');
    expect(qauth?.inlineImages).toHaveLength(1);
  });

  describe('what a realm says about its notices (#693)', () => {
    /** A PNG as the logo store holds one: its signature, then whatever the store re-encoded. */
    const LOGO: MailStoredLogo = {
      png: Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        Buffer.from('logo'),
      ]),
      width: 800,
      height: 96,
    };
    const NEW_DEVICE = {
      template: 'new_device',
      device: 'Firefox on Linux',
    } as const;
    const AGENT_GRANT = {
      template: 'new_agent_grant',
      agent: { name: 'Example Agent' },
      approvedAt: '2027-01-01T02:05:09Z',
      remembered: true,
    } as const;
    const CODES_FAILED = { template: 'recovery_codes_failed' } as const;

    function serviceFor(realm: Partial<FakeRealm>) {
      const { source } = fakeSource({
        [REALM_A]: {
          version: 1,
          mail: { ...MOCK, fromName: 'delur.io' },
          secrets: {},
          ...realm,
        },
      });
      const { built, createProvider } = recordingProviders();
      const onNotice = vi.fn();
      const onLogoError = vi.fn();
      return {
        service: createRealmMailService({
          source,
          createProvider,
          onNotice,
          onLogoError,
        }),
        sent: () => built.flatMap((entry) => entry.sent),
        built,
        onNotice,
        onLogoError,
      };
    }

    it('draws the mail with the realm’s brand settings and carries its logo', async () => {
      const { service, sent } = serviceFor({
        brand: {
          name: 'Acme',
          footer: 'Acme Inc., 1 Main Street',
          colors: { primary: '#aa0011', background: '#fafafa' },
        },
        logo: async () => LOGO,
      });

      await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);

      const [mail] = sent();
      expect(mail?.from).toBe('"delur.io" <no-reply@example.com>');
      expect(mail?.text).toContain('This email was sent by Acme');
      expect(mail?.html).toContain('Acme Inc., 1 Main Street');
      expect(mail?.html).toContain('#fafafa');
      expect(mail?.html).toContain('src="cid:brand-logo@qauth.mail"');
      expect(mail?.html).toContain('alt="Acme"');
      expect(mail?.inlineImages).toEqual([
        {
          contentId: 'brand-logo@qauth.mail',
          filename: 'logo.png',
          contentType: 'image/png',
          content: LOGO.png,
        },
      ]);
    });

    it('sends a new logo with the next mail, though the policy counter stands still', async () => {
      const stored: MailStoredLogo[] = [];
      const { service, sent, built } = serviceFor({
        logo: async () => stored.at(-1),
      });

      await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
      stored.push(LOGO);
      await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);

      expect(sent().map((mail) => mail.inlineImages?.length)).toEqual([0, 1]);
      expect(built).toHaveLength(1);
    });

    it('sends the mail without a logo that cannot be read, and says so', async () => {
      const unreadable = new Error(
        'permission denied for table realm_brand_logos'
      );
      const { service, sent, onLogoError } = serviceFor({
        logo: async () => {
          throw unreadable;
        },
      });

      const result = await service.sendEngineMail(
        REALM_A,
        'a@example.com',
        MAIL,
        LINK
      );

      expect(result.success).toBe(true);
      expect(sent()[0]?.text).toContain('This email was sent by delur.io');
      expect(onLogoError).toHaveBeenCalledWith(REALM_A, unreadable);
    });

    it.each([
      [
        NEW_DEVICE,
        { newDevice: false, newAgentGrant: true, recoveryCodesFailed: true },
        'new_device',
      ],
      [
        AGENT_GRANT,
        { newDevice: true, newAgentGrant: false, recoveryCodesFailed: true },
        'new_agent_grant',
      ],
      [
        CODES_FAILED,
        { newDevice: true, newAgentGrant: true, recoveryCodesFailed: false },
        'recovery_codes_failed',
      ],
    ] as const)(
      'stops %j when the realm switches it off, and only it',
      async (mail, off, name) => {
        const { service, sent, onNotice } = serviceFor({ notices: off });

        expect(
          await service.sendEngineMail(REALM_A, 'a@example.com', mail, LINK)
        ).toEqual({
          success: true,
          switchedOff: true,
        });
        expect(sent()).toEqual([]);
        expect(onNotice.mock.calls).toEqual([[name, 'switched_off']]);

        const other = mail === NEW_DEVICE ? CODES_FAILED : NEW_DEVICE;
        await service.sendEngineMail(REALM_A, 'a@example.com', other, LINK);
        await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
        expect(sent()).toHaveLength(2);
      }
    );

    it('sends every other mail of a realm that switched off all it may', async () => {
      const { service, sent } = serviceFor({
        notices: {
          newDevice: false,
          newAgentGrant: false,
          recoveryCodesFailed: false,
        },
      });
      const pass = 'p'.repeat(43);
      const mandatory = [
        { template: 'password_changed' },
        { template: 'password_disabled', pass, passExpiresInSeconds: 60 },
        {
          template: 'send_ceiling',
          flow: 'reset',
          pass,
          passExpiresInSeconds: 60,
        },
        { template: 'second_factor_disabled' },
        { template: 'second_factor_failed' },
        { template: 'passkey_added' },
        { template: 'totp_removed' },
        { template: 'recovery_code_used', unusedCodes: 3 },
        { template: 'recovery_codes_regenerated' },
        { template: 'address_changed', use: 'sign_in' },
        { template: 'account_deleted' },
      ] as const;

      for (const mail of mandatory) {
        const result = await service.sendEngineMail(
          REALM_A,
          'a@example.com',
          mail,
          LINK
        );
        expect(result.switchedOff, mail.template).toBeUndefined();
      }
      expect(sent()).toHaveLength(mandatory.length);
    });

    it('needs no transport to stop a notice the realm switched off', async () => {
      const { service, onNotice } = serviceFor({
        mail: smtp('smtp-a.example.com'),
        notices: {
          newDevice: false,
          newAgentGrant: true,
          recoveryCodesFailed: true,
        },
      });

      await expect(
        service.sendEngineMail(REALM_A, 'a@example.com', NEW_DEVICE, LINK)
      ).resolves.toMatchObject({ success: true, switchedOff: true });
      await expect(
        service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
      ).rejects.toThrow(RealmMailUnavailableError);
      expect(onNotice.mock.calls).toEqual([
        ['new_device', 'switched_off'],
        ['password_changed', 'failed'],
      ]);
    });

    it('links to the security log on the realm’s issuer once the console has an address', async () => {
      const link = `${LINK.baseUrl}/auth/security-log`;
      const without = serviceFor({ accountConsole: false });
      const with_ = serviceFor({ accountConsole: true });

      await without.service.sendEngineMail(
        REALM_A,
        'a@example.com',
        MAIL,
        LINK
      );
      await with_.service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);

      expect(without.sent()[0]?.text).not.toContain('security-log');
      expect(with_.sent()[0]?.text).toContain(link);
      expect(with_.sent()[0]?.html).toContain(`href="${link}"`);
    });

    it('tells the observer of each notice, and of no code', async () => {
      const { source } = fakeSource({
        [REALM_A]: { version: 1, mail: MOCK, secrets: {} },
      });
      const onNotice = vi.fn();
      const results = [
        { success: true },
        { success: true },
        { success: false, error: 'refused' },
      ];
      const service = createRealmMailService({
        source,
        onNotice,
        createProvider: () => ({
          sendEmail: async () => results.shift() ?? { success: true },
        }),
      });

      const code = {
        template: 'code',
        purpose: 'verify_account',
        code: '12345678',
        expiresInSeconds: 600,
      } as const;
      await service.sendEngineMail(REALM_A, 'a@example.com', code, LINK);
      await service.sendEngineMail(
        REALM_A,
        'a@example.com',
        { template: 'totp_added' },
        LINK
      );
      await service.sendEngineMail(
        REALM_A,
        'a@example.com',
        { template: 'passkey_added' },
        LINK
      );

      expect(onNotice.mock.calls).toEqual([
        ['credential_added', 'sent'],
        ['credential_added', 'failed'],
      ]);
    });
  });

  it('keeps a realm sender for its policy counter, and builds it anew when the counter moves', async () => {
    const realm: FakeRealm = {
      version: 4,
      mail: smtp('smtp-a.example.com'),
      secrets: { 'mail.smtp.password': PASSWORD_A },
    };
    const { source, secretReads } = fakeSource({ [REALM_A]: realm });
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    // Every mail reads the policies, and a build reads them once more after
    // the secret; the secret is read once per counter.
    expect(source.read).toHaveBeenCalledTimes(3);
    expect(secretReads).toHaveLength(1);
    expect(built).toHaveLength(1);

    // An update stores a new password and raises the counter: the next mail uses it.
    realm.secrets['mail.smtp.password'] = PASSWORD_B;
    realm.version = 5;
    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    expect(built).toHaveLength(2);
    expect(built[1]?.transport).toMatchObject({ password: PASSWORD_B });
    expect(built[1]?.sent).toHaveLength(1);

    // A transport change, too.
    realm.mail = MOCK;
    realm.version = 6;
    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    expect(built[2]?.transport).toEqual({ provider: 'mock' });
    expect(built[2]?.sent[0]?.from).toBe('QAuth <no-reply@example.com>');
  });

  it('sends through the mock provider with no secret', async () => {
    const { source, secretReads } = fakeSource({
      [REALM_A]: { version: 1, mail: MOCK, secrets: {} },
    });
    const service = createRealmMailService({ source });

    const result = await service.sendEngineMail(
      REALM_A,
      'a@example.com',
      MAIL,
      LINK
    );

    expect(result.success).toBe(true);
    expect(secretReads).toEqual([]);
  });

  it('refuses a realm whose transport lacks a secret or a field, naming the path only', async () => {
    const realms: Record<string, FakeRealm> = {
      [REALM_A]: { version: 1, mail: smtp('smtp-a.example.com'), secrets: {} },
      [REALM_B]: {
        version: 1,
        mail: { ...MOCK, provider: 'resend' },
        secrets: { 'mail.smtp.password': PASSWORD_B },
      },
    };
    const { source } = fakeSource(realms);
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await expect(
      service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
    ).rejects.toThrow(
      new RealmMailUnavailableError(
        REALM_A,
        'mail.smtp.password is not set, and mail.provider is smtp'
      )
    );
    await expect(
      service.sendEngineMail(REALM_B, 'b@example.com', MAIL, LINK)
    ).rejects.toThrow('mail.resend.apiKey is not set');
    realms[REALM_A] = {
      version: 2,
      mail: {
        ...smtp('smtp-a.example.com'),
        smtp: { host: 'h', port: null, secure: true, user: 'u' },
      },
      secrets: { 'mail.smtp.password': PASSWORD_A },
    };
    const refused = await service
      .sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
      .catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(RealmMailUnavailableError);
    expect((refused as Error).message).toContain('mail.smtp.port');
    expect((refused as Error).message).not.toContain(PASSWORD_A);
    expect(built).toEqual([]);
  });

  it('tries again on the next mail once the secret is set', async () => {
    const realm: FakeRealm = {
      version: 1,
      mail: smtp('smtp-a.example.com'),
      secrets: {},
    };
    const { source } = fakeSource({ [REALM_A]: realm });
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await expect(
      service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
    ).rejects.toThrow();
    // The same counter: the secret store gained the value through the boot seed.
    realm.secrets['mail.smtp.password'] = PASSWORD_A;
    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    expect(built).toHaveLength(1);
  });

  it('wraps a secret that cannot be read, without its value', async () => {
    const service = createRealmMailService({
      source: {
        read: async () => ({
          ...PLAIN,
          version: 1,
          mail: smtp('smtp-a.example.com'),
          secretOf: async () => {
            throw new Error('ciphertext did not authenticate');
          },
        }),
      },
    });

    const refused = await service
      .sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
      .catch((error: unknown) => error);

    expect(refused).toBeInstanceOf(RealmMailUnavailableError);
    expect((refused as Error).message).toBe(
      `The realm ${REALM_A} cannot send mail: mail.smtp.password cannot be read`
    );
    expect((refused as Error).cause).toBeInstanceOf(Error);
  });

  it('never pairs the policies of one update with the secret of another', async () => {
    // An update moves the realm to another host and password between the
    // read of its policies and the read of its secret.
    const realm: FakeRealm = {
      version: 1,
      mail: smtp('old.example.com'),
      secrets: { 'mail.smtp.password': PASSWORD_A },
    };
    const reads: number[] = [];
    let moved = false;
    const source = {
      read: async (): Promise<RealmMailRead> => {
        reads.push(realm.version);
        const snapshot = {
          ...PLAIN,
          version: realm.version,
          mail: structuredClone(realm.mail),
        };
        return {
          ...snapshot,
          secretOf: async (path) => {
            if (!moved) {
              moved = true;
              realm.version = 2;
              realm.mail = smtp('new.example.com');
              realm.secrets['mail.smtp.password'] = PASSWORD_B;
            }
            return realm.secrets[path];
          },
        };
      },
    };
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({ source, createProvider });

    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);

    // One provider, for the policies and the secret of the same update.
    expect(built.map((entry) => entry.transport)).toEqual([
      expect.objectContaining({
        host: 'new.example.com',
        password: PASSWORD_B,
      }),
    ]);
    expect(reads).toEqual([1, 2, 2]);
  });

  it('gives up when the policies change at every read, building nothing', async () => {
    let version = 0;
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({
      source: {
        read: async () => ({
          ...PLAIN,
          version: (version += 1),
          mail: smtp('smtp.example.com'),
          secretOf: async () => PASSWORD_A,
        }),
      },
      createProvider,
    });

    await expect(
      service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
    ).rejects.toThrow('changed each time');
    expect(built).toEqual([]);
  });

  it('refuses an unknown realm', async () => {
    const service = createRealmMailService({ source: fakeSource({}).source });
    await expect(
      service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK)
    ).rejects.toBeInstanceOf(RealmMailUnavailableError);
  });

  it('keeps at most maxRealms senders, the one used longest ago going first', async () => {
    const ids = ['r1', 'r2', 'r3'];
    const { source } = fakeSource(
      Object.fromEntries(
        ids.map((id) => [id, { version: 1, mail: MOCK, secrets: {} }])
      )
    );
    const { built, createProvider } = recordingProviders();
    const service = createRealmMailService({
      source,
      createProvider,
      maxRealms: 2,
    });

    await service.sendEngineMail('r1', 'a@example.com', MAIL, LINK);
    await service.sendEngineMail('r2', 'a@example.com', MAIL, LINK);
    await service.sendEngineMail('r1', 'a@example.com', MAIL, LINK);
    await service.sendEngineMail('r3', 'a@example.com', MAIL, LINK);
    expect(built).toHaveLength(3);
    // r2 was dropped, r1 kept.
    await service.sendEngineMail('r1', 'a@example.com', MAIL, LINK);
    expect(built).toHaveLength(3);
    await service.sendEngineMail('r2', 'a@example.com', MAIL, LINK);
    expect(built).toHaveLength(4);
  });

  it("logs the key exchange of each realm's SMTP relay, naming the realm (#1210)", async () => {
    const { source } = fakeSource({
      [REALM_A]: {
        version: 1,
        mail: smtp('smtp-a.example.com'),
        secrets: { 'mail.smtp.password': PASSWORD_A },
      },
      [REALM_B]: {
        version: 1,
        mail: smtp('smtp-b.example.com'),
        secrets: { 'mail.smtp.password': PASSWORD_B },
      },
    });
    const groups: Record<string, string> = {
      'smtp-a.example.com': 'X25519MLKEM768',
      'smtp-b.example.com': 'X25519',
    };
    // Each mail's connection hands its group to the provider's recorder.
    const createProvider = vi.fn(
      (
        transport: MailTransport,
        recordKeyExchange?: (group: string | undefined) => void
      ): EmailProvider => ({
        async sendEmail() {
          if (transport.provider === 'smtp')
            recordKeyExchange?.(groups[transport.host]);
          return { success: true, messageId: 'sent' };
        },
      })
    );
    const keyExchangeLog = { info: vi.fn(), warn: vi.fn() };
    const service = createRealmMailService({
      source,
      createProvider,
      keyExchangeLog,
    });

    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    await service.sendEngineMail(REALM_A, 'a@example.com', MAIL, LINK);
    await service.sendEngineMail(REALM_B, 'b@example.com', MAIL, LINK);

    // The first connection of a sender is logged, the same answer again is not.
    expect(keyExchangeLog.info.mock.calls).toEqual([
      [
        `SMTP relay of realm ${REALM_A}: TLS key exchange X25519MLKEM768, hybrid post-quantum`,
      ],
    ]);
    expect(keyExchangeLog.warn).toHaveBeenCalledTimes(1);
    expect(keyExchangeLog.warn.mock.calls[0]?.[0]).toMatch(
      new RegExp(
        `^SMTP relay of realm ${REALM_B}: TLS key exchange X25519, classical only`
      )
    );
    // The line names the realm, never the relay's address or a secret.
    for (const [line] of [
      ...keyExchangeLog.info.mock.calls,
      ...keyExchangeLog.warn.mock.calls,
    ]) {
      expect(line).not.toContain('smtp-a.example.com');
      expect(line).not.toContain('smtp-b.example.com');
      expect(line).not.toContain(PASSWORD_A);
      expect(line).not.toContain(PASSWORD_B);
    }

    // Without a log, the provider gets no recorder.
    createProvider.mockClear();
    await createRealmMailService({ source, createProvider }).sendEngineMail(
      REALM_A,
      'a@example.com',
      MAIL,
      LINK
    );
    expect(createProvider).toHaveBeenCalledWith(
      expect.objectContaining({ provider: 'smtp' })
    );
    expect(createProvider.mock.calls[0]).toHaveLength(1);
  });

  it('never puts a secret in a result or an error when the transport fails', async () => {
    // The failure holds the password, beside its message: whatever the
    // provider passed on of it but the message would show the secret.
    const sendMail = vi.fn(async () => {
      throw Object.assign(
        new Error('Invalid login: 535 5.7.8 Authentication failed'),
        { auth: { user: 'mailer', pass: PASSWORD_A } }
      );
    });
    vi.mocked(nodemailer.createTransport).mockReturnValueOnce({
      sendMail,
    } as unknown as ReturnType<typeof nodemailer.createTransport>);
    // Answers without DNS, so the mail gets as far as the transport.
    const lookup = vi.fn(async () => [{ address: '93.184.216.34' }]);
    const { source } = fakeSource({
      [REALM_A]: {
        version: 1,
        mail: smtp('smtp-a.example.com'),
        secrets: { 'mail.smtp.password': PASSWORD_A },
      },
    });
    const service = createRealmMailService({
      source,
      smtp: { allowPlaintext: false, allowedHosts: new Set(), lookup },
    });

    const result = await service.sendEngineMail(
      REALM_A,
      'a@example.com',
      MAIL,
      LINK
    );

    // The transport's own failure, not one of the lookup before it.
    expect(lookup).toHaveBeenCalledExactlyOnceWith('smtp-a.example.com');
    expect(sendMail).toHaveBeenCalledTimes(1);
    expect(result).toEqual({
      success: false,
      error:
        'SMTP connection error: Invalid login: 535 5.7.8 Authentication failed',
    });
    expect(JSON.stringify(result)).not.toContain(PASSWORD_A);
  });
});
