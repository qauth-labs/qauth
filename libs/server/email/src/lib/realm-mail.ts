import {
  createTlsGroupRecorder,
  type TlsKeyExchangeLogger,
} from '@qauth-labs/core-crypto';
import type { NoticeName } from '@qauth-labs/shared-account-contract';

import type {
  EmailProvider,
  EmailResult,
  EmailService,
  EmailServiceConfig,
} from '../types';
import { createEmailService } from './email-service';
import {
  type MailBrand,
  type MailStoredLogo,
  resolveMailBrand,
} from './engine-mail/brand';
import {
  noticeOf,
  noticesSwitchedOff,
  type NoticeSwitches,
} from './engine-mail/notices';
import {
  type EngineMail,
  type EngineMailSendContext,
  isSwitchedOffByRealm,
} from './engine-mail/registry';
import {
  createEmailProvider,
  formatMailbox,
  type MailTransport,
} from './provider-factory';
import type { SmtpConnectionPolicy } from './smtp-destination';

/**
 * Each realm's mail sender (ADR-019 Decision 10, issue #529).
 *
 * A realm's transport and sender are realm policies (`mail.*`), and its SMTP
 * password or Resend API key sits in its secret store. The sender of a realm
 * is built on the realm's first mail from what it reads then, and kept for
 * the policy counter it was read at: every mail reads the realm's policies
 * again, and a mail after a change of them, a secret's included, builds the
 * sender anew. So a transport change takes effect on the next mail, without
 * a restart.
 *
 * Every mail of the server goes through here, so this is also where the
 * realm's say over its notices is applied (#693): the brand it is drawn with,
 * whether it links to the account's security log, and the three notices a realm
 * may switch off.
 */

/** A realm's mail transport and sender, as its policies hold them (`mail.*`, without the secrets). */
export interface RealmMailSettings {
  readonly provider: 'mock' | 'resend' | 'smtp';
  readonly fromAddress: string | null;
  readonly fromName: string;
  readonly smtp: {
    readonly host: string | null;
    readonly port: number | null;
    readonly secure: boolean;
    readonly user: string | null;
  };
}

/** What a realm's brand settings give its mail (`brand.*`), each `null` when the realm set none. */
export interface RealmMailBrand {
  /** The service's name in English, the language of every mail. */
  readonly name: string | null;
  /** The footer notice in English. */
  readonly footer: string | null;
  /** The light colours: a mail has no dark mode of its own. */
  readonly colors: {
    readonly primary: string;
    readonly background: string;
  } | null;
}

/** The secret fields of a realm's mail transport, by their policy path. */
export type RealmMailSecretPath = 'mail.smtp.password' | 'mail.resend.apiKey';

/** One read of a realm's mail policies. */
export interface RealmMailRead {
  /** The realm's policy counter (`policies_version`) the settings were read at. */
  readonly version: number;
  readonly mail: RealmMailSettings;
  readonly brand: RealmMailBrand;
  /** The realm's switches for the notices it may switch off (`notices.*`). */
  readonly notices: NoticeSwitches;
  /**
   * Whether the realm says where its account console answers
   * (`accounts.consoleUrl`): only then does a notice link to the account's
   * security log.
   */
  readonly accountConsole: boolean;
  /** The logo an admin uploaded for light mode, or `undefined` when there is none. */
  logo(): Promise<MailStoredLogo | undefined>;
  /**
   * The value of a secret of the transport, or `undefined` when it holds
   * none. Called only to build the transport, and never logged.
   */
  secretOf(path: RealmMailSecretPath): Promise<string | undefined>;
}

/** Where the mail sender reads a realm's mail policies: the policy store and the secret store. */
export interface RealmMailSource {
  /** The realm's mail policies now, or `undefined` when there is no such realm. */
  read(realmId: string): Promise<RealmMailRead | undefined>;
}

/**
 * A realm cannot send mail: there is no such realm, or its transport lacks
 * what it sends with. The message names the realm id and the policy path,
 * never a value.
 */
export class RealmMailUnavailableError extends Error {
  readonly realmId: string;
  override readonly name = 'RealmMailUnavailableError';

  constructor(realmId: string, reason: string, options?: { cause?: unknown }) {
    super(`The realm ${realmId} cannot send mail: ${reason}`, options);
    this.realmId = realmId;
  }
}

/**
 * The mail service of a server with several realms: each mail names the realm
 * it is sent for, and goes out through that realm's transport, from its
 * sender.
 */
export interface RealmEmailService {
  /**
   * Send one of the engine's mails (PRO-14, #637) for the realm `realmId`,
   * through its transport, from its sender: a template of the registry with
   * its data, rendered with `context` (the realm's issuer, and a brand if the
   * caller has one). Without a brand, the mail wears the realm's (`brand.*`),
   * and is named after the realm's sender name (`mail.fromName`), which its
   * `From` header shows, when the brand has no English name.
   *
   * A notice the realm switched off is not sent, and the result says so
   * (`switchedOff`). It says so before the transport is built, so a realm
   * that cannot send mail does not fail a notice it does not want.
   *
   * @throws RealmMailUnavailableError when the realm cannot send mail
   * @throws EngineMailError when the data does not fit the template
   */
  sendEngineMail(
    realmId: string,
    to: string,
    mail: EngineMail,
    context: EngineMailSendContext
  ): Promise<EmailResult>;

  /**
   * Whether the realm `realmId` can send mail now: it exists and its
   * transport has what it sends with. A `mock` transport sends nothing, so it
   * answers `false` unless `mockSends` says a mock counts (a test or a
   * development stack). Never throws for a realm that cannot send; an error
   * reading the realm's policies rejects, so a caller fails closed.
   */
  canSend(
    realmId: string,
    options?: { readonly mockSends?: boolean }
  ): Promise<boolean>;
}

/** What became of a security notice handed to the realm's mail service. */
export type RealmNoticeResult = 'sent' | 'failed' | 'switched_off';

/** What {@link createRealmMailService} takes. */
export interface RealmMailServiceOptions {
  readonly source: RealmMailSource;
  /** The configuration every realm's service shares; the sender comes from the realm. */
  readonly serviceConfig?: Omit<EmailServiceConfig, 'defaultFrom'>;
  /**
   * Builds the provider of a transport; {@link createEmailProvider} unless a
   * test passes its own. `recordKeyExchange` is the realm's key exchange
   * recorder, when there is a `keyExchangeLog`.
   */
  readonly createProvider?: (
    transport: MailTransport,
    recordKeyExchange?: (group: string | undefined) => void
  ) => EmailProvider;
  /**
   * Where the key exchange of each realm's SMTP relay is logged (#1210): the
   * group of the first connection of a realm's sender, and again when the
   * relay's answer changes; a classical group is a warning. Not logged when
   * absent.
   */
  readonly keyExchangeLog?: TlsKeyExchangeLogger;
  /**
   * How an smtp transport may connect: the operator's `SMTP_ALLOWED_HOSTS`
   * and `SMTP_ALLOW_PLAINTEXT`. Strict when absent.
   */
  readonly smtp?: SmtpConnectionPolicy;
  /**
   * Told of every security notice once its mail was sent, failed or was
   * switched off: the server's metric (#693). A code or another mail that is
   * no notice is not told. It must not throw.
   */
  readonly onNotice?: (notice: NoticeName, result: RealmNoticeResult) => void;
  /** Told when a realm's logo could not be read, and the mail goes without it. */
  readonly onLogoError?: (realmId: string, error: unknown) => void;
  /** How many realms' senders to keep; the one used longest ago goes first. 256 by default. */
  readonly maxRealms?: number;
}

const DEFAULT_MAX_REALMS = 256;

/** How often a sender is read again when the realm's policies move while it is built. */
const MAX_BUILD_ATTEMPTS = 3;

/** What a realm's transport needs before it can send, as policy paths. */
function missing(
  realmId: string,
  path: string,
  provider: string
): RealmMailUnavailableError {
  return new RealmMailUnavailableError(
    realmId,
    `${path} is not set, and mail.provider is ${provider}`
  );
}

/**
 * The transport `read` describes, with its secret.
 *
 * @throws RealmMailUnavailableError naming the first path it lacks
 */
async function transportOf(
  realmId: string,
  read: RealmMailRead
): Promise<MailTransport> {
  const { mail } = read;
  if (mail.provider === 'mock') return { provider: 'mock' };
  if (mail.fromAddress === null)
    throw missing(realmId, 'mail.fromAddress', mail.provider);
  const secret = async (path: RealmMailSecretPath) => {
    let value: string | undefined;
    try {
      value = await read.secretOf(path);
    } catch (error) {
      throw new RealmMailUnavailableError(realmId, `${path} cannot be read`, {
        cause: error,
      });
    }
    if (value === undefined) throw missing(realmId, path, mail.provider);
    return value;
  };
  if (mail.provider === 'resend') {
    return { provider: 'resend', apiKey: await secret('mail.resend.apiKey') };
  }
  const { host, port, secure, user } = mail.smtp;
  if (host === null) throw missing(realmId, 'mail.smtp.host', 'smtp');
  if (port === null) throw missing(realmId, 'mail.smtp.port', 'smtp');
  if (user === null) throw missing(realmId, 'mail.smtp.user', 'smtp');
  return {
    provider: 'smtp',
    host,
    port,
    secure,
    user,
    password: await secret('mail.smtp.password'),
  };
}

/**
 * Create the mail service of every realm over `options.source`. Each mail
 * reads the realm's mail policies, and the sender built for the counter it
 * read is reused until the counter moves (#529).
 */
export function createRealmMailService(
  options: RealmMailServiceOptions
): RealmEmailService {
  const { source } = options;
  const createProvider =
    options.createProvider ??
    ((
      transport: MailTransport,
      recordKeyExchange?: (group: string | undefined) => void
    ) => createEmailProvider(transport, options.smtp, recordKeyExchange));
  const maxRealms = options.maxRealms ?? DEFAULT_MAX_REALMS;
  /** By realm id, in the order they were last used. */
  const senders = new Map<
    string,
    { readonly version: number; readonly service: Promise<EmailService> }
  >();

  /**
   * The transport of the realm's policies as they are once its secret is in
   * hand. The policies and the secret are two reads, and an update that
   * changes both (a new host and its password) can commit between them: the
   * transport would pair the old host with the new password, and hand that
   * password to the host the update moves away from. So the counter is read
   * again after the secret, and a counter that moved starts over from the
   * policies it now names. A `mock` transport reads no secret.
   */
  async function consistentTransport(
    realmId: string,
    first: RealmMailRead
  ): Promise<{ read: RealmMailRead; transport: MailTransport }> {
    let read = first;
    for (let attempt = 1; ; attempt += 1) {
      const transport = await transportOf(realmId, read);
      if (transport.provider === 'mock') return { read, transport };
      const again = await source.read(realmId);
      if (again === undefined)
        throw new RealmMailUnavailableError(realmId, 'there is no such realm');
      if (again.version === read.version) return { read, transport };
      if (attempt >= MAX_BUILD_ATTEMPTS) {
        throw new RealmMailUnavailableError(
          realmId,
          'its mail policies changed each time its transport was read'
        );
      }
      read = again;
    }
  }

  async function build(
    realmId: string,
    first: RealmMailRead
  ): Promise<EmailService> {
    const { read, transport } = await consistentTransport(realmId, first);
    // Each sender records its relay's key exchange: logged at its first
    // connection, and again only when the relay's answer changes. The line
    // names the realm, never the relay's address.
    const { keyExchangeLog } = options;
    const provider =
      keyExchangeLog === undefined
        ? createProvider(transport)
        : createProvider(
            transport,
            createTlsGroupRecorder(
              `SMTP relay of realm ${realmId}`,
              keyExchangeLog
            )
          );
    const { fromAddress, fromName } = read.mail;
    return createEmailService(provider, {
      ...options.serviceConfig,
      ...(fromAddress === null
        ? {}
        : { defaultFrom: formatMailbox(fromName, fromAddress) }),
    });
  }

  /** The realm's policies as they are now. */
  async function readRealm(realmId: string): Promise<RealmMailRead> {
    const read = await source.read(realmId);
    if (read === undefined)
      throw new RealmMailUnavailableError(realmId, 'there is no such realm');
    return read;
  }

  /**
   * The realm's look, for one mail. The logo is read each time: it is stored
   * beside the policies, so a new one does not move their counter. A logo
   * that cannot be read is left out, since a notice is worth more than its
   * look.
   */
  async function brandOf(
    realmId: string,
    read: RealmMailRead
  ): Promise<MailBrand> {
    let logo: MailStoredLogo | undefined;
    try {
      logo = await read.logo();
    } catch (error) {
      options.onLogoError?.(realmId, error);
    }
    return resolveMailBrand({
      // Without a name of its own the mail is named after the sender its From
      // header shows, so a realm that sends as "delur.io" does not say QAuth
      // in the body. QAuth's mark goes with QAuth's name only.
      name: read.brand.name ?? read.mail.fromName,
      ...(read.brand.footer === null ? {} : { footer: read.brand.footer }),
      ...(read.brand.colors === null ? {} : { colors: read.brand.colors }),
      ...(logo === undefined ? {} : { logo }),
    });
  }

  async function serviceOf(
    realmId: string,
    read: RealmMailRead
  ): Promise<EmailService> {
    const kept = senders.get(realmId);
    senders.delete(realmId);
    if (kept !== undefined && kept.version === read.version) {
      senders.set(realmId, kept);
      return kept.service;
    }
    const service = build(realmId, read);
    const entry = { version: read.version, service };
    senders.set(realmId, entry);
    // A sender that could not be built is not kept: the next mail tries again.
    service.catch(() => {
      if (senders.get(realmId) === entry) senders.delete(realmId);
    });
    while (senders.size > maxRealms) {
      const oldest = senders.keys().next().value;
      if (oldest === undefined) break;
      senders.delete(oldest);
    }
    return service;
  }

  // Not frozen, as `createEmailService`'s object is not: a test suite wraps a
  // method to read the mail it sends.
  return {
    async sendEngineMail(
      realmId: string,
      to: string,
      mail: EngineMail,
      context: EngineMailSendContext
    ): Promise<EmailResult> {
      const notice = noticeOf(mail);
      const told = (result: RealmNoticeResult) => {
        if (notice !== null) options.onNotice?.(notice, result);
      };
      try {
        const read = await readRealm(realmId);
        if (
          isSwitchedOffByRealm(mail.template, noticesSwitchedOff(read.notices))
        ) {
          told('switched_off');
          return { success: true, switchedOff: true };
        }
        const service = await serviceOf(realmId, read);
        const result = await service.sendEngineMail(to, mail, {
          baseUrl: context.baseUrl,
          brand: context.brand ?? (await brandOf(realmId, read)),
          securityLog: read.accountConsole,
        });
        told(result.success ? 'sent' : 'failed');
        return result;
      } catch (error) {
        told('failed');
        throw error;
      }
    },

    async canSend(
      realmId: string,
      canOptions?: { readonly mockSends?: boolean }
    ) {
      const read = await source.read(realmId);
      if (read === undefined) return false;
      if (read.mail.provider === 'mock') return canOptions?.mockSends === true;
      try {
        await serviceOf(realmId, read);
        return true;
      } catch (error) {
        if (error instanceof RealmMailUnavailableError) return false;
        throw error;
      }
    },
  };
}
