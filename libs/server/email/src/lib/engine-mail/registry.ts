import { createElement, type ReactElement } from 'react';

import type { EmailInlineImage } from '../../types';
import { formatDuration } from '../format-duration';
import {
  ACCOUNT_DELETED_SUBJECT,
  AccountDeletedEmail,
} from '../templates/engine/account-deleted';
import {
  type AccountExistsAttempt,
  ENGINE_ACCOUNT_EXISTS_SUBJECT,
  EngineAccountExistsEmail,
} from '../templates/engine/account-exists';
import {
  AccountLinkEmail,
  accountLinkSubject,
} from '../templates/engine/account-link';
import {
  ADDRESS_CHANGED_SUBJECTS,
  AddressChangedEmail,
  type ChangedAddressUse,
} from '../templates/engine/address-changed';
import {
  ADMIN_ACCOUNT_CHANGE_SUBJECTS,
  AdminAccountChangeEmail,
} from '../templates/engine/admin-account-change';
import {
  CodeEmail,
  codeEmailSubject,
  type MailCodePurpose,
} from '../templates/engine/code-email';
import {
  PASSKEY_REMOVED_SUBJECT,
  PasskeyRemovedEmail,
  TOTP_REMOVED_SUBJECT,
  TotpRemovedEmail,
} from '../templates/engine/credential-removed';
import {
  INVITATION_SUBJECT,
  InvitationEmail,
} from '../templates/engine/invitation';
import { SecurityLogUrl } from '../templates/engine/layout';
import {
  type GrantedAgent,
  type GrantLocation,
  NEW_AGENT_GRANT_SUBJECT,
  NewAgentGrantEmail,
} from '../templates/engine/new-agent-grant';
import {
  NEW_DEVICE_SUBJECT,
  NewDeviceEmail,
} from '../templates/engine/new-device';
import {
  PASSKEY_ADDED_SUBJECT,
  PasskeyAddedEmail,
} from '../templates/engine/passkey-added';
import {
  PASSWORD_CHANGED_SUBJECT,
  PasswordChangedEmail,
} from '../templates/engine/password-changed';
import {
  PASSWORD_DISABLED_SUBJECT,
  PasswordDisabledEmail,
} from '../templates/engine/password-disabled';
import {
  RECOVERY_CODE_USED_SUBJECT,
  RECOVERY_CODES_FAILED_SUBJECT,
  RECOVERY_CODES_REGENERATED_SUBJECT,
  RecoveryCodesFailedEmail,
  RecoveryCodesRegeneratedEmail,
  RecoveryCodeUsedEmail,
} from '../templates/engine/recovery-codes';
import {
  RESOURCE_SERVER_REVIEWED_SUBJECTS,
  ResourceServerReviewedEmail,
} from '../templates/engine/resource-server-reviewed';
import {
  SECOND_FACTOR_DISABLED_SUBJECT,
  SECOND_FACTOR_FAILED_SUBJECT,
  SecondFactorDisabledEmail,
  SecondFactorFailedEmail,
  TOTP_ADDED_SUBJECT,
  TotpAddedEmail,
} from '../templates/engine/second-factor';
import {
  type MailPassFlow,
  SEND_CEILING_SUBJECT,
  SendCeilingEmail,
} from '../templates/engine/send-ceiling';
import {
  UPSTREAM_LINKED_SUBJECT,
  UPSTREAM_UNLINKED_SUBJECT,
  UpstreamLinkedEmail,
  UpstreamUnlinkedEmail,
} from '../templates/engine/upstream-account';
import {
  WALLET_LINKED_SUBJECT,
  WALLET_UNLINKED_SUBJECT,
  WalletLinkedEmail,
  WalletUnlinkedEmail,
} from '../templates/engine/wallet-credential';
import { renderEmail, renderEmailText } from '../templates/render';
import { type MailBrand, mailImagesOf } from './brand';
import {
  isMailBaseUrl,
  isMailPass,
  mailAgentsUrl,
  mailPassUrl,
  mailSecurityLogUrl,
} from './links';
import { linksToSecurityLog } from './notices';

/**
 * THE ENGINE'S MAIL TEMPLATES (PRO-14, #637; ADR-017 Decisions 5 and 7,
 * ADR-020 §3 "Emails").
 *
 * One typed registry of fixed English templates: a mail names its template
 * and carries that template's data, and nothing else reaches the text. The
 * realm's brand sets the look (`brand.ts`); every link starts at the realm's
 * issuer (`links.ts`).
 *
 * Each template says two things the sender acts on:
 *
 * - whether the mail carries a code: only such a mail counts toward the send
 *   caps, and only such a mail may be quietly dropped at a cap (ADR-017
 *   Decision 5: "Mail that carries no code does not count toward these caps
 *   and is never suppressed by them");
 * - whether a realm may switch it off (#693). Three may be: the notice of a
 *   sign-in from a new device, the one of a new agent grant (#1688), and the
 *   one of 100 wrong recovery codes in a row. Every other goes out: the code
 *   and "account exists" mails are steps of a flow, "password changed" and
 *   the notices of the recovery codes
 *   (#649) and the TOTP (#653) are about a credential, the notice of a wrong
 *   second factor after a correct password always goes out (ADR-017
 *   Decision 7), the send-ceiling and password-disabled notices carry the
 *   pass that keeps the owner's reset open (ADR-020 §3 "Emails": they
 *   "always go out"), and the invitation of an account an admin created
 *   (#1322) is the only way the account is set up.
 *
 * Which security notice each mail tells, and which of them link to the
 * account's security log, is in `notices.ts`.
 */

/** What a mailed code proves, by the `email_code` step's purpose. */
export type { MailCodePurpose } from '../templates/engine/code-email';
/** The agent a grant notice names, and where its approval came from. */
export type {
  GrantedAgent,
  GrantLocation,
} from '../templates/engine/new-agent-grant';
/** What a mailed pass starts. */
export type { MailPassFlow } from '../templates/engine/send-ceiling';

/** A mail of the engine: its template, and that template's data. */
export type EngineMail =
  | {
      readonly template: 'code';
      readonly purpose: MailCodePurpose;
      /** 6 or 8 digits, as the purpose takes (ADR-017 Decision 5). */
      readonly code: string;
      readonly expiresInSeconds: number;
    }
  | {
      readonly template: 'account_exists';
      /**
       * What was tried with the address: a registration, unless said
       * otherwise, or another account's address change to it (#690), which
       * carries no code.
       */
      readonly attempt?: AccountExistsAttempt;
      /** The registration's code, when the start goes on to help the owner sign in. */
      readonly code?: string;
      readonly expiresInSeconds?: number;
    }
  | {
      readonly template: 'address_changed';
      /** Which address the person changed (#690): the one they sign in with, or the contact address. */
      readonly use: ChangedAddressUse;
    }
  | {
      /** The last mail about a deleted account (#692). */
      readonly template: 'account_deleted';
      /** Set when an administrator deleted it (#681, #693), not the owner. */
      readonly by?: 'admin';
    }
  | { readonly template: 'password_changed' }
  | {
      readonly template: 'new_device';
      /**
       * The browser and system of the sign-in (#693), from the auth server's
       * fixed lists (`Firefox on Linux`), never the words the browser sent.
       * Absent when it named neither.
       */
      readonly device?: string;
    }
  | {
      /** An AI agent was given access to the account (#1688). */
      readonly template: 'new_agent_grant';
      readonly agent: GrantedAgent;
      /** When the person approved it: RFC 3339, in UTC. */
      readonly approvedAt: string;
      /**
       * Whether the approval lasts ("Remember this decision"). One for a
       * single time gives the agent no refresh token, and the account lists
       * no access to remove.
       */
      readonly remembered: boolean;
      /** The browser it was approved in, as `new_device` names one. */
      readonly device?: string;
      /** Where that browser was, approximately; absent when unknown. */
      readonly location?: GrantLocation;
    }
  | {
      readonly template: 'password_disabled';
      /** The pass that takes the owner's reset past every per-address send tier. */
      readonly pass: string;
      readonly passExpiresInSeconds: number;
    }
  | {
      readonly template: 'send_ceiling';
      /** What the pass starts: a reset of the account, or the address's registration. */
      readonly flow: MailPassFlow;
      readonly pass: string;
      readonly passExpiresInSeconds: number;
    }
  | {
      readonly template: 'recovery_code_used';
      /** How many codes of the set are left unused after this one, 0 to 10. */
      readonly unusedCodes: number;
    }
  | { readonly template: 'recovery_codes_regenerated' }
  | { readonly template: 'recovery_codes_failed' }
  | {
      readonly template: 'passkey_added';
      /**
       * Set when it was added through a one-time link an administrator made
       * (#621, #1388), not at a sign-in or on the account page.
       */
      readonly by?: 'link';
    }
  | { readonly template: 'totp_added' }
  | {
      readonly template: 'passkey_removed';
      /** Set when an administrator removed it (#1323), not the owner. */
      readonly by?: 'admin';
    }
  | {
      readonly template: 'totp_removed';
      /** Set when an administrator removed it (#1323), not the owner. */
      readonly by?: 'admin';
    }
  | { readonly template: 'second_factor_disabled' }
  | { readonly template: 'second_factor_failed' }
  | {
      readonly template: 'upstream_linked';
      /** The upstream provider's name as the operator set it (#670): 1 to 64 characters. */
      readonly providerName: string;
      /** The account at the provider, shortened (`a…@gmail.com`), when the provider gave one. */
      readonly account?: string;
    }
  | {
      readonly template: 'invitation';
      /**
       * The set-up token: 32 CSPRNG bytes, base64url, as a pass is. Its link
       * opens `/auth/pass`, as every mailed pass does, where the
       * `account_setup` step redeems it (#1388).
       */
      readonly setupToken: string;
      /** At most 7 days, the invitation's bound (migration 0098). */
      readonly expiresInSeconds: number;
    }
  | {
      readonly template: 'upstream_unlinked';
      /** The upstream provider's name as the operator set it (#670): 1 to 64 characters. */
      readonly providerName: string;
      /** Set when an administrator removed the link (#1323). */
      readonly by?: 'admin';
    }
  | { readonly template: 'wallet_linked' }
  /** The owner removed it; an administrator's removal is `admin_account_change`. */
  | { readonly template: 'wallet_unlinked' }
  | {
      readonly template: 'account_link';
      /** What the link does: set up how the person signs in, or choose a new password. */
      readonly kind: 'setup' | 'reset';
      /** A one-time token, 32 CSPRNG bytes, base64url, as the invitation's. */
      readonly setupToken: string;
      /** At most 7 days, as the invitation's. */
      readonly expiresInSeconds: number;
    }
  | {
      readonly template: 'admin_account_change';
      /** What an administrator did to the account: a notice, with no link and no secret. */
      readonly change:
        | 'link_copied'
        | 'identifier_changed'
        | 'recovery_codes_removed'
        | 'wallet_unlinked'
        | 'id_jag_subject_linked'
        | 'id_jag_subject_unlinked';
    }
  | {
      readonly template: 'resource_server_reviewed';
      /** What an administrator decided about a developer's resource server (#605). */
      readonly outcome: 'approved' | 'rejected';
    };

/** The name of an engine mail template. */
export type EngineMailName = EngineMail['template'];

/** Where a mail's links start and how it looks. */
export interface EngineMailContext {
  /** The realm's issuer, from the realm row: every link and the logo start here. */
  readonly baseUrl: string;
  readonly brand: MailBrand;
  /**
   * Whether the realm says where its account console answers
   * (`accounts.consoleUrl`), so that `/auth/security-log` leads somewhere.
   * Then a notice links to the account's security log (`linksToSecurityLog`),
   * and the one of a new agent grant to the account's agents; it takes no
   * address, so nothing but the issuer can start a link.
   */
  readonly securityLog?: boolean;
}

/**
 * What a sender is given to send an engine mail: the realm's issuer, and a
 * brand only when the caller has one. Without it the sender's own brand is
 * used, the one its realm's brand settings give (`createRealmMailService`).
 */
export interface EngineMailSendContext {
  readonly baseUrl: string;
  readonly brand?: MailBrand;
  /** As {@link EngineMailContext.securityLog}: set by the realm's mail service. */
  readonly securityLog?: boolean;
}

/** A rendered mail, ready for a transport. */
export interface RenderedEngineMail {
  readonly subject: string;
  readonly html: string;
  readonly text: string;
  /** The images the HTML shows through `cid:`, to send as inline parts. */
  readonly images: readonly EmailInlineImage[];
}

/** A mail whose data does not fit its template: a caller's bug, never sent. */
export class EngineMailError extends Error {
  override readonly name = 'EngineMailError';
}

type MailOf<Name extends EngineMailName> = Extract<
  EngineMail,
  { template: Name }
>;

/** One template of the registry. */
export interface EngineMailTemplate<Name extends EngineMailName> {
  /** Whether a realm may switch this mail off (`notices.*`, #693). */
  readonly realmMaySwitchOff: boolean;
  /** Whether the mail carries a pass: such a mail is never counted or suppressed. */
  readonly carriesPass: boolean;
  /** Whether this mail carries a code, and so counts toward the send caps. */
  carriesCode(mail: MailOf<Name>): boolean;
  subject(mail: MailOf<Name>): string;
  /** The checked data's element; throws {@link EngineMailError} for data out of shape. */
  element(mail: MailOf<Name>, context: EngineMailContext): ReactElement;
}

/** How many digits a code may have, by purpose (ADR-017 Decision 5; the step grammar's rule). */
const CODE_LENGTHS: Readonly<Record<MailCodePurpose, readonly number[]>> =
  Object.freeze({
    verify_account: [6, 8],
    recovery: [8],
    confirm_sign_in: [6],
    // A new address of an account (#690): the code alone binds it.
    confirm_address: [8],
  });

/** A code lives at most 10 minutes (ADR-017 Decision 5). */
const CODE_MAX_EXPIRES_IN_SECONDS = 600;
/** A pass lives at most 24 hours (ADR-017 Decision 5). */
const PASS_MAX_EXPIRES_IN_SECONDS = 86_400;
/** An invitation's set-up link lives at most 7 days (#1322, migration 0098). */
const SETUP_MAX_EXPIRES_IN_SECONDS = 604_800;

function checkCode(code: unknown, lengths: readonly number[]): string {
  if (
    typeof code !== 'string' ||
    !/^[0-9]+$/.test(code) ||
    !lengths.includes(code.length)
  ) {
    throw new EngineMailError(
      `a mailed code has ${lengths.join(' or ')} digits`
    );
  }
  return code;
}

function checkLifetime(seconds: unknown, max: number, what: string): string {
  if (
    typeof seconds !== 'number' ||
    !Number.isInteger(seconds) ||
    seconds < 1 ||
    seconds > max
  ) {
    throw new EngineMailError(`${what} lives from 1 to ${max} seconds`);
  }
  return formatDuration(seconds);
}

/** A set holds 10 codes (#649), so at most 10 are left. */
function checkUnusedCodes(count: unknown): number {
  if (
    typeof count !== 'number' ||
    !Number.isInteger(count) ||
    count < 0 ||
    count > 10
  ) {
    throw new EngineMailError('a set has 0 to 10 unused codes left');
  }
  return count;
}

/** The longest provider name a notice shows: the provider row's display-name bound. */
const PROVIDER_NAME_MAX_LENGTH = 64;

/** A provider's display name, as an operator set it: plain text, one line, bounded. */
function checkProviderName(name: unknown): string {
  if (
    typeof name !== 'string' ||
    name.trim().length === 0 ||
    name.length > PROVIDER_NAME_MAX_LENGTH ||
    /\p{C}/u.test(name)
  ) {
    throw new EngineMailError(
      `a provider name is 1 to ${PROVIDER_NAME_MAX_LENGTH} characters of one line`
    );
  }
  return name;
}

/** The longest account at a provider a notice shows: the credential's label bound. */
const UPSTREAM_ACCOUNT_MAX_LENGTH = 254;

/** The account at a provider, shortened: plain text, one line, bounded; or none. */
function checkUpstreamAccount(account: unknown): string | undefined {
  if (account === undefined) return undefined;
  if (
    typeof account !== 'string' ||
    account.trim().length === 0 ||
    account.length > UPSTREAM_ACCOUNT_MAX_LENGTH ||
    /\p{C}/u.test(account)
  ) {
    throw new EngineMailError(
      `an account at a provider is 1 to ${UPSTREAM_ACCOUNT_MAX_LENGTH} characters of one line`
    );
  }
  return account;
}

/**
 * A device label as the auth server writes it: words of plain letters, so it
 * can hold no address, no link and no markup.
 */
const DEVICE_LABEL = /^[A-Za-z]{1,20}(?: [A-Za-z]{1,20}){0,5}$/;

function checkDevice(device: unknown): string | undefined {
  if (device === undefined) return undefined;
  if (typeof device !== 'string' || !DEVICE_LABEL.test(device)) {
    throw new EngineMailError('a device is named by plain words');
  }
  return device;
}

/** One line of plain text, up to `max` code points: nothing that draws nothing or moves the text. */
function isShownText(value: unknown, max: number): value is string {
  return (
    typeof value === 'string' &&
    value.trim().length > 0 &&
    Array.from(value).length <= max &&
    !/\p{C}/u.test(value)
  );
}

/** The longest name an agent declares that a notice shows, and the longest region. */
const SHOWN_NAME_MAX_LENGTH = 64;

/** A DNS name, as the auth server's client display gives a verified host. */
const VERIFIED_HOST = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;

function checkGrantedAgent(agent: GrantedAgent): GrantedAgent {
  const { host, name } = agent;
  if (host !== undefined && !VERIFIED_HOST.test(host))
    throw new EngineMailError('a verified host is a DNS name');
  if (name !== undefined && !isShownText(name, SHOWN_NAME_MAX_LENGTH)) {
    throw new EngineMailError(
      `an agent's name is 1 to ${SHOWN_NAME_MAX_LENGTH} characters of one line`
    );
  }
  return {
    ...(host === undefined ? {} : { host }),
    ...(name === undefined ? {} : { name }),
  };
}

function checkTime(at: unknown): Date {
  const time =
    typeof at === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(at)
      ? new Date(at)
      : undefined;
  if (time === undefined || Number.isNaN(time.getTime()))
    throw new EngineMailError('a time is an RFC 3339 time in UTC');
  return time;
}

function checkLocation(
  location: GrantLocation | undefined
): GrantLocation | undefined {
  if (location === undefined) return undefined;
  const { country, region } = location;
  if (
    !/^[A-Z]{2}$/.test(country) ||
    (region !== undefined && !isShownText(region, SHOWN_NAME_MAX_LENGTH))
  ) {
    throw new EngineMailError(
      'a location is an ISO 3166-1 country code and a region of one line'
    );
  }
  return { country, ...(region === undefined ? {} : { region }) };
}

/** Who removed a credential or the account: nobody named (the owner), or an administrator (#1323). */
function checkBy(by: unknown): 'admin' | undefined {
  if (by !== undefined && by !== 'admin') {
    throw new EngineMailError(
      'a removal is by the owner or by an administrator'
    );
  }
  return by;
}

/** How a passkey was added: by its owner (nothing named), or through an administrator's link. */
function checkAddedBy(by: unknown): 'link' | undefined {
  if (by !== undefined && by !== 'link') {
    throw new EngineMailError(
      'a passkey is added by the owner or through a one-time link'
    );
  }
  return by;
}

function checkPass(pass: unknown): string {
  if (!isMailPass(pass))
    throw new EngineMailError('a mailed pass is 43 base64url characters');
  return pass;
}

/** The registry: one entry per template, each fixed. */
export const ENGINE_MAIL_TEMPLATES: {
  readonly [Name in EngineMailName]: EngineMailTemplate<Name>;
} = Object.freeze({
  code: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => true,
    subject: (mail: MailOf<'code'>) => codeEmailSubject(mail.purpose),
    element: (mail: MailOf<'code'>, { baseUrl, brand }: EngineMailContext) => {
      const lengths = CODE_LENGTHS[mail.purpose];
      if (lengths === undefined)
        throw new EngineMailError('not a code purpose');
      return createElement(CodeEmail, {
        brand,
        baseUrl,
        purpose: mail.purpose,
        code: checkCode(mail.code, lengths),
        expiresIn: checkLifetime(
          mail.expiresInSeconds,
          CODE_MAX_EXPIRES_IN_SECONDS,
          'a code'
        ),
      });
    },
  }),
  account_exists: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: (mail: MailOf<'account_exists'>) => mail.code !== undefined,
    subject: () => ENGINE_ACCOUNT_EXISTS_SUBJECT,
    element: (
      mail: MailOf<'account_exists'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (mail.attempt !== undefined && mail.attempt !== 'registration') {
        if (mail.attempt !== 'address_change') {
          throw new EngineMailError(
            'not an attempt with the address of an account'
          );
        }
        // An address change mails its code to no account's owner.
        if (mail.code !== undefined || mail.expiresInSeconds !== undefined) {
          throw new EngineMailError(
            'an address change carries no code to an account’s owner'
          );
        }
        return createElement(EngineAccountExistsEmail, {
          brand,
          baseUrl,
          attempt: mail.attempt,
        });
      }
      if (mail.code === undefined) {
        if (mail.expiresInSeconds !== undefined) {
          throw new EngineMailError('a lifetime without a code');
        }
        return createElement(EngineAccountExistsEmail, { brand, baseUrl });
      }
      return createElement(EngineAccountExistsEmail, {
        brand,
        baseUrl,
        // The registration's code: 8 digits (ADR-017 Decision 8).
        code: checkCode(mail.code, [8]),
        expiresIn: checkLifetime(
          mail.expiresInSeconds,
          CODE_MAX_EXPIRES_IN_SECONDS,
          'a code'
        ),
      });
    },
  }),
  address_changed: Object.freeze({
    // A notice about an identifier (ADR-020 §3, Emails): it always goes out.
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: (mail: MailOf<'address_changed'>) => {
      const subject = (
        ADDRESS_CHANGED_SUBJECTS as Record<string, string | undefined>
      )[mail.use];
      if (subject === undefined)
        throw new EngineMailError('not an address of an account');
      return subject;
    },
    element: (
      mail: MailOf<'address_changed'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (!Object.hasOwn(ADDRESS_CHANGED_SUBJECTS, mail.use)) {
        throw new EngineMailError('not an address of an account');
      }
      return createElement(AddressChangedEmail, {
        brand,
        baseUrl,
        use: mail.use,
      });
    },
  }),
  account_deleted: Object.freeze({
    // The account's last notice (ADR-020 §3, Emails): it always goes out.
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => ACCOUNT_DELETED_SUBJECT,
    element: (
      mail: MailOf<'account_deleted'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(AccountDeletedEmail, {
        brand,
        baseUrl,
        by: checkBy(mail.by),
      }),
  }),
  password_changed: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => PASSWORD_CHANGED_SUBJECT,
    element: (
      _mail: MailOf<'password_changed'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(PasswordChangedEmail, { brand, baseUrl }),
  }),
  new_device: Object.freeze({
    // Not about a credential, and it carries no pass (ADR-020 §3, Emails).
    realmMaySwitchOff: true,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => NEW_DEVICE_SUBJECT,
    element: (
      mail: MailOf<'new_device'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(NewDeviceEmail, {
        brand,
        baseUrl,
        device: checkDevice(mail.device),
      }),
  }),
  new_agent_grant: Object.freeze({
    // Not about a credential, and it carries no pass (ADR-020 §3, Emails).
    realmMaySwitchOff: true,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => NEW_AGENT_GRANT_SUBJECT,
    element: (
      mail: MailOf<'new_agent_grant'>,
      { baseUrl, brand, securityLog }: EngineMailContext
    ) => {
      const device = checkDevice(mail.device);
      const location = checkLocation(mail.location);
      return createElement(NewAgentGrantEmail, {
        brand,
        baseUrl,
        agent: checkGrantedAgent(mail.agent),
        approvedAt: checkTime(mail.approvedAt),
        remembered: mail.remembered === true,
        ...(device === undefined ? {} : { device }),
        ...(location === undefined ? {} : { location }),
        ...(securityLog === true ? { agentsUrl: mailAgentsUrl(baseUrl) } : {}),
      });
    },
  }),
  password_disabled: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: true,
    carriesCode: () => false,
    subject: () => PASSWORD_DISABLED_SUBJECT,
    element: (
      mail: MailOf<'password_disabled'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(PasswordDisabledEmail, {
        brand,
        baseUrl,
        passUrl: mailPassUrl(baseUrl, checkPass(mail.pass)),
        expiresIn: checkLifetime(
          mail.passExpiresInSeconds,
          PASS_MAX_EXPIRES_IN_SECONDS,
          'a pass'
        ),
      }),
  }),
  recovery_code_used: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => RECOVERY_CODE_USED_SUBJECT,
    element: (
      mail: MailOf<'recovery_code_used'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(RecoveryCodeUsedEmail, {
        brand,
        baseUrl,
        unusedCodes: checkUnusedCodes(mail.unusedCodes),
      }),
  }),
  recovery_codes_regenerated: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => RECOVERY_CODES_REGENERATED_SUBJECT,
    element: (
      _mail: MailOf<'recovery_codes_regenerated'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(RecoveryCodesRegeneratedEmail, { brand, baseUrl }),
  }),
  recovery_codes_failed: Object.freeze({
    // The codes still work, and it carries no pass (ADR-020 §3, Emails).
    realmMaySwitchOff: true,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => RECOVERY_CODES_FAILED_SUBJECT,
    element: (
      _mail: MailOf<'recovery_codes_failed'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(RecoveryCodesFailedEmail, { brand, baseUrl }),
  }),
  passkey_added: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => PASSKEY_ADDED_SUBJECT,
    element: (
      mail: MailOf<'passkey_added'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(PasskeyAddedEmail, {
        brand,
        baseUrl,
        by: checkAddedBy(mail.by),
      }),
  }),
  totp_added: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => TOTP_ADDED_SUBJECT,
    element: (
      _mail: MailOf<'totp_added'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(TotpAddedEmail, { brand, baseUrl }),
  }),
  passkey_removed: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => PASSKEY_REMOVED_SUBJECT,
    element: (
      mail: MailOf<'passkey_removed'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(PasskeyRemovedEmail, {
        brand,
        baseUrl,
        by: checkBy(mail.by),
      }),
  }),
  totp_removed: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => TOTP_REMOVED_SUBJECT,
    element: (
      mail: MailOf<'totp_removed'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(TotpRemovedEmail, { brand, baseUrl, by: checkBy(mail.by) }),
  }),
  second_factor_disabled: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => SECOND_FACTOR_DISABLED_SUBJECT,
    element: (
      _mail: MailOf<'second_factor_disabled'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(SecondFactorDisabledEmail, { brand, baseUrl }),
  }),
  second_factor_failed: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => SECOND_FACTOR_FAILED_SUBJECT,
    element: (
      _mail: MailOf<'second_factor_failed'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(SecondFactorFailedEmail, { brand, baseUrl }),
  }),
  upstream_linked: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => UPSTREAM_LINKED_SUBJECT,
    element: (
      mail: MailOf<'upstream_linked'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(UpstreamLinkedEmail, {
        brand,
        baseUrl,
        providerName: checkProviderName(mail.providerName),
        account: checkUpstreamAccount(mail.account),
      }),
  }),
  upstream_unlinked: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => UPSTREAM_UNLINKED_SUBJECT,
    element: (
      mail: MailOf<'upstream_unlinked'>,
      { baseUrl, brand }: EngineMailContext
    ) =>
      createElement(UpstreamUnlinkedEmail, {
        brand,
        baseUrl,
        providerName: checkProviderName(mail.providerName),
        by: checkBy(mail.by),
      }),
  }),
  wallet_linked: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => WALLET_LINKED_SUBJECT,
    element: (
      _mail: MailOf<'wallet_linked'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(WalletLinkedEmail, { brand, baseUrl }),
  }),
  wallet_unlinked: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: () => WALLET_UNLINKED_SUBJECT,
    element: (
      _mail: MailOf<'wallet_unlinked'>,
      { baseUrl, brand }: EngineMailContext
    ) => createElement(WalletUnlinkedEmail, { brand, baseUrl }),
  }),
  account_link: Object.freeze({
    realmMaySwitchOff: false,
    // Its token is a bearer value, as the invitation's: never counted or
    // suppressed at a send cap.
    carriesPass: true,
    carriesCode: () => false,
    subject: (mail: MailOf<'account_link'>) => accountLinkSubject(mail.kind),
    element: (
      mail: MailOf<'account_link'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (mail.kind !== 'setup' && mail.kind !== 'reset') {
        throw new EngineMailError(
          'a link sets up an account or resets its password'
        );
      }
      if (!isMailPass(mail.setupToken)) {
        throw new EngineMailError('a set-up token is 43 base64url characters');
      }
      return createElement(AccountLinkEmail, {
        brand,
        baseUrl,
        kind: mail.kind,
        linkUrl: mailPassUrl(baseUrl, mail.setupToken),
        expiresIn: checkLifetime(
          mail.expiresInSeconds,
          SETUP_MAX_EXPIRES_IN_SECONDS,
          'a set-up link'
        ),
      });
    },
  }),
  admin_account_change: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: (mail: MailOf<'admin_account_change'>) => {
      const subject = (
        ADMIN_ACCOUNT_CHANGE_SUBJECTS as Record<string, string | undefined>
      )[mail.change];
      if (subject === undefined)
        throw new EngineMailError('not a change an administrator makes');
      return subject;
    },
    element: (
      mail: MailOf<'admin_account_change'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (!Object.hasOwn(ADMIN_ACCOUNT_CHANGE_SUBJECTS, mail.change)) {
        throw new EngineMailError('not a change an administrator makes');
      }
      return createElement(AdminAccountChangeEmail, {
        brand,
        baseUrl,
        change: mail.change,
      });
    },
  }),
  resource_server_reviewed: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: false,
    carriesCode: () => false,
    subject: (mail: MailOf<'resource_server_reviewed'>) => {
      const subject = (
        RESOURCE_SERVER_REVIEWED_SUBJECTS as Record<string, string | undefined>
      )[mail.outcome];
      if (subject === undefined)
        throw new EngineMailError('not an outcome of a review');
      return subject;
    },
    element: (
      mail: MailOf<'resource_server_reviewed'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (!Object.hasOwn(RESOURCE_SERVER_REVIEWED_SUBJECTS, mail.outcome)) {
        throw new EngineMailError('not an outcome of a review');
      }
      return createElement(ResourceServerReviewedEmail, {
        brand,
        baseUrl,
        outcome: mail.outcome,
      });
    },
  }),
  invitation: Object.freeze({
    realmMaySwitchOff: false,
    // Its set-up token is a bearer value, as a pass is: never counted or
    // suppressed at a send cap.
    carriesPass: true,
    carriesCode: () => false,
    subject: () => INVITATION_SUBJECT,
    element: (
      mail: MailOf<'invitation'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (!isMailPass(mail.setupToken)) {
        throw new EngineMailError('a set-up token is 43 base64url characters');
      }
      return createElement(InvitationEmail, {
        brand,
        baseUrl,
        setupUrl: mailPassUrl(baseUrl, mail.setupToken),
        expiresIn: checkLifetime(
          mail.expiresInSeconds,
          SETUP_MAX_EXPIRES_IN_SECONDS,
          'a set-up link'
        ),
      });
    },
  }),
  send_ceiling: Object.freeze({
    realmMaySwitchOff: false,
    carriesPass: true,
    carriesCode: () => false,
    subject: () => SEND_CEILING_SUBJECT,
    element: (
      mail: MailOf<'send_ceiling'>,
      { baseUrl, brand }: EngineMailContext
    ) => {
      if (mail.flow !== 'reset' && mail.flow !== 'register') {
        throw new EngineMailError('a pass starts a reset or a registration');
      }
      return createElement(SendCeilingEmail, {
        brand,
        baseUrl,
        flow: mail.flow,
        passUrl: mailPassUrl(baseUrl, checkPass(mail.pass)),
        expiresIn: checkLifetime(
          mail.passExpiresInSeconds,
          PASS_MAX_EXPIRES_IN_SECONDS,
          'a pass'
        ),
      });
    },
  }),
});

/** Every template's name, in the registry's order. */
export const ENGINE_MAIL_NAMES = Object.freeze(
  Object.keys(ENGINE_MAIL_TEMPLATES) as EngineMailName[]
);

/** The registry entry of `mail`'s template, typed for its data. */
function templateOf<Name extends EngineMailName>(
  mail: MailOf<Name>
): EngineMailTemplate<Name> {
  const template = (
    ENGINE_MAIL_TEMPLATES as unknown as Record<
      string,
      EngineMailTemplate<Name> | undefined
    >
  )[mail.template];
  if (template === undefined)
    throw new EngineMailError('not an engine mail template');
  return template;
}

/**
 * Whether `mail` carries a code, and so counts toward the send caps and may be
 * dropped at the quiet one. A mail with no code is never counted and never
 * suppressed (ADR-017 Decision 5).
 */
export function engineMailCarriesCode(mail: EngineMail): boolean {
  return templateOf(mail as MailOf<EngineMailName>).carriesCode(mail as never);
}

/**
 * Whether a realm that switched `name` off keeps it from being sent. A realm
 * may switch off only a template the registry lets it; every other template
 * goes out whatever the realm says, the send-ceiling and password-disabled
 * notices among them (ADR-017 Decision 7, ADR-020 §3 "Emails").
 *
 * @param switchedOff - the notices the realm's policies switch off
 *   (`noticesSwitchedOff`): a template a realm may switch off is named as its
 *   notice
 */
export function isSwitchedOffByRealm(
  name: EngineMailName,
  switchedOff: ReadonlySet<string>
): boolean {
  const template = (
    ENGINE_MAIL_TEMPLATES as Record<string, { realmMaySwitchOff: boolean }>
  )[name];
  return (
    template !== undefined &&
    template.realmMaySwitchOff &&
    switchedOff.has(name)
  );
}

/**
 * Render `mail` for the realm `context` describes: its subject, HTML and
 * plain text.
 *
 * @throws EngineMailError when the data does not fit the template, or the
 *   context's base URL is not a realm issuer
 */
export async function renderEngineMail(
  mail: EngineMail,
  context: EngineMailContext
): Promise<RenderedEngineMail> {
  if (!isMailBaseUrl(context.baseUrl)) {
    throw new EngineMailError('a mail links to the realm issuer');
  }
  const template = templateOf(mail as MailOf<EngineMailName>);
  const element = createElement(
    SecurityLogUrl.Provider,
    {
      value:
        context.securityLog === true && linksToSecurityLog(mail)
          ? mailSecurityLogUrl(context.baseUrl)
          : undefined,
    },
    template.element(mail as never, context)
  );
  const [html, text] = await Promise.all([
    renderEmail(element),
    renderEmailText(element),
  ]);
  return {
    subject: template.subject(mail as never),
    html,
    text,
    images: mailImagesOf(context.brand),
  };
}
