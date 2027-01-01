import type { NoticeName } from '@qauth-labs/shared-account-contract';

import type { AdminAccountChange } from '../templates/engine/admin-account-change';
import type { EngineMail, EngineMailName } from './registry';

/**
 * THE SECURITY NOTICES (#693; ADR-020 §3 "Emails", ADR-017 Decisions 5 and 7).
 *
 * One entry per notice of the account API's contract (`NOTICES`): the events
 * that raise it, the mails that tell it, each a fixed template of the registry
 * (`registry.ts`), and the realm policy that switches it off, when a realm may.
 *
 * A notice with no policy always goes out: those about a changed credential,
 * those that carry a reset pass, and the one about a wrong second factor
 * after a correct password. The realm's settings have no field for them, so
 * there is nothing to read here either.
 *
 * The events are recorded whether or not a mail goes out. An account with no
 * address, or a realm that switched a notice off, has the entry in the
 * account's security log: of the kind named as the notice, except that a new
 * agent grant (#1688) is the `consent_granted` entry of its approval.
 */

/** The realm's notice policies (`notices.*`): whether each notice a realm may switch off goes out. */
export interface NoticeSwitches {
  readonly newDevice: boolean;
  readonly newAgentGrant: boolean;
  readonly recoveryCodesFailed: boolean;
}

/** A mail of the registry, by its template; the administrator's notice, by its change too. */
export type NoticeMail =
  | Exclude<EngineMailName, 'admin_account_change'>
  | `admin_account_change:${AdminAccountChange}`;

/** One security notice. */
export interface SecurityNotice {
  /** The event types that raise it, by their registry names. */
  readonly events: readonly string[];
  /** The mails that tell it. */
  readonly mails: readonly NoticeMail[];
  /** The policy of the group `notices` that switches it off, or `null` when no realm may. */
  readonly policy: keyof NoticeSwitches | null;
}

/** Every security notice, by its name in the account API's contract. */
export const SECURITY_NOTICES = Object.freeze({
  new_device: {
    events: ['user.new_device_seen'],
    mails: ['new_device'],
    policy: 'newDevice',
  },
  new_agent_grant: {
    // Only a consent whose `startsTree` says so.
    events: ['consent.granted'],
    mails: ['new_agent_grant'],
    policy: 'newAgentGrant',
  },
  password_changed: {
    events: ['user.password_reset', 'user.password_changed'],
    mails: ['password_changed'],
    policy: null,
  },
  credential_disabled: {
    events: ['user.credential_disabled'],
    mails: ['password_disabled', 'second_factor_disabled'],
    policy: null,
  },
  credential_added: {
    events: ['user.credential_added'],
    mails: ['passkey_added', 'totp_added'],
    policy: null,
  },
  credential_removed: {
    events: ['user.credential_removed', 'user.recovery_codes_removed'],
    mails: [
      'passkey_removed',
      'totp_removed',
      'admin_account_change:recovery_codes_removed',
    ],
    policy: null,
  },
  recovery_code_used: {
    events: ['user.recovery_code_used'],
    mails: ['recovery_code_used'],
    policy: null,
  },
  recovery_codes_regenerated: {
    events: ['user.recovery_codes_regenerated'],
    mails: ['recovery_codes_regenerated'],
    policy: null,
  },
  recovery_codes_failed: {
    events: ['user.recovery_codes_failed'],
    mails: ['recovery_codes_failed'],
    policy: 'recoveryCodesFailed',
  },
  send_ceiling_reached: {
    events: ['user.send_ceiling_reached'],
    mails: ['send_ceiling'],
    policy: null,
  },
  second_factor_failed: {
    events: ['user.sign_in_failed'],
    mails: ['second_factor_failed'],
    policy: null,
  },
  identifier_changed: {
    events: ['user.identifier_changed'],
    mails: ['address_changed', 'admin_account_change:identifier_changed'],
    policy: null,
  },
  setup_link_issued: {
    events: ['user.setup_link_issued'],
    mails: ['invitation', 'account_link', 'admin_account_change:link_copied'],
    policy: null,
  },
  account_linked: {
    events: [
      'wallet.linked',
      'user.upstream_linked',
      'user.id_jag_subject_linked',
    ],
    mails: [
      'wallet_linked',
      'upstream_linked',
      'admin_account_change:id_jag_subject_linked',
    ],
    policy: null,
  },
  account_unlinked: {
    events: [
      'user.upstream_unlinked',
      'user.wallet_unlinked',
      'user.id_jag_subject_unlinked',
    ],
    mails: [
      'upstream_unlinked',
      'wallet_unlinked',
      'admin_account_change:wallet_unlinked',
      'admin_account_change:id_jag_subject_unlinked',
    ],
    policy: null,
  },
  account_deleted: {
    events: ['user.deleted'],
    mails: ['account_deleted'],
    policy: null,
  },
} as const satisfies Record<NoticeName, SecurityNotice>);

/** The mails that are no notice: two steps of a flow, and a review of a developer's resource server. */
export const MAILS_THAT_ARE_NO_NOTICE = Object.freeze([
  'code',
  'account_exists',
  'resource_server_reviewed',
] as const satisfies readonly NoticeMail[]);

const ENTRIES = Object.entries(SECURITY_NOTICES) as [
  NoticeName,
  SecurityNotice,
][];

const NOTICE_BY_MAIL: ReadonlyMap<string, NoticeName> = new Map(
  ENTRIES.flatMap(([name, { mails }]) =>
    mails.map((mail) => [mail, name] as const)
  )
);

/** The key of `mail` in the notice registry. */
export function noticeMailOf(mail: EngineMail): NoticeMail {
  return mail.template === 'admin_account_change'
    ? `admin_account_change:${mail.change}`
    : mail.template;
}

/** The security notice `mail` tells, or `null` when it is none. */
export function noticeOf(mail: EngineMail): NoticeName | null {
  return NOTICE_BY_MAIL.get(noticeMailOf(mail)) ?? null;
}

/**
 * The notices the realm's policies switch off. Only a notice with a policy of
 * its own can be among them.
 */
export function noticesSwitchedOff(
  switches: NoticeSwitches
): ReadonlySet<NoticeName> {
  return new Set(
    ENTRIES.filter(
      ([, { policy }]) => policy !== null && !switches[policy]
    ).map(([name]) => name)
  );
}

/** The notices whose reader has no account to open: it is gone, or not theirs to sign in to yet. */
const NO_SECURITY_LOG: ReadonlySet<NoticeMail> = new Set<NoticeMail>([
  'account_deleted',
  'invitation',
  'account_link',
  'admin_account_change:identifier_changed',
]);

/**
 * Whether `mail` links to the account's security log: every security notice
 * does, except one to a person who cannot open it. The old sign-in address no
 * longer signs in, and the ceiling notice of a registration goes to an address
 * that may have no account, which the mail does not say.
 */
export function linksToSecurityLog(mail: EngineMail): boolean {
  if (noticeOf(mail) === null || NO_SECURITY_LOG.has(noticeMailOf(mail)))
    return false;
  if (mail.template === 'address_changed') return mail.use !== 'sign_in';
  if (mail.template === 'send_ceiling') return mail.flow === 'reset';
  return true;
}
