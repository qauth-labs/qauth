/**
 * The security log's entry kinds (ADR-020 §3, ADR-018 §3, #689): a closed
 * list, each kind built from QAuth events (#456) through an allow list.
 *
 * The security log shows a person the last 90 days of their own sign-ins, new
 * devices and security changes. It is read from the event store, never from
 * a log of its own: each kind names the event types its entries come from, by
 * their registry name (`user.signed_in` is `urn:qauth:event:user.signed_in:v1-rc.0`).
 *
 * A source is `registered` when the event registry (`@qauth-labs/shared-events`)
 * holds the type today, or `planned` when the feature that will emit it has
 * not shipped: the registry adds a type in the pull request of the feature
 * that emits it, and the events page lists only what QAuth emits. A planned
 * source names that feature's issue. The auth server's
 * `account-contract.test.ts` keeps the list matched to the registry both ways
 * (shared libraries are leaves, so this one cannot import the registry):
 *
 * - every registered source is a registered type whose subject is a user;
 * - every planned source is not registered yet, so the pull request that
 *   registers it must mark it registered here, in the same change;
 * - every registered type whose subject is a user is either a source here or
 *   in {@link NOT_IN_SECURITY_LOG}, with the reason it is left out.
 *
 * The list is closed: the `kind` of an entry is an `enum`, and a console may
 * branch on every value. Adding a kind is a breaking change of the account
 * API (it raises the release candidate before 1.0.0), so the list covers
 * every kind behind the notices #693 sends, which an account with no contact
 * address sees only here (ADR-020 §3, Emails). The notice of a new agent grant
 * (#1688) came later and has no kind of its own: it tells of a consent, so its
 * entry is that consent's `consent_granted`, marked `newAgentGrant`.
 */

/**
 * Where a kind's entries come from: an event type, by its registry name, and,
 * when only some of its events belong to the kind, which ones (`only`).
 */
export type SecurityLogSource =
  | {
      readonly event: string;
      readonly status: 'registered';
      readonly only?: string;
    }
  | {
      readonly event: string;
      readonly status: 'planned';
      readonly issue: number;
      readonly only?: string;
    };

export interface SecurityLogKind {
  /** What the entry tells the person, in one sentence. */
  readonly description: string;
  /** The event types its entries are built from. */
  readonly sources: readonly SecurityLogSource[];
  /** Whether "this wasn't me" may be reported on it: a sign-in that started a session. */
  readonly reportable: boolean;
}

const registered = (event: string, only?: string): SecurityLogSource => ({
  event,
  status: 'registered',
  ...(only === undefined ? {} : { only }),
});

/** Every kind, in the order the console's filter lists them. */
export const SECURITY_LOG_KINDS = {
  signed_in: {
    description: 'The person signed in.',
    sources: [registered('user.signed_in')],
    reportable: true,
  },
  new_device: {
    description:
      'The person signed in from a device QAuth had not seen for the account (the device recognition of #689).',
    sources: [registered('user.new_device_seen')],
    reportable: true,
  },
  second_factor_failed: {
    description:
      'A sign-in gave the right password and then a wrong second factor. Only these failed sign-ins are shown: a log of every failed sign-in would tell an attacker which guesses reached the account.',
    sources: [
      registered(
        'user.sign_in_failed',
        'a refused second-factor step after an accepted password: a wrong code at the TOTP step (`step`), from the sign-in engine; never a refused identifier or password'
      ),
    ],
    reportable: false,
  },
  session_ended: {
    description:
      'A session ended: a sign-out, one session ended from the console, or "sign out everywhere".',
    sources: [registered('user.signed_out')],
    reportable: false,
  },
  password_changed: {
    description: 'The account’s password was changed.',
    sources: [
      registered('user.password_reset'),
      registered('user.password_changed'),
    ],
    reportable: false,
  },
  credential_added: {
    description:
      'A passkey or an authenticator app (TOTP) was added to the account.',
    sources: [registered('user.credential_added')],
    reportable: false,
  },
  credential_removed: {
    description:
      'A passkey, an authenticator app (TOTP) or the recovery codes were removed from the account.',
    sources: [
      registered('user.credential_removed'),
      registered('user.recovery_codes_removed'),
    ],
    reportable: false,
  },
  credential_disabled: {
    description:
      'The password or the authenticator app was disabled after too many wrong attempts (ADR-017 Decision 7).',
    sources: [registered('user.credential_disabled')],
    reportable: false,
  },
  recovery_code_used: {
    description: 'A recovery code was used in place of a second factor.',
    sources: [registered('user.recovery_code_used')],
    reportable: false,
  },
  recovery_codes_regenerated: {
    description: 'A new set of recovery codes replaced the old one.',
    sources: [registered('user.recovery_codes_regenerated')],
    reportable: false,
  },
  recovery_codes_failed: {
    description:
      'Recovery codes were tried and refused 100 times (ADR-017 Decision 7).',
    sources: [registered('user.recovery_codes_failed')],
    reportable: false,
  },
  send_ceiling_reached: {
    description:
      'Codes were requested for the account’s address past the per-address send ceiling, and a notice with a reset pass went to it (ADR-017 Decision 7).',
    sources: [registered('user.send_ceiling_reached')],
    reportable: false,
  },
  identifier_changed: {
    description:
      'The address the account signs in with, or its contact address, changed.',
    sources: [registered('user.identifier_changed')],
    reportable: false,
  },
  setup_link_issued: {
    description:
      'An admin issued a one-time link that sets up or resets how the account signs in. The entry never carries the link; what its use changes (a password, a passkey) is an entry of its own.',
    sources: [registered('user.setup_link_issued')],
    reportable: false,
  },
  account_linked: {
    description:
      'A wallet, an upstream account or, by an admin, an enterprise identity was linked to the account.',
    sources: [
      registered('wallet.linked'),
      registered('user.upstream_linked'),
      registered('user.id_jag_subject_linked'),
    ],
    reportable: false,
  },
  account_unlinked: {
    description:
      'A wallet, an upstream account or an enterprise identity was unlinked from the account.',
    sources: [
      registered('user.upstream_unlinked'),
      registered('user.wallet_unlinked'),
      registered('user.id_jag_subject_unlinked'),
    ],
    reportable: false,
  },
  consent_granted: {
    description:
      'The person let an app access the account. `newAgentGrant` marks the entry of an AI agent’s new grant.',
    sources: [registered('consent.granted')],
    reportable: false,
  },
  consent_revoked: {
    description: 'An app’s access to the account was withdrawn.',
    sources: [registered('consent.revoked')],
    reportable: false,
  },
} as const satisfies Record<string, SecurityLogKind>;

export type SecurityLogKindName = keyof typeof SECURITY_LOG_KINDS;

export const SECURITY_LOG_KIND_NAMES = Object.keys(
  SECURITY_LOG_KINDS
) as SecurityLogKindName[];

/**
 * The registered event types whose subject is a user that the security log
 * leaves out, each with the reason. A test fails when such a type is neither a
 * source above nor listed here, so a new user event is a decision, not an
 * omission.
 */
export const NOT_IN_SECURITY_LOG: Readonly<Record<string, string>> = {
  'user.sign_in_step_passed':
    'One step of a sign-in; the sign-in itself is the entry (`signed_in`).',
  'user.sign_out_failed': 'A refused sign-out changes nothing on the account.',
  'user.sign_in_reported':
    'The person’s own "this wasn’t me": the sign-in it names is no longer reportable, and the session it ended is the `session_ended` entry.',
  'user.password_breach_check_failed':
    'A breach-list check QAuth could not make changes nothing on the account; the operator watches it.',
  'user.client_session_ended':
    'The notice to one app that a session ended, for back-channel logout; the end of the session is the entry.',
  'user.registered':
    'The account’s creation, older than the log for most accounts.',
  'user.disabled':
    'An operator’s switch, recorded in the admin events; a disabled account cannot read its log.',
  'user.enabled': 'An operator’s switch, recorded in the admin events.',
  'user.session_revoked':
    'A session an operator’s or an admin’s action ended, such as a disablement or a deletion of the account or a sign-out of the whole realm, recorded in the admin events beside the action, which the log leaves out too.',
  'user.verified':
    'An operator’s attestation of the account, recorded in the admin events; it changes no credential.',
  'user.imported':
    'The account’s creation by an operator’s import from another provider, recorded in the admin events; like a registration, it is no entry.',
  'user.password_rehashed':
    'QAuth stores the same password under a stronger hash; the person changed nothing, and the sign-in that did it is the entry (`signed_in`).',
  'user.imported_password_retired':
    'An operator’s retirement of an imported password no sign-in had used yet, recorded in the admin events; the reset that sets a new one is the entry (`password_changed`).',
  'user.deleted':
    'The deletion of the account, by an admin or by its person (#692), recorded in the admin events; the account and its log are gone.',
  'user.unclaimed_ended':
    'The end of an unclaimed account at another person’s first proof of its mailbox (#641): the account and its log are gone, and the new account of the address is never linked to it.',
  'user.account_set_up':
    'The first set-up of an account an admin created, before it ever signed in: a passkey set up so is the `credential_added` entry (`user.credential_added`), and a first password, like a registration’s, has none.',
  'user.agent_ownership_refused':
    'A refused agent registration or creation changes nothing on the account; the answer to the request says so.',
  'user.agent_created':
    'An agent is a record the account owns, not a way into it: no credential or grant changed, and the person’s list of agents shows it.',
  'user.agent_changed':
    'A change of an agent is no change of a way into the account; the agent itself shows it.',
  'user.agent_deactivated':
    'An agent that roots no new tree takes nothing from the account; the agent itself shows it.',
  'user.agent_reactivated':
    'An agent that may root a tree again has no access yet: a tree starts with a consent, which is the entry (`consent_granted`).',
  'user.agent_session_ended':
    'The person took an agent’s access away, which no sign-in or credential of the account depends on; the list of agent sessions shows what ended, and when.',
  'user.agent_sessions_ended':
    'As for one session (`user.agent_session_ended`): the list of agent sessions shows each that ended.',
  'agent.tree_revoked':
    'The end of an agent’s session, whatever caused it: what the person did is an entry of its own where it is a security change, such as a withdrawn consent (`consent_revoked`), and the list of agent sessions shows what ended, when and why.',
  'agent.node_revoked':
    'As for a whole session (`agent.tree_revoked`): the list of agent sessions shows each part that ended.',
  'user.approval_filed':
    'The person asked to approve a change; nothing changed on the account.',
  'user.approval_approved':
    'The person’s approval of a change that has not run; the change itself says what it did.',
  'user.approval_declined':
    'A change the person did not approve: nothing changed on the account.',
  'user.approval_withdrawn':
    'An approval the person took back: nothing changed on the account.',
  'user.approval_used':
    'The change that ran on the approval has an event of its own, recorded with this one.',
  'authorization.completed':
    'An app’s authorization request; the sign-in behind it is the entry.',
  'authorization.failed':
    'A refused authorization request changes nothing on the account.',
  'step_up.required':
    'A request for a fresh sign-in; the sign-in that follows is the entry.',
  'step_up.elevated':
    'A fresh sign-in; the sign-in itself is the entry (`signed_in`).',
  'consent.administrative':
    'An operator-flagged first-party app that needs no consent (ADR-017 Decision 9); no consent was stored.',
  'consent.denied':
    'A consent the person did not give changes nothing on the account.',
  'token.issued':
    'One token among many; the sign-in and the consent are the entries.',
  'token.refresh_repeated':
    'An agent asked again for tokens whose answer it had lost: no more access than before.',
  'token.request_failed':
    'A refused token request changes nothing on the account.',
  'token.family_revoked':
    'A refresh-token family revoked on reuse or with a session; the session or consent entry covers it.',
  'token.revoked':
    'An app revoking its own token; the consent entry covers what the person did.',
  'token.introspected': 'A resource server checking a token: no change.',
  'token.introspection_failed': 'A refused introspection: no change.',
  'userinfo.served': 'An app reading the person’s claims: no change.',
  'userinfo.request_failed': 'A refused userinfo request: no change.',
  'wallet.link_failed':
    'A link that did not happen changes nothing on the account.',
  'user.upstream_link_failed':
    'A link that did not happen changes nothing on the account.',
  'interaction.created':
    'A sign-in page opened; the sign-in itself is the entry.',
  'interaction.answered':
    'One answer within a sign-in; the sign-in itself is the entry.',
  'interaction.cancelled':
    'A sign-in the person abandoned changes nothing on the account.',
  'interaction.expired':
    'A sign-in that timed out changes nothing on the account.',
  'request.csrf_rejected': 'A refused request changes nothing on the account.',
  'request.account_operation_refused':
    'A refused account change changes nothing on the account; the change, once made, is the entry.',
  'user.passkey_renamed':
    'A passkey’s name is no credential: the passkey signs in as before.',
  'user.profile_changed':
    'A profile value is no credential and no address: the account signs in and is reached as before.',
  'admin.enrolment_completed':
    'The admin events’ record of an admin account’s first passkey; the passkey it stored is the entry (`credential_added`).',
};

/** How long the log keeps an entry by default; a realm setting (#689). */
export const SECURITY_LOG_DEFAULT_RETENTION_DAYS = 90;
