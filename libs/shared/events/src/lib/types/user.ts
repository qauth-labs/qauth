import { z } from 'zod';

import { defineEventType } from '../definition';
import { extensibleEnum } from '../envelope';
import {
  CAEP_CREDENTIAL_CHANGE,
  CAEP_SESSION_REVOKED,
  RISC_ACCOUNT_DISABLED,
  RISC_ACCOUNT_ENABLED,
  RISC_ACCOUNT_PURGED,
} from '../ssf-mapping';
import { operationApprovals } from './admin';
import {
  AGENTS_RELEASE,
  FIRST_RELEASE,
  identifierHmac,
  reason,
  recordId,
  signInMethod,
  stepName,
  verifierProfile,
} from './fields';

/**
 * A person's own account activity: sign-in, sign-out and registration; and an
 * operator's switch of the account.
 */

export const userSignedIn = defineEventType({
  name: 'user.signed_in',
  version: 1,
  rc: 0,
  title: 'Signed in',
  description:
    'A person signed in: the credential checked out and QAuth started a browser session or issued tokens.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    method: signInMethod(),
    verifierProfile: verifierProfile().optional(),
    sid: recordId(
      'The browser session the sign-in started: the `sid` its ID tokens carry (#549). Absent for a sign-in that issued tokens without a browser session, such as one at the first-party challenge endpoint, and on events recorded before #689. A sign-in with a `sid` and an `authenticatedAt` is the one a person may report as not theirs in the account security log.'
    ).optional(),
    authenticatedAt: z.iso
      .datetime()
      .optional()
      .describe(
        'With `sid`: when the person proved who they are, the session’s `auth_time`, as an RFC 3339 time in UTC to the millisecond (#689). The refresh-token families the sign-in opens carry the same time, so a report of the sign-in finds them after the session is gone.'
      ),
  }),
});

export const userSignInFailed = defineEventType({
  name: 'user.sign_in_failed',
  version: 1,
  rc: 0,
  title: 'Sign-in refused',
  description:
    'A sign-in was refused: an unknown identifier, a wrong credential, a locked or disabled account.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    method: signInMethod(),
    reason: reason(),
    identifierHmac: identifierHmac().optional(),
    verifierProfile: verifierProfile().optional(),
    step: stepName(
      'The sign-in step whose answer was refused, when the sign-in engine refused it (#614): a refused authenticator-app code is the TOTP step, after the password the engine accepted. Absent on events recorded before #689, and on those of the removed password routes, which did not run the engine.'
    ).optional(),
  }),
});

/**
 * One accepted step of a sign-in, from the sign-in engine (#614): every
 * transport that runs the engine records it, the Interaction API and the
 * FiPA endpoint alike. A refused or ended step is `user.sign_in_failed`.
 */
export const userSignInStepPassed = defineEventType({
  name: 'user.sign_in_step_passed',
  version: 1,
  rc: 0,
  title: 'Sign-in step passed',
  description:
    'The sign-in engine accepted an answer to one step of a sign-in: the identifier, a solved bot challenge, or a factor that proved who the person is. A refused answer is user.sign_in_failed; the session or the tokens the sign-in leads to are user.signed_in.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    step: stepName('The step whose answer was accepted.'),
    identifierHmac: identifierHmac().optional(),
  }),
});

/**
 * A breach-list check of a password that could not be made (#635, ADR-020
 * §3): the realm's local list was not loaded, or the range lookup failed or
 * was refused. A failed check never blocks a sign-in, a password update or a
 * registration, so the password was taken as not listed; this event is the
 * record of that.
 */
export const userPasswordBreachCheckFailed = defineEventType({
  name: 'user.password_breach_check_failed',
  version: 1,
  rc: 0,
  title: 'Password breach check failed',
  description:
    "QAuth could not check a password against the realm's breach list (the local list was not loaded, or the range lookup failed or was refused) and took it as not listed: a failed check never blocks a sign-in, a password update or a registration. The subject is the account whose password it was, when one exists.",
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    step: stepName(
      'The sign-in step whose password was checked: the password, or a new password. Absent on events recorded by the removed registration route.'
    ).optional(),
    reason: reason(
      'Why the check failed: `not_configured`, `list_not_loaded`, `lookup_blocked`, `lookup_failed`, `bad_response` or `unavailable`. The set may grow in a minor release.'
    ),
  }),
});

export const userSignedOut = defineEventType({
  name: 'user.signed_out',
  version: 1,
  rc: 0,
  title: 'Signed out',
  description:
    'A person signed out, and QAuth ended their browser sessions: the one session the relying party named at the end-session endpoint (OpenID Connect RP-Initiated Logout 1.0), one session the person ended through the account API, or every session of the user at the account API’s "sign out everywhere", or as they deleted their own account through the account API, just before its `user.deleted`. A "sign out everywhere" that kept the session the person was using records one event per session it ended.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    sid: recordId(
      'The browser session this sign-out ended, when it ended one: the `sid` its ID tokens carry (#549). Absent when the sign-out ended every session of the user, as "sign out everywhere" and the deletion of their own account do; present on each event of a "sign out everywhere" that kept one session.'
    ).optional(),
  }),
  security: true,
  ssf: { event: CAEP_SESSION_REVOKED, session: 'sid' },
});

/**
 * A sign-in from a browser the account had not seen (#689, ADR-020 §3):
 * QAuth recognises a browser by the signed `__Host-` device cookie it sets at
 * every browser sign-in, and keeps, per account, a record of each browser
 * that signed in to it. A browser with no cookie, a cookie that does not
 * verify, or one the account has no record of, is new for the account.
 */
export const userNewDeviceSeen = defineEventType({
  name: 'user.new_device_seen',
  version: 1,
  rc: 0,
  title: 'Signed in from a new device',
  description:
    'A person signed in, in a browser that had not signed in to their account before, or not since QAuth last forgot it: QAuth recognises a browser by the signed device cookie it sets at each browser sign-in, and keeps, per account, a record of each browser that signed in to it. The request names the browser’s user agent and address. Recorded after the `user.signed_in` of the same sign-in, with the same `sid`.',
  category: 'user',
  severity: 'info',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    sid: recordId(
      'The browser session the sign-in started: the `sid` its ID tokens carry.'
    ),
    authenticatedAt: z.iso
      .datetime()
      .describe(
        'When the person proved who they are: the `authenticatedAt` of the same sign-in’s `user.signed_in`, as an RFC 3339 time in UTC to the millisecond.'
      ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 has an event for a sign-in from a device the account had not used: the sign-in changed no credential and no session state a receiver acts on.',
});

/**
 * A person's "this wasn't me" (#689, ADR-020 §3): from the account security
 * log, they reported a sign-in they do not recognise. The session it started
 * ended with its refresh-token families (`user.signed_out`, when it was still
 * live), and the account's next sign-in on the sign-in engine's pages asks
 * for a new password.
 */
export const userSignInReported = defineEventType({
  name: 'user.sign_in_reported',
  version: 1,
  rc: 0,
  title: 'Sign-in reported as not the person’s',
  description:
    'A person reported, from their account security log, a sign-in they do not recognise ("this wasn’t me"): the browser session it started ended, with the refresh-token families its sign-in opened, and the account’s next sign-in on the sign-in engine’s pages asks for a new password (the `update_password` required action). The session’s end is recorded as `user.signed_out` when the session was still live. A sign-in is reported once: its entries in the log are no longer reportable.',
  category: 'user',
  severity: 'warning',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    entry: recordId(
      'The id of the security-log entry reported: the id of the `user.signed_in` or `user.new_device_seen` event of the sign-in.'
    ),
    sid: recordId('The browser session the reported sign-in started.'),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'The end of the session the report names is user.signed_out, sent as CAEP 1.0 `session-revoked`; no SSF event is agreed with receivers for the report itself.',
});

/**
 * The back-channel logout notice of one client and one session (OpenID
 * Connect Back-Channel Logout 1.0, issue #624): the session revocation writes
 * it in its own transaction, so the notice commits with the end, and the
 * delivery role sends the client its logout token from it.
 */
export const userClientSessionEnded = defineEventType({
  name: 'user.client_session_ended',
  version: 1,
  rc: 0,
  title: 'Session end queued for a client',
  description:
    "A browser session ended that had served a client with a registered `backchannel_logout_uri`, and QAuth queued that client a logout token (OpenID Connect Back-Channel Logout 1.0). One event per client and session, written in the transaction that ended the session, whatever ended it: a sign-out, an admin, a reset, a retired key, the browser limit, a disabled or deleted account or the session lapsing. Also written when an admin (reason `admin`) or the client's own developer (reason `client_owner`) ended only this client's part of the session (#625): the session stays live for the other clients it served. `client` is the client to notify.",
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    sid: recordId(
      'The session that ended: the `sid` its ID tokens and the logout token carry.'
    ),
    reason: reason(),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'The end of a session is user.signed_out, or user.session_revoked when an operator ended it, sent as CAEP 1.0 `session-revoked`. This event is the per-client notice of OpenID Connect Back-Channel Logout 1.0, delivered as a logout token to the client, not as a SET.',
});

export const userSignOutFailed = defineEventType({
  name: 'user.sign_out_failed',
  version: 1,
  rc: 0,
  title: 'Sign-out refused',
  description: 'A sign-out request was refused or could not complete.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    reason: reason(),
  }),
});

export const userRegistered = defineEventType({
  name: 'user.registered',
  version: 1,
  rc: 0,
  title: 'Account registered',
  description: 'A person created an account.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    method: signInMethod(),
  }),
});

export const userRegistrationFailed = defineEventType({
  name: 'user.registration_failed',
  version: 1,
  rc: 0,
  title: 'Registration refused',
  description:
    'An account could not be created, for example because the address is in use.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  data: z.strictObject({
    reason: reason(),
    identifierHmac: identifierHmac().optional(),
  }),
});

/**
 * The owner's password reset (#642; ADR-017 Decision 8), recorded in the
 * transaction that replaced the password: an emailed code proved the
 * mailbox, and any other authenticator the account holds proved it too.
 */
export const userPasswordReset = defineEventType({
  name: 'user.password_reset',
  version: 1,
  rc: 0,
  title: 'Password reset',
  description:
    "A person reset their account's password: an emailed code proved the mailbox, every other authenticator the account holds proved it too, and a new password replaced the old one. Every refresh token and browser session the account held ends with it, and so does every sign-in in progress for it.",
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: {
    event: CAEP_CREDENTIAL_CHANGE,
    members: {
      credential_type: { value: 'password' },
      change_type: { value: 'update' },
    },
  },
});

/**
 * A recovery code used at sign-in (#649; ADR-017 Decision 8), recorded in
 * the transaction that took the code, so a used code always has its event.
 */
export const userRecoveryCodeUsed = defineEventType({
  name: 'user.recovery_code_used',
  version: 1,
  rc: 0,
  title: 'Recovery code used',
  description:
    'A person used one of their recovery codes in place of a second factor on the hosted pages: after the password to sign in, or after the code mailed to their address to reset the password. A code works once; it adds no `amr` value to the sign-in, and the person is told by email.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    // A set holds 10 codes (ADR-017 Decision 8): no payload says more are left.
    remaining: z
      .int()
      .min(0)
      .max(10)
      .describe('How many of the set are left unused after this one: 0 to 10.'),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 has no event for a sign-in that used a fallback authenticator, and `credential-change` is for a credential created, revoked, updated or deleted: a used code is spent, not changed.',
});

/**
 * The recovery codes' hard ceiling (#649; ADR-017 Decision 7): wrong codes
 * reached 100 in a row for an account, counted per account across every
 * transaction and IP. Recorded at most once a day per account, with the
 * user's notice and the operator's alert.
 */
export const userRecoveryCodesFailed = defineEventType({
  name: 'user.recovery_codes_failed',
  version: 1,
  rc: 0,
  title: 'Too many wrong recovery codes',
  description:
    'Wrong recovery codes reached 100 in a row for an account, each after a first proof: the right password at sign-in, or the code mailed to the account’s address in a password reset. Someone who holds one of those is guessing its codes. Every further try waits up to 15 minutes; the person is told by email and the operator alerted. Recorded at most once a day per account.',
  category: 'user',
  severity: 'critical',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 has an event for failed attempts at an account’s credential: the account is not disabled and no credential changed.',
});

/** The credentials the failure ladder's hard action disables. */
const DISABLED_CREDENTIAL_TYPES = ['password', 'totp'] as const;

/**
 * The failure ladder's hard action (ADR-017 Decision 7, #615, #653): too many
 * wrong attempts in a row disabled the account's password or its
 * authenticator app. Recorded in the transaction that set the mark (#693), so
 * a disabled credential always has its event.
 */
export const userCredentialDisabled = defineEventType({
  name: 'user.credential_disabled',
  version: 1,
  rc: 0,
  title: 'Password or authenticator app disabled',
  description:
    'Wrong attempts reached the failure ladder’s hard ceiling, 100 in a row for the account, and QAuth disabled the credential they were made at: the password, whose owner sets a new one with a password reset, or the authenticator app (TOTP), whose owner signs in with a recovery code or another second factor and binds a new one. No session or token ends. The person is told by email, with a link that starts a reset for a password; an account with no contact address has this record alone. The event names no actor: who made the attempts is not known. Recorded when the credential is disabled, never for a further attempt at a disabled one.',
  category: 'user',
  severity: 'critical',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    type: extensibleEnum(DISABLED_CREDENTIAL_TYPES).describe(
      '`password`: the account’s password. `totp`: its authenticator app (TOTP). The set may grow in a minor release.'
    ),
    credentialId: recordId(
      'The id of the account credential that was disabled.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'The credential signs the person in no longer, and nothing it opened ends: neither CAEP 1.0 nor RISC 1.0 has an event for a credential a server set aside after failed attempts. The reset that sets a new password (`user.password_reset`) and the binding of a new authenticator app (`user.credential_added`) are sent as credential changes.',
});

/**
 * The per-address send ceiling (ADR-017 Decision 7, #637): codes were asked
 * for the account's address past the ceiling. Recorded at most once a day
 * per address, with the owner's notice and the operator's alert (#693).
 */
export const userSendCeilingReached = defineEventType({
  name: 'user.send_ceiling_reached',
  version: 1,
  rc: 0,
  title: 'Too many codes requested for the address',
  description:
    'Codes were requested for an account’s address more often than the per-address send ceiling allows: by the person, or by someone else who types their address. Further codes are held back for a while; no credential changed and nobody signed in. The person is told by email, with a link that starts a password reset past the ceiling, and the operator is alerted. Recorded at most once a day per address, and only for an address that belongs to an enabled account. The event names no actor and no address: who asked for the codes is not known.',
  category: 'user',
  severity: 'warning',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 has an event for codes requested of an address: no credential and no session of the account changed.',
});

/**
 * A switch of an account (#748): the `db:disable-user` operator tool and the
 * admin API's `users.disable` and `users.enable` (#1322) emit these, in the
 * transaction of the change.
 */

export const userDisabled = defineEventType({
  name: 'user.disabled',
  version: 1,
  rc: 0,
  title: 'Account disabled',
  description:
    'An operator or an admin disabled an account: it can no longer sign in or obtain tokens, and every browser session and token issued to it before now stays refused, also after it is enabled again. The operator tool and the admin API (`users.disable`) also end, in the same transaction, the browser sessions, refresh tokens and unredeemed authorization codes the account holds, and record a `user.session_revoked` for each session they ended.',
  category: 'admin',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: { event: RISC_ACCOUNT_DISABLED },
  ssfNote:
    'Sent without `reason`: RISC 1.0 names only `hijacking` and `bulk-account`, and QAuth records no reason for the switch.',
});

export const userEnabled = defineEventType({
  name: 'user.enabled',
  version: 1,
  rc: 0,
  title: 'Account enabled',
  description:
    'An operator or an admin enabled a disabled account again. The person signs in again: what was issued before the account was disabled stays refused.',
  category: 'admin',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    approvals: operationApprovals(
      'the operator tool on the server host enabled the account'
    ),
  }),
  security: true,
  ssf: { event: RISC_ACCOUNT_ENABLED },
});

/** Why an operator's or an admin's action ended a session (#893, #681, #699, #1510). The set may grow. */
export const SESSION_REVOCATION_REASONS = [
  'account_disabled',
  'account_deleted',
  'credentials_removed',
  'admin_revoked',
  'admin_signed_out',
  'realm_signed_out',
] as const;

/**
 * One browser session an operator's or an admin's action on the account
 * ended (#893), recorded in the transaction that ended it, so a receiver
 * that acts per session learns of each: the disablement of the account by
 * the operator tool, beside its `user.disabled`, and an admin's deletion of
 * the account (#681), beside its `user.deleted`, and an admin's end of one
 * session of the account or of every one (#699), and an admin's sign-out of
 * the whole realm (#1510).
 */
export const userSessionRevoked = defineEventType({
  name: 'user.session_revoked',
  version: 1,
  rc: 0,
  title: 'Session ended by an administrator',
  description:
    "An operator's or an admin's action ended one of the account's sessions, not the person's own sign-out: the operator tool disabled the account, an admin deleted it, or an admin removed credentials of an admin's account, and ended each session it held, a sign-up's or a reset's logout-only session included; or an admin ended one session of the account, signed it out everywhere, or signed the whole realm out. One event per session ended, in the transaction that ended it.",
  category: 'admin',
  severity: 'info',
  since: 'v0.2.4',
  subject: 'user',
  data: z.strictObject({
    sid: recordId(
      'The session that ended: the `sid` its ID tokens carry (#549).'
    ),
    reason: extensibleEnum(SESSION_REVOCATION_REASONS).describe(
      '`account_disabled`: the account was disabled. `account_deleted`: an admin deleted the account. `credentials_removed`: an admin removed credentials of the account (#1320). `admin_revoked`: an admin ended this one session (#699). `admin_signed_out`: an admin signed the account out everywhere, ending every session it held (#699). `realm_signed_out`: an admin signed the whole realm out, or everyone who used it since a time (#1510). The set may grow in a minor release.'
    ),
    approvals: operationApprovals(
      'the operation needed none, such as disabling the account or ending this one session, when the operator tool on the server host ended it, and for `realm_signed_out`, whose approvals the `admin.change_applied` event of the sign-out names'
    ),
  }),
  security: true,
  ssf: {
    event: CAEP_SESSION_REVOKED,
    session: 'sid',
    members: {
      reason_admin: {
        data: 'reason',
        map: {
          account_disabled: {
            en: 'The account was disabled; every session it held was revoked.',
          },
          account_deleted: {
            en: 'The account was deleted; every session it held was revoked.',
          },
          credentials_removed: {
            en: 'An admin removed credentials of the account; every session it held was revoked.',
          },
          admin_revoked: {
            en: 'An admin revoked this session.',
          },
          admin_signed_out: {
            en: 'An admin signed the account out everywhere; every session it held was revoked.',
          },
          realm_signed_out: {
            en: 'An admin signed the whole realm out; this session was revoked with it.',
          },
        },
      },
    },
  },
});

/**
 * An account was deleted (ADR-020 §3), by an admin (#681): the admin API's
 * security operation `users.delete`, run with its approval, whose actor is
 * the admin or the service account that filed it; or by its own person
 * (#692): the account API's `account.deletion.create`, whose actor is the
 * account itself, the event's subject. Recorded in the transaction of the
 * deletion, after the `user.session_revoked` of each session an admin's
 * deletion ended, or the `user.signed_out` of a person's; the subject no
 * longer exists. One type for both: what happened to the account, and what
 * a receiver does about it, is the same.
 */
export const userDeleted = defineEventType({
  name: 'user.deleted',
  version: 1,
  rc: 0,
  title: 'Account deleted',
  description:
    'An admin deleted an account, or a person deleted their own through the account API, whose event names the account as its actor too. The deletion is at once: the account and everything that hangs off it are gone, its credentials, recovery codes, consents, attributes, upstream identities and refresh tokens included, the agents it owned, each with a `user.agent_deleted`, and, when the person deleted it, the clients and API keys it owned as a developer, each client with a `client.deleted`. Every session it held ended first, in the same transaction, each with a `user.session_revoked` when an admin deleted it and all with one `user.signed_out` when the person did, and each client a session had signed in to with a registered `backchannel_logout_uri` was queued a logout token. Its access tokens no longer introspect. A deletion of an id the realm does not hold changes nothing and records no event.',
  category: 'admin',
  severity: 'warning',
  since: 'v0.2.8',
  subject: 'user',
  data: z.strictObject({
    approvals: operationApprovals(
      'the person deleted their own account, or a service account with the role `account-closer` deleted it unattended'
    ),
  }),
  security: true,
  ssf: { event: RISC_ACCOUNT_PURGED },
});

/**
 * The first mailbox proof ended an unclaimed account (#641; ADR-017 Decision
 * 8, PRO-17): the address's owner proved its mailbox in a registration or a
 * reset on the hosted pages and set a new password, and the account that held
 * the address, which its password created and whose address no one had
 * proved, was deleted. Recorded in the transaction of the end, after the rows
 * it removed. The subject is the ended account, which no longer exists; the
 * actor is the person who proved the mailbox, named by `successor`, the id
 * the owner's new account takes, never the ended account's and never linked
 * to it: the event is the one record of both.
 */
export const userUnclaimedEnded = defineEventType({
  name: 'user.unclaimed_ended',
  version: 1,
  rc: 0,
  title: 'Unclaimed account ended',
  description:
    'Someone proved the mailbox of an address in a registration or a password reset on the hosted pages, and the unclaimed account that held the address was ended: an account its password created, whose address nobody had proved and that no operator had verified. The account and everything keyed to it are gone, its credentials of every kind, recovery codes, consents, refresh tokens and sessions, and the clients and API keys it owned as a developer, each with a `client.deleted`; each client a session had signed in to with a registered `backchannel_logout_uri` was queued a logout token. The owner of the address had set a new password, which passed the realm’s policy, before the account was ended; the new account is then created under `successor`, with a `user.registered`, and a registration abandoned before the password ends nothing. The actor is the person who proved the mailbox, named by `successor`; the subject is the ended account.',
  category: 'user',
  severity: 'warning',
  since: 'v0.3.1',
  subject: 'user',
  data: z.strictObject({
    successor: recordId(
      'The id the new account of the address takes, its `sub` once created: never the ended account’s, and never linked to it.'
    ),
    flow: z
      .enum(['register', 'reset'])
      .describe(
        'Where the mailbox was proved: `register`, a registration of the address; `reset`, a password reset of it.'
      ),
  }),
  security: true,
  ssf: { event: RISC_ACCOUNT_PURGED, initiatingEntity: 'user' },
  ssfNote:
    'The actor is the person who proved the mailbox, under the id of their new account, and no admin. So `initiating_entity` is `user`.',
});

/**
 * Account linking (#670; ADR-020 §3, NIST SP 800-63C-4 §5.4): an upstream
 * identity joins an existing account only once the person signed in to that
 * account with its own factors, in the interaction in which the provider
 * proved the identity, and leaves it only through a fresh sign-in. Recorded
 * in the transaction of the change.
 */

/** The upstream identity provider an identity is of: its AuthMethod `type`. */
const upstreamProviderType = () =>
  z
    .string()
    .min(1)
    .max(63)
    .regex(/^[a-z][a-z0-9_]{0,62}$/)
    .describe(
      'The upstream identity provider, by its type, such as `oidc_corp`.'
    );

export const userUpstreamLinked = defineEventType({
  name: 'user.upstream_linked',
  version: 1,
  rc: 0,
  title: 'Upstream account linked',
  description:
    'A person linked an upstream identity to their account: the provider proved the identity, and the person then signed in to the account, with its own factors or through another upstream provider whose identity the account already holds, under its MFA policy, in the same browser and the same interaction. The account can sign in through the provider from now on. The person is told by email at the account’s contact address; an account with none has this record alone.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    provider: upstreamProviderType(),
    credentialId: recordId(
      'The id of the account credential the identity was linked as.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` names its credential by a type it lists (a password, a FIDO key, a verifiable credential), and none is an identity at another provider; no type is agreed with receivers yet.',
});

export const userUpstreamUnlinked = defineEventType({
  name: 'user.upstream_unlinked',
  version: 1,
  rc: 0,
  title: 'Upstream account unlinked',
  description:
    'A person removed an upstream identity from their account through the account API, after a fresh sign-in. The account no longer signs in through that provider, and what sign-ins through it opened ended, but for the session the removal was made in; the attributes the provider gave stay. The person is told by email. An admin also removes one through the admin API, with an approval; the actor is then the admin. That is one account’s (`users.linkedAccounts.delete`), or every account’s at a provider: when the provider is deleted (`upstreamProviders.delete`, or an import that prunes it), or when a change of what it trusts unlinks its accounts (`upstreamProviders.update` with `unlinkCredentials`). Each account records its own event then, and no email is sent.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    provider: upstreamProviderType(),
    credentialId: recordId(
      'The id of the account credential that was removed.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` names its credential by a type it lists (a password, a FIDO key, a verifiable credential), and none is an identity at another provider; no type is agreed with receivers yet.',
});

export const userUpstreamLinkFailed = defineEventType({
  name: 'user.upstream_link_failed',
  version: 1,
  rc: 0,
  title: 'Upstream account link refused',
  description:
    'An upstream identity could not be linked. `reason`: `already_linked`, another account holds the identity; `provider_linked`, the account already holds an identity of that provider; `account_unavailable`, the account signed in to is gone or disabled. Nothing was linked. The subject is the account the person signed in to, or the one that holds the identity when nobody has signed in yet.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    provider: upstreamProviderType(),
    reason: reason(),
  }),
  security: true,
  ssf: 'none',
  ssfNote: 'Nothing changed: no credential was created, changed or deleted.',
});

/**
 * A person's own changes to the ways into their account (#844; ADR-020 §3):
 * a password changed, a passkey or an authenticator app bound or removed, a
 * passkey renamed, a new set of recovery codes. Each is recorded in the
 * transaction of the change, but for the recovery codes, whose set is
 * replaced by the store's own write and recorded right after it.
 */

/** The kinds of credential a person binds or removes beside the password. */
export const OWN_CREDENTIAL_TYPES = ['passkey', 'totp'] as const;

const ownCredentialType = () =>
  extensibleEnum(OWN_CREDENTIAL_TYPES).describe(
    '`passkey`: a WebAuthn passkey. `totp`: an authenticator app (TOTP). The set may grow in a minor release.'
  );

/**
 * The kinds of authenticator a credential of {@link OWN_CREDENTIAL_TYPES} is
 * (#1064), so CAEP `credential-change` can name its `credential_type`.
 */
export const CREDENTIAL_AUTHENTICATORS = [
  'platform',
  'roaming',
  'app',
] as const;

const credentialAuthenticator = () =>
  extensibleEnum(CREDENTIAL_AUTHENTICATORS)
    .describe(
      '`platform`: a passkey on the device it was made on. `roaming`: a passkey on an authenticator carried to the device, such as a security key or a phone. `app`: an authenticator app (TOTP). For a passkey, read from the transports the client reported at its registration: `internal` is the device’s own, any other a roaming one, and with none reported a passkey that may be synced is a platform’s. Absent on an event recorded before #1064. The set may grow in a minor release.'
    )
    .optional();

/** The CAEP `credential_type` of each {@link CREDENTIAL_AUTHENTICATORS} value (CAEP 1.0 §3.3). */
const CAEP_CREDENTIAL_TYPES = {
  platform: 'fido2-platform',
  roaming: 'fido2-roaming',
  app: 'app',
} as const;

/** Why an event without `authenticator` has no SSF event. */
const CREDENTIAL_SSF_NOTE =
  'Sent when the event carries `authenticator`, as every one QAuth records since #1064 does; an event recorded before it is not sent. CAEP 1.0 `credential-change` tells a platform passkey (`fido2-platform`) from a roaming one (`fido2-roaming`), and an authenticator app is `app`.';

export const userPasswordChanged = defineEventType({
  name: 'user.password_changed',
  version: 1,
  rc: 0,
  title: 'Password changed',
  description:
    "A person changed their account's password, and the new one met the realm's password policy. They changed it through the account API, with the current one and after a fresh sign-in with the account's strongest factor: every other browser session and every refresh token of the account ended, and the session the change was made in stays. Or a sign-in asked for a new one before it completed, because the password is on the breach list or a required action asks for it: every browser session and every refresh token of the account ended, and that sign-in went on. The person is told by email.",
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: {
    event: CAEP_CREDENTIAL_CHANGE,
    members: {
      credential_type: { value: 'password' },
      change_type: { value: 'update' },
    },
  },
});

export const userCredentialAdded = defineEventType({
  name: 'user.credential_added',
  version: 1,
  rc: 0,
  title: 'Passkey or authenticator app added',
  description:
    'A passkey or an authenticator app (TOTP) was bound to a person’s account, in a step of the hosted pages the person answered: after a sign-in that offered or asked for it, in a recovery that replaced a lost passkey, on the request of an app the person manages the account in, after a fresh sign-in, for an admin account the break-glass CLI created, at its one-time enrolment (#621), recorded with `admin.enrolment_completed`, or, for an account an admin created, at its set-up through its set-up link (#1388), recorded with `user.account_set_up`. A passkey an account was registered with is recorded by the registration (`user.registered`). One bound after a sign-in that proved only the password is new for the realm’s `accounts.newFactorWindowDays` (#1064).',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    type: ownCredentialType(),
    credentialId: recordId('The id of the account credential that was bound.'),
    authenticator: credentialAuthenticator(),
  }),
  security: true,
  ssf: {
    event: CAEP_CREDENTIAL_CHANGE,
    members: {
      credential_type: {
        data: 'authenticator',
        map: CAEP_CREDENTIAL_TYPES,
        whenPresent: true,
      },
      change_type: { value: 'create' },
    },
  },
  ssfNote: CREDENTIAL_SSF_NOTE,
});

export const userCredentialRemoved = defineEventType({
  name: 'user.credential_removed',
  version: 1,
  rc: 0,
  title: 'Passkey or authenticator app removed',
  description:
    'A person removed a passkey or their authenticator app (TOTP) from their account through the account API, after a fresh sign-in with the account’s strongest factor or with a recovery code in place of a lost one; or, while it was new (bound after a sign-in that proved only the password, #1064), after a fresh sign-in with the password. The account no longer signs in with it. An admin removes one from an admin’s account through the admin API (`admins.credentials.update`, #1320), which ends every session of the account, each with a `user.session_revoked`; the event’s actor is then the admin. An admin also removes one from a user’s account through `users.passkeys.delete` or `users.totp.delete`, with an approval; the event’s actor is then the admin.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    type: ownCredentialType(),
    credentialId: recordId(
      'The id of the account credential that was removed.'
    ),
    authenticator: credentialAuthenticator(),
    whileNew: z
      .literal(true)
      .optional()
      .describe(
        'Present when the credential was still new (#1064): bound after a sign-in that proved only the password, inside the realm’s `accounts.newFactorWindowDays`. Every live session whose sign-in bound or proved it ended with it, as did its unredeemed codes and the refresh families those sign-ins opened.'
      ),
  }),
  security: true,
  ssf: {
    event: CAEP_CREDENTIAL_CHANGE,
    members: {
      credential_type: {
        data: 'authenticator',
        map: CAEP_CREDENTIAL_TYPES,
        whenPresent: true,
      },
      change_type: { value: 'delete' },
    },
  },
  ssfNote: CREDENTIAL_SSF_NOTE,
});

export const userPasskeyRenamed = defineEventType({
  name: 'user.passkey_renamed',
  version: 1,
  rc: 0,
  title: 'Passkey renamed',
  description:
    'A person changed the name they gave one of their passkeys, through the account API. A name is no credential: the passkey signs in as before.',
  category: 'user',
  severity: 'info',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({
    credentialId: recordId('The id of the passkey’s account credential.'),
  }),
});

export const userProfileChanged = defineEventType({
  name: 'user.profile_changed',
  version: 1,
  rc: 0,
  title: 'Profile details changed',
  description:
    'A person, or an app or agent acting for them, changed values of their own profile: fields of the realm’s user profile schema that the person edits, through the account API (`account.profile.update`) or on the page of a sign-up or a sign-in that asks for them. The event names the fields and holds no value; `name` among them means that the person’s `name` claim changed, which the next userinfo response carries. No sign-in address, contact address or verified attribute changes this way.',
  category: 'user',
  severity: 'info',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    fields: z
      .array(z.string().regex(/^[a-z][a-zA-Z0-9]{0,63}$/))
      .min(1)
      .max(64)
      .describe(
        'The names of the changed fields, as the realm’s user profile schema names them. Never their values.'
      ),
  }),
});

export const userRecoveryCodesRegenerated = defineEventType({
  name: 'user.recovery_codes_regenerated',
  version: 1,
  rc: 0,
  title: 'New recovery codes issued',
  description:
    'A person issued a new set of recovery codes through the account API, after a fresh sign-in with the account’s strongest factor: every code of the old set stopped working, and the new codes were shown once. The person is told by email.',
  category: 'user',
  severity: 'warning',
  since: FIRST_RELEASE,
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` lists no credential type for a set of recovery codes, and none is agreed with receivers yet.',
});

export const userRecoveryCodesRemoved = defineEventType({
  name: 'user.recovery_codes_removed',
  version: 1,
  rc: 0,
  title: 'Recovery codes removed by an admin',
  description:
    'An admin removed an account’s recovery codes through the admin API (`users.recoveryCodes.delete`), with an approval: none of them signs in or recovers the account any longer. The person is told by email at the account’s contact address; an account with none has this record alone. The actor is the admin.',
  category: 'user',
  severity: 'warning',
  since: 'v0.3.0',
  subject: 'user',
  data: z.strictObject({}),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` lists no credential type for a set of recovery codes, and none is agreed with receivers yet.',
});

export const userIdentifierChanged = defineEventType({
  name: 'user.identifier_changed',
  version: 1,
  rc: 0,
  title: 'Email address changed',
  description:
    'An account’s email address changed: by an admin through the admin API (`users.identifiers.update`), with an approval, or by the person through the account API (`account.addressChange.confirm`), after a fresh sign-in and with the code mailed to the new address (#690). For an account with a password, it is the address its password signs in with: `credentialId` names that credential. An admin’s new address counts as unconfirmed until its mailbox proves it; the person’s is proved by the code, and their other sessions and refresh tokens end. For an account with no password, it is the contact address, with no `credentialId`: an admin’s change mails a new set-up link to the new address and stops the earlier one, and the person’s adds or replaces the account’s verified contact address. The old address is told by email. Neither address is in the event. The actor is the admin or the person.',
  category: 'user',
  severity: 'warning',
  since: 'v0.3.0',
  subject: 'user',
  data: z.strictObject({
    credentialId: recordId(
      'The id of the password credential whose sign-in address changed. Absent for an account with no password.'
    ).optional(),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` lists no credential type for an email address, and none is agreed with receivers yet.',
});

export const SETUP_LINK_KINDS = ['setup', 'reset'] as const;
export const SETUP_LINK_DELIVERIES = ['mail', 'copy'] as const;

export const userSetupLinkIssued = defineEventType({
  name: 'user.setup_link_issued',
  version: 1,
  rc: 0,
  title: 'Set-up or reset link issued',
  description:
    'An admin issued the account a one-time link that sets up or resets how it signs in: mailed to the account’s own contact address (`users.links.send`), mailed to a new contact address (`users.identifiers.update` on an account with no password) or returned once to the admin who asked (`users.links.copy`, a security operation with an approval). It replaces any earlier link of the account. The link, its token and the address are in no event.',
  category: 'user',
  severity: 'warning',
  since: 'v0.3.0',
  subject: 'user',
  data: z.strictObject({
    kind: extensibleEnum(SETUP_LINK_KINDS).describe(
      '`reset` for an account that holds a password, `setup` otherwise. The set may grow in a minor release.'
    ),
    delivery: extensibleEnum(SETUP_LINK_DELIVERIES).describe(
      '`mail`: sent to the account’s contact address (`users.links.send`), or to its new one (`users.identifiers.update`). `copy`: returned once to the admin who asked (`users.links.copy`). The set may grow in a minor release.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 defines an event for a one-time link that sets up or resets an account’s sign-in, and none is agreed with receivers yet.',
});

/** How an account was set up (#1388): its first password, or a passkey. */
export const ACCOUNT_SETUP_METHODS = ['password', 'passkey'] as const;

/**
 * An account an admin created with no credential was set up through its
 * one-time set-up link (#1388; ADR-019 Decision 7, ADR-020 §3), recorded in
 * the transaction that stored the credential and spent the link.
 */
export const userAccountSetUp = defineEventType({
  name: 'user.account_set_up',
  version: 1,
  rc: 0,
  title: 'Account set up',
  description:
    'A person set up an account an admin created with no credential, through its one-time set-up link (`users.create`, `users.links.send`, `users.links.copy`): they chose its password or registered its passkey, and the link was spent. A link that went to the account’s contact address by mail proved the address; a copied one proved none. The person was not signed in: they sign in with what they set up. The link, its token and the address are in no event.',
  category: 'user',
  severity: 'info',
  since: 'v0.3.0',
  subject: 'user',
  data: z.strictObject({
    method: extensibleEnum(ACCOUNT_SETUP_METHODS).describe(
      '`password`: a password, which signs in with the address the link held. `passkey`: a passkey, which `user.credential_added` records too. The set may grow in a minor release.'
    ),
    credentialId: recordId('The id of the account credential that was stored.'),
    delivery: extensibleEnum(SETUP_LINK_DELIVERIES).describe(
      'How the link went out: `mail`, to the account’s contact address, which it proved; `copy`, returned once to the admin who asked, which proved no address. The set may grow in a minor release.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'A passkey set up this way is sent as CAEP 1.0 `credential-change` by `user.credential_added`. No SSF event is agreed with receivers for the first password of an account an admin created.',
});

export const userWalletUnlinked = defineEventType({
  name: 'user.wallet_unlinked',
  version: 1,
  rc: 0,
  title: 'Wallet unlinked',
  description:
    'A wallet binding was removed from an account, which no longer signs in with that wallet. A person removes one through the account API (`account.wallets.delete`), after a fresh sign-in; the actor is then the user, and every other session and every refresh token of the account ended. An admin removes one through the admin API (`users.linkedAccounts.delete`), with an approval; the actor is then the admin. The person is told by email either way.',
  category: 'user',
  severity: 'warning',
  since: 'v0.3.0',
  subject: 'user',
  data: z.strictObject({
    credentialId: recordId(
      'The id of the account credential that was removed.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` names its credential by a type it lists (a password, a FIDO key, a verifiable credential), and none is a wallet binding; no type is agreed with receivers yet.',
});

/**
 * The issuer of an enterprise ID-JAG subject (#432): the identifier
 * `ID_JAG_TRUSTED_ISSUERS` lists it under, an `http` or `https` URL.
 */
const idJagIssuer = () =>
  z
    .string()
    .min(1)
    .max(2048)
    .regex(/^https?:\/\//)
    .describe(
      'The enterprise identity provider whose subject it is: the issuer identifier `ID_JAG_TRUSTED_ISSUERS` lists.'
    );

export const userIdJagSubjectLinked = defineEventType({
  name: 'user.id_jag_subject_linked',
  version: 1,
  rc: 0,
  title: 'Enterprise subject linked',
  description:
    "An admin linked an enterprise identity provider's subject to an account through the admin API (`users.idJagSubjects.create`, or an import of many with `idJagSubjects.imports.apply`), with an approval (ADR-011 gate 14). An ID-JAG that provider signs for that subject is redeemed, through the `jwt-bearer` grant, for a token whose subject is the account. Nobody signs in with it. The person is told by email. The subject itself is in the admin audit log, not in the event.",
  category: 'user',
  severity: 'warning',
  since: 'v0.3.1',
  subject: 'user',
  data: z.strictObject({
    issuer: idJagIssuer(),
    credentialId: recordId(
      'The id of the account credential the subject was linked as.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` names its credential by a type it lists (a password, a FIDO key, a verifiable credential), and none is a subject at an enterprise identity provider; no type is agreed with receivers yet.',
});

export const userIdJagSubjectUnlinked = defineEventType({
  name: 'user.id_jag_subject_unlinked',
  version: 1,
  rc: 0,
  title: 'Enterprise subject unlinked',
  description:
    "An admin removed the link of an enterprise identity provider's subject from an account through the admin API (`users.idJagSubjects.delete`), with an approval. An ID-JAG for that subject is refused from then on; an access token the grant issued before works until it expires. The person is told by email.",
  category: 'user',
  severity: 'warning',
  since: 'v0.3.1',
  subject: 'user',
  data: z.strictObject({
    issuer: idJagIssuer(),
    credentialId: recordId(
      'The id of the account credential that was removed.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'CAEP 1.0 `credential-change` names its credential by a type it lists (a password, a FIDO key, a verifiable credential), and none is a subject at an enterprise identity provider; no type is agreed with receivers yet.',
});

/**
 * What QAuth refused an account because it is not a verified owner (ADR-015
 * Decision 8, #846): the registration of an agent client, the creation of an
 * agent (#1664), or a tree that roots in one (#1696). The other routes of the
 * Authority Tree (#721) add theirs.
 */
export const AGENT_OWNERSHIP_ACTIONS = [
  'client_registration',
  'agent_creation',
  'agent_root',
] as const;

/**
 * Why an account is not a verified owner (`VERIFIED_OWNER_REFUSAL_REASONS` of
 * `@qauth-labs/server-federation`, which holds the rule).
 */
export const AGENT_OWNERSHIP_REFUSAL_REASONS = [
  'no_primary_identity',
  'account_not_verified',
] as const;

/** The kind of an account's primary identity, or `none`. */
export const PRIMARY_IDENTITIES = [
  'password',
  'passkey',
  'wallet',
  'upstream',
  'other',
  'none',
] as const;

/**
 * An account refused the ownership of an agent (ADR-015 Decision 8, #846):
 * its primary identity, the credential that created it, is not proved. The
 * subject is that account.
 */
export const userAgentOwnershipRefused = defineEventType({
  name: 'user.agent_ownership_refused',
  version: 1,
  rc: 0,
  title: 'Agent ownership refused',
  description:
    'QAuth refused to make an account the owner of an agent, because the account is not verified: its primary identity, the credential that created it, is not proved (ADR-015 Decision 8). A password account proves it with the code mailed to its address, a passkey account with a registration that checked user verification, a wallet account with the presentation QAuth verified, and an upstream account with the sign-in that created it while the provider’s verified switch is on. A credential added later never counts, and the setting that makes password sign-in ask for a confirmed address does not change the rule.',
  category: 'user',
  severity: 'warning',
  since: 'v0.2.1',
  subject: 'user',
  data: z.strictObject({
    action: extensibleEnum(AGENT_OWNERSHIP_ACTIONS).describe(
      '`client_registration`: an RFC 7591 dynamic registration of an agent client (`is_agent: true`) with the account’s developer access token, which would have made the account the client’s owner. `agent_creation`: the creation of an agent through the account API (`account.agents.create`), which the account would have owned. `agent_root`: a grant whose Authority Tree would have been rooted in an agent the account owns, when the person signed in for it, allowed it or the code was redeemed. The set may grow in a minor release.'
    ),
    reason: extensibleEnum(AGENT_OWNERSHIP_REFUSAL_REASONS).describe(
      '`no_primary_identity`: the account has no primary credential (it was removed). `account_not_verified`: its primary identity is not proved by its kind’s rule (a password whose mailbox code was never entered, a passkey registered without user verification, an upstream identity whose provider’s verified switch is off or that the realm no longer offers, or a type with no proof); `primaryIdentity` says which kind. The set may grow in a minor release.'
    ),
    primaryIdentity: extensibleEnum(PRIMARY_IDENTITIES).describe(
      'The kind of the account’s primary identity: `password`, `passkey`, `wallet`, `upstream`, `other`, or `none` when it has none. The set may grow in a minor release.'
    ),
  }),
});

/**
 * An agent's handle, as the realm's agents have them (`AGENT_HANDLE_PATTERN` of
 * shared-validation, which a test of the auth server holds to this).
 */
export const AGENT_HANDLE = /^[a-z0-9][a-z0-9-]{1,62}$/;

/** The members of an agent its owner may change, as the account API names them. */
export const AGENT_FIELDS = [
  'handle',
  'displayName',
  'description',
  'profileVisibility',
  'rootCeiling',
] as const;

/** The id and the handle every event about an agent names it by. */
const agentMembers = () => ({
  agentId: recordId('The agent’s id.'),
  handle: z
    .string()
    .regex(AGENT_HANDLE)
    .describe(
      'The agent’s handle, its name in the realm, once the change was made.'
    ),
});

export const userAgentCreated = defineEventType({
  name: 'user.agent_created',
  version: 1,
  rc: 0,
  title: 'Agent created',
  description:
    'A person created an agent through the account API (`account.agents.create`), after a fresh sign-in with the account’s strongest factor, and owns it (ADR-014 §13). Only a verified account may. The subject is the owner. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject(agentMembers()),
});

export const userAgentChanged = defineEventType({
  name: 'user.agent_changed',
  version: 1,
  rc: 0,
  title: 'Agent changed',
  description:
    'The owner of an agent changed it through the account API (`account.agents.update`): its handle, its texts, who sees its profile, or its root ceiling, which a change here only lowers. The subject is the owner. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject({
    ...agentMembers(),
    fields: z
      .array(extensibleEnum(AGENT_FIELDS))
      .min(1)
      .max(16)
      .describe(
        'The members of the agent that changed. Never their values, but for the handle. The set may grow in a minor release.'
      ),
  }),
});

export const userAgentDeactivated = defineEventType({
  name: 'user.agent_deactivated',
  version: 1,
  rc: 0,
  title: 'Agent deactivated',
  description:
    'The owner of an agent deactivated it through the account API (`account.agents.deactivate`): it roots no new Authority Tree. Its handle stays taken. Where it had a live session, a `user.agent_authority_ended` says what ended with it. The subject is the owner. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject(agentMembers()),
});

export const userAgentReactivated = defineEventType({
  name: 'user.agent_reactivated',
  version: 1,
  rc: 0,
  title: 'Agent reactivated',
  description:
    'The owner of a deactivated agent made it active again through the account API (`account.agents.reactivate`): a new Authority Tree may root in it. The subject is the owner. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject(agentMembers()),
});

/**
 * An agent is never deleted by itself: it goes with its owner's account (#1715), in
 * the deletion's transaction, whatever `AUTHORITY_TREE_ENABLED` says.
 */
export const userAgentDeleted = defineEventType({
  name: 'user.agent_deleted',
  version: 1,
  rc: 0,
  title: 'Agent deleted with its owner’s account',
  description:
    'An agent was deleted with the account that owned it (ADR-014 §13), by its owner through the account API (`account.deletion.create`), which takes inactive agents alone, or by an admin of the realm (`users.delete`, `admins.delete`), which takes active ones too. One event for each agent, recorded with the `user.deleted` of the account. Its live sessions ended in the same transaction. Its handle stays taken in the realm: no later agent gets it. The subject is the account that owned it, and the actor whoever deleted that. Emitted whether `AUTHORITY_TREE_ENABLED` is on or off.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject(agentMembers()),
});

export const userAgentSessionEnded = defineEventType({
  name: 'user.agent_session_ended',
  version: 1,
  rc: 0,
  title: 'Agent session ended',
  description:
    'A person ended a session of an agent that acted for them, or a part of it, through the account API (`account.agentSessions.revoke`, `account.agentTokens.revoke`): none of its tokens works any more, and no new one is issued (ADR-014 §6). One event for each call that ended something. The subject is the person. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject({
    treeId: recordId(
      'The session’s id: the `tree_id` of every token of its Authority Tree.'
    ),
    wholeSession: z
      .boolean()
      .describe(
        'Whether the whole session ended, or one node of it with every node below.'
      ),
    endedNodes: z
      .int()
      .min(1)
      .describe(
        'How many nodes ended: every one that had not been ended before, also where its last token had expired.'
      ),
  }),
});

/** Why every session of an agent was ended at once (#1704). The set may grow. */
export const AGENT_AUTHORITY_END_REASONS = [
  'owner_revocation',
  'admin_revocation',
  'agent_deactivated',
  'account_deleted',
] as const;

export const userAgentAuthorityEnded = defineEventType({
  name: 'user.agent_authority_ended',
  version: 1,
  rc: 0,
  title: 'Every session of an agent ended',
  description:
    'Every live session of one agent ended at once, with their refresh tokens, and every authorization code for the agent that nobody had redeemed was spent (ADR-014 §13). Its owner asked for it through the account API (`account.agents.revoke`) or deactivated the agent (`account.agents.deactivate`), or an admin of the realm did it (`agents.revoke`) or deleted the account of its owner (`users.delete`, `admins.delete`), where a `user.agent_deleted` follows for the agent. One event for each call and agent that ended something. The subject is the owner, and the actor whoever ended them. Emitted only while `AUTHORITY_TREE_ENABLED` is on, but for the deletion of an account, which ends what there is whatever the switch says.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject({
    ...agentMembers(),
    endedSessions: z
      .int()
      .nonnegative()
      .describe(
        'How many sessions ended: every one that rooted in the agent and was live. 0 when only a code was spent.'
      ),
    endedNodes: z
      .int()
      .nonnegative()
      .describe(
        'How many nodes of those sessions ended, counted as in `user.agent_session_ended`.'
      ),
    reason: extensibleEnum(AGENT_AUTHORITY_END_REASONS).describe(
      '`owner_revocation`: the owner ended them, and the agent stays as it is. `admin_revocation`: an admin of the realm did. `agent_deactivated`: the owner deactivated the agent. `account_deleted`: an admin deleted the account of the owner. The set may grow in a minor release.'
    ),
  }),
});

export const userAgentSessionsEnded = defineEventType({
  name: 'user.agent_sessions_ended',
  version: 1,
  rc: 0,
  title: 'All agent sessions ended',
  description:
    'A person ended every session of the agents that acted for them at once, through the account API (`account.agentSessions.revokeAll`), and every refresh token of an agent that was in no session (ADR-014 §6). One event for each call that ended something. No agent’s code or token from before starts a session afterwards, also when a call ended nothing. The subject is the person. Emitted only while `AUTHORITY_TREE_ENABLED` is on.',
  category: 'user',
  severity: 'info',
  since: AGENTS_RELEASE,
  subject: 'user',
  data: z.strictObject({
    endedSessions: z
      .int()
      .nonnegative()
      .describe('How many sessions ended: every one that was live.'),
    endedNodes: z
      .int()
      .nonnegative()
      .describe(
        'How many nodes of those sessions ended, counted as in `user.agent_session_ended`.'
      ),
    endedRefreshFamilies: z
      .int()
      .nonnegative()
      .describe(
        'How many agents lost a refresh token that was in no session: one for each approval behind them.'
      ),
  }),
});

/**
 * The ways an operator verifies an account (#1052): the admin security
 * operation `users.verify`, and the migration runner's `verify-account`
 * command on the server host. `OPERATOR_VERIFICATION_METHODS` of
 * shared-validation, which the stored form of `users.operator_verified_by`
 * reads.
 */
export const ACCOUNT_VERIFICATION_METHODS = [
  'operator',
  'operator_cli',
] as const;

/**
 * An operator verified an account (ADR-015 Decision 8, amended 2026-11-08;
 * #1052). Recorded in the transaction of the change; the subject is the
 * account, the actor the operator.
 */
export const userVerified = defineEventType({
  name: 'user.verified',
  version: 1,
  rc: 0,
  title: 'Account verified',
  description:
    'An operator verified an account: from now on it counts as verified for the realm’s verified-account sign-in gate and for owning an agent, whatever its primary identity proves, and an unclaimed account is claimed, so a later mailbox proof by someone else no longer ends it. It attests the account, not an address: the account’s `email_verified` is unchanged, and no token says more about its address than before.',
  category: 'admin',
  severity: 'warning',
  since: 'v0.2.3',
  subject: 'user',
  data: z.strictObject({
    method: extensibleEnum(ACCOUNT_VERIFICATION_METHODS).describe(
      '`operator`: the admin security operation `users.verify`, run with its approval; the actor is the admin account that filed it. `operator_cli`: the `verify-account` command of the migration runner, run on the server host where no admin API is set up; the actor is `operator_cli`, with the operating-system user when the host names one. The set may grow in a minor release.'
    ),
    approvals: operationApprovals('the method is `operator_cli`'),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 defines an event for an account an operator verified, and none is agreed with receivers yet.',
});

/**
 * An operator brought an account in from another identity provider with
 * `db:import-users` (#648; ADR-017 Decision 12). Recorded in the transaction
 * that created the account. `sourceSubject` is the one record in QAuth of who
 * the account was at the source, so a rerun, and an app that re-keys its own
 * rows, can tell the account by it and never by its address. Never the
 * address, the password's hash, an upstream identity or a TOTP secret (#1343).
 */
export const userImported = defineEventType({
  name: 'user.imported',
  version: 1,
  rc: 0,
  title: 'Account imported',
  description:
    'An operator imported an account from another identity provider with the `db:import-users` command, on a host that holds the database credentials: the account was created with its address, under a new `sub` or under the id its record says it keeps, and with the ways to sign in the person already has: the hash of a password, an Argon2id or a PBKDF2 one, the identities at the realm’s upstream providers, or both, and an authenticator app (TOTP) when the record has one. The subject is the new account; the actor is `operator_cli`, with the operating-system user when the host names one. The event holds neither the address, the hash, an upstream identity nor the TOTP secret. The roles and groups of a batch’s accounts are counted in an `admin.access_imported` event. A record the command refused or skipped records no event, and neither does a dry run.',
  category: 'admin',
  severity: 'info',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    sourceSubject: z
      .string()
      .min(1)
      .max(255)
      .optional()
      .describe(
        'The account’s identifier at the source, such as its `sub` there, as the record gave it. Absent when the record gave none.'
      ),
    identityProved: z
      .boolean()
      .describe(
        'Whether the source said it had proved the account’s primary identity. `true`: the address was imported as verified. `false`: it was not, and the account is unclaimed until its owner proves the mailbox, which may end it (`user.unclaimed_ended`).'
      ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 defines an event for an account brought in from another provider, and none is agreed with receivers yet.',
});

/** The formats a stored password hash is replaced in (`PasswordHashFormat` of `@qauth-labs/server-password`). */
const PASSWORD_HASH_FORMATS = [
  'argon2id',
  'pbkdf2-sha1',
  'pbkdf2-sha256',
  'pbkdf2-sha512',
] as const;

/** The ones an import alone takes over: every format but QAuth's own. */
const IMPORTED_HASH_FORMATS = [
  'pbkdf2-sha1',
  'pbkdf2-sha256',
  'pbkdf2-sha512',
] as const;

/**
 * A sign-in replaced a stored password hash weaker than the server's own
 * (#1342; ADR-017 F1d and question 5): one a `db:import-users` import took
 * over, or an Argon2id one of a lower cost. QAuth holds the password only
 * while the sign-in runs, so that is when it can write the stronger hash.
 * Recorded in the transaction that replaced it. Never either hash. No security
 * type: the password is the same, so no receiver has anything to act on.
 */
export const userPasswordRehashed = defineEventType({
  name: 'user.password_rehashed',
  version: 1,
  rc: 0,
  title: 'Password hash replaced',
  description:
    'A sign-in replaced the stored hash of the account’s password with an Argon2id hash at the server’s own cost, because the one it had just verified was weaker: a PBKDF2 hash an operator imported (`db:import-users`), or an Argon2id hash whose memory, time or parallelism is below the server’s. The password is the same, and no session or token ends. The event holds neither hash.',
  category: 'user',
  severity: 'info',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    previousFormat: extensibleEnum(PASSWORD_HASH_FORMATS).describe(
      'The format of the hash that was replaced: `argon2id`, at a cost below the server’s, or an imported `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`. The set may grow in a minor release.'
    ),
  }),
});

/**
 * An operator retired the imported hash of an account that had not signed in
 * since its import, with `db:import-users --retire-imported-hashes` (#1342).
 * Recorded in the transaction that replaced the hash. Never the hash.
 */
export const userImportedPasswordRetired = defineEventType({
  name: 'user.imported_password_retired',
  version: 1,
  rc: 0,
  title: 'Imported password retired',
  description:
    'An operator retired the password an account was imported with, with `db:import-users --retire-imported-hashes` on a host that holds the database credentials: the account still held the PBKDF2 hash of its source, which no sign-in had replaced, and now holds a hash no password matches. The person sets a new password with a password reset. No session or token ends. The actor is `operator_cli`, with the operating-system user when the host names one.',
  category: 'admin',
  severity: 'info',
  since: 'v0.4.0',
  subject: 'user',
  data: z.strictObject({
    format: extensibleEnum(IMPORTED_HASH_FORMATS).describe(
      'The format of the hash that was retired: `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`. The set may grow in a minor release.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'The password no longer signs the person in, and nothing it opened ends. The reset that sets a new one is sent as a credential change (`user.password_reset`).',
});

export const USER_EVENT_TYPES = [
  userSignedIn,
  userSignInFailed,
  userSignInStepPassed,
  userPasswordBreachCheckFailed,
  userSignedOut,
  userNewDeviceSeen,
  userSignInReported,
  userClientSessionEnded,
  userSignOutFailed,
  userRegistered,
  userRegistrationFailed,
  userPasswordReset,
  userRecoveryCodeUsed,
  userRecoveryCodesFailed,
  userCredentialDisabled,
  userSendCeilingReached,
  userDisabled,
  userEnabled,
  userSessionRevoked,
  userUpstreamLinked,
  userUpstreamUnlinked,
  userUpstreamLinkFailed,
  userPasswordChanged,
  userCredentialAdded,
  userCredentialRemoved,
  userPasskeyRenamed,
  userProfileChanged,
  userRecoveryCodesRegenerated,
  userRecoveryCodesRemoved,
  userIdentifierChanged,
  userSetupLinkIssued,
  userAccountSetUp,
  userWalletUnlinked,
  userIdJagSubjectLinked,
  userIdJagSubjectUnlinked,
  userAgentOwnershipRefused,
  userAgentCreated,
  userAgentChanged,
  userAgentDeactivated,
  userAgentReactivated,
  userAgentDeleted,
  userAgentSessionEnded,
  userAgentAuthorityEnded,
  userAgentSessionsEnded,
  userVerified,
  userImported,
  userPasswordRehashed,
  userImportedPasswordRetired,
  userDeleted,
  userUnclaimedEnded,
] as const;
