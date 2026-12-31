import { z } from 'zod';

import { ADMIN_DIFF_MAX_CHANGES, adminDiffSchema } from '../admin-diff';
import { defineEventType } from '../definition';
import { ACTOR_TYPES, extensibleEnum } from '../envelope';
import { QAUTH_BREAK_GLASS_USED } from '../ssf-mapping';
import { count, FIRST_RELEASE, recordId } from './fields';

/**
 * Admin events (ADR-020 §3, ADR-019 Decision 7, issue #459): what an
 * administrator, a service account or an operator changed. They are always
 * on: no environment key and no realm setting turns them off. The event store
 * chains a realm's admin events by hash, so a changed or removed one shows.
 */

/**
 * An admin operation's id in the permission catalog, such as
 * `realms.policies.write` or `upstreamProviders.mappers.create`: parts in
 * lower camelCase, as the catalog's own pattern takes them. An underscore and
 * an id of one part stay allowed, as they were before camelCase was (#713).
 */
export const ADMIN_OPERATION_PATTERN =
  /^[a-z][a-zA-Z0-9_]*(?:\.[a-z][a-zA-Z0-9_]*)*$/;

/** What kind of thing an admin operation changed, as a `snake_case` code. */
export const ADMIN_TARGET_TYPE_PATTERN = /^[a-z][a-z0-9_]*$/;

/** The longest such code. */
export const ADMIN_TARGET_TYPE_MAX = 64;

/** The most approvals one admin event records. */
export const ADMIN_APPROVALS_MAX = 16;

/** One approval of the operation (ADR-019 Decision 7, two-admin approval). */
export const adminApprovalSchema = z
  .strictObject({
    approverId: z
      .string()
      .min(1)
      .max(255)
      .describe('The account id of the admin who approved the operation.'),
    credentialId: z
      .string()
      .min(1)
      .max(1400)
      .describe(
        'The id of the passkey credential the approval was given with. The rule that an approver uses a credential not registered to the requester is checked against it.'
      ),
    approverCreatedBy: z
      .strictObject({
        type: extensibleEnum(ACTOR_TYPES).describe(
          '`user`: the admin who created the grant. `system`: no account is recorded for it, as for a grant by QAuth itself, by an operator on the server host, such as a break-glass enrolment, or by an account deleted since; the event does not tell these apart. QAuth writes no other value today.'
        ),
        id: z
          .string()
          .min(1)
          .max(255)
          .optional()
          .describe('The account id of that admin. Absent for `system`.'),
      })
      .describe(
        'Who made the approver an admin: who created the grant it approves through. The two-admin rule binds accounts, not people, so the event shows it.'
      ),
    approvedAt: z.iso
      .datetime()
      .optional()
      .describe('When the approval was given, as an RFC 3339 time in UTC.'),
  })
  .describe('One approval of the operation.');

/**
 * The `approvals` member of an admin event an admin operation writes itself
 * in place of `admin.change_applied` (#1890, ADR-019 Decision 7): the same
 * approvals, in the same form. An event with none leaves the member out, so
 * one stored before the member existed stays valid.
 *
 * The auth server fills it for every type that has it, from the approvals the
 * call ran on (`userEventFor`). A type an approved operation writes itself
 * needs the member, which a test of the registry holds. It is never sent to a
 * Shared Signals receiver: no SSF mapping names it.
 *
 * @param absent - When the event has none, as the end of a sentence
 */
export const operationApprovals = (absent: string) =>
  z
    .array(adminApprovalSchema)
    .min(1)
    .max(ADMIN_APPROVALS_MAX)
    .optional()
    .describe(
      `The approvals the admin operation ran on, both of a two-admin operation. Absent when ${absent}.`
    );

export const adminChangeApplied = defineEventType({
  name: 'admin.change_applied',
  version: 1,
  rc: 0,
  title: 'Admin change applied',
  description:
    'An administrator, a service account or an operator changed something in the realm through an admin operation. Emitted in the transaction of the change, unless the operation writes an admin event of its own for it, such as `user.disabled`; no setting turns it off. The admin events of a realm form one hash chain.',
  category: 'admin',
  severity: 'info',
  since: FIRST_RELEASE,
  diff: 'diff',
  data: z.strictObject({
    operation: z
      .string()
      .min(1)
      .max(128)
      .regex(ADMIN_OPERATION_PATTERN)
      .describe(
        "The operation's id in the permission catalog, such as `realms.policies.write` (ADR-019 Decision 7)."
      ),
    target: z
      .strictObject({
        type: z
          .string()
          .min(1)
          .max(ADMIN_TARGET_TYPE_MAX)
          .regex(ADMIN_TARGET_TYPE_PATTERN)
          .describe(
            'What kind of thing the operation changed, as a `snake_case` code such as `realm`, `client` or `webhook_subscription`. An operation on a part of a thing, such as a client’s secret, names the thing. The set grows with the admin API.'
          ),
        id: z
          .string()
          .min(1)
          .max(255)
          .describe(
            "The changed thing's identifier, such as a realm id or a `client_id`. It stays valid after the thing is deleted."
          ),
      })
      .describe('What the operation changed.'),
    diff: adminDiffSchema,
    omittedChanges: z
      .int()
      .min(1)
      .optional()
      .describe(
        `How many more fields the operation changed than \`diff\` lists: those past the ${ADMIN_DIFF_MAX_CHANGES} it holds at most, and any whose name it cannot show. Absent when \`diff\` lists every one.`
      ),
    approvals: z
      .array(adminApprovalSchema)
      .max(ADMIN_APPROVALS_MAX)
      .describe(
        'The approvals the operation ran on, both of a two-admin operation. Empty when it needed none.'
      ),
  }),
});

/**
 * The break-glass commands (ADR-019 Decision 7, issue #602), as
 * `admin.break_glass_used` names them: what an operator on a host that holds
 * the database credentials and the KEK can do outside the two-admin rule.
 */
export const BREAK_GLASS_COMMAND_NAMES = ['enrol-admin', 'retire-key'] as const;

export const adminBreakGlassUsed = defineEventType({
  name: 'admin.break_glass_used',
  version: 1,
  rc: 0,
  title: 'Break-glass command used',
  description:
    "An operator ran a break-glass command on a host that holds the database credentials and the KEK (ADR-019 Decision 7): `enrol-admin` created an admin account with a one-time enrolment, or `retire-key` retired a key of the realm in an emergency. Whoever holds the host and the KEK stands outside the two-admin rule, so every use is announced. Emitted in the transaction of the command's change, before the change: a command whose event cannot be written changes nothing. The realm's admin audit log records the operating-system user, the host and the command's arguments.",
  category: 'admin',
  severity: 'critical',
  since: 'v0.2.8',
  data: z.strictObject({
    command: extensibleEnum(BREAK_GLASS_COMMAND_NAMES).describe(
      'The command that ran: `enrol-admin` or `retire-key`. The set may grow in a minor release.'
    ),
  }),
  security: true,
  ssf: {
    event: QAUTH_BREAK_GLASS_USED,
    subject: 'realm',
    members: { command: { data: 'command' } },
  },
  ssfNote:
    'Recorded once per run of a break-glass command (#602), whatever it changes: an emergency retirement also sends `key-emergency-retired` for each key it retires. Every stream of the realm that requested the event receives it.',
});

export const adminEnrolmentCompleted = defineEventType({
  name: 'admin.enrolment_completed',
  version: 1,
  rc: 0,
  title: 'Admin enrolment completed',
  description:
    "An admin account that the break-glass CLI's `enrol-admin` created registered its first passkey with the one-time enrolment URL (ADR-019 Decision 7, #621), in the browser that opened it. The URL's token is spent in the same transaction, so each enrolment completes once; the account has no password and signs in with the passkey from now on. It cannot approve another admin's request for 7 days. Emitted with the account's `user.credential_added`, in the transaction that stores the passkey.",
  category: 'admin',
  severity: 'info',
  since: 'v0.2.10',
  subject: 'user',
  data: z.strictObject({
    credentialId: recordId(
      'The id of the passkey credential the account registered.'
    ),
  }),
});

/**
 * An operator gave imported accounts their roles and groups with
 * `db:import-users` (#1343; ADR-017 F1d). Giving a role or a group is a
 * security operation (#1324), which the admin API records one by one; an
 * import gives thousands, so it records one event per batch, with the counts.
 * Who was given what is in the realm; that the account was imported is its own
 * `user.imported`, in the same transaction.
 */
export const adminAccessImported = defineEventType({
  name: 'admin.access_imported',
  version: 1,
  rc: 0,
  title: 'Roles and groups imported',
  description:
    'An operator gave accounts their roles and groups as they imported them with the `db:import-users` command, on a host that holds the database credentials. Giving a role or a group is a security operation; the command records one event for each batch of at most 100 accounts that gives any, with the counts, in the transaction that creates the accounts. Each of those accounts has its own `user.imported` event beside it. The actor is `operator_cli`, with the operating-system user when the host names one. A default group an account joins as every new account does is counted only when its record names the group. A dry run records no event.',
  category: 'admin',
  severity: 'info',
  since: 'v0.4.0',
  data: z.strictObject({
    accounts: count(
      'How many of the batch’s accounts were given at least one role or group.'
    ),
    roles: count(
      'How many roles were given to the accounts directly, realm roles and client roles, counted once per account that got one.'
    ),
    groups: count(
      'How many group memberships were given, counted once per account that got one.'
    ),
  }),
  security: true,
  ssf: 'none',
  ssfNote:
    'Neither CAEP 1.0 nor RISC 1.0 defines an event for the roles and groups an account is given, and none is agreed with receivers yet.',
});

export const ADMIN_EVENT_TYPES = [
  adminChangeApplied,
  adminBreakGlassUsed,
  adminEnrolmentCompleted,
  adminAccessImported,
] as const;

/** One approval, as an admin event records it. */
export type AdminApproval = z.infer<typeof adminApprovalSchema>;
