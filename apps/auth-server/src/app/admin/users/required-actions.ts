import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import { type Page, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import type { DataTransaction } from './account-data';

/**
 * WHAT THE ADMIN API SHOWS AND CHECKS OF AN ACCOUNT'S REQUIRED ACTIONS
 * (ADR-020 §3 and its Appendix, ADR-017 Decision 8; issue #700).
 *
 * A required action is what the person must do at the next sign-in, after
 * every factor the sign-in needs: choose a new password (`update_password`),
 * set up an authenticator app (`setup_mfa`), register a passkey
 * (`setup_passkey`), or fill in the profile (`complete_profile`). It adds a
 * duty and takes no protection away, so asking for one is a write. An admin
 * asks it of one account, or of every member of a group as a job.
 *
 * - **Whose.** A person's account of the realm. A service account's account
 *   signs in to nothing a person sees; an admin's sign-in and credentials are
 *   the administration's own matter, under the two-admin rule (#521). Both
 *   are refused one at a time, and skipped by a job.
 * - **Profile completion** asks for the fields of the realm's user profile
 *   schema that the person edits (ADR-020 fork E, #1506). A realm whose
 *   schema has no such field refuses it: the step would ask for nothing.
 * - **Clearing** takes back what an admin asked for. An `update_password`
 *   the person asked for themselves (`user_report`: a sign-in that was not
 *   theirs) is cleared only by a new password.
 */

/** A transaction of `fastify.db`: the admin call's. */
export type RequiredActionTransaction = DataTransaction;

type RequiredActionsRepository =
  FastifyInstance['repositories']['userRequiredActions'];

/** An action a user may owe, as the repository stores it. */
export type UserRequiredAction = Parameters<
  RequiredActionsRepository['remove']
>[2];

/** One action a user owes, as the repository reads it. */
type PendingUserRequiredAction = Awaited<
  ReturnType<RequiredActionsRepository['listForUser']>
>[number];

/** A bulk job, as the repository reads it. */
type RequiredActionJob = NonNullable<
  Awaited<ReturnType<RequiredActionsRepository['findJob']>>
>;

/**
 * Every action, in the order the database's CHECK lists them
 * (`user_required_actions_action_known`). The type below fails to compile
 * when the repository's set and this list part.
 */
export const USER_REQUIRED_ACTIONS = Object.freeze([
  'update_password',
  'setup_mfa',
  'setup_passkey',
  'complete_profile',
] as const satisfies readonly UserRequiredAction[]);

type Missing = Exclude<
  UserRequiredAction,
  (typeof USER_REQUIRED_ACTIONS)[number]
>;
const everyAction: [Missing] extends [never] ? true : Missing = true;
void everyAction;

/** What these reads and checks take of the server. */
export type RequiredActionServer = Pick<FastifyInstance, 'repositories'>;

const timestamp = z.iso.datetime();

/** An action, as a path or a body names it. */
export const requiredActionSchema = z.enum(USER_REQUIRED_ACTIONS).meta({
  id: 'AdminRequiredActionName',
  description:
    'update_password: choose a new password, after a code mailed to the account’s address when the password is its only factor. setup_mfa: set up an authenticator app (TOTP), unless the account holds a usable one or a passkey. setup_passkey: register a passkey, with no skip, unless the account holds one. complete_profile: check and fill in the fields of the realm’s user profile schema that the person edits; refused 409 while the schema has no such field.',
});

/**
 * The admin who asked: a person's admin account by its id, or a service
 * account by its client's OAuth client_id, as an admin event names its actor.
 */
export const requiredActionRequesterSchema = z
  .union([
    z.object({
      type: z
        .literal('user')
        .meta({ description: "A person's admin account." }),
      userId: z.uuid(),
    }),
    z.object({
      type: z
        .literal('client')
        .meta({ description: 'A service account, by its client.' }),
      client_id: z.string().meta({
        description: "The OAuth client_id of the service account's client.",
      }),
    }),
  ])
  .meta({ id: 'AdminRequiredActionRequester' });

type RequiredActionRequester = z.infer<typeof requiredActionRequesterSchema>;

/** Who asked, as the repository stores it (`{ type, id }`), as the admin API shows it. */
export function requesterOf(stored: {
  readonly type: 'user' | 'client';
  readonly id: string;
}): RequiredActionRequester {
  return stored.type === 'user'
    ? { type: 'user', userId: stored.id }
    : { type: 'client', client_id: stored.id };
}

/** One action an account owes, as `users.requiredActions.list` lists it. */
export const adminUserRequiredActionSchema = z
  .object({
    action: requiredActionSchema,
    source: z.enum(['admin', 'user_report']).meta({
      description:
        'Who asked for it first. admin: an admin, through the admin API. user_report: the person, reporting a sign-in that was not theirs; only a new password clears it.',
    }),
    requestedBy: requiredActionRequesterSchema.nullable().meta({
      description:
        'The admin who asked for it first; null when no admin did, or when a release before this one recorded it.',
    }),
    requestedAt: timestamp.meta({
      description: 'When it was first asked for.',
    }),
  })
  .meta({ id: 'AdminUserRequiredAction' });

/** What `users.requiredActions.list` answers: one page, oldest first. */
export const adminUserRequiredActionListSchema = pageSchema(
  adminUserRequiredActionSchema
).meta({
  id: 'AdminUserRequiredActionList',
});

/** What `users.requiredActions.add` answers. */
export const adminUserRequiredActionAddedSchema = adminUserRequiredActionSchema
  .extend({
    userId: z.uuid(),
    changed: z.boolean().meta({
      description:
        'Whether the call asked for it: false when the account owed it already, whose first request stands.',
    }),
  })
  .meta({ id: 'AdminUserRequiredActionAdded' });

/** A bulk job, as `groups.requiredActionJobs.*` answer it. */
export const adminRequiredActionJobSchema = z
  .object({
    id: z.uuid(),
    groupId: z.uuid(),
    action: requiredActionSchema,
    state: z.enum(['running', 'completed', 'failed']).meta({
      description:
        'running: members are still being read. completed: every member was read once, and the counts are final. failed: a batch failed and the job stopped; asking again starts a new job, which adds only what is missing.',
    }),
    requestedBy: requiredActionRequesterSchema,
    total: z.int().meta({
      description:
        'The members of the group when the job started; once it completed, the members it read.',
    }),
    processed: z.int().meta({ description: 'The members read so far.' }),
    added: z.int().meta({ description: 'The members it asked the action of.' }),
    alreadyPending: z
      .int()
      .meta({ description: 'The members who owed the action already.' }),
    skipped: z.int().meta({
      description:
        "The members no admin asks an action of: a service account's account, or an admin's.",
    }),
    createdAt: timestamp,
    updatedAt: timestamp.meta({
      description:
        'When a batch last moved it. A running job that has not moved for a minute stopped with its process: asking again takes it over from where it stopped.',
    }),
    finishedAt: timestamp.nullable(),
  })
  .meta({ id: 'AdminRequiredActionJob' });

export type AdminUserRequiredAction = z.infer<
  typeof adminUserRequiredActionSchema
>;
export type AdminRequiredActionJob = z.infer<
  typeof adminRequiredActionJobSchema
>;

/** An action the account owes, as the admin API shows it. */
export function adminRequiredActionOf(
  row: PendingUserRequiredAction
): AdminUserRequiredAction {
  return {
    action: row.action,
    source: row.source,
    requestedBy: row.requestedBy === null ? null : requesterOf(row.requestedBy),
    requestedAt: rfc3339(row.createdAt),
  };
}

/** A job, as the admin API shows it. */
export function adminRequiredActionJobOf(
  job: RequiredActionJob
): AdminRequiredActionJob {
  return {
    id: job.id,
    groupId: job.groupId,
    action: job.action,
    state: job.state,
    requestedBy: requesterOf(job.requestedBy),
    total: job.total,
    processed: job.processed,
    added: job.added,
    alreadyPending: job.alreadyPending,
    skipped: job.skipped,
    createdAt: rfc3339(job.createdAt),
    updatedAt: rfc3339(job.updatedAt),
    finishedAt: job.finishedAt === null ? null : rfc3339(job.finishedAt),
  };
}

/**
 * Refuse an action no sign-in can meet here: profile completion while the
 * realm's profile schema has no field the person edits (#1506), where the
 * step would ask for nothing, and a passkey's registration while
 * this server signs in with none (`WEBAUTHN_ENABLED` off), which would stop
 * every sign-in that owes it at a step no page serves, or while the realm
 * does not allow passkeys (`signIn.methods`, #1504), where no sign-in asks
 * for it.
 *
 * @param reads.passkeys - whether the realm signs people in with passkeys
 *   now (`passkeysAllowed`), asked only for `setup_passkey`
 * @param reads.profileFields - whether the realm's profile schema has a
 *   field the person edits (`asksProfileOfPeople`), asked only for
 *   `complete_profile`
 * @throws AccountAdministrationConflictError `profile_schema_missing` or
 *   `passkey_sign_in_off`
 */
export async function requireAskableAction(
  action: UserRequiredAction,
  reads: {
    readonly passkeys: () => Promise<boolean>;
    readonly profileFields: () => Promise<boolean>;
  }
): Promise<void> {
  if (action === 'complete_profile' && !(await reads.profileFields())) {
    throw new AccountAdministrationConflictError('profile_schema_missing');
  }
  if (action === 'setup_passkey' && !(await reads.passkeys())) {
    throw new AccountAdministrationConflictError('passkey_sign_in_off');
  }
}

/**
 * The account `userId` of the realm, locked in `tx` for the call, as an
 * admin asks an action of it or clears one: a person's account that holds no
 * live admin grant.
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws AccountAdministrationConflictError `service_account` for a service
 *   account's account, `administrator_required_actions` for an admin's
 */
export async function requireActionableAccount(
  server: RequiredActionServer,
  realmId: string,
  userId: string,
  tx: RequiredActionTransaction
): Promise<void> {
  if (!(await server.repositories.users.lockForChange(realmId, userId, tx))) {
    throw new NotFoundError('User', userId);
  }
  const row = await server.repositories.users.findById(realmId, userId, tx);
  if (row === undefined) throw new NotFoundError('User', userId);
  const bound =
    row.isServiceAccount ||
    (await server.repositories.serviceAccounts.findByUser(
      realmId,
      row.id,
      tx
    )) !== undefined;
  if (bound) throw new AccountAdministrationConflictError('service_account');
  const grants = await server.repositories.adminGrants.listByUser(
    realmId,
    row.id,
    tx
  );
  // A grant whose custom role is disabled counts, as the account's state counts it.
  if (grants.some((grant) => grant.revokedAt === null)) {
    throw new AccountAdministrationConflictError(
      'administrator_required_actions'
    );
  }
}

/**
 * One page of the actions the account of the realm owes, oldest first. An
 * account owes each action once, four at most, so the page is cut from the
 * whole list, as the linked accounts' is (#699).
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws InvalidCursorError when the cursor is not one this list issued
 */
export async function listAccountRequiredActions(
  server: RequiredActionServer,
  account: { readonly realmId: string; readonly userId: string },
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  },
  tx: RequiredActionTransaction
): Promise<Page<AdminUserRequiredAction>> {
  const { realmId, userId } = account;
  if (
    (await server.repositories.users.findById(realmId, userId, tx)) ===
    undefined
  ) {
    throw new NotFoundError('User', userId);
  }
  const rows = await server.repositories.userRequiredActions.listForUser(
    realmId,
    userId,
    tx
  );
  return readPage(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      position: (row: PendingUserRequiredAction) => ({
        at: row.createdAt,
        id: row.id,
      }),
      item: adminRequiredActionOf,
    },
    async (keyset) =>
      rows
        .filter(
          (row) =>
            keyset.after === undefined ||
            row.createdAt > keyset.after.at ||
            (row.createdAt === keyset.after.at && row.id > keyset.after.id)
        )
        .slice(0, keyset.limit)
  );
}
