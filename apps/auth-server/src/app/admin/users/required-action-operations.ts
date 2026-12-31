import type { AdminOperationDefinition } from '../../helpers/admin-operations';

/**
 * THE ADMIN API'S OPERATIONS ON REQUIRED ACTIONS (ADR-020 §3 and its
 * Appendix, ADR-017 Decision 8; issue #700): what a person must do at the
 * next sign-in, after every factor the sign-in needs.
 *
 * - Listing an account's (`users.requiredActions.list`) and reading a bulk
 *   job's progress (`groups.requiredActionJobs.get`) are reads.
 * - Asking an action of an account (`users.requiredActions.add`), clearing
 *   one an admin asked for (`users.requiredActions.delete`) and asking one of
 *   every member of a group (`groups.requiredActionJobs.create`) are writes
 *   (`users.write`): a required action adds a duty and takes no protection
 *   away, so it is no security operation. It never weakens a second factor:
 *   the sign-in still asks for every factor the account holds first, and a
 *   person with no usable second factor still gets its set-up, never a code
 *   (ADR-017 Decision 4).
 *
 * An admin's account and a service account's are refused one at a time and
 * skipped by a job: an admin's sign-in is the administration's own matter.
 */

/** The ids of the operations on required actions. */
export const REQUIRED_ACTION_OPERATION_IDS = Object.freeze({
  list: 'users.requiredActions.list',
  add: 'users.requiredActions.add',
  delete: 'users.requiredActions.delete',
  jobCreate: 'groups.requiredActionJobs.create',
  jobGet: 'groups.requiredActionJobs.get',
} as const);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const REQUIRED_ACTION_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: REQUIRED_ACTION_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        'List the actions an account must take at its next sign-in, each once: which, who asked for it first and when.',
    },
    {
      id: REQUIRED_ACTION_OPERATION_IDS.add,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        'Require an action of an account at its next sign-in, after every factor the sign-in needs: a new password, an authenticator app or a passkey. It adds a duty and takes no protection away; asking again keeps the first request.',
    },
    {
      id: REQUIRED_ACTION_OPERATION_IDS.delete,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        'Clear an action an admin required of an account. One the person asked for, reporting a sign-in that was not theirs, is cleared only by a new password.',
    },
    {
      id: REQUIRED_ACTION_OPERATION_IDS.jobCreate,
      class: 'write',
      changes: 'group',
      effects: [],
      permissions: ['users.write', 'groups.read'],
      description:
        'Require an action of every member of a group at the next sign-in, as a job whose progress and result groups.requiredActionJobs.get reads. Idempotent: a member who owes it already keeps the first request, and a job asked for while the same one runs is that job.',
    },
    {
      id: REQUIRED_ACTION_OPERATION_IDS.jobGet,
      class: 'read',
      effects: [],
      permissions: ['users.read', 'groups.read'],
      description:
        "Read a group's required-action job: whether it runs, completed or failed, the members it read, and how many it asked, found owing already or skipped.",
    },
  ] as AdminOperationDefinition[]);
