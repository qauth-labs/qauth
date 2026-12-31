import type {
  AdminOperationDefinition,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';

/**
 * THE OPERATIONS ON A REALM'S SESSIONS (ADR-019 Decisions 3 and 7, ADR-020 §3
 * and its Appendix, issue #1510).
 *
 * - `realms.sessions.list` and `realms.sessionRevocations.get` are reads
 *   (`realms.sessions.read`): every session of the realm, live or ended, with
 *   where its back-channel logout stands, and how far a sign-out is.
 * - `realms.sessions.revokeAll` signs the realm out: a security operation
 *   with the effect `bulk-revocation`, reserved in
 *   `admin-operations-reserved.ts`. It needs `realms.sessions.security`, so
 *   `qauth:admin:security`, and an approval of exactly this sign-out.
 *   `qauth:admin:write` does not reach it.
 *
 * The permissions are the realm's own: an admin of one realm holds them there
 * and signs out no other. They are not `realms.write` nor `realms.security`,
 * which only a grant of the operator realm carries.
 *
 * It reads no state: what it ends is every session there is when it runs, not
 * a version an admin saw. An approver is shown its bounds and what ends.
 */

/** The ids of the operations on a realm's sessions. */
export const REALM_SESSION_OPERATION_IDS = Object.freeze({
  list: 'realms.sessions.list',
  revokeAll: 'realms.sessions.revokeAll',
  revocationGet: 'realms.sessionRevocations.get',
} as const);

/** What an approver is shown of a realm-wide sign-out: its bounds, and what ends. */
function renderSignOut(input: RenderInput): RenderedOperation {
  const { activeSince } = (input.body ?? {}) as {
    readonly activeSince?: string;
  };
  const what =
    activeSince === undefined
      ? 'Every session of the realm ends'
      : 'Every session of the realm used since that time ends';
  const tokens =
    activeSince === undefined
      ? 'every refresh token of the realm is revoked'
      : 'every refresh token created or used since then is revoked';
  return {
    title: 'Sign a whole realm out',
    fields: [
      {
        label: 'sessions',
        value:
          activeSince === undefined
            ? 'all of them'
            : `used since ${activeSince}`,
      },
      {
        label: 'effect',
        value: `${what}, and each client one of them signed in to with a back-channel logout URI is told; ${tokens}, and its unredeemed codes are spent. Everyone it reaches signs in again, admins of the realm and the approver included. Access tokens issued before stay valid until they expire. This cannot be undone.`,
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const REALM_SESSION_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: REALM_SESSION_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['realms.sessions.read'],
      description:
        "List every session of a realm, live or ended: whose it is, by id and display name, when it began, was last used and ends, the clients a live one signed in to, and, for an ended one, when and why it ended and where each client's back-channel logout stands.",
    },
    {
      id: REALM_SESSION_OPERATION_IDS.revokeAll,
      class: 'security',
      changes: 'realm',
      effects: ['bulk-revocation'],
      permissions: ['realms.sessions.security'],
      description:
        'Sign a whole realm out, or everything used in it since a time: its refresh tokens are revoked and its unredeemed codes spent at once, and its sessions end in batches, each client told by back-channel logout, while the answer names where the progress is read.',
      render: renderSignOut,
    },
    {
      id: REALM_SESSION_OPERATION_IDS.revocationGet,
      class: 'read',
      effects: [],
      permissions: ['realms.sessions.read'],
      description:
        'Read how far a realm-wide sign-out is: the sessions it covers and has ended, the refresh-token families it revoked, who asked for it, and whether it completed.',
    },
  ] as AdminOperationDefinition[]);
