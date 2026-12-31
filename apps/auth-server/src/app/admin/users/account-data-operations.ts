import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  type AccountState,
  accountStateVersion,
  readAccount,
} from './accounts';
import { accountFields, stateOf } from './credential-operations';

/**
 * THE ADMIN API'S OPERATIONS ON AN ACCOUNT'S SESSIONS, CONSENTS, LINKED
 * ACCOUNTS AND DATA (ADR-020 §3 and its Appendix, ADR-019 Decision 3; issue
 * #699).
 *
 * - The lists (`users.sessions.list`, `users.consents.list`,
 *   `users.linkedAccounts.list`) and the export (`users.export`) are reads
 *   (`users.read`): they show what `users.get` already shows an admin, with
 *   the account's sessions and consents, and never a secret.
 * - Ending one session (`users.sessions.delete`) and revoking one consent
 *   (`users.consents.delete`) are writes (`users.write`): each takes one
 *   grant of access away, as `users.disable` takes all of them, and gives
 *   none.
 * - Signing an account out everywhere (`users.sessions.revokeAll`) is a
 *   security operation with the effect `bulk-revocation` (`users.security`,
 *   ADR-020 §3): it needs an approval, a fresh passkey, bound to the account
 *   as it stood when it was filed, which the call names in `If-Match`.
 *
 * Unlinking a linked account is `users.linkedAccounts.delete` (#1323); no
 * operation links one.
 */

/** The ids of the operations on an account's sessions, consents, links and data. */
export const ACCOUNT_DATA_OPERATION_IDS = Object.freeze({
  sessionsList: 'users.sessions.list',
  sessionsDelete: 'users.sessions.delete',
  sessionsRevokeAll: 'users.sessions.revokeAll',
  consentsList: 'users.consents.list',
  consentsDelete: 'users.consents.delete',
  linkedAccountsList: 'users.linkedAccounts.list',
  export: 'users.export',
} as const);

/**
 * The account a sign-out everywhere names, in the realm the authority stage
 * resolved, read in the handler's transaction inside one (`approvals.create`
 * files an approval from its own). Any account: a service account's holds no
 * session, and an admin's sessions end as anyone's do, their grants kept.
 *
 * @throws NotFoundError for an account the realm does not hold
 */
export async function loadSignOutState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AccountState> {
  // Read off the pipeline's state, not through the pipeline module, which
  // imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'A sign-out reads its account only behind the admin pipeline'
    );
  }
  const { userId } = (input.params ?? {}) as { readonly userId?: unknown };
  // The route's schema holds the path to UUIDs; anything else names nothing.
  if (typeof userId !== 'string')
    throw new NotFoundError('User', String(userId));
  const { state } = await readAccount(
    request.server,
    caller.targetRealm.id,
    userId,
    request.adminPipeline?.transaction
  );
  return state;
}

/** What `users.sessions.revokeAll` ends, as the approver reads it. */
export const SIGN_OUT_EFFECT =
  'Every session of the account ends, browser and logout-only alike, and each client a session signed in to with a back-channel logout URI is sent a logout token; every refresh token of the account is revoked and its unredeemed codes are spent. The account stays enabled and keeps its credentials: the person signs in again.';

/** What an approver is shown of a sign-out everywhere: whose, and what it ends. */
function renderSignOut(input: RenderInput): RenderedOperation {
  const state = stateOf(input, ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll);
  return {
    title: 'Sign an account out everywhere',
    fields: [
      ...accountFields(state),
      { label: 'effect', value: SIGN_OUT_EFFECT },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const ACCOUNT_DATA_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: ACCOUNT_DATA_OPERATION_IDS.sessionsList,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "List an account's live sessions, most recently used first: each one's kind, sign-in, last use, end, address and user agent, and the clients it signed in to, named by the client display rules.",
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.sessionsDelete,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        'End one session of an account: it signs nothing in any longer, its unredeemed codes are spent, the refresh tokens its sign-in opened are revoked, and each client it signed in to is told by back-channel logout. It takes one grant of access away and gives none.',
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.sessionsRevokeAll,
      class: 'security',
      changes: 'user',
      effects: ['bulk-revocation'],
      permissions: ['users.security'],
      description:
        'Sign an account out everywhere, against the version of the account it names: every session ends, each client told by back-channel logout, and every refresh token and unredeemed code of the account is revoked.',
      loadState: loadSignOutState,
      stateVersion: (state: unknown) =>
        accountStateVersion(state as AccountState),
      render: renderSignOut,
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.consentsList,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "List an account's active consents, newest first: each one's client, named by the client display rules, its scopes and when it was given.",
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.consentsDelete,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        "Revoke one consent of an account: the client's refresh tokens for the account are revoked and its unredeemed codes spent, and the client asks for consent again. It takes one grant of access away and gives none.",
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.linkedAccountsList,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "List an account's linked upstream identities and wallet bindings, each with its provider. Read only: an admin unlinks one with users.linkedAccounts.delete and links none.",
    },
    {
      id: ACCOUNT_DATA_OPERATION_IDS.export,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "Export one account's data as JSON: its profile and attributes, its credentials, its consents and its linked accounts. It holds no secret value: no password hash, no one-time password secret, no key.",
    },
  ] as AdminOperationDefinition[]);
