import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import { rfc3339 } from '../../api-conventions/time';
import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  type AccountState,
  accountStateVersion,
  readAccount,
  refuseUnchangeableAccount,
} from './accounts';
import { maskIdentifier } from './credential-states';

/**
 * THE ADMIN API'S ACCOUNT OPERATIONS (ADR-020 §3 and its Appendix, ADR-017
 * Decision 8, ADR-002; issue #1322): list, read, invite, edit, disable and
 * enable the accounts of a realm.
 *
 * - `users.list` and `users.get` read (`users.read`).
 * - `users.create` creates an account by invitation (`users.write`): no
 *   password and no credential. An admin never sets a password (ADR-020
 *   §3). With a contact address, the set-up link goes to that address alone;
 *   sending it is not a security operation (ADR-019 Decision 7: it reaches
 *   only whoever a self-service reset reaches). Copying a link and changing
 *   an address are, and are #1323's. No account is matched, merged or looked
 *   up by the address: two accounts may hold one.
 * - `users.update` changes the fixed profile attributes, the first and last
 *   name (`users.write`). The profile schema (#697) will widen it.
 * - `users.disable` (`users.write`) only takes away: the account signs in no
 *   more, and its sessions, refresh tokens and codes end.
 * - `users.enable` gives back: the account's credentials authenticate it
 *   again. A security operation with the effect `credential-path`, as
 *   `clients.enable` is for a client: it needs `users.security` and an
 *   approval, which binds the account as it stood when it was filed.
 *
 * The three changes read the account (`loadState`): its version is the
 * account's `ETag` (`./accounts.ts`), which the call names in `If-Match`
 * (428 without it, 412 when it moved). A service account's account is
 * changed through its own operations (409), and so is an admin's switch,
 * under the two-admin rule (#521).
 */

/** The ids of the account operations. */
export const ACCOUNT_OPERATION_IDS = Object.freeze({
  list: 'users.list',
  get: 'users.get',
  create: 'users.create',
  update: 'users.update',
  disable: 'users.disable',
  enable: 'users.enable',
} as const);

/**
 * The account a change names, in the realm the authority stage resolved:
 * read in the handler's transaction inside one (`approvals.create` files an
 * enable from its own), and refused as `change` refuses it.
 */
async function loadAccountState(
  request: FastifyRequest,
  input: ClassifyInput,
  change: 'profile' | 'switch'
): Promise<AccountState> {
  // Read off the pipeline's state, not through the pipeline module, which
  // imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'An account operation reads its account only behind the admin pipeline'
    );
  }
  const { userId } = (input.params ?? {}) as { userId?: unknown };
  // The route's schema holds the path to a UUID; anything else names nothing.
  if (typeof userId !== 'string')
    throw new NotFoundError('User', String(userId));
  const { state } = await readAccount(
    request.server,
    caller.targetRealm.id,
    userId,
    request.adminPipeline?.transaction
  );
  refuseUnchangeableAccount(state, change);
  return state;
}

const loadProfileState = (request: FastifyRequest, input: ClassifyInput) =>
  loadAccountState(request, input, 'profile');
const loadSwitchState = (request: FastifyRequest, input: ClassifyInput) =>
  loadAccountState(request, input, 'switch');

/** The most credentials one approval shows, under the display's cap of 50 lines. */
const MAX_RENDERED_CREDENTIALS = 40;

/**
 * What an approver is shown of an enable (#1322): the account, whether it is
 * disabled now, what enabling it does, and each credential that will
 * authenticate it again, its identifier masked, as they stood when the
 * approval was filed. No name or address whole: the approval outlives the
 * account.
 */
function renderEnable(input: RenderInput): RenderedOperation {
  const state = input.state as AccountState | undefined;
  if (state === undefined) {
    throw new Error(
      'An enable is shown against the account it was filed against'
    );
  }
  const shown = state.credentials.slice(0, MAX_RENDERED_CREDENTIALS);
  const fields: RenderedField[] = [
    { label: 'account', value: state.userId },
    { label: 'created', value: rfc3339(state.createdAt) },
    {
      label: 'now',
      value: state.enabled
        ? 'enabled: nothing changes'
        : 'disabled: it cannot sign in',
    },
    {
      label: 'effect',
      value:
        'The account signs in and obtains tokens again with the credentials below. What it was issued before it was disabled stays refused.',
    },
    ...shown.map((credential): RenderedField => ({
      label: `credential ${credential.type}${credential.primary ? ' (primary)' : ''}${credential.disabled ? ' (disabled)' : ''}`,
      value:
        credential.identifier === null
          ? 'no identifier'
          : `identifier ${maskIdentifier(credential.identifier)}`,
    })),
  ];
  if (state.credentials.length === 0) {
    fields.push({
      label: 'credentials',
      value:
        state.invitation?.address === null ||
        state.invitation?.address === undefined
          ? 'none'
          : `none; invited at ${maskIdentifier(state.invitation.address)}`,
    });
  }
  if (state.credentials.length > shown.length) {
    fields.push({
      label: 'and more',
      value: `${state.credentials.length - shown.length} more credentials, not shown`,
    });
  }
  return { title: 'Enable an account', fields };
}

const stateVersion = (state: unknown) =>
  accountStateVersion(state as AccountState);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const ACCOUNT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: ACCOUNT_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        "List a realm's accounts, newest first, one page at a time: searched by name, password identifier or invitation address, and filtered by attribute, switch, role, credential type, creation and last sign-in.",
    },
    {
      id: ACCOUNT_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['users.read'],
      description:
        'Read an account of the realm, with its credentials (never a secret), its invitation (never its link) and its attributes; its ETag is the version a change names.',
    },
    {
      id: ACCOUNT_OPERATION_IDS.create,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        'Create an account by invitation: no password and no credential; with a contact address, one set-up link is mailed to that address alone, and to no one else.',
    },
    {
      id: ACCOUNT_OPERATION_IDS.update,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        "Change an account's first and last name and the profile values an admin edits; never a service account's.",
      loadState: loadProfileState,
      stateVersion,
    },
    {
      id: ACCOUNT_OPERATION_IDS.disable,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        "Disable an account: it signs in no more, and its sessions, refresh tokens and codes end; never a service account's or an admin's.",
      loadState: loadSwitchState,
      stateVersion,
    },
    {
      id: ACCOUNT_OPERATION_IDS.enable,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Enable a disabled account: its credentials authenticate it again. The approval binds the account and its credentials as they stood when it was filed; a service account's and an admin's account are refused.",
      loadState: loadSwitchState,
      stateVersion,
      render: renderEnable,
    },
  ] as AdminOperationDefinition[]);
