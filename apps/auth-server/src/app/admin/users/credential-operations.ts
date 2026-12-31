import { isIdJagSubjectType } from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import { normalizeEmail } from '@qauth-labs/shared-validation';
import type { FastifyRequest } from 'fastify';

import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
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
  contactAddressOf,
  readAccount,
} from './accounts';
import { maskIdentifier } from './credential-states';

/**
 * THE ADMIN API'S OPERATIONS ON A USER'S CREDENTIALS (ADR-019 Decision 7,
 * ADR-020 §3 and its Appendix; issue #1323): the set-up or reset link an
 * admin sends or copies, the account's address, and the removal of a
 * passkey, the authenticator app, the recovery codes or a linked upstream or
 * wallet account.
 *
 * - `users.links.send` mails a one-time set-up or reset link to the
 *   account's own contact address, and to no address the call names: a
 *   write (`users.write`), not a security operation, as ADR-019 Decision 7
 *   rules, since it reaches only whoever a self-service reset reaches.
 * - Every other one is a security operation with the effect
 *   `credential-path` (`users.security`), its approval bound to the account
 *   as it stood when it was filed: `users.links.copy` returns a short-lived
 *   link once to the admin who asked; `users.identifiers.update` changes
 *   the account's address, its old address told; the removals take a
 *   credential away, every session of the account ending with them.
 *
 * Each reads the account (`loadState`, but for the send): its version is the
 * account's `ETag`, which the call names in `If-Match` (428 without it, 412
 * when it moved). A service account's account and an account that holds a
 * live admin grant are refused (409): an admin's credentials change through
 * `admins.credentials.update` (#1320). None links an account: the one link
 * an admin may make is `users.idJagSubjects.create`'s (#432). No answer but
 * the copy's, no event, no audit row and no log line carries a link or its
 * token.
 */

/** The ids of the operations on a user's credentials. */
export const CREDENTIAL_OPERATION_IDS = Object.freeze({
  sendLink: 'users.links.send',
  copyLink: 'users.links.copy',
  updateIdentifier: 'users.identifiers.update',
  deletePasskey: 'users.passkeys.delete',
  deleteTotp: 'users.totp.delete',
  deleteRecoveryCodes: 'users.recoveryCodes.delete',
  deleteLinkedAccount: 'users.linkedAccounts.delete',
} as const);

/**
 * The provider types that are no linked account: the rest are upstream
 * identities or a wallet, but for an enterprise ID-JAG subject's link, which
 * signs nothing in and goes through `users.idJagSubjects.delete` (#432).
 */
const NOT_LINKED_TYPES: ReadonlySet<string> = new Set([
  'password',
  'webauthn',
  'totp',
]);

/** Whether an account's credential, as its state shows it, is a linked account. */
export function isLinkedCredentialType(type: string): boolean {
  return !NOT_LINKED_TYPES.has(type) && !isIdJagSubjectType(type);
}

/**
 * Refuse a change of the credentials of a service account's account and of
 * an account that holds a live admin grant.
 *
 * @throws AccountAdministrationConflictError naming the refusal
 */
export function refuseCredentialChange(state: AccountState): void {
  if (state.serviceAccount)
    throw new AccountAdministrationConflictError('service_account');
  if (state.administrator) {
    throw new AccountAdministrationConflictError('administrator_credentials');
  }
}

/** The kind of link an account gets: a reset for an account with a password, a set-up otherwise. */
export function linkKindOf(state: AccountState): 'setup' | 'reset' {
  return state.credentials.some((credential) => credential.type === 'password')
    ? 'reset'
    : 'setup';
}

/** The path parameters these operations read. */
export interface CredentialParams {
  readonly userId?: unknown;
  readonly credentialId?: unknown;
}

/**
 * The account an operation names, in the realm the authority stage resolved,
 * read in the handler's transaction inside one (`approvals.create` files an
 * approval from its own), and refused as {@link refuseCredentialChange}
 * refuses it; `holds` checks the account holds what the operation removes
 * (404 otherwise).
 */
export async function loadCredentialState(
  request: FastifyRequest,
  input: ClassifyInput,
  holds?: (state: AccountState, params: CredentialParams) => boolean
): Promise<AccountState> {
  // Read off the pipeline's state, not through the pipeline module, which
  // imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'A credential operation reads its account only behind the admin pipeline'
    );
  }
  const params = (input.params ?? {}) as CredentialParams;
  // The route's schema holds the path to UUIDs; anything else names nothing.
  if (typeof params.userId !== 'string')
    throw new NotFoundError('User', String(params.userId));
  const { state } = await readAccount(
    request.server,
    caller.targetRealm.id,
    params.userId,
    request.adminPipeline?.transaction
  );
  refuseCredentialChange(state);
  if (holds !== undefined && !holds(state, params)) {
    throw new NotFoundError(
      'Credential',
      typeof params.credentialId === 'string' ? params.credentialId : 'none'
    );
  }
  return state;
}

const holdsPasskey = (state: AccountState, params: CredentialParams) =>
  state.credentials.some(
    (credential) =>
      credential.id === params.credentialId && credential.type === 'webauthn'
  );
const holdsTotp = (state: AccountState) =>
  state.credentials.some((credential) => credential.type === 'totp');
const holdsRecoveryCodes = (state: AccountState) =>
  state.recoveryCodes !== null;
const holdsLinkedAccount = (state: AccountState, params: CredentialParams) =>
  state.credentials.some(
    (credential) =>
      credential.id === params.credentialId &&
      isLinkedCredentialType(credential.type)
  );

/** The most credentials one approval shows, under the display's cap of 50 lines. */
const MAX_RENDERED_CREDENTIALS = 40;

/** The state an approval of `operation` was filed against. */
export function stateOf(input: RenderInput, operation: string): AccountState {
  const state = input.state as AccountState | undefined;
  if (state === undefined) {
    throw new Error(
      `${operation} is shown against the account it was filed against`
    );
  }
  return state;
}

/** The account's present contact address as an approval shows it: masked, never whole. */
function shownAddress(address: string | null): string {
  return address === null ? 'none' : maskIdentifier(address);
}

/** The account's first lines: who it is and how it stands. */
export function accountFields(state: AccountState): RenderedField[] {
  return [
    { label: 'account', value: state.userId },
    { label: 'created', value: rfc3339(state.createdAt) },
    { label: 'now', value: state.enabled ? 'enabled' : 'disabled' },
    { label: 'contact address', value: shownAddress(contactAddressOf(state)) },
  ];
}

/** Each credential the account holds, its identifier masked, as they stood at filing. */
export function credentialFields(
  state: AccountState,
  removing?: string
): RenderedField[] {
  const shown = state.credentials.slice(0, MAX_RENDERED_CREDENTIALS);
  const fields = shown.map((credential): RenderedField => ({
    label: `credential ${credential.type}${credential.primary ? ' (primary)' : ''}${credential.disabled ? ' (disabled)' : ''}${credential.id === removing ? ' (removed)' : ''}`,
    value:
      credential.identifier === null
        ? credential.id
        : `${credential.id}, identifier ${maskIdentifier(credential.identifier)}`,
  }));
  if (state.credentials.length === 0)
    fields.push({ label: 'credentials', value: 'none' });
  if (state.credentials.length > shown.length) {
    fields.push({
      label: 'and more',
      value: `${state.credentials.length - shown.length} more credentials, not shown`,
    });
  }
  return fields;
}

/** The default and the bounds of a copied link's life, in minutes. */
export const COPIED_LINK_MINUTES = Object.freeze({
  default: 60,
  min: 5,
  max: 1440,
});

/** What an approver is shown of a copied link: whose, what kind, for how long. */
function renderCopyLink(input: RenderInput): RenderedOperation {
  const state = stateOf(input, CREDENTIAL_OPERATION_IDS.copyLink);
  const minutes =
    (input.body as { expiresInMinutes?: unknown } | null | undefined)
      ?.expiresInMinutes ?? COPIED_LINK_MINUTES.default;
  const kind = linkKindOf(state);
  return {
    title:
      kind === 'reset' ? 'Copy a password reset link' : 'Copy a set-up link',
    fields: [
      ...accountFields(state),
      {
        label: 'link',
        value: `${kind}, one use, for ${JSON.stringify(minutes)} minutes`,
      },
      {
        label: 'effect',
        value:
          'The link is returned once, to the admin who runs the approved request, and to no one else; whoever opens it chooses how the account signs in. It replaces any earlier link of the account, and the account is told at its contact address.',
      },
      ...credentialFields(state),
    ],
  };
}

/**
 * What an approver is shown of an address change: the new address whole,
 * since whoever holds its mailbox can then set the account's credentials, so
 * the approver must be able to tell it from another; the old one masked.
 */
function renderUpdateIdentifier(input: RenderInput): RenderedOperation {
  const state = stateOf(input, CREDENTIAL_OPERATION_IDS.updateIdentifier);
  const email = (input.body as { email?: unknown } | null | undefined)?.email;
  const address = typeof email === 'string' ? normalizeEmail(email) : null;
  const password = state.credentials.some(
    (credential) => credential.type === 'password'
  );
  return {
    title: "Change an account's email address",
    fields: [
      ...accountFields(state),
      {
        label: 'email',
        value: address ?? 'none',
        before: shownAddress(contactAddressOf(state)),
      },
      {
        label: 'effect',
        value: password
          ? 'The password signs in with the new address from then on, unconfirmed until its mailbox proves it: where the realm requires a verified account, the next sign-in proves it by a code first. Any set-up or reset link and every sign-in in progress stop working. The old address is told.'
          : 'A new set-up link goes to the new address and the earlier one stops working. The old address is told.',
      },
      ...credentialFields(state),
    ],
  };
}

/** What an approver is shown of a removal of a passkey, the app or a linked account. */
function renderRemoval(
  title: string,
  operation: string,
  effect: string
): (input: RenderInput) => RenderedOperation {
  return (input) => {
    const state = stateOf(input, operation);
    const { credentialId } = (input.params ?? {}) as CredentialParams;
    const removing =
      typeof credentialId === 'string'
        ? credentialId
        : state.credentials.find((credential) => credential.type === 'totp')
            ?.id;
    return {
      title,
      fields: [
        ...accountFields(state),
        { label: 'removes', value: removing ?? 'none' },
        { label: 'effect', value: effect },
        ...credentialFields(state, removing),
      ],
    };
  };
}

export const ENDS_SESSIONS =
  'Every session and refresh token of the account ends, so does every sign-in in progress, and the account is told at its contact address.';

/** What an approver is shown of the removal of the recovery codes. */
function renderDeleteRecoveryCodes(input: RenderInput): RenderedOperation {
  const state = stateOf(input, CREDENTIAL_OPERATION_IDS.deleteRecoveryCodes);
  return {
    title: "Remove an account's recovery codes",
    fields: [
      ...accountFields(state),
      {
        label: 'recovery codes',
        value:
          state.recoveryCodes === null
            ? 'none'
            : `a set issued ${rfc3339(state.recoveryCodes.issuedAt)}`,
      },
      {
        label: 'effect',
        value: `None of its codes signs in or recovers the account. ${ENDS_SESSIONS}`,
      },
      ...credentialFields(state),
    ],
  };
}

const stateVersion = (state: unknown) =>
  accountStateVersion(state as AccountState);

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const CREDENTIAL_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: CREDENTIAL_OPERATION_IDS.sendLink,
      class: 'write',
      changes: 'user',
      effects: [],
      permissions: ['users.write'],
      description:
        "Mail a one-time set-up or reset link to the account's own contact address, and to no address the call names; it replaces any earlier link. Not a security operation: it reaches only whoever a self-service reset reaches (ADR-019 Decision 7).",
    },
    {
      id: CREDENTIAL_OPERATION_IDS.copyLink,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Copy a one-time, short-lived set-up or reset link, returned once to the admin who asked and kept nowhere; the account is told. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input),
      stateVersion,
      render: renderCopyLink,
    },
    {
      id: CREDENTIAL_OPERATION_IDS.updateIdentifier,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Change an account's email address: the address its password signs in with, or the contact address of an account with no password; the old address is told. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input),
      stateVersion,
      render: renderUpdateIdentifier,
    },
    {
      id: CREDENTIAL_OPERATION_IDS.deletePasskey,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Remove a passkey from an account; every session and refresh token of the account ends and the account is told. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input, holdsPasskey),
      stateVersion,
      render: renderRemoval(
        'Remove a passkey from an account',
        CREDENTIAL_OPERATION_IDS.deletePasskey,
        `The passkey no longer signs in. ${ENDS_SESSIONS}`
      ),
    },
    {
      id: CREDENTIAL_OPERATION_IDS.deleteTotp,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Remove an account's authenticator app (TOTP); every session and refresh token of the account ends and the account is told. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input, holdsTotp),
      stateVersion,
      render: renderRemoval(
        "Remove an account's authenticator app",
        CREDENTIAL_OPERATION_IDS.deleteTotp,
        `The authenticator app no longer proves the account's second factor. ${ENDS_SESSIONS}`
      ),
    },
    {
      id: CREDENTIAL_OPERATION_IDS.deleteRecoveryCodes,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Remove an account's recovery codes; every session and refresh token of the account ends and the account is told. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input, holdsRecoveryCodes),
      stateVersion,
      render: renderDeleteRecoveryCodes,
    },
    {
      id: CREDENTIAL_OPERATION_IDS.deleteLinkedAccount,
      class: 'security',
      changes: 'user',
      effects: ['credential-path'],
      permissions: ['users.security'],
      description:
        "Unlink an upstream or wallet account from an account; every session and refresh token of the account ends and the account is told. It links none: the one link an admin may make is `users.idJagSubjects.create`'s. It refuses an account that holds a live admin grant: an admin's credentials change through `admins.credentials.update` (#521).",
      loadState: (request: FastifyRequest, input: ClassifyInput) =>
        loadCredentialState(request, input, holdsLinkedAccount),
      stateVersion,
      render: renderRemoval(
        'Unlink an account from an upstream provider or a wallet',
        CREDENTIAL_OPERATION_IDS.deleteLinkedAccount,
        `The account no longer signs in through it. ${ENDS_SESSIONS}`
      ),
    },
  ] as AdminOperationDefinition[]);
