import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import { maskIdentifier } from './operations';

/**
 * THE ACCOUNTS AS THE ADMIN API SHOWS THEM (ADR-020 §3, issue #1322): the
 * representation `users.list` pages and `users.get` reads, the state the
 * account's changes compare and lock, and what their audit rows keep.
 *
 * An account shows its names, whether it is enabled, when it was created and
 * last signed in, whether it is a service account's, an operator's
 * verification, its credentials and its invitation. Of the credentials, each
 * one's type, whether it is the primary identity or disabled, and a
 * password's address: never a hash, a key or a secret, which the admin role
 * cannot read (`COLUMN_GRANTS`, migration 0098). Of the invitation, the
 * address it went to and its times: never its set-up token, which the
 * database does not hold either.
 *
 * The account's version (its `ETag`, and the state an approval of
 * `users.enable` binds) is the SHA-256 of the canonical JSON of
 * {@link AccountState}: what an admin's change acts on. It leaves out when
 * the account was last updated and last signed in, which every sign-in
 * moves, so a sign-in between a read and a change is no conflict.
 */

/** The repositories the reads use, with the transaction they read in. */
type AccountServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<FastifyInstance['repositories']['users']['findById']>[2];
type UserRow = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['users']['findById']>>
>;
type CredentialRow = Awaited<
  ReturnType<FastifyInstance['repositories']['userCredentials']['listSummariesByUserIds']>
>[number];
type InvitationRow = Awaited<
  ReturnType<FastifyInstance['repositories']['users']['findInvitations']>
>[number];

const timestamp = z.iso.datetime();

/** One credential of an account, as the admin API shows it. */
export const adminUserCredentialSchema = z
  .object({
    id: z.uuid(),
    type: z.string().meta({
      description:
        'Its provider type: password, webauthn (a passkey), totp, or an upstream or wallet type. The set may grow.',
    }),
    primary: z.boolean().meta({
      description: 'Whether it is the primary identity: the credential that created the account.',
    }),
    disabled: z.boolean(),
    identifier: z.string().nullable().meta({
      description: "A password credential's address; null for any other type.",
    }),
    createdAt: timestamp,
  })
  .meta({ id: 'AdminUserCredential' });

/** An account's invitation, as the admin API shows it: never its set-up token. */
export const adminUserInvitationSchema = z
  .object({
    address: z.string().meta({
      description:
        'The contact address the set-up link went to: the only address one goes to. No account is matched or merged by it.',
    }),
    createdAt: timestamp,
    expiresAt: timestamp.meta({ description: 'From then on, the set-up link is refused.' }),
    usedAt: timestamp.nullable().meta({
      description: 'When the set-up link was used; null while it is not.',
    }),
  })
  .meta({ id: 'AdminUserInvitation' });

const adminUserFields = {
  id: z.uuid(),
  enabled: z.boolean().meta({
    description:
      'Whether the account may sign in. A disabled account obtains nothing, and what it was issued before it was disabled stays refused after it is enabled again.',
  }),
  firstName: z.string().nullable(),
  lastName: z.string().nullable(),
  serviceAccount: z.boolean().meta({
    description: "Whether it is a service account's account (#522): no admin edits or switches it.",
  }),
  operatorVerifiedAt: timestamp.nullable().meta({
    description: 'When an operator verified the account (users.verify); null when none has.',
  }),
  createdAt: timestamp,
  updatedAt: timestamp,
  lastSignInAt: timestamp.nullable(),
  credentials: z.array(adminUserCredentialSchema).meta({ description: 'By id.' }),
  invitation: adminUserInvitationSchema.nullable().meta({
    description:
      'The invitation of an account an admin created with a contact address (users.create); null for any other account.',
  }),
};

/** An account, as `users.list` pages it and the account's changes answer it. */
export const adminUserSchema = z.object(adminUserFields).meta({ id: 'AdminUser' });

/** One attribute of an account, as `users.get` reads it. */
export const adminUserAttributeSchema = z
  .object({
    key: z.string(),
    value: z.string(),
    source: z.string().meta({
      description:
        'What wrote it: an upstream provider, a wallet presentation, the account itself.',
    }),
    verified: z.boolean(),
    expiresAt: timestamp.nullable(),
  })
  .meta({ id: 'AdminUserAttribute' });

/** An account with its attributes, as `users.get` reads it. */
export const adminUserDetailSchema = z
  .object({
    ...adminUserFields,
    attributes: z.array(adminUserAttributeSchema).meta({ description: 'By key, then source.' }),
  })
  .meta({ id: 'AdminUserDetail' });

export type AdminUser = z.infer<typeof adminUserSchema>;
export type AdminUserDetail = z.infer<typeof adminUserDetailSchema>;

/** What an admin's change of an account acts on, and its version is taken of. */
export interface AccountState {
  readonly userId: string;
  /** When the account was created, in milliseconds. */
  readonly createdAt: number;
  readonly enabled: boolean;
  readonly firstName: string | null;
  readonly lastName: string | null;
  /** Whether it is a service account's account, marked or bound (#522). */
  readonly serviceAccount: boolean;
  /** Whether it holds an admin grant not revoked. */
  readonly administrator: boolean;
  readonly operatorVerifiedAt: number | null;
  /**
   * When the account was last disabled (`users.not_valid_before`, #748).
   * It moves at every disablement, so an approval filed against a disabled
   * account does not match it again after it was enabled and disabled.
   */
  readonly notValidBefore: number | null;
  readonly credentials: readonly {
    readonly id: string;
    readonly type: string;
    readonly primary: boolean;
    readonly disabled: boolean;
    readonly identifier: string | null;
  }[];
  readonly invitation: {
    readonly address: string;
    readonly expiresAt: number;
    readonly usedAt: number | null;
  } | null;
}

function byId<T extends { readonly id: string }>(a: T, b: T): number {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function credentialOf(row: CredentialRow): AdminUser['credentials'][number] {
  return {
    id: row.id,
    type: row.providerType,
    primary: row.isPrimary,
    disabled: row.disabledAt !== null,
    identifier: row.identifier,
    createdAt: rfc3339(row.createdAt),
  };
}

function invitationOf(row: InvitationRow): NonNullable<AdminUser['invitation']> {
  return {
    address: row.address,
    createdAt: rfc3339(row.createdAt),
    expiresAt: rfc3339(row.expiresAt),
    usedAt: row.usedAt === null ? null : rfc3339(row.usedAt),
  };
}

function adminUserOf(
  user: UserRow,
  credentials: readonly CredentialRow[],
  invitation: InvitationRow | undefined
): AdminUser {
  return {
    id: user.id,
    enabled: user.enabled,
    firstName: user.firstName,
    lastName: user.lastName,
    serviceAccount: user.isServiceAccount,
    operatorVerifiedAt: user.operatorVerifiedAt === null ? null : rfc3339(user.operatorVerifiedAt),
    createdAt: rfc3339(user.createdAt),
    updatedAt: rfc3339(user.updatedAt),
    lastSignInAt: user.lastLoginAt === null ? null : rfc3339(user.lastLoginAt),
    credentials: [...credentials].sort(byId).map(credentialOf),
    invitation: invitation === undefined ? null : invitationOf(invitation),
  };
}

/**
 * The realm's accounts `users` as the admin API shows them, in their order:
 * two reads for the whole page, their credentials and their invitations.
 */
export async function adminUsersOf(
  server: AccountServer,
  realmId: string,
  users: readonly UserRow[],
  tx?: Transaction
): Promise<AdminUser[]> {
  if (users.length === 0) return [];
  const ids = users.map((user) => user.id);
  const [credentials, invitations] = await Promise.all([
    server.repositories.userCredentials.listSummariesByUserIds(realmId, ids, tx),
    server.repositories.users.findInvitations(realmId, ids, tx),
  ]);
  const credentialsOf = new Map<string, CredentialRow[]>();
  for (const row of credentials) {
    const list = credentialsOf.get(row.userId) ?? [];
    list.push(row);
    credentialsOf.set(row.userId, list);
  }
  const invitationOfUser = new Map(invitations.map((row) => [row.userId, row]));
  return users.map((user) =>
    adminUserOf(user, credentialsOf.get(user.id) ?? [], invitationOfUser.get(user.id))
  );
}

/** An account and the state an admin's change of it acts on. */
export interface ReadAccount {
  readonly user: AdminUser;
  readonly state: AccountState;
}

/**
 * The account `userId` of the realm as the admin API shows it, and the state
 * its changes act on, read in `tx` when given.
 *
 * @throws NotFoundError when the realm holds no such account: another
 *   realm's account is not found either
 */
export async function readAccount(
  server: AccountServer,
  realmId: string,
  userId: string,
  tx?: Transaction
): Promise<ReadAccount> {
  const row = await server.repositories.users.findById(realmId, userId, tx);
  if (row === undefined) throw new NotFoundError('User', userId);
  const [credentials, invitations, serviceAccount, grants] = await Promise.all([
    server.repositories.userCredentials.listSummariesByUserIds(realmId, [row.id], tx),
    server.repositories.users.findInvitations(realmId, [row.id], tx),
    row.isServiceAccount
      ? Promise.resolve(true)
      : server.repositories.serviceAccounts
          .findByUser(realmId, row.id, tx)
          .then((bound) => bound !== undefined),
    server.repositories.adminGrants.listByUser(realmId, row.id, tx),
  ]);
  const invitation = invitations[0];
  const user = adminUserOf(row, credentials, invitation);
  const state: AccountState = {
    userId: row.id,
    createdAt: row.createdAt,
    enabled: row.enabled,
    firstName: row.firstName,
    lastName: row.lastName,
    serviceAccount,
    // A grant whose custom role is disabled counts: enabling the role again
    // would give it back.
    administrator: grants.some((grant) => grant.revokedAt === null),
    operatorVerifiedAt: row.operatorVerifiedAt,
    notValidBefore: row.notValidBefore,
    credentials: user.credentials.map(({ id, type, primary, disabled, identifier }) => ({
      id,
      type,
      primary,
      disabled,
      identifier,
    })),
    invitation:
      invitation === undefined
        ? null
        : {
            address: invitation.address,
            expiresAt: invitation.expiresAt,
            usedAt: invitation.usedAt,
          },
  };
  return { user: { ...user, serviceAccount: user.serviceAccount || serviceAccount }, state };
}

/**
 * The version of an account's state: the SHA-256 digest, base64url, of its
 * canonical JSON. The account's `ETag` is this value quoted.
 */
export function accountStateVersion(state: AccountState): string {
  return createHash('sha256').update(canonicalizeJson(state), 'utf8').digest('base64url');
}

/** The `ETag` of an account whose state is `state`. */
export function accountEntityTag(state: AccountState): string {
  return `"${accountStateVersion(state)}"`;
}

/**
 * Refuse a change of a service account's account and, for a switch, of an
 * admin's account.
 *
 * @throws AccountAdministrationConflictError naming the refusal
 */
export function refuseUnchangeableAccount(state: AccountState, change: 'profile' | 'switch'): void {
  if (state.serviceAccount) throw new AccountAdministrationConflictError('service_account');
  if (change === 'switch' && state.administrator) {
    throw new AccountAdministrationConflictError('administrator');
  }
}

/** A person's name or address as an audit row keeps it: masked, never whole. */
function masked(value: string | null): string | null {
  return value === null ? null : maskIdentifier(value);
}

/**
 * What an audit row keeps of an account: its id, whether it is enabled, its
 * names and its invitation's address masked, and its invitation's times. The
 * audit log outlives the account, and a name or an address is the person's.
 */
export function auditedAccount(state: AccountState): Record<string, unknown> {
  return {
    userId: state.userId,
    enabled: state.enabled,
    firstName: masked(state.firstName),
    lastName: masked(state.lastName),
    invitation:
      state.invitation === null
        ? null
        : {
            address: maskIdentifier(state.invitation.address),
            expiresAt: rfc3339(state.invitation.expiresAt),
          },
  };
}
