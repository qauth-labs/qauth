import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import { USER_PROFILE_FIELD_SCHEMA } from '@qauth-labs/fastify-plugin-realm-policy';
import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  IMPORTED_PROFILE_SOURCE,
  PROFILE_SOURCES,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import { AccountAdministrationConflictError } from '../../helpers/account-administration-errors';
import { profileRowsOf } from '../../helpers/user-profile';
import { maskIdentifier } from './credential-states';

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
 * cannot read (`COLUMN_GRANTS`, migration 0098). Of its one live set-up or
 * reset link (#1323), the contact address of an account with no password,
 * how it went out and its times: never the link or its token, which the
 * database does not hold either. `users.get` adds when its recovery codes
 * were issued and how many are unused, never a code, its attributes, and the
 * realm's user profile schema with the account's value of each field (#697).
 *
 * The account's version (its `ETag`, and the state an approval of
 * `users.enable` binds) is the SHA-256 of the canonical JSON of
 * {@link AccountState}: what an admin's change acts on. It leaves out when
 * the account was last updated and last signed in, which every sign-in
 * moves, so a sign-in between a read and a change is no conflict. Its
 * profile values are in it once it holds one, so an account that holds none
 * keeps the version it had before profile values were.
 */

/** The repositories the reads use, with the transaction they read in. */
type AccountServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['users']['findById']
>[2];
type UserRow = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['users']['findById']>>
>;
type CredentialRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['userCredentials']['listSummariesByUserIds']
  >
>[number];
type InvitationRow = Awaited<
  ReturnType<FastifyInstance['repositories']['users']['findInvitations']>
>[number];
type AttributeRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['userAttributes']['listForAccount']
  >
>[number];

const timestamp = z.iso.datetime();

/** One credential of an account, as the admin API shows it. */
export const adminUserCredentialSchema = z
  .object({
    id: z.uuid(),
    type: z.string().meta({
      description:
        'Its provider type: password, webauthn (a passkey), totp, an upstream or wallet type, or `oidc_<issuer>` for an enterprise ID-JAG subject linked to the account. The set may grow.',
    }),
    primary: z.boolean().meta({
      description:
        'Whether it is the primary identity: the credential that created the account.',
    }),
    disabled: z.boolean(),
    identifier: z.string().nullable().meta({
      description:
        "A password credential's address, or an enterprise ID-JAG subject's `sub`; null for any other type.",
    }),
    importedHashFormat: z.string().nullable().meta({
      description:
        'The format of a password hash an import took over and no sign-in has replaced yet: `pbkdf2-sha1`, `pbkdf2-sha256` or `pbkdf2-sha512`. null for any other credential. The first sign-in replaces the hash with Argon2id; `db:import-users --retire-imported-hashes` retires the ones that are left, and those people reset their password. The set may grow.',
    }),
    createdAt: timestamp,
  })
  .meta({ id: 'AdminUserCredential' });

/**
 * An account's one live set-up or reset link, as the admin API shows it:
 * never the link or its token.
 */
export const adminUserInvitationSchema = z
  .object({
    address: z.string().nullable().meta({
      description:
        "The contact address of an account with no password: the only address its set-up link goes to. null for an account whose contact address is its password's, or that has none. No account is matched or merged by it.",
    }),
    delivery: z.enum(['mail', 'copy']).meta({
      description:
        'How the live link went out: mailed to the contact address (users.create, users.links.send, users.identifiers.update), or returned once to the admin who asked (users.links.copy).',
    }),
    createdAt: timestamp,
    expiresAt: timestamp.meta({
      description: 'From then on, the link is refused.',
    }),
    usedAt: timestamp.nullable().meta({
      description: 'When the link was used; null while it is not.',
    }),
  })
  .meta({ id: 'AdminUserInvitation' });

/** An account's recovery codes, as `users.get` shows them: never a code. */
export const adminUserRecoveryCodesSchema = z
  .object({
    issuedAt: timestamp,
    unused: z
      .int()
      .min(0)
      .meta({ description: 'How many of its codes are unused.' }),
  })
  .meta({ id: 'AdminUserRecoveryCodes' });

const adminUserFields = {
  id: z.uuid(),
  enabled: z.boolean().meta({
    description:
      'Whether the account may sign in. A disabled account obtains nothing, and what it was issued before it was disabled stays refused after it is enabled again.',
  }),
  firstName: z.string().nullable(),
  lastName: z.string().nullable(),
  serviceAccount: z.boolean().meta({
    description:
      "Whether it is a service account's account (#522): no admin edits or switches it.",
  }),
  operatorVerifiedAt: timestamp.nullable().meta({
    description:
      'When an operator verified the account (users.verify); null when none has.',
  }),
  createdAt: timestamp,
  updatedAt: timestamp,
  lastSignInAt: timestamp.nullable(),
  credentials: z
    .array(adminUserCredentialSchema)
    .meta({ description: 'By id.' }),
  invitation: adminUserInvitationSchema.nullable().meta({
    description:
      "The account's one live set-up or reset link: the invitation of an account an admin created with a contact address (users.create), or a link an admin sent or copied since (users.links.send, users.links.copy); null for an account that has none.",
  }),
};

/** An account, as `users.list` pages it and the account's changes answer it. */
export const adminUserSchema = z
  .object(adminUserFields)
  .meta({ id: 'AdminUser' });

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

/**
 * One field of the realm's user profile schema with the account's value, as
 * `users.get` reads it (#697).
 */
export const adminUserProfileFieldSchema = USER_PROFILE_FIELD_SCHEMA.extend({
  value: z
    .string()
    .nullable()
    .meta({ description: 'The account’s value; null for none.' }),
  source: z
    .enum([
      PROFILE_SOURCES.user,
      PROFILE_SOURCES.admin,
      IMPORTED_PROFILE_SOURCE,
    ])
    .nullable()
    .meta({
      description:
        'Who last edited the value: self_reported for the person, admin_reported for an admin, imported for a value db:import-users brought from another provider that nobody has edited since; null with no value.',
    }),
}).meta({ id: 'AdminUserProfileField' });

/** An account with its attributes, as `users.get` reads it. */
export const adminUserDetailSchema = z
  .object({
    ...adminUserFields,
    recoveryCodes: adminUserRecoveryCodesSchema.nullable().meta({
      description:
        'The set of recovery codes the account holds; null for none.',
    }),
    attributes: z
      .array(adminUserAttributeSchema)
      .meta({ description: 'By key, then source.' }),
    profile: z.array(adminUserProfileFieldSchema).meta({
      description:
        "The realm's user profile schema (the userProfile policy group), in its order, each field with the account's value. An admin edits the fields whose editor is admin, through users.update; the person edits the others.",
    }),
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
    readonly address: string | null;
    readonly delivery: 'mail' | 'copy';
    readonly expiresAt: number;
    readonly usedAt: number | null;
  } | null;
  /**
   * When the account's set of recovery codes was issued (#1323); `null` for
   * none. Not how many are unused, which a sign-in with one moves.
   */
  readonly recoveryCodes: { readonly issuedAt: number } | null;
  /**
   * The account's profile values (#697), by name and then source: its rows
   * of a profile source (`self_reported`, `admin_reported`, `imported`) under a name no
   * server-set claim takes. Absent while it holds none.
   */
  readonly profile?: readonly {
    readonly key: string;
    readonly source: string;
    readonly value: string;
  }[];
  /**
   * The contact address the person proved with a mailed code (#690): the
   * verified, unexpired self-reported `email` attribute of an account
   * without a password. Absent otherwise, so the state, and its version, of
   * every other account is what it was.
   */
  readonly provedAddress?: string;
}

function byId<T extends { readonly id: string }>(a: T, b: T): number {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function credentialOf(
  row: CredentialRow,
  importedFormats: ReadonlyMap<string, string>
): AdminUser['credentials'][number] {
  return {
    id: row.id,
    type: row.providerType,
    primary: row.isPrimary,
    disabled: row.disabledAt !== null,
    identifier: row.identifier,
    importedHashFormat: importedFormats.get(row.id) ?? null,
    createdAt: rfc3339(row.createdAt),
  };
}

function invitationOf(
  row: InvitationRow
): NonNullable<AdminUser['invitation']> {
  return {
    address: row.address,
    delivery: row.delivery,
    createdAt: rfc3339(row.createdAt),
    expiresAt: rfc3339(row.expiresAt),
    usedAt: row.usedAt === null ? null : rfc3339(row.usedAt),
  };
}

function adminUserOf(
  user: UserRow,
  credentials: readonly CredentialRow[],
  /** The credentials that hold an imported hash (#1342), each with its format. */
  importedFormats: ReadonlyMap<string, string>,
  invitation: InvitationRow | undefined
): AdminUser {
  return {
    id: user.id,
    enabled: user.enabled,
    firstName: user.firstName,
    lastName: user.lastName,
    serviceAccount: user.isServiceAccount,
    operatorVerifiedAt:
      user.operatorVerifiedAt === null
        ? null
        : rfc3339(user.operatorVerifiedAt),
    createdAt: rfc3339(user.createdAt),
    updatedAt: rfc3339(user.updatedAt),
    lastSignInAt: user.lastLoginAt === null ? null : rfc3339(user.lastLoginAt),
    credentials: [...credentials]
      .sort(byId)
      .map((row) => credentialOf(row, importedFormats)),
    invitation: invitation === undefined ? null : invitationOf(invitation),
  };
}

/**
 * The realm's accounts `users` as the admin API shows them, in their order:
 * three reads for the whole page, their credentials, the formats of the
 * imported hashes among them and their invitations.
 */
export async function adminUsersOf(
  server: AccountServer,
  realmId: string,
  users: readonly UserRow[],
  tx?: Transaction
): Promise<AdminUser[]> {
  if (users.length === 0) return [];
  const ids = users.map((user) => user.id);
  const [credentials, importedFormats, invitations] = await Promise.all([
    server.repositories.userCredentials.listSummariesByUserIds(
      realmId,
      ids,
      tx
    ),
    server.repositories.userCredentials.findImportedHashFormats(
      realmId,
      ids,
      tx
    ),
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
    adminUserOf(
      user,
      credentialsOf.get(user.id) ?? [],
      importedFormats,
      invitationOfUser.get(user.id)
    )
  );
}

/** An account and the state an admin's change of it acts on. */
export interface ReadAccount {
  readonly user: AdminUser;
  readonly state: AccountState;
  /** Its recovery codes, as `users.get` shows them; `null` for none. */
  readonly recoveryCodes: AdminUserDetail['recoveryCodes'];
  /** Its attributes, every source's, by key and then source. */
  readonly attributes: readonly AttributeRow[];
}

/** By key, then source: the order of `listForAccount`, held whatever reads them. */
function byKeyThenSource(
  a: { readonly key: string; readonly source: string },
  b: { readonly key: string; readonly source: string }
): number {
  if (a.key !== b.key) return a.key < b.key ? -1 : 1;
  return a.source < b.source ? -1 : a.source > b.source ? 1 : 0;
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
  const [
    credentials,
    importedFormats,
    invitations,
    serviceAccount,
    grants,
    recoveryCodes,
    attributes,
  ] = await Promise.all([
    server.repositories.userCredentials.listSummariesByUserIds(
      realmId,
      [row.id],
      tx
    ),
    server.repositories.userCredentials.findImportedHashFormats(
      realmId,
      [row.id],
      tx
    ),
    server.repositories.users.findInvitations(realmId, [row.id], tx),
    row.isServiceAccount
      ? Promise.resolve(true)
      : server.repositories.serviceAccounts
          .findByUser(realmId, row.id, tx)
          .then((bound) => bound !== undefined),
    server.repositories.adminGrants.listByUser(realmId, row.id, tx),
    server.repositories.userRecoveryCodes.currentSet(realmId, row.id, tx),
    server.repositories.userAttributes.listForAccount(realmId, row.id, tx),
  ]);
  const invitation = invitations[0];
  const profile = profileRowsOf(attributes)
    .map(({ key, source, value }) => ({ key, source, value }))
    .sort(byKeyThenSource);
  const user = adminUserOf(row, credentials, importedFormats, invitation);
  const now = Date.now();
  const provedAddress = credentials.some(
    (credential) => credential.providerType === 'password'
  )
    ? undefined
    : attributes.find(
        (attribute) =>
          attribute.key === 'email' &&
          attribute.source === 'self_reported' &&
          attribute.verified &&
          (attribute.expiresAt === null || attribute.expiresAt > now)
      )?.value;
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
    // Without `importedHashFormat`: a sign-in replaces the hash at any time,
    // and no admin's change depends on it, so it must not change the version.
    credentials: user.credentials.map(
      ({ id, type, primary, disabled, identifier }) => ({
        id,
        type,
        primary,
        disabled,
        identifier,
      })
    ),
    invitation:
      invitation === undefined
        ? null
        : {
            address: invitation.address,
            delivery: invitation.delivery,
            expiresAt: invitation.expiresAt,
            usedAt: invitation.usedAt,
          },
    recoveryCodes:
      recoveryCodes === undefined ? null : { issuedAt: recoveryCodes.issuedAt },
    ...(profile.length === 0 ? {} : { profile }),
    ...(provedAddress === undefined ? {} : { provedAddress }),
  };
  return {
    user: { ...user, serviceAccount: user.serviceAccount || serviceAccount },
    state,
    recoveryCodes:
      recoveryCodes === undefined
        ? null
        : {
            issuedAt: rfc3339(recoveryCodes.issuedAt),
            unused: recoveryCodes.unused,
          },
    attributes,
  };
}

/**
 * The version of an account's state: the SHA-256 digest, base64url, of its
 * canonical JSON. The account's `ETag` is this value quoted.
 */
export function accountStateVersion(state: AccountState): string {
  return createHash('sha256')
    .update(canonicalizeJson(state), 'utf8')
    .digest('base64url');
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
export function refuseUnchangeableAccount(
  state: AccountState,
  change: 'profile' | 'switch'
): void {
  if (state.serviceAccount)
    throw new AccountAdministrationConflictError('service_account');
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
 * names and its invitation's address masked, its invitation's times, and of
 * each profile value only its field's name and who last edited it. The audit
 * log outlives the account, and a name, an address or a profile value is the
 * person's. A profile value is not masked but left out: a choice's options
 * are often a letter or two, which a mask's first character gives away.
 * `profileChanged` names the fields whose value a change moved
 * ({@link profileChangedBetween}), so the row still tells which it edited.
 */
export function auditedAccount(
  state: AccountState,
  profileChanged: readonly string[] = []
): Record<string, unknown> {
  return {
    userId: state.userId,
    enabled: state.enabled,
    firstName: masked(state.firstName),
    lastName: masked(state.lastName),
    invitation:
      state.invitation === null
        ? null
        : {
            address: masked(state.invitation.address),
            delivery: state.invitation.delivery,
            expiresAt: rfc3339(state.invitation.expiresAt),
          },
    ...(state.profile === undefined
      ? {}
      : {
          profile: state.profile.map(({ key, source }) => ({ key, source })),
        }),
    ...(profileChanged.length === 0 ? {} : { profileChanged }),
  };
}

/**
 * The fields whose value or source differs between two states of one
 * account, by name: what an audit row names in place of the values.
 */
export function profileChangedBetween(
  before: AccountState,
  after: AccountState
): string[] {
  const rows = (state: AccountState) =>
    new Map(
      [...new Set((state.profile ?? []).map(({ key }) => key))].map((key) => [
        key,
        JSON.stringify(
          (state.profile ?? [])
            .filter((row) => row.key === key)
            .map(({ source, value }) => [source, value])
        ),
      ])
    );
  const was = rows(before);
  const is = rows(after);
  return [...new Set([...was.keys(), ...is.keys()])]
    .filter((key) => was.get(key) !== is.get(key))
    .sort();
}

/**
 * The fields a change moved that an audit row holds masked, by name: two
 * names, or two addresses, can share a mask, and the row then shows none of
 * the change.
 */
export function maskedChangesBetween(
  before: AccountState,
  after: AccountState
): string[] {
  return [
    ...(before.firstName === after.firstName ? [] : ['firstName']),
    ...(before.lastName === after.lastName ? [] : ['lastName']),
    ...(contactAddressOf(before) === contactAddressOf(after)
      ? []
      : ['contactAddress']),
  ];
}

/**
 * The account's contact address (ADR-020 §3), the only address an admin's
 * link and the account's notices go to: its password's address, or for an
 * account with no password the address its link holds, else the one the
 * person proved with a mailed code (#690); `null` for none. The account API
 * reads it by the same rule (`users_own_contact_address`, migration 0119),
 * and the person's own change of it stops the link, so the two agree.
 */
export function contactAddressOf(state: AccountState): string | null {
  const password = state.credentials.find(
    (credential) => credential.type === 'password'
  );
  if (password !== undefined) return password.identifier;
  return state.invitation?.address ?? state.provedAddress ?? null;
}
