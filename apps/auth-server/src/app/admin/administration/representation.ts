import {
  boundedArray,
  boundedRecord,
  CLIENT_JWK_MAX_MEMBERS,
  CLIENT_JWKS_MAX_KEYS,
  PRIVATE_JWK_MEMBERS,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import { MAX_ADMIN_ENROLMENT_MINUTES } from '../../helpers/admin-administration';
import { BUILT_IN_ROLE_NAMES } from '../../helpers/admin-roles';
import { approvesFromOf, loadApprover } from '../approvals/two-admin';
import { fitsLine } from '../clients/approval-lines';
import type { AdminCaller, AdminTransaction } from '../pipeline';

/**
 * The representations and request bodies of the administration of admins
 * (#1320). An admin is an account of the realm that holds an admin grant not
 * revoked; its representation says from when it may approve another admin's
 * request (`approvesFrom`, the two-admin rule's rule 3, #521).
 */

const isoTime = z.iso.datetime();

/** The longest name of a custom role or a service account, as their tables hold it. */
const NAME_MAX_LENGTH = 64;

/**
 * The grammar of a custom role's and a service account's name, as their
 * tables' CHECKs hold it (`ADMIN_ROLE_NAME_PATTERN` and
 * `SERVICE_ACCOUNT_NAME_PATTERN` of the database library): lower-case ASCII
 * letters and digits in words joined by single hyphens, starting with a
 * letter. The repositories check it again.
 */
const NAME_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;

/** A role a request names: a built-in one by name, or a custom role of the realm by id. */
export const roleReferenceSchema = z
  .union([
    z.strictObject({ builtIn: z.enum(BUILT_IN_ROLE_NAMES) }),
    z.strictObject({ customRoleId: z.uuid() }),
  ])
  .meta({
    id: 'AdminRoleReference',
    description:
      'A built-in role by name, or a custom role of the realm by id.',
  });

/**
 * Where a grant applies: one realm, the path's when absent, or every realm
 * when `everyRealm` says so. Every realm is asked for by name, never by a
 * null id, so a client that writes an absent value as null never widens a
 * grant.
 */
const grantTargetShape = {
  targetRealmId: z.uuid().optional().meta({
    description:
      'The realm the grant covers: the realm of the path when absent. An account of the operator realm may hold a grant on another realm; an account of any other realm, on its own realm only. A custom role is granted on its own realm only.',
  }),
  everyRealm: z.literal(true).optional().meta({
    description:
      'Grant the role on every realm, in place of targetRealmId: for an account of the operator realm, with a built-in role.',
  }),
};

const oneTarget = {
  check: (body: { targetRealmId?: string; everyRealm?: true }) =>
    body.targetRealmId === undefined || body.everyRealm === undefined,
  message:
    'name one realm in targetRealmId or every realm with everyRealm, not both',
};

const expiresInMinutes = z
  .int()
  .min(1)
  .max(MAX_ADMIN_ENROLMENT_MINUTES)
  .meta({
    description: `Minutes until the enrolment link expires, 1 to ${MAX_ADMIN_ENROLMENT_MINUTES}. Default: 60.`,
  });

/** The body of `admins.create`. */
export const adminCreateBodySchema = z
  .strictObject({
    role: roleReferenceSchema,
    ...grantTargetShape,
    expiresInMinutes: expiresInMinutes.optional(),
  })
  .refine(oneTarget.check, { message: oneTarget.message })
  .meta({ id: 'AdminAccountCreateRequest' });

/** The body of `adminGrants.create`. */
export const grantCreateBodySchema = z
  .strictObject({ role: roleReferenceSchema, ...grantTargetShape })
  .refine(oneTarget.check, { message: oneTarget.message })
  .meta({ id: 'AdminGrantCreateRequest' });

/** The most credentials one change removes. */
const MAX_REMOVED_CREDENTIALS = 20;

/** The body of `admins.credentials.update`: at least one change. */
export const credentialsUpdateBodySchema = z
  .strictObject({
    remove: boundedArray(
      z
        .array(z.uuid())
        .min(1)
        .refine(
          (ids) =>
            new Set(ids.map((id) => id.toLowerCase())).size === ids.length,
          {
            message: 'a credential is named once',
          }
        ),
      MAX_REMOVED_CREDENTIALS
    )
      .optional()
      .meta({ description: 'The ids of the credentials to remove.' }),
    enrolment: z
      .strictObject({ expiresInMinutes: expiresInMinutes.optional() })
      .optional()
      .meta({
        description:
          'Issue a new one-time enrolment link, which replaces any earlier one, used or not: its person enrols a new passkey through it.',
      }),
  })
  .refine((body) => body.remove !== undefined || body.enrolment !== undefined, {
    message: 'name a credential to remove, an enrolment, or both',
  })
  .meta({ id: 'AdminCredentialsUpdateRequest' });

/** A role's permission ids, as a create and an update take them. */
const permissionIds = boundedArray(z.array(z.string().min(1).max(128)), 200);

/** The body of `adminRoles.create`. */
export const roleCreateBodySchema = z
  .strictObject({
    name: z.string().min(1).max(NAME_MAX_LENGTH).regex(NAME_PATTERN).meta({
      description:
        'Lower-case ASCII letters and digits in words joined by single hyphens, starting with a letter; never a built-in role name.',
    }),
    permissions: permissionIds.meta({
      description:
        'Permission ids of the catalog; an unknown or retired one is refused.',
    }),
  })
  .meta({ id: 'AdminRoleCreateRequest' });

/** The body of `adminRoles.update`: a JSON Merge Patch (RFC 7396). */
export const rolePatchBodySchema = z
  .strictObject({
    permissions: permissionIds.optional().meta({
      description: 'Replaces the permissions whole.',
    }),
    disabled: z.boolean().optional().meta({
      description:
        'true disables the role, so its grants give nothing; false enables it again.',
    }),
  })
  .meta({ id: 'AdminRolePatch' });

/**
 * A public JWK: a key with a private member is refused here, before an
 * approval of the request is filed and shows it.
 */
const publicJwkSchema = boundedRecord(
  z.record(z.string(), z.unknown()),
  CLIENT_JWK_MAX_MEMBERS
).refine(
  (key) =>
    !Object.keys(key).some((member) =>
      (PRIVATE_JWK_MEMBERS as readonly string[]).includes(member)
    ),
  {
    message: `a key holds a private member (${PRIVATE_JWK_MEMBERS.join(', ')}): send the public key only`,
  }
);

/** Why a value its approver could not be shown in full is refused. */
const SHOWN_IN_FULL = { message: 'is too long to show an approver in full' };

/** The body of `serviceAccounts.create`: public keys only, as a JWK Set or its URL. */
export const serviceAccountCreateBodySchema = z
  .strictObject({
    name: z.string().min(1).max(NAME_MAX_LENGTH).regex(NAME_PATTERN).meta({
      description:
        'Unique in the operator realm: lower-case ASCII letters and digits in words joined by single hyphens, starting with a letter.',
    }),
    client_id: z.string().min(1).max(255).refine(fitsLine, SHOWN_IN_FULL).meta({
      description:
        'The OAuth client_id its client is registered under, unused in the realm.',
    }),
    jwks: z
      .strictObject({
        keys: boundedArray(
          z.array(publicJwkSchema).min(1),
          CLIENT_JWKS_MAX_KEYS
        ),
      })
      .optional()
      .meta({
        description: 'Its public keys. A key with a private member is refused.',
      }),
    jwksUri: z
      .url({ protocol: /^https$/ })
      .max(2048)
      .refine(fitsLine, SHOWN_IN_FULL)
      .optional()
      .meta({
        description:
          'An https URL its public keys are fetched from, in place of jwks; at most 1,000 characters, which an approver is shown in full.',
      }),
  })
  .refine(
    (body) => (body.jwks === undefined) !== (body.jwksUri === undefined),
    {
      message: 'give the public keys as jwks or as jwksUri, one of the two',
    }
  )
  .meta({ id: 'AdminServiceAccountCreateRequest' });

/** One grant of an admin, as the API answers it. */
export const adminGrantSchema = z
  .object({
    id: z.uuid(),
    role: z.union([
      z.object({ builtIn: z.string() }),
      z.object({
        customRoleId: z.uuid(),
        name: z.string().nullable(),
        disabled: z
          .boolean()
          .meta({ description: 'A disabled role gives nothing while it is.' }),
      }),
    ]),
    targetRealmId: z.uuid().nullable().meta({
      description: 'The realm it covers; null when it covers every realm.',
    }),
    createdAt: isoTime,
  })
  .meta({ id: 'AdminGrant' });

/** An admin of the realm, as the API answers it. */
export const adminAccountSchema = z
  .object({
    id: z.uuid(),
    realmId: z.uuid(),
    kind: z.enum(['person', 'service_account']),
    enabled: z.boolean(),
    createdAt: isoTime,
    credentials: z.array(z.object({ id: z.uuid(), type: z.string() })).meta({
      description: 'Its credentials, by id and type; never their data.',
    }),
    grants: z
      .array(adminGrantSchema)
      .meta({ description: 'Its grants not revoked, oldest first.' }),
    approvesFrom: isoTime.nullable().meta({
      description:
        "From when it may approve another admin's request on the realm of the path: 7 days after the latest of its creation, any grant of it and any change of its credentials (the two-admin rule). null when it approves nothing there: a disabled account, a service account, or one no grant on that realm gives approvals.approve. An operator admin whose grants cover other realms approves on those from the same time.",
    }),
  })
  .meta({ id: 'AdminAccount' });

export type AdminAccount = z.infer<typeof adminAccountSchema>;

/** A one-time enrolment link: the answer that makes one is its only copy. */
export const enrolmentLinkSchema = z
  .object({
    url: z.string().meta({
      description:
        'The enrolment link, at the realm’s issuer, its token in the fragment. Give it to the person it is for; no event, log or other answer carries it.',
    }),
    expiresAt: isoTime,
  })
  .meta({ id: 'AdminEnrolmentLink' });

/** The answer of `admins.create`. */
export const adminCreatedSchema = z
  .object({ admin: adminAccountSchema, enrolment: enrolmentLinkSchema })
  .meta({ id: 'AdminAccountCreated' });

/** The answer of `admins.credentials.update`. */
export const credentialsUpdatedSchema = z
  .object({
    admin: adminAccountSchema,
    enrolment: enrolmentLinkSchema.optional(),
  })
  .meta({ id: 'AdminCredentialsUpdated' });

/** A custom admin role, as the API answers it. */
export const adminRoleSchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    permissions: z.array(z.string()),
    disabled: z.boolean(),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminRole' });

export type AdminRoleRepresentation = z.infer<typeof adminRoleSchema>;

/** A service account, as the API answers it: never a key. */
export const serviceAccountSchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    userId: z
      .uuid()
      .meta({ description: 'Its account, which admin grants are given to.' }),
    client_id: z
      .string()
      .meta({ description: 'The OAuth client_id of its client.' }),
    enabled: z.boolean(),
    createdAt: isoTime,
  })
  .meta({ id: 'AdminServiceAccount' });

export type ServiceAccountRepresentation = z.infer<typeof serviceAccountSchema>;

type Repositories = FastifyInstance['repositories'];
type StoredRole = NonNullable<
  Awaited<ReturnType<Repositories['adminRoles']['findById']>>
>;
type StoredServiceAccount = NonNullable<
  Awaited<ReturnType<Repositories['serviceAccounts']['findById']>>
>;

/** {@link adminRoleSchema} of a stored role. */
export function adminRoleOf(role: StoredRole): AdminRoleRepresentation {
  return {
    id: role.id,
    name: role.name,
    permissions: [...role.permissionIds],
    disabled: role.disabledAt !== null,
    createdAt: rfc3339(role.createdAt),
    updatedAt: rfc3339(role.updatedAt),
  };
}

/** {@link serviceAccountSchema} of a stored service account and its client's `client_id`. */
export function serviceAccountOf(
  account: StoredServiceAccount,
  clientId: string
): ServiceAccountRepresentation {
  return {
    id: account.id,
    name: account.name,
    userId: account.userId,
    client_id: clientId,
    enabled: account.enabled,
    createdAt: rfc3339(account.createdAt),
  };
}

/** An admin of the realm, before its representation: what the list orders by. */
export interface AdminAccountRow {
  readonly id: string;
  readonly createdAt: number;
  readonly enabled: boolean;
  readonly isServiceAccount: boolean;
  readonly grants: Awaited<
    ReturnType<Repositories['adminGrants']['listHeldInRealm']>
  >;
}

/**
 * The realm's admins: every account of the realm that holds a grant not
 * revoked, oldest first, with those grants.
 */
export async function adminAccountRows(
  fastify: FastifyInstance,
  realmId: string,
  tx: AdminTransaction
): Promise<AdminAccountRow[]> {
  const held = await fastify.repositories.adminGrants.listHeldInRealm(
    realmId,
    tx
  );
  const byAccount = new Map<string, AdminAccountRow>();
  for (const entry of held) {
    const row = byAccount.get(entry.grant.userId);
    if (row === undefined) {
      byAccount.set(entry.grant.userId, {
        id: entry.grant.userId,
        createdAt: entry.account.createdAt,
        enabled: entry.account.enabled,
        isServiceAccount: entry.account.isServiceAccount,
        grants: [entry],
      });
    } else {
      byAccount.set(row.id, { ...row, grants: [...row.grants, entry] });
    }
  }
  return [...byAccount.values()].sort((a, b) =>
    a.createdAt !== b.createdAt
      ? a.createdAt - b.createdAt
      : a.id < b.id
        ? -1
        : 1
  );
}

/** {@link adminAccountSchema} of an admin of `realm`. */
export async function adminAccountOf(
  fastify: FastifyInstance,
  realm: AdminCaller['targetRealm'],
  row: AdminAccountRow,
  tx: AdminTransaction
): Promise<AdminAccount> {
  const credentials =
    await fastify.repositories.userCredentials.findProofsByUserId(
      realm.id,
      row.id,
      tx
    );
  const kind = row.isServiceAccount ? 'service_account' : 'human';
  const approver = await loadApprover(
    fastify,
    { realmId: realm.id, accountId: row.id, kind },
    realm,
    { tx }
  );
  // A disabled account approves nothing, as the eligibility reader holds.
  const approvesFrom =
    !row.enabled || approver === undefined
      ? null
      : approvesFromOf(approver.record, Date.now());
  return {
    id: row.id,
    realmId: realm.id,
    kind: row.isServiceAccount ? 'service_account' : 'person',
    enabled: row.enabled,
    createdAt: rfc3339(row.createdAt),
    credentials: credentials
      .map((credential) => ({
        id: credential.id,
        type: credential.providerType,
      }))
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    grants: row.grants.map(({ grant, role }) => ({
      id: grant.id,
      role:
        grant.roleId === null
          ? { builtIn: grant.builtInRole ?? '' }
          : {
              customRoleId: grant.roleId,
              name: role?.name ?? null,
              disabled: role === null || role.disabledAt !== null,
            },
      targetRealmId: grant.targetRealmId,
      createdAt: rfc3339(grant.createdAt),
    })),
    approvesFrom: approvesFrom === null ? null : rfc3339(approvesFrom),
  };
}

/**
 * {@link adminAccountOf} of one account of the realm, read again after a
 * change; `undefined` when it holds no grant not revoked.
 */
export async function adminAccountById(
  fastify: FastifyInstance,
  realm: AdminCaller['targetRealm'],
  accountId: string,
  tx: AdminTransaction
): Promise<AdminAccount | undefined> {
  const rows = await adminAccountRows(fastify, realm.id, tx);
  const row = rows.find(
    (candidate) => candidate.id === accountId.toLowerCase()
  );
  return row === undefined
    ? undefined
    : adminAccountOf(fastify, realm, row, tx);
}
