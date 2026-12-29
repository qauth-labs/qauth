import {
  groupAttributesSchema,
  groupNameSchema,
  roleDescriptionSchema,
  roleNameSchema,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';

/**
 * How the admin API shows a realm's roles and groups (ADR-020 §2 D, #1324),
 * and what an account holds.
 *
 * A role is a realm role (`client_id` null) or a client role, which names the
 * `client_id` of a client of the realm. A group is flat: it names no other
 * group. Neither holds another role: there are no composite roles. A role's
 * or a group's `version` is its `ETag`.
 */

const isoTime = z.iso.datetime();

/** A role of a realm. One instance, so the document holds it once. */
export const adminRoleSchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The id the admin API names the role by.' }),
    name: z.string().meta({
      description:
        'The role’s name: unique among the realm roles of the realm, or among the roles of its client. A mapper (#703) carries it into a token as a claim value.',
    }),
    description: z.string().nullable().meta({
      description: 'What the role is for, shown to admins; never in a token.',
    }),
    client_id: z.string().nullable().meta({
      description:
        'The client_id of a client role’s client, a client of the realm; null for a realm role. It never changes: deleting the client deletes its roles.',
    }),
    version: z
      .int()
      .min(1)
      .meta({ description: 'Raised by one with every change: its ETag.' }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminRealmRole' });

export type AdminRole = z.infer<typeof adminRoleSchema>;

/** A role as a group or an account lists it: no timestamps. */
export const adminRoleReferenceSchema = z
  .object({
    id: z.uuid(),
    name: z.string(),
    client_id: z.string().nullable().meta({
      description:
        'The client_id of a client role’s client; null for a realm role.',
    }),
  })
  .meta({ id: 'AdminRealmRoleReference' });

export type AdminRoleReference = z.infer<typeof adminRoleReferenceSchema>;

/** A group of a realm, with the roles it carries. */
export const adminGroupSchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The id the admin API names the group by.' }),
    name: z
      .string()
      .meta({ description: 'The group’s name, unique in the realm.' }),
    description: z.string().nullable().meta({
      description: 'What the group is for, shown to admins; never in a token.',
    }),
    attributes: z.record(z.string(), z.string()).meta({
      description:
        'Each a name and one string, at most 20. A mapper (#703) may carry one into the tokens of the group’s members.',
    }),
    default: z.boolean().meta({
      description:
        'Whether every account created in the realm joins the group as it is created: by sign-up, an upstream or wallet sign-in, an admin’s invitation or an import. Accounts that exist already do not, nor does a service account’s, whose roles an operator grants it alone.',
    }),
    roles: z.array(adminRoleReferenceSchema).meta({
      description:
        'The roles the group carries, which every member holds: realm roles first, then client roles by client_id, each by name.',
    }),
    version: z.int().min(1).meta({
      description:
        'Raised by one with every change of the group: its name, description, attributes, default flag, and the roles it carries (a role it carries deleted too); not by a change of its members. Its ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminGroup' });

export type AdminGroup = z.infer<typeof adminGroupSchema>;

/** An account of a group. */
export const adminGroupMemberSchema = z
  .object({
    userId: z.uuid().meta({ description: 'The account’s id.' }),
    addedAt: isoTime.meta({ description: 'When it joined the group.' }),
  })
  .meta({ id: 'AdminGroupMember' });

export type AdminGroupMember = z.infer<typeof adminGroupMemberSchema>;

/** A role an account holds, and where from. */
export const adminHeldRoleSchema = adminRoleReferenceSchema
  .extend({
    direct: z
      .boolean()
      .meta({ description: 'Whether the account holds it directly.' }),
    groups: z.array(z.uuid()).meta({
      description:
        'The ids of the account’s groups that carry it, in id order.',
    }),
  })
  .meta({ id: 'AdminHeldRole' });

/** What an account holds: its groups, and its roles, directly or through them. */
export const adminAccountAccessSchema = z
  .object({
    groups: z
      .array(
        z.object({
          id: z.uuid(),
          name: z.string(),
          attributes: z.record(z.string(), z.string()),
        })
      )
      .meta({ description: 'The groups the account belongs to, by name.' }),
    roles: z.array(adminHeldRoleSchema).meta({
      description:
        'Every role the account holds, directly or through a group, once each: realm roles first, then client roles by client_id, each by name. What a mapper (#703) builds its claims from.',
    }),
  })
  .meta({ id: 'AdminAccountAccess' });

export type AdminAccountAccess = z.infer<typeof adminAccountAccessSchema>;

/** A role as the repository answers it. */
export type RoleRecord = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['roles']['findById']>>
>;

/** A group as the repository answers it. */
export type GroupRecord = NonNullable<
  Awaited<ReturnType<FastifyInstance['repositories']['groups']['findById']>>
>;

/** A role as the admin API shows it. */
export function adminRoleOf(row: RoleRecord): AdminRole {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    client_id: row.clientId,
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/** A role as a group or an account lists it. */
export function adminRoleReferenceOf(
  row: Pick<RoleRecord, 'id' | 'name' | 'clientId'>
): AdminRoleReference {
  return { id: row.id, name: row.name, client_id: row.clientId };
}

/** A group as the admin API shows it, with the roles it carries. */
export function adminGroupOf(
  row: GroupRecord,
  roles: readonly RoleRecord[]
): AdminGroup {
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    attributes: { ...row.attributes },
    default: row.isDefault,
    roles: roles.map(adminRoleReferenceOf),
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/** The `ETag` of a role or a group: its version. */
export const etagOf = (resource: { readonly version: number }): string =>
  `"${resource.version}"`;

/** The body of a role's creation. One instance, so the document holds it once. */
export const roleCreateBodySchema = z
  .strictObject({
    name: roleNameSchema,
    description: roleDescriptionSchema.optional(),
    client_id: z.string().min(1).max(255).optional().meta({
      description:
        'The client_id of a client of the realm the operator manages, for a client role; left out for a realm role. A client the realm does not hold, or one no realm file names (a developer’s, a self-registered or CIMD client, the system client, a service account’s), is 422.',
    }),
  })
  .meta({ id: 'AdminRealmRoleCreateRequest' });

/**
 * The body of a role's change: a JSON Merge Patch (RFC 7396) of its name and
 * description; `null` removes the description. Its client never changes.
 */
export const rolePatchBodySchema = z
  .strictObject({
    name: roleNameSchema.optional(),
    description: roleDescriptionSchema.nullable().optional(),
  })
  .meta({ id: 'AdminRealmRolePatch' });

/** The body of a group's creation. */
export const groupCreateBodySchema = z
  .strictObject({
    name: groupNameSchema,
    description: roleDescriptionSchema.optional(),
    attributes: groupAttributesSchema.optional(),
    default: z.boolean().optional(),
  })
  .meta({ id: 'AdminGroupCreateRequest' });

/**
 * The body of a group's change: a JSON Merge Patch (RFC 7396) of its name,
 * description, attributes and default flag. `attributes` replaces the stored
 * set whole; `null` removes the description, or every attribute.
 */
export const groupPatchBodySchema = z
  .strictObject({
    name: groupNameSchema.optional(),
    description: roleDescriptionSchema.nullable().optional(),
    attributes: groupAttributesSchema.nullable().optional(),
    default: z.boolean().optional(),
  })
  .meta({ id: 'AdminGroupPatch' });

/**
 * `If-Match` on an assignment, which reads its state from more than one row:
 * the state's version, or `*` for its state as it is. The approval binds the
 * state it was filed against either way.
 */
export const stateIfMatchHeaders = z.looseObject({
  'if-match': z.string().meta({
    description:
      'The version of the state the call acts on, or * for its state as it is: the approval binds the state it was filed against either way.',
  }),
});

/** A JSON value, as an audit row's change holds it. */
type AuditJsonValue =
  | string
  | number
  | boolean
  | null
  | AuditJsonValue[]
  | AuditJson;

/** A JSON object, as an audit row's change holds it. */
export type AuditJson = { [member: string]: AuditJsonValue };

/**
 * A state as the audit row records it: its JSON, a plain copy. The states
 * here hold only strings, numbers, booleans, `null`, arrays and objects.
 */
export function auditJson(value: object): AuditJson {
  return JSON.parse(JSON.stringify(value)) as AuditJson;
}
