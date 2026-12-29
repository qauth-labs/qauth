import {
  JWTInvalidError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import {
  PROFILE_FIELD_NAME_PATTERN,
  PROFILE_FIELD_TYPES,
  PROFILE_MAX_FIELDS,
  PROFILE_VALUE_MAX_LENGTH,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import {
  entityTagValue,
  ifMatchAllows,
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireIfMatch,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { accountOperation } from '../../helpers/account-operation-guard';
import {
  profileEntityTag,
  type ProfileOwner,
  readAccountProfile,
  updateAccountProfile,
} from '../../helpers/account-profile';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import { requestRealm } from '../../helpers/request-realm';
import { boundedRecord } from '../../schemas/common';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's profile (#698; ADR-020 fork E and §3, ADR-019 Decision 7):
 * the fields of the realm's user profile schema with the person's values, the
 * groups they belong to, and the change of the fields that are theirs
 * (`helpers/account-profile.ts`).
 *
 *   GET   /profile  — the fields and the groups, with the fields' ETag
 *   PATCH /profile  — change fields (JSON Merge Patch, If-Match)
 *
 * A profile value is no credential and no address, so a change needs no fresh
 * sign-in and takes an act-chain token (ADR-020 §3). It never reaches an
 * identifier, a contact address, a verified attribute or a claim the server
 * sets itself: none of them is a field the person edits.
 */

/** A value, as the contract's `ProfileField.value` states it. */
const valueSchema = z.string().nullable().meta({
  description:
    'The value, or `null` when the field is empty: one line of text, an RFC 3339 full date for `date`, the value of one of `options` for `choice`.',
});

const fieldSchema = z.object({
  name: z
    .string()
    .meta({ description: 'The field’s name in the realm’s profile schema.' }),
  label: z.string(),
  help: z.string().optional(),
  type: z.string().meta({ 'x-extensible-enum': [...PROFILE_FIELD_TYPES] }),
  required: z.boolean(),
  editable: z.boolean().meta({
    description:
      'Whether the person may change it. A field only an admin edits, or one the server verified, is not.',
  }),
  verified: z.boolean().optional().meta({
    description:
      'Whether the server verified the value, such as from a wallet’s credential. The value is then the verified one.',
  }),
  minLength: z.int().optional(),
  maxLength: z.int(),
  format: z
    .string()
    .optional()
    .meta({ 'x-extensible-enum': ['email', 'url'] }),
  min: z
    .string()
    .optional()
    .meta({ description: 'For `date`: the earliest day.' }),
  max: z
    .string()
    .optional()
    .meta({ description: 'For `date`: the latest day.' }),
  options: z
    .array(z.object({ value: z.string(), label: z.string() }))
    .optional(),
  value: valueSchema,
});

/** The profile, as the contract's `Profile` states it. */
const profileSchema = z.object({
  fields: z.array(fieldSchema).meta({
    description:
      'The fields of the realm’s profile schema, in its order. Never an identifier, the contact address or a claim the server sets itself.',
  }),
  groups: z.array(z.object({ id: z.uuid(), name: z.string() })).meta({
    description:
      'The groups the person belongs to, by name, read only: the first 200 of them.',
  }),
});

/**
 * A change, as the contract's `ProfilePatch` states it: a JSON Merge Patch
 * (RFC 7396) of the values, by field name. What a value may be is the field's
 * to say (422, with a reason for each field), so this only bounds it: 255
 * characters are at most 510 UTF-16 code units.
 */
const profilePatchSchema = z.strictObject({
  fields: boundedRecord(
    z.record(
      z.string().regex(PROFILE_FIELD_NAME_PATTERN),
      z
        .string()
        .min(1)
        .max(2 * PROFILE_VALUE_MAX_LENGTH)
        .nullable()
    ),
    PROFILE_MAX_FIELDS
  )
    .optional()
    .meta({
      maxProperties: PROFILE_MAX_FIELDS,
      description:
        'New values by field name; `null` empties a field, and a field left out keeps its value.',
    }),
});

type ProfilePatch = z.infer<typeof profilePatchSchema>;

/** The account the token names. */
function ownerOf(request: FastifyRequest): ProfileOwner {
  return { realmId: requestRealm(request).id, userId: tokenUserIdOf(request) };
}

export function registerAccountProfileRoutes(fastify: FastifyInstance): void {
  const read = accountOperation({
    operationId: 'account.profile.get',
    operationClass: 'read',
    permission: 'profile.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const update = accountOperation({
    operationId: 'account.profile.update',
    operationClass: 'write',
    permission: 'profile.write',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const tags = ['Account API'];

  fastify.get('/profile', {
    preValidation: read.guard,
    schema: {
      description:
        "Read the profile of the token's user: each field of the realm's user profile schema with its rules, its value, whether the person may change it and whether the server verified it, and the groups the person belongs to. The `ETag` covers the fields, not the groups.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...read.schema,
      'x-qauth-errors': [401, 403],
      response: { 200: profileSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const profile = await readAccountProfile(fastify, ownerOf(request));
      return reply.header('ETag', profileEntityTag(profile)).send(profile);
    },
  });

  fastify.patch<{ Body: ProfilePatch }>('/profile', {
    // The token first, then the media type and `If-Match`, all before the
    // body is validated: 401, then 415, then 428, then 400.
    preValidation: [update.guard, requireMergePatch, requireIfMatch],
    schema: {
      description:
        "Change the profile of the token's user with a JSON Merge Patch (RFC 7396) of `fields`. The realm's user profile schema validates each value; a field it does not hold, one an admin edits and one the server verified are refused with 422, which names every refused field at `/fields/<name>` with its `reason`, and nothing is written. An identifier, the contact address and a claim the server sets itself, such as `email` or `sub`, are never fields. `If-Match` must name the profile's current `ETag`: 428 without it, 412 when the fields changed since.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...update.schema,
      'x-qauth-errors': [400, 401, 403, 412, 415, 422, 428],
      consumes: [MERGE_PATCH_MEDIA_TYPE],
      headers: ifMatchHeadersSchema,
      body: profilePatchSchema,
      response: { 200: profileSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const result = await updateAccountProfile(
        fastify,
        request,
        ownerOf(request),
        {
          change: request.body.fields ?? {},
          precondition: (current) =>
            ifMatchAllows(
              request.headers['if-match'],
              entityTagValue(profileEntityTag(current))
            ),
        }
      );
      switch (result.kind) {
        case 'updated':
          return reply
            .header('ETag', profileEntityTag(result.profile))
            .send(result.profile);
        case 'precondition_failed':
          throw new PreconditionFailedError();
        case 'gone':
          // The account ended after the guard read it: its token names nobody now.
          throw new JWTInvalidError('The account no longer exists');
      }
    },
  });
}
