import type { RealmPolicies } from '@qauth-labs/fastify-plugin-realm-policy';
import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  assertedProfileValue,
  DISPLAY_NAME_FIELD,
  isProfileSource,
  isServerSetClaim,
  type ProfileAttributeRow,
  type ProfileChangeError,
  type ProfileEditor,
  type ProfileField,
  profileSourceOf,
  type ProfileValue,
  profileValueOf,
  profileValueProblem,
  type ProfileValueReason,
  validateProfileChange,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';

import { joinedNameOf } from './account-name';
import {
  UnprocessableContentError,
  type UnprocessableField,
} from './api-request-errors';

/**
 * AN ACCOUNT'S PROFILE VALUES (ADR-020 fork E, issue #697): the values of the
 * fields the realm's user profile schema (`userProfile.fields`) names, read
 * and written for an admin's edit (`users.update`) and for the person's own
 * (the `profile` step of a sign-in, #1506, and the account API's profile,
 * #698), through one check of a value (`validateProfileChange` of
 * `@qauth-labs/shared-user-profile`), which the consoles call too.
 *
 * A value is one `user_attributes` row under the field's name, unverified:
 * `self_reported` when the person last edited it, `admin_reported` when an
 * admin did, `imported` when `db:import-users` brought it and nobody edited it
 * since (#1343). Each side edits only the fields the schema gives it, so an
 * admin never edits a field the person edits, nor the person one an admin
 * edits. A write keeps one row of the three sources per field
 * (`user_attributes_set_profile_value`, migration 0123), and claim resolution
 * reads only verified rows: a value reaches a token only through an
 * attribute mapper the realm attaches (#703, `token-claims.ts`), but for the
 * person's display name, the field `name`, which is the `name` claim (#1094,
 * `profile-claims.ts`). Removing a field
 * from the schema deletes nothing: its rows stay, unread, and a field added
 * again under the name reads them.
 *
 * `admin` holds EXECUTE on that function for an admin's edit, `web` for the
 * person's own at a sign-in or a registration (the `profile` step, #1506,
 * `profile-step.ts`), and `api` for the person's own through the account API
 * (#698, `account-profile.ts`).
 */

type ProfileServer = Pick<FastifyInstance, 'repositories' | 'policyStore'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['userAttributes']['setProfileValue']
>[5];

/** The message of a profile change the schema refuses. */
export const PROFILE_CHANGE_REFUSED_MESSAGE =
  'The profile change is not valid.';

/** What each refusal of a value says, after the member's path. */
const REASON_TEXT: Readonly<Record<ProfileValueReason, string>> = {
  required: 'is required',
  unknown: 'is not a field of the realm’s profile schema',
  read_only: 'is not this editor’s to change',
  too_short: 'is shorter than the field’s validator allows',
  too_long: 'is longer than the field allows',
  invalid_format: 'is not in the format the field takes',
  not_allowed: 'is not a value the field allows',
};

/** A field of the realm's schema, as the stored policies hold it. */
export type RealmProfileField = RealmPolicies['userProfile']['fields'][number];

/** A field of the realm's schema with its value on one account. */
export type AccountProfileField<F extends ProfileField = RealmProfileField> =
  F & ProfileValue;

/**
 * The realm's user profile schema: its fields, in the order a form shows
 * them. A realm with no stored policies has none.
 *
 * @throws PolicyValidationError when the stored policies are not valid
 */
export async function profileFieldsOf(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  tx?: Transaction
): Promise<readonly RealmProfileField[]> {
  const snapshot = await server.policyStore.get(realmId, tx);
  return snapshot?.policies.userProfile.fields ?? [];
}

/**
 * Of an account's attribute rows, those that may hold a profile value: a
 * profile source's rows under a name no server-set claim takes. The address
 * a person registers is a `self_reported` row of `email`, which is the
 * address's, not a profile value.
 */
export function profileRowsOf(
  rows: readonly ProfileAttributeRow[]
): ProfileAttributeRow[] {
  return rows.filter(
    (row) => isProfileSource(row.source) && !isServerSetClaim(row.key)
  );
}

/** Each field of the schema with its value among an account's attribute rows. */
export function accountProfileOf<F extends ProfileField>(
  fields: readonly F[],
  rows: readonly ProfileAttributeRow[]
): AccountProfileField<F>[] {
  return fields.map((field) => ({ ...field, ...profileValueOf(field, rows) }));
}

/**
 * The value of each of `fields` the person has, by name, as their own screens
 * show it (the `profile` step, the account API's profile): the field's own
 * value ({@link profileValueOf}). The display name is the one apps are told
 * (#1094, `displayNameOf`): the word of the field's editor, and while there is
 * none the first and last name an admin or an import gave the account, where
 * the field takes it. So the person sees that name, may replace it, and is
 * asked for one exactly when apps get none. A field with no value is absent.
 */
export async function personalValuesOf(
  server: Pick<FastifyInstance, 'repositories'>,
  account: { readonly realmId: string; readonly userId: string },
  fields: readonly ProfileField[],
  rows: readonly ProfileAttributeRow[],
  tx?: Transaction
): Promise<Readonly<Record<string, string>>> {
  const values: [string, string][] = [];
  for (const field of fields) {
    const isName = field.name === DISPLAY_NAME_FIELD;
    const value = isName
      ? assertedProfileValue(field, rows)
      : profileValueOf(field, rows).value;
    if (typeof value === 'string') {
      values.push([field.name, value]);
    } else if (isName) {
      const user = await server.repositories.users.findById(
        account.realmId,
        account.userId,
        tx
      );
      const given = user === undefined ? undefined : joinedNameOf(user);
      if (
        given !== undefined &&
        profileValueProblem(field, given) === undefined
      ) {
        values.push([field.name, given]);
      }
    }
  }
  return Object.fromEntries(values);
}

/** A JSON Pointer segment (RFC 6901). */
const pointerSegment = (segment: string) =>
  segment.replaceAll('~', '~0').replaceAll('/', '~1');

/**
 * A refused profile change as the `unprocessable_content` problem document
 * (422) names it: one field for each refused member, at `/<member>/<name>`,
 * with its `reason`. `member` is the member of the request body that holds
 * the values: the admin API's `profile`, the account API's `fields`.
 */
export function profileChangeRefusal(
  errors: readonly ProfileChangeError[],
  member: 'profile' | 'fields' = 'profile'
): UnprocessableContentError {
  return new UnprocessableContentError(
    errors.map((error): UnprocessableField => ({
      pointer: `/${member}/${pointerSegment(error.field)}`,
      message: `${member}.${error.field} ${REASON_TEXT[error.reason]}`,
      reason: error.reason,
    })),
    PROFILE_CHANGE_REFUSED_MESSAGE
  );
}

/**
 * Write a change of the account's profile values as `editor`: a member sets
 * the field's value, `null` or an empty string empties it, and an absent
 * field keeps its own. Every member is checked against the realm's schema
 * first, and nothing is written unless every one passes. A value the field
 * already holds is not written again. Each written value goes under the
 * editor's source, unverified, and the field's rows of the other profile
 * sources go.
 *
 * @returns the names of the fields whose value changed
 * @throws UnprocessableContentError naming each refused member: a field the
 *   schema does not hold, one the schema gives the other editor, or a value
 *   the field's type or validators refuse
 * @throws NotFoundError when the realm holds no such person's account
 */
export async function changeProfile(
  server: ProfileServer,
  input: {
    readonly realmId: string;
    readonly userId: string;
    readonly editor: ProfileEditor;
    readonly change: Readonly<Record<string, unknown>>;
    readonly tx: Transaction;
  }
): Promise<readonly string[]> {
  const { realmId, userId, editor, change, tx } = input;
  if (Object.keys(change).length === 0) return [];
  const fields = await profileFieldsOf(server, realmId, tx);
  const { values, errors } = validateProfileChange(fields, change, editor);
  if (errors.length > 0) throw profileChangeRefusal(errors);
  const rows = await server.repositories.userAttributes.listForAccount(
    realmId,
    userId,
    tx
  );
  const changed = await writeProfileValues(server, {
    realmId,
    userId,
    editor,
    fields,
    values,
    rows,
    tx,
  });
  if (changed === null) throw new NotFoundError('User', userId);
  return changed;
}

/**
 * Write profile values their caller checked ({@link changeProfile}, the
 * `profile` step), in its transaction: each under the editor's source,
 * unverified, `null` emptying the field. A value the field already holds as
 * its editor's word is not written again; the same text the other editor wrote
 * before the realm gave the field to this one is, since no token says it until
 * then (`assertedProfileValue`).
 *
 * @returns the names of the fields whose value changed, or `null` when the
 *   realm holds no such person's account
 */
export async function writeProfileValues(
  server: Pick<FastifyInstance, 'repositories'>,
  input: {
    readonly realmId: string;
    readonly userId: string;
    readonly editor: ProfileEditor;
    readonly fields: readonly ProfileField[];
    readonly values: Readonly<Record<string, string | null>>;
    /** The account's attribute rows, read in the same transaction. */
    readonly rows: readonly ProfileAttributeRow[];
    readonly tx: Transaction;
  }
): Promise<readonly string[] | null> {
  const { realmId, userId, editor, fields, values, rows, tx } = input;
  const byName = new Map(fields.map((field) => [field.name, field]));
  const source = profileSourceOf(editor);
  const changed: string[] = [];
  for (const [name, value] of Object.entries(values)) {
    const field = byName.get(name);
    if (field === undefined) continue;
    const held =
      value === null
        ? profileValueOf(field, rows).value
        : assertedProfileValue(field, rows);
    if (held === value) continue;
    const written = await server.repositories.userAttributes.setProfileValue(
      realmId,
      userId,
      name,
      source,
      value,
      tx
    );
    if (!written) return null;
    changed.push(name);
  }
  return changed;
}
