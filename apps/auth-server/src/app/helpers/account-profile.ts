import {
  DISPLAY_NAME_FIELD,
  maxLengthOf,
  optionsOf,
  type ProfileField,
  validateProfileChange,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { entityTagOf } from '../api-conventions/conditional-requests';
import { trustedAttributeOf } from './trusted-attributes';
import { emitUserEvent } from './user-events';
import {
  personalValuesOf,
  profileChangeRefusal,
  profileFieldsOf,
  writeProfileValues,
} from './user-profile';

/**
 * A PERSON'S OWN PROFILE THROUGH THE ACCOUNT API (#698; ADR-020 fork E and §3,
 * ADR-019 Decision 7): the fields of the realm's user profile schema with the
 * account's values, the groups it belongs to, and the person's change of the
 * fields that are theirs.
 *
 * The person reads every field of the schema: their own data, whoever edits
 * it. What they may change is a field the schema gives the person
 * (`editor: user`) whose value the server has not verified:
 *
 * - An identifier, a contact address and a claim the server sets itself
 *   (`sub`, `email`, `email_verified` and the others of ADR-020 fork E) are no
 *   field of any schema: the realm policy refuses their names, and so do the
 *   check below and the database function that writes a value. A change of one
 *   is refused as a field the schema does not hold (`unknown`).
 * - A verified attribute (a wallet credential's claim under a field's name)
 *   is shown as the field's value, read only, while it stands
 *   (`trusted-attributes.ts`). A change of it is refused (`read_only`), and no
 *   write here touches its row. The display name is the exception (#1094): it
 *   shows what apps are told, which is never a credential's.
 *
 * A changed value is the person's own word: a `self_reported` row, unverified
 * (`writeProfileValues`). It matches no account and is no identifier; it
 * reaches a token only through an attribute mapper the realm attaches (#703),
 * but for the person's display name, the field `name`, which the next ID token
 * and userinfo response carry as the `name` claim (#1094).
 * The change is recorded as `user.profile_changed`, in its transaction: which
 * fields, through which app, and who acted for the person when a delegated
 * token made it. Never a value.
 */

type ProfileServer = FastifyInstance;
type Transaction = Parameters<
  FastifyInstance['repositories']['userAttributes']['setProfileValue']
>[5];

/** The account the token names, in the request's realm. */
export interface ProfileOwner {
  readonly realmId: string;
  readonly userId: string;
}

/** The most groups a profile shows: the contract's `Profile.groups` holds 200. */
export const PROFILE_MAX_GROUPS = 200;

/** One field, as the contract's `ProfileField` states it. */
export interface AccountProfileFieldView {
  readonly name: string;
  readonly label: string;
  readonly help?: string;
  readonly type: ProfileField['type'];
  readonly required: boolean;
  readonly editable: boolean;
  readonly verified: boolean;
  readonly minLength?: number;
  readonly maxLength: number;
  readonly format?: 'email' | 'url';
  readonly min?: string;
  readonly max?: string;
  readonly options?: { readonly value: string; readonly label: string }[];
  readonly value: string | null;
}

/** The person's profile, as the contract's `Profile` states it. */
export interface AccountProfileView {
  readonly fields: AccountProfileFieldView[];
  readonly groups: { readonly id: string; readonly name: string }[];
}

/** The rules a form shows beside the field and checks before it sends: the validators, flattened. */
function rulesOf(
  field: ProfileField
): Pick<
  AccountProfileFieldView,
  'minLength' | 'format' | 'min' | 'max' | 'options'
> {
  if (field.type === 'choice') {
    return {
      options: optionsOf(field).map(({ value, label }) => ({ value, label })),
    };
  }
  let rules: ReturnType<typeof rulesOf> = {};
  for (const validator of field.validators) {
    if (validator.kind === 'length') {
      if (validator.min > 0) rules = { ...rules, minLength: validator.min };
    } else if (validator.kind === 'email' || validator.kind === 'url') {
      rules = { ...rules, format: validator.kind };
    } else if (validator.kind === 'dateRange') {
      rules = {
        ...rules,
        ...(validator.min === null ? {} : { min: validator.min }),
        ...(validator.max === null ? {} : { max: validator.max }),
      };
    }
  }
  return rules;
}

/**
 * A field in the API's representation. `verified` is the value the server
 * verified, when one stands: it is then the field's value, and nobody edits it
 * here. The members have a fixed order: the `ETag` is their JSON's.
 */
export function profileFieldView(
  field: ProfileField,
  value: string | null,
  verified: string | undefined
): AccountProfileFieldView {
  return {
    name: field.name,
    label: field.label,
    ...(field.help === null ? {} : { help: field.help }),
    type: field.type,
    required: field.required,
    editable: field.editor === 'user' && verified === undefined,
    verified: verified !== undefined,
    maxLength: maxLengthOf(field),
    ...rulesOf(field),
    value: verified ?? value,
  };
}

/** What a read of the profile found, for the answer and for a change under the same lock. */
interface ProfileState {
  readonly fields: readonly ProfileField[];
  readonly rows: Awaited<
    ReturnType<
      FastifyInstance['repositories']['userAttributes']['listForAccount']
    >
  >;
  readonly view: AccountProfileFieldView[];
}

/** The schema's fields with the account's values. */
async function readFields(
  server: ProfileServer,
  { realmId, userId }: ProfileOwner,
  tx?: Transaction
): Promise<ProfileState> {
  const fields = await profileFieldsOf(server, realmId, tx);
  const rows =
    fields.length === 0
      ? []
      : await server.repositories.userAttributes.listForAccount(
          realmId,
          userId,
          tx
        );
  const values = await personalValuesOf(
    server,
    { realmId, userId },
    fields,
    rows,
    tx
  );
  const view: AccountProfileFieldView[] = [];
  for (const field of fields) {
    // Asked only where a verified row is there: few accounts hold one. Never
    // for the display name (#1094): apps are told the person's own word, not a
    // credential's (`displayNameOf`), so that word is what the person sees here
    // and may change.
    const verified =
      field.name !== DISPLAY_NAME_FIELD &&
      rows.some((row) => row.key === field.name && row.verified)
        ? await trustedAttributeOf(
            server,
            { id: userId, realmId },
            field.name,
            tx
          )
        : undefined;
    // Own members only: a field may be named `constructor`.
    const value = Object.hasOwn(values, field.name)
      ? (values[field.name] ?? null)
      : null;
    view.push(profileFieldView(field, value, verified));
  }
  return { fields, rows, view };
}

/** The person's profile: each field of the realm's schema, in its order, and their groups. */
export async function readAccountProfile(
  server: ProfileServer,
  owner: ProfileOwner,
  tx?: Transaction
): Promise<AccountProfileView> {
  const { view } = await readFields(server, owner, tx);
  return { fields: view, groups: await groupsOf(server, owner, tx) };
}

function groupsOf(
  server: ProfileServer,
  { realmId, userId }: ProfileOwner,
  tx?: Transaction
) {
  return server.repositories.groups.listOfAccount(
    realmId,
    userId,
    PROFILE_MAX_GROUPS,
    tx
  );
}

/**
 * The profile's `ETag`: the strong tag of its fields. The groups are left
 * out: a change never touches them, and an admin who adds the person to one
 * would otherwise make the edit in front of them stale.
 */
export function profileEntityTag(
  profile: Pick<AccountProfileView, 'fields'>
): string {
  return entityTagOf(profile.fields);
}

/** What became of a change of the profile. */
export type ProfileUpdateResult =
  | { readonly kind: 'updated'; readonly profile: AccountProfileView }
  | { readonly kind: 'precondition_failed' }
  /** The account was deleted since the token was checked. */
  | { readonly kind: 'gone' };

/**
 * Change the person's own fields: a member of `change` sets the field's
 * value, `null` empties it, an absent field keeps its own. The account's row
 * is locked first, as for an admin's edit, so no other change lands between
 * the version `precondition` compares and the write. Every member is checked
 * before anything is written, and one refused member refuses them all. A
 * change that changes a value records its event with it.
 *
 * @param request - the request that asks for the change, whose client and act
 *   chain the event names
 * @throws UnprocessableContentError naming each refused member at
 *   `/fields/<name>`: a field the schema does not hold, one the person does not
 *   edit, one the server verified, or a value the field refuses
 */
export async function updateAccountProfile(
  server: ProfileServer,
  request: FastifyRequest,
  owner: ProfileOwner,
  input: {
    readonly change: Readonly<Record<string, string | null>>;
    readonly precondition: (
      current: Pick<AccountProfileView, 'fields'>
    ) => boolean;
  }
): Promise<ProfileUpdateResult> {
  const { realmId, userId } = owner;
  return server.db.transaction(async (tx): Promise<ProfileUpdateResult> => {
    if (
      !(await server.repositories.userCredentials.lockUser(realmId, userId, tx))
    ) {
      return { kind: 'gone' };
    }
    const { fields, rows, view } = await readFields(server, owner, tx);
    if (!input.precondition({ fields: view }))
      return { kind: 'precondition_failed' };

    // A verified field is nobody's to edit here, whoever the schema names.
    const verified = new Set(
      view.filter((field) => field.verified).map((field) => field.name)
    );
    const editable = fields.map((field) =>
      verified.has(field.name) ? { ...field, editor: 'admin' as const } : field
    );
    const { values, errors } = validateProfileChange(
      editable,
      input.change,
      'user'
    );
    if (errors.length > 0) throw profileChangeRefusal(errors, 'fields');

    const changed = await writeProfileValues(server, {
      realmId,
      userId,
      editor: 'user',
      fields,
      values,
      rows,
      tx,
    });
    if (changed === null) return { kind: 'gone' };
    if (changed.length > 0) {
      const token = request.jwtPayload;
      await emitUserEvent(
        request,
        'urn:qauth:event:user.profile_changed:v1-rc.0',
        { fields: [...changed] },
        {
          tx,
          realmId,
          userId,
          clientId: token?.clientId ?? null,
          actor: 'user',
          ...(token?.act === undefined ? {} : { act: token.act }),
        }
      );
    }
    return {
      kind: 'updated',
      profile: await readAccountProfile(server, owner, tx),
    };
  });
}
