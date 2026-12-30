import type {
  AccountProfileForm,
  AccountProfiles,
  ProfileSaveOutcome,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  DISPLAY_NAME_FIELD,
  isDisplayText,
  isProfileSource,
  maxLengthOf,
  missingRequiredFields,
  optionsOf,
  PROFILE_MAX_FIELDS,
  PROFILE_VALUE_MAX_LENGTH,
  type ProfileField,
  profileValueProblem,
  validateProfileForm,
} from '@qauth-labs/shared-user-profile';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  type InteractionPersonalData,
  type InteractionStep,
  PROFILE_STEP,
} from './interaction-record';
import { signInNotBefore } from './password-reset';
import { emitUserEvent } from './user-events';
import {
  personalValuesOf,
  profileFieldsOf,
  writeProfileValues,
} from './user-profile';

/**
 * THE `profile` STEP (#1506; ADR-020 fork E, §3 and its appendix's "Profile
 * completion"; `graphs/flows/core/profile-completion/flow.yaml`): the person
 * gives the fields of the realm's user profile schema that are theirs to
 * edit, last in a sign-in or a registration. The sign-in engine decides when
 * it is asked (`AccountProfiles` in `interaction-engines.ts`); this module
 * reads the schema and the account's values, and stores the answer.
 *
 * An accepted value is the person's own word: a `self_reported` row,
 * unverified (`writeProfileValues`). It names the account the round proved or
 * created and no other, whatever it says.
 *
 * What the interaction keeps of the step is why it is asked and, after a
 * refused answer, the refused fields and what the person typed. The fields
 * and the known values are read again by every read of the step: a realm's
 * schema may be larger than the record allows, and a page read again shows
 * the schema as it is.
 */

type ProfileStepServer = Pick<FastifyInstance, 'policyStore' | 'repositories'>;
type AttributeRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['userAttributes']['listForAccount']
  >
>[number];
type FormField = AccountProfileForm['fields'][number];

/** The fields of a schema the person edits, in its order. */
const personalFields = <F extends ProfileField>(fields: readonly F[]): F[] =>
  fields.filter((field) => field.editor === 'user');

/** A field as the step carries it. */
export function profileFormField(field: ProfileField): FormField {
  const { name, label, help, type, required } = field;
  const common = {
    name,
    label,
    ...(help === null ? {} : { help }),
    type,
    required,
  };
  if (type === 'choice') {
    return {
      ...common,
      options: optionsOf(field).map((option) => ({
        value: option.value,
        label: option.label,
      })),
    };
  }
  let bounds: Partial<FormField> =
    type === 'text' ? { max_length: maxLengthOf(field) } : {};
  for (const validator of field.validators) {
    if (validator.kind === 'length') {
      bounds = { ...bounds, min_length: validator.min };
    } else if (validator.kind === 'email' || validator.kind === 'url') {
      bounds = { ...bounds, format: validator.kind };
    } else if (validator.kind === 'dateRange') {
      bounds = {
        ...bounds,
        ...(validator.min === null ? {} : { min: validator.min }),
        ...(validator.max === null ? {} : { max: validator.max }),
      };
    }
  }
  return { ...common, ...bounds };
}

/**
 * What the form starts with: the account's own values and, for a field with
 * none, what a sign-in method said of the person under the field's name (an
 * upstream provider's claim, #713), when the field takes it and it has not
 * expired. Such a value is only shown: it is the account's once the person
 * sends the form with it.
 */
function knownValues(
  fields: readonly ProfileField[],
  own: Readonly<Record<string, string>>,
  rows: readonly AttributeRow[],
  now: number
): Record<string, string> {
  const values: [string, string][] = [];
  for (const field of fields) {
    const value = Object.hasOwn(own, field.name)
      ? own[field.name]
      : rows.find(
          (row) =>
            row.key === field.name &&
            !isProfileSource(row.source) &&
            (row.expiresAt === null || row.expiresAt > now) &&
            profileValueProblem(field, row.value) === undefined
        )?.value;
    if (isDisplayText(value, PROFILE_VALUE_MAX_LENGTH))
      values.push([field.name, value]);
  }
  return Object.fromEntries(values);
}

/** The person's profile details of an account, as the step shows them. */
export async function readProfileForm(
  server: ProfileStepServer,
  realmId: string,
  userId: string
): Promise<AccountProfileForm> {
  const fields = personalFields(await profileFieldsOf(server, realmId));
  if (fields.length === 0) return { fields: [], values: {}, incomplete: false };
  const rows = await server.repositories.userAttributes.listForAccount(
    realmId,
    userId
  );
  const own = await personalValuesOf(server, { realmId, userId }, fields, rows);
  return {
    fields: fields.map(profileFormField),
    values: knownValues(fields, own, rows, Date.now()),
    incomplete: missingRequiredFields(fields, own, 'user').length > 0,
  };
}

/**
 * Whether the realm's profile schema has a field the person edits: an admin
 * may ask for `complete_profile` only then (#1506). With `tx`, the policies
 * are read in that transaction.
 */
export async function asksProfileOfPeople(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  tx?: Parameters<typeof profileFieldsOf>[2]
): Promise<boolean> {
  return personalFields(await profileFieldsOf(server, realmId, tx)).length > 0;
}

/**
 * The sign-in engine's port of the profile details, over the realm's schema
 * and the account's rows. An answer that changes a value records
 * `user.profile_changed` with it (#1094), in its transaction, as a change
 * through the account API does: which fields, never a value.
 *
 * @param requestOf - the request the round answers, which the event names
 */
export function createServerAccountProfiles(
  server: ProfileStepServer & Pick<FastifyInstance, 'db'>,
  { requestOf }: { readonly requestOf: () => FastifyRequest | undefined }
): AccountProfiles {
  return Object.freeze({
    read: ({
      realmId,
      userId,
    }: {
      readonly realmId: string;
      readonly userId: string;
    }) => readProfileForm(server, realmId, userId),
    required: async ({ realmId }: { readonly realmId: string }) =>
      personalFields(await profileFieldsOf(server, realmId)).some(
        (field) => field.required
      ),
    // Checked and written in one transaction, against the schema and the rows
    // it reads: nothing is stored unless every value passes.
    save: ({
      realmId,
      userId,
      values: form,
    }: Parameters<AccountProfiles['save']>[0]) =>
      server.db.transaction(async (tx): Promise<ProfileSaveOutcome> => {
        const fields = await profileFieldsOf(server, realmId, tx);
        const rows = await server.repositories.userAttributes.listForAccount(
          realmId,
          userId,
          tx
        );
        const own = await personalValuesOf(
          server,
          { realmId, userId },
          personalFields(fields),
          rows,
          tx
        );
        const { values, errors } = validateProfileForm(
          fields,
          own,
          form,
          'user'
        );
        if (errors.length > 0) {
          return {
            kind: 'rejected',
            // An answer may name as many unknown fields as the schema has
            // required ones it left out; the step carries one schema's worth.
            rejected: errors
              .slice(0, PROFILE_MAX_FIELDS)
              .map(({ field, reason }) => ({ field, code: reason })),
          };
        }
        const written = await writeProfileValues(server, {
          realmId,
          userId,
          editor: 'user',
          fields,
          // The form starts with the name an admin gave (`readProfileForm`):
          // sent back as it was, it stays the admin's, and nothing changed.
          values: Object.fromEntries(
            Object.entries(values).filter(
              ([name, value]) =>
                name !== DISPLAY_NAME_FIELD || value !== own[name]
            )
          ),
          rows,
          tx,
        });
        if (written === null) return { kind: 'gone' };
        if (written.length > 0) {
          const request = requestOf();
          if (request === undefined) {
            throw new Error(
              'profile details answered outside the request that carries them'
            );
          }
          await emitUserEvent(
            request,
            'urn:qauth:event:user.profile_changed:v1-rc.0',
            { fields: [...written] },
            { tx, realmId, userId, actor: 'user' }
          );
        }
        return { kind: 'saved' };
      }),
  });
}

/**
 * A step as its page reads it: the `profile` step with the realm's fields as
 * they are now, any other as it is kept. No value of the account is in it.
 */
export async function shownProfileStep(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  step: InteractionStep
): Promise<InteractionStep> {
  if (step.name !== PROFILE_STEP) return step;
  const fields = personalFields(await profileFieldsOf(server, realmId)).map(
    profileFormField
  );
  return { ...step, params: { ...step.params, fields } };
}

/**
 * Whether the account a sign-in proved still takes that sign-in: it exists,
 * is enabled, and neither its password was reset or changed nor a factor of
 * it was removed since the sign-in began (`signInNotBefore`). The engine ends
 * a round on the same three; a read of the step runs no round, so it asks
 * here before it shows what the account holds.
 */
export async function signInStands(
  server: FastifyInstance,
  realmId: string,
  signIn: {
    readonly subject: string;
    readonly createdAt: number;
    /** The cutoff the sign-in's own password update wrote, which does not end it. */
    readonly ownPasswordChange?: number;
  }
): Promise<boolean> {
  const [user, notBefore] = await Promise.all([
    server.repositories.users.findById(realmId, signIn.subject),
    signInNotBefore(server, realmId, signIn.subject, signIn.ownPasswordChange),
  ]);
  return (
    user?.enabled === true &&
    (notBefore === null || signIn.createdAt > notBefore)
  );
}

/**
 * The step's personal data, for the browser that holds the interaction: what
 * the person typed when their last answer was refused and the interaction
 * kept it, else the values known of the account.
 */
export async function profileStepPersonal(
  server: ProfileStepServer,
  realmId: string,
  userId: string,
  kept: InteractionPersonalData
): Promise<InteractionPersonalData> {
  if (kept['values'] !== undefined) return kept;
  return {
    ...kept,
    values: (await readProfileForm(server, realmId, userId)).values,
  };
}
