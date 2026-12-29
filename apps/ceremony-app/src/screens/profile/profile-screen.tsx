import type {
  Interaction,
  ProfileParams,
} from '@qauth-labs/shared-interaction-client';
import { Button, FormField, Heading, Input, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { AnswerAlerts, StepError } from '../sign-in/parts';
import { PROFILE_STEP } from './steps';

/** One field of the realm's profile schema, as the read describes it. */
type Field = ProfileParams['fields'][number];
/** One refused field, and why. */
type Rejected = NonNullable<ProfileParams['rejected']>[number];

/**
 * The person's profile details (#1506; ADR-020 fork E, §3 and its appendix's
 * "Profile completion"): the fields of the realm's user profile schema that
 * the person edits, asked for last. Sign-up, the first sign-in through an
 * upstream provider, an admin's `complete_profile` and a required field with
 * no value share it; the read's `purpose` says which, and the page why.
 *
 * Each field is what its type asks for: a line of text, a date, or a native
 * list of the realm's options. An optional one says so and may stay empty.
 * The realm's label and help text are text it wrote, shown as text.
 *
 * The page never holds a value on the server: what the account has, or what
 * the provider sent, is personal data, which the page's script fills in from
 * the personal read (`enhance/profile.js`). Without JavaScript the form comes
 * empty and says so; a field left empty keeps the value it has. So the browser
 * holds a required field to a value only where the account can have none yet,
 * a new one's; everywhere else the server says which it lacks.
 *
 * A refused answer (`profile_rejected`) stored nothing. The page marks each
 * refused field and says why beside it, and lists at the top one it does not
 * show: a field the realm took away or gave to its admins meanwhile.
 *
 * "Cancel sign-in" ends the interaction. The account stays, and its next
 * sign-in asks again while a required field has no value.
 */
export function ProfileScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[PROFILE_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { purpose, fields } = params;
  const isNew = purpose === 'sign_up' || purpose === 'first_upstream';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.profile.heading')}</Heading>
        <Text tone="muted">{leadOf(t, purpose)}</Text>
        <Text data-personal-line="" hidden>
          {rich('ceremony.profile.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
      </div>
      <ProfileRefusal interaction={interaction} params={params} />
      {purpose === 'sign_up' ? null : (
        <noscript>
          <Text>
            {purpose === 'first_upstream'
              ? t('ceremony.profile.needs-script.upstream')
              : t('ceremony.profile.needs-script')}
          </Text>
        </noscript>
      )}
      <StepForm
        interactionId={interactionId}
        interaction={{ step: PROFILE_STEP, csrf: interaction.csrf }}
        className="flex flex-col gap-4"
        data-profile=""
      >
        {fields.map((field) => (
          <ProfileField
            key={field.name}
            field={field}
            enforced={isNew}
            rejected={params.rejected?.find(
              (entry) => entry.field === field.name
            )}
          />
        ))}
        <AnswerAlerts />
        <Button type="submit">{t('ceremony.profile.submit')}</Button>
      </StepForm>
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.profile.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}

/** Why the page asks, under its heading. */
function leadOf(t: Translator['t'], purpose: ProfileParams['purpose']): string {
  switch (purpose) {
    case 'sign_up':
      return t('ceremony.profile.lead.sign-up');
    case 'first_upstream':
      return t('ceremony.profile.lead.first-upstream');
    case 'requested':
      return t('ceremony.profile.lead.requested');
    case 'missing':
      return t('ceremony.profile.lead.missing');
  }
}

/** The step's error above the form: that nothing was saved, and each refused field the form does not show. */
function ProfileRefusal({
  interaction,
  params,
}: {
  readonly interaction: Pick<Interaction, 'error' | 'trace_id'>;
  readonly params: ProfileParams;
}) {
  const { t } = useTranslator();
  if (interaction.error !== 'profile_rejected') {
    return <StepError id="profile-error" interaction={interaction} />;
  }
  const unshown = (params.rejected ?? []).filter(
    ({ field }) => !params.fields.some(({ name }) => name === field)
  );
  return (
    <StepError
      id="profile-error"
      interaction={interaction}
      title={t('ceremony.profile.refused.title')}
      text={t('ceremony.profile.refused.body')}
    >
      {unshown.length === 0 ? null : (
        <ul className="list-disc ps-5">
          {unshown.map(({ field }) => (
            <li key={field} className="wrap-anywhere">
              {t('ceremony.profile.refused.unshown', { field })}
            </li>
          ))}
        </ul>
      )}
    </StepError>
  );
}

/**
 * One field: its label, the realm's help text, the rule its value follows
 * and, once refused, why. `enforced` has the browser ask for a required value
 * before it posts.
 */
function ProfileField({
  field,
  enforced,
  rejected,
}: {
  readonly field: Field;
  readonly enforced: boolean;
  readonly rejected: Rejected | undefined;
}) {
  const { t, formatDate } = useTranslator();
  const id = `profile-${field.name}`;
  const rule = ruleOf(t, field);
  const describedBy = [
    rejected === undefined ? undefined : `${id}-error`,
    field.help === undefined ? undefined : `${id}-help`,
    rule === undefined ? undefined : `${id}-rule`,
  ].filter((part) => part !== undefined);
  const control = {
    id,
    name: `values.${field.name}`,
    'data-profile-field': field.name,
    ...(field.required
      ? enforced
        ? { required: true }
        : { 'aria-required': true }
      : {}),
    ...(describedBy.length === 0
      ? {}
      : { 'aria-describedby': describedBy.join(' ') }),
    ...(rejected === undefined ? {} : { 'aria-invalid': true }),
  } as const;
  return (
    <FormField
      label={
        field.required
          ? field.label
          : t('ceremony.profile.optional', { label: field.label })
      }
      htmlFor={id}
    >
      {field.type === 'choice' ? (
        <select {...control} defaultValue="" className={SELECT_CLASS}>
          <option value="">{t('ceremony.profile.choose')}</option>
          {(field.options ?? []).map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      ) : field.type === 'date' ? (
        <Input {...control} type="date" min={field.min} max={field.max} />
      ) : (
        <Input
          {...control}
          type="text"
          inputMode={field.format}
          maxLength={ANSWER_MAX_LENGTH}
        />
      )}
      {rejected === undefined ? null : (
        <Text id={`${id}-error`} size="sm" className="text-destructive">
          {refusalOf({ t, formatDate }, field, rejected.code)}
        </Text>
      )}
      {field.help === undefined ? null : (
        <Text id={`${id}-help`} size="sm" tone="muted">
          {field.help}
        </Text>
      )}
      {rule === undefined ? null : (
        <Text id={`${id}-rule`} size="sm" tone="muted">
          {rule}
        </Text>
      )}
    </FormField>
  );
}

/**
 * The most characters an answer carries for a field: the contract's own bound,
 * past every field's, so what a person pastes is refused with a reason and
 * never cut short.
 */
const ANSWER_MAX_LENGTH = 1024;

/** The most characters a text field takes when the realm set no length rule. */
const TEXT_MAX_LENGTH = 255;

/** A native list with the text field's look (`Input` of `@qauth-labs/ui`): it works without JavaScript. */
const SELECT_CLASS = [
  'rounded-control border-input bg-background text-foreground h-9 w-full min-w-0 border px-3 text-base md:text-sm',
  'focus-visible:border-ring',
  'aria-invalid:border-destructive aria-invalid:focus-visible:outline-destructive',
].join(' ');

/** The length rule of a text field, in words, when the realm set one. */
function ruleOf(t: Translator['t'], field: Field): string | undefined {
  if (field.type !== 'text') return undefined;
  const min = field.min_length ?? 0;
  const max = field.max_length ?? TEXT_MAX_LENGTH;
  if (min > 1) return t('ceremony.profile.rule.between', { min, max });
  return max < TEXT_MAX_LENGTH
    ? t('ceremony.profile.rule.up-to', { max })
    : undefined;
}

/** Why a field was refused, in words. */
function refusalOf(
  translator: Pick<Translator, 't' | 'formatDate'>,
  field: Field,
  code: Rejected['code']
): string {
  const { t } = translator;
  switch (code) {
    case 'required':
      return field.type === 'choice'
        ? t('ceremony.profile.refused.required.choice')
        : t('ceremony.profile.refused.required');
    case 'too_short':
      return t('ceremony.profile.refused.too-short', {
        min: field.min_length ?? 1,
      });
    case 'too_long':
      return t('ceremony.profile.refused.too-long', {
        max: field.max_length ?? TEXT_MAX_LENGTH,
      });
    case 'invalid_format':
      if (field.type === 'date') return t('ceremony.profile.refused.date');
      if (field.format === 'email') return t('ceremony.profile.refused.email');
      if (field.format === 'url') return t('ceremony.profile.refused.url');
      return t('ceremony.profile.refused.text');
    case 'not_allowed':
      return field.type === 'date'
        ? dayRefusal(translator, field)
        : t('ceremony.profile.refused.required.choice');
    default:
      // `unknown` and `read_only` name a field the form does not show; one it
      // shows again was given back to the person since.
      return t('ceremony.profile.refused.other');
  }
}

/** The days a date field takes, for one outside them. */
function dayRefusal(
  { t, formatDate }: Pick<Translator, 't' | 'formatDate'>,
  field: Field
): string {
  // A full date names a day, not a moment: it is that day everywhere.
  const day = (date: string | undefined) =>
    date === undefined
      ? undefined
      : formatDate(new Date(date), { dateStyle: 'long', timeZone: 'UTC' });
  const min = day(field.min);
  const max = day(field.max);
  if (min !== undefined && max !== undefined) {
    return t('ceremony.profile.refused.day-between', { min, max });
  }
  if (min !== undefined) return t('ceremony.profile.refused.day-from', { min });
  if (max !== undefined)
    return t('ceremony.profile.refused.day-until', { max });
  return t('ceremony.profile.refused.date');
}
