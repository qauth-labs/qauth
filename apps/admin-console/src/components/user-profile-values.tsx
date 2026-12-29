import type { AdminSchemas } from '@qauth-labs/admin';
import {
  optionsOf,
  PROFILE_VALUE_MAX_LENGTH,
  profileValueProblem,
} from '@qauth-labs/shared-user-profile';
import { Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { FIELD_CLASS } from './realm-policy';
import { valueProblemText } from './user-profile-settings';

/**
 * AN ACCOUNT'S PROFILE VALUES ON ITS PAGE (#697): each field of the realm's
 * profile schema with the account's value. A field an admin edits is a
 * control of its type, checked as the admin types by the one check of a
 * profile value the server runs; a field the person edits is shown, and no
 * admin operation changes it.
 */

/** A field of the account's profile, with its value, as `users.get` answers it. */
export type AccountProfileField = AdminSchemas.AdminUserProfileField;

/** What the admin typed in each field an admin edits, by name. */
export type ProfileDrafts = Readonly<Record<string, string>>;

/** The drafts of the fields an admin edits, filled from the account's values. */
export function profileDraftsOf(
  profile: readonly AccountProfileField[]
): ProfileDrafts {
  return Object.fromEntries(
    profile
      .filter((field) => field.editor === 'admin')
      .map((field) => [field.name, field.value ?? ''])
  );
}

/** A draft as the admin API takes it: trimmed, and `null` for an empty field. */
const valueOf = (draft: string): string | null =>
  draft.trim() === '' ? null : draft.trim();

/**
 * The members of the profile change: each field an admin edits whose draft differs from the
 * account's value, with its new value (`null` clears it).
 */
export function profileChangeOf(
  profile: readonly AccountProfileField[],
  drafts: ProfileDrafts
): Record<string, string | null> {
  const change: Record<string, string | null> = {};
  for (const field of profile) {
    if (field.editor !== 'admin') continue;
    const draft = drafts[field.name];
    if (draft === undefined) continue;
    const next = valueOf(draft);
    if (next !== (field.value ?? null)) change[field.name] = next;
  }
  return change;
}

/** The changed fields whose new value the server's check refuses. */
export function profileChangeProblems(
  profile: readonly AccountProfileField[],
  change: Readonly<Record<string, string | null>>
): ReadonlyMap<string, ReturnType<typeof profileValueProblem>> {
  const problems = new Map<string, ReturnType<typeof profileValueProblem>>();
  for (const field of profile) {
    if (!Object.hasOwn(change, field.name)) continue;
    const reason = profileValueProblem(field, change[field.name] ?? null);
    if (reason !== undefined) problems.set(field.name, reason);
  }
  return problems;
}

/** One field of the account's profile: a control when an admin edits it, its value when the person does. */
export function ProfileValueField({
  id,
  field,
  draft,
  problem,
  disabled,
  onChange,
}: {
  readonly id: string;
  readonly field: AccountProfileField;
  readonly draft: string;
  readonly problem: ReturnType<typeof profileValueProblem>;
  readonly disabled: boolean;
  readonly onChange: (draft: string) => void;
}) {
  const { t } = useTranslator();
  const label = field.required
    ? t('admin.users.profile-field.required-label', { label: field.label })
    : field.label;
  if (field.editor !== 'admin') {
    return (
      <div className="flex flex-col gap-1.5" data-profile-value={field.name}>
        <Text as="span" size="sm" className="font-medium">
          {label}
        </Text>
        <Text as="span">
          {field.value ?? t('admin.users.profile-field.not-set')}
        </Text>
        <Text as="span" size="sm" tone="muted">
          {t('admin.users.profile-field.person-edits')}
        </Text>
      </div>
    );
  }
  const describedBy = [
    field.help === null ? null : `${id}-help`,
    field.type === 'date' ? `${id}-format` : null,
    problem === undefined ? null : `${id}-problem`,
  ]
    .filter((part) => part !== null)
    .join(' ');
  const common = {
    id,
    disabled,
    ...(describedBy === '' ? {} : { 'aria-describedby': describedBy }),
    ...(problem === undefined ? {} : { 'aria-invalid': true as const }),
  };
  return (
    <div className="flex flex-col gap-1.5" data-profile-value={field.name}>
      <Label htmlFor={id}>{label}</Label>
      {field.help === null ? null : (
        <Text id={`${id}-help`} size="sm" tone="muted">
          {field.help}
        </Text>
      )}
      {field.type === 'date' ? (
        <Text id={`${id}-format`} size="sm" tone="muted">
          {t('admin.users.profile-field.date-help')}
        </Text>
      ) : null}
      {field.type === 'choice' ? (
        <select
          {...common}
          value={draft}
          onChange={(event) => onChange(event.target.value)}
          className={`${FIELD_CLASS} sm:max-w-96`}
        >
          <option value="">{t('admin.users.profile-field.no-choice')}</option>
          {optionsOf(field).map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      ) : (
        <Input
          {...common}
          type="text"
          autoComplete="off"
          maxLength={PROFILE_VALUE_MAX_LENGTH}
          value={draft}
          onChange={(event) => onChange(event.target.value)}
          className="sm:max-w-96"
        />
      )}
      {problem === undefined ? null : (
        <Text id={`${id}-problem`} size="sm" className="text-destructive">
          {valueProblemText(t, problem)}
        </Text>
      )}
    </div>
  );
}
