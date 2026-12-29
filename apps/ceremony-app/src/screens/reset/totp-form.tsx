import { Button, FormField, Input, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { AnswerAlerts } from '../sign-in/parts';
import type { MethodFormProps } from '../sign-in/password-form';
import { TOTP_DIGITS, TOTP_STEP } from './steps';

/**
 * The `totp` step's form (#645): a code from the account's authenticator app,
 * on the reset's factor page, on the sign-in's TOTP page (#654) and inside
 * "Try another way" when a step offers the code beside it. Its field is the
 * set-up's too (`TotpCodeField`).
 *
 * Six digits, as the read's `digits` says: numeric, `autocomplete=
 * "one-time-code"`, with the digits named under the field. It posts as a
 * plain HTML form; the page's script sends it as JSON once, so that a
 * throttled answer shows its wait here (`AnswerAlerts`).
 */
export function TotpForm({
  interactionId,
  interaction,
  idPrefix,
  errorId,
}: MethodFormProps) {
  const { t } = useTranslator();
  const digits = interaction.params[TOTP_STEP]?.digits ?? TOTP_DIGITS;
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{ step: TOTP_STEP, csrf: interaction.csrf }}
      className="flex flex-col gap-4"
      data-answer=""
    >
      <TotpCodeField
        idPrefix={idPrefix}
        hint={t('ceremony.totp.hint', { digits })}
        digits={digits}
        {...(errorId === undefined ? {} : { errorId })}
      />
      <AnswerAlerts />
      <Button type="submit">{t('ceremony.totp.submit')}</Button>
    </StepForm>
  );
}

/**
 * The field of a code from an authenticator app (`otp`), which the sign-in's
 * code, the reset's factor page and the set-up's first code share (#645,
 * #654): `digits` digits, numeric, `autocomplete="one-time-code"`, with
 * `hint` under it, and described by the step's error when there is one.
 */
export function TotpCodeField({
  idPrefix,
  hint,
  digits,
  errorId,
}: {
  readonly idPrefix: string;
  readonly hint: string;
  readonly digits: number;
  readonly errorId?: string;
}) {
  const { t } = useTranslator();
  const fieldId = `${idPrefix}totp`;
  const hintId = `${idPrefix}totp-hint`;
  return (
    <FormField label={t('ceremony.totp.label')} htmlFor={fieldId}>
      <Input
        id={fieldId}
        name="otp"
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        autoCapitalize="none"
        spellCheck={false}
        required
        minLength={digits}
        maxLength={digits}
        pattern={`[0-9]{${digits}}`}
        aria-describedby={
          errorId === undefined ? hintId : `${hintId} ${errorId}`
        }
        {...(errorId === undefined ? {} : { 'aria-invalid': true })}
      />
      <Text id={hintId} size="sm" tone="muted">
        {hint}
      </Text>
    </FormField>
  );
}
