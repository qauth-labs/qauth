import { Button, FormField, Input } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { AnswerAlerts } from '../sign-in/parts';
import type { MethodFormProps } from '../sign-in/password-form';
import {
  RECOVERY_CODE_EXAMPLE,
  RECOVERY_CODE_MAX_LENGTH,
  RECOVERY_CODE_STEP,
} from './steps';

/**
 * The `recovery_code` step's form (#650): the "use a recovery code" screen's,
 * and the one "Try another way" shows when a step offers a recovery code
 * beside it: the sign-in's first step, where the code finds an account with
 * no address whose passkey was lost (#655), and a second factor's (#649).
 *
 * One field, with the code's format under it: four groups of four letters
 * and digits, where capitals, spaces and dashes do not matter, as the engine
 * reads it. The field is no password: the code is read off paper or a file,
 * so it is shown as it is typed, and nothing remembers it
 * (`autocomplete="off"`) or changes it on the way (no capitals, no spelling
 * fixes). The form posts as a plain HTML form; the page's script sends it as
 * JSON once, so that a throttled answer shows its wait here (`AnswerAlerts`).
 */
export function RecoveryCodeForm({
  interactionId,
  interaction,
  idPrefix,
  errorId,
}: MethodFormProps) {
  const { t } = useTranslator();
  const fieldId = `${idPrefix}recovery-code`;
  const formatId = `${idPrefix}recovery-code-format`;
  const describedBy =
    errorId === undefined ? formatId : `${formatId} ${errorId}`;
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{ step: RECOVERY_CODE_STEP, csrf: interaction.csrf }}
      className="flex flex-col gap-4"
      data-answer=""
    >
      <FormField label={t('ceremony.recovery-code.label')} htmlFor={fieldId}>
        <Input
          id={fieldId}
          name="recovery_code"
          type="text"
          autoComplete="off"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          required
          minLength={16}
          maxLength={RECOVERY_CODE_MAX_LENGTH}
          className="font-mono"
          aria-describedby={describedBy}
          {...(errorId === undefined ? {} : { 'aria-invalid': true })}
        />
        <p id={formatId} className="text-muted-foreground text-sm">
          {t('ceremony.recovery-code.format', {
            example: RECOVERY_CODE_EXAMPLE,
          })}
        </p>
      </FormField>
      <AnswerAlerts />
      <Button type="submit">{t('ceremony.recovery-code.submit')}</Button>
    </StepForm>
  );
}
