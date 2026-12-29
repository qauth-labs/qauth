import { Button, FormField, Input } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { AnswerAlerts } from './parts';
import { PASSWORD_STEP } from './steps';

/** What a method's form is given: the screen's props, and a prefix that keeps its ids its own. */
export interface MethodFormProps extends ScreenProps {
  /** Put before each element id, so the form can sit on a page beside another. */
  readonly idPrefix: string;
  /** The id of the error the field is described by, when the step came back with one. */
  readonly errorId?: string;
}

/**
 * The password step's form: the password screen's, and the one "Try another
 * way" shows when another step offers the password beside it.
 *
 * A password manager fills it (ADR-020 §3): the field is
 * `autocomplete="current-password"`, and an unnamed, hidden
 * `autocomplete="username"` input beside it holds the account the page's
 * script reads from the personal read, so the manager knows which account the
 * password is for. Being unnamed, it is never posted. Pasting is allowed.
 */
export function PasswordForm({
  interactionId,
  interaction,
  idPrefix,
  errorId,
}: MethodFormProps) {
  const { t } = useTranslator();
  const fieldId = `${idPrefix}password`;
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{ step: PASSWORD_STEP, csrf: interaction.csrf }}
      className="flex flex-col gap-4"
      data-answer=""
    >
      <input
        type="text"
        autoComplete="username"
        readOnly
        hidden
        data-personal="identifier"
      />
      <FormField label={t('ceremony.sign-in.password.label')} htmlFor={fieldId}>
        <Input
          id={fieldId}
          name="password"
          type="password"
          autoComplete="current-password"
          required
          maxLength={256}
          {...(errorId === undefined
            ? {}
            : { 'aria-invalid': true, 'aria-describedby': errorId })}
        />
      </FormField>
      <AnswerAlerts />
      <Button type="submit">{t('ceremony.sign-in.password.submit')}</Button>
    </StepForm>
  );
}
