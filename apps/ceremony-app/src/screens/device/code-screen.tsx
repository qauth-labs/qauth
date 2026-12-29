import { Button, FormField, Heading, Input, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { AnswerAlerts, StepError } from '../sign-in/parts';
import {
  deviceCodeParams,
  USER_CODE_EXAMPLE,
  USER_CODE_MAX_LENGTH,
} from './steps';

const FIELD_ID = 'device-code';
const HINT_ID = 'device-code-hint';
const ERROR_ID = 'device-code-error';

/**
 * The code entry of the device authorization grant (#661; ADR-020 §3): the
 * person types the code their TV, console or command line shows.
 *
 * - One field for the whole code. Capitals, spaces and the dash do not
 *   matter: the server reads the letters alone. The field asks the browser for
 *   capitals and remembers nothing; the page's script
 *   (`enhance/device-code.js`) writes the code in its two groups as it is
 *   typed, as the device shows it.
 * - What is no code at all (a digit, too few letters) is caught by the
 *   browser, with or without JavaScript, before it counts as an attempt: the
 *   code's alphabet holds letters only. The field's `pattern` counts them;
 *   `minlength` would count the dash too, and a browser does not hold a value
 *   a script wrote to it.
 * - A wrong, an expired and a used code get one message, as the server tells
 *   none of them apart (`invalid_user_code`).
 * - A throttled answer shows its wait when the script sent it, and above the
 *   step after a form post without it (`StepNotice`, #1369).
 *
 * The code travels in the form's body alone: no page of the ceremony has it
 * in its URL.
 */
export function DeviceCodeScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const params = deviceCodeParams(interaction);
  // A read without them shows the error page instead (`screenFor`).
  if (params === undefined) return null;
  const refused = interaction.error !== undefined;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.device.code.heading')}</Heading>
        <Text tone="muted">{t('ceremony.device.code.lead')}</Text>
      </div>
      <StepError
        id={ERROR_ID}
        interaction={interaction}
        {...(interaction.error === 'invalid_user_code'
          ? { text: t('ceremony.device.code.error') }
          : {})}
      />
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
        data-answer=""
      >
        <FormField label={t('ceremony.device.code.label')} htmlFor={FIELD_ID}>
          <Input
            id={FIELD_ID}
            name="user_code"
            type="text"
            autoComplete="off"
            autoCapitalize="characters"
            autoCorrect="off"
            spellCheck={false}
            required
            maxLength={USER_CODE_MAX_LENGTH}
            pattern={`(?:[ \\-]*[A-Za-z]){${params.length}}[ \\-]*`}
            title={t('ceremony.device.code.letters', { length: params.length })}
            className="font-mono text-lg tracking-widest uppercase"
            aria-describedby={refused ? `${HINT_ID} ${ERROR_ID}` : HINT_ID}
            data-device-code={params.length}
            {...(refused ? { 'aria-invalid': true } : {})}
          />
          <p id={HINT_ID} className="text-muted-foreground text-sm">
            {t('ceremony.device.code.hint', {
              length: params.length,
              example: USER_CODE_EXAMPLE,
            })}
          </p>
        </FormField>
        <AnswerAlerts />
        <Button type="submit">{t('ceremony.device.code.submit')}</Button>
      </StepForm>
    </div>
  );
}
