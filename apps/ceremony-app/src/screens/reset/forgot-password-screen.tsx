import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { AddressForm } from '../sign-in/identifier-screen';
import { StepError } from '../sign-in/parts';
import { PASSWORD_RESET_STEP } from '../sign-in/steps';

/**
 * "Forgot password" (ADR-020 §3, ADR-017 Decision 8, #645): the reset's own
 * start, the `password_reset` step as the current one. The engine asks for it
 * when a reset starts with no address held, such as the one the
 * password-disabled notice's mailed link starts; from the password page,
 * "Forgot password?" goes straight to the code, since the sign-in holds the
 * address the person typed.
 *
 * One field, the account's address, the identifier step's own form answering
 * `password_reset`. The next page is the code's, the same for every address,
 * known or unknown: the lead says a code goes out only if an account uses
 * the address. Works without JavaScript.
 */
export function ForgotPasswordScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.reset.heading')}</Heading>
        <Text tone="muted">{t('ceremony.reset.lead')}</Text>
      </div>
      <StepError id="reset-error" interaction={interaction} />
      <AddressForm
        interactionId={interactionId}
        interaction={interaction}
        step={PASSWORD_RESET_STEP}
        {...(interaction.error === undefined ? {} : { errorId: 'reset-error' })}
      />
    </div>
  );
}
