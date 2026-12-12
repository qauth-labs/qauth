import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { TryAnotherWay } from '../sign-in/another-way';
import { StepError } from '../sign-in/parts';
import { SignInSlot } from '../sign-in/slots';
import { TOTP_STEP } from './steps';
import { TotpForm } from './totp-form';

/**
 * The factor page of a password reset (ADR-017 Decision 8, #645): an account
 * protected by more than its password proves it with the account's passkey
 * (`webauthn_get`) or authenticator app (`totp`) before its password is set
 * again. The mailed code is not enough, and the page never offers one in
 * their place.
 *
 * "Try another way" lists what the read offers beside the step, the account's
 * other factor and a recovery code (#649), each with its own form. A TOTP
 * code's form is the page's own; the passkey's control is the passkey
 * screens' (#652), which fill the page's `passkey` slot. Works without
 * JavaScript, save for the passkey itself: there a note says so, and the
 * other ways stay.
 *
 * The registry shows it only where the read offers no account switch beside
 * the step (`isFactorWithoutSwitch`), which a reset never does, and, for a
 * passkey, another way this app draws (`passkey/passkey-screen.tsx`).
 */
export function FactorScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const totp = interaction.step === TOTP_STEP;
  const errorId = interaction.error === undefined ? undefined : 'factor-error';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>
          {totp ? t('ceremony.factor.heading.totp') : t('ceremony.factor.heading.passkey')}
        </Heading>
        <Text tone="muted">{t('ceremony.factor.lead')}</Text>
      </div>
      <StepError
        id="factor-error"
        interaction={interaction}
        text={
          interaction.error !== 'invalid_credentials'
            ? undefined
            : totp
              ? t('ceremony.totp.error.invalid')
              : t('ceremony.factor.error.passkey')
        }
      />
      {totp ? (
        <TotpForm
          interactionId={interactionId}
          interaction={interaction}
          idPrefix=""
          {...(errorId === undefined ? {} : { errorId })}
        />
      ) : (
        <SignInSlot name="passkey" interactionId={interactionId} interaction={interaction} />
      )}
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
    </div>
  );
}
