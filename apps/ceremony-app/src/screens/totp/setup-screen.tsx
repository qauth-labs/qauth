import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import { qrCodePath, totpKeyPath } from '../../contract';
import type { ScreenProps } from '../registry';
import { TOTP_DIGITS } from '../reset/steps';
import {
  AddAccountForm,
  AnswerAlerts,
  PathForm,
  StepError,
} from '../sign-in/parts';
import { IDENTIFIER_STEP, offers } from '../sign-in/steps';
import { TotpSetupPanel } from './setup-panel';
import { TOTP_SETUP_STEP } from './steps';

/**
 * "Set up an authenticator app" (#654; ADR-020 §3, ADR-017 Decision 8): the
 * `totp_setup` step, which the engine offers when it is owed (an MFA policy
 * needs a second factor the account lacks, or a recovery code stood in for a
 * TOTP that was turned off) and when the person asked for it on the account
 * page (#844). The read does not say which, so the page says what holds for
 * both, and no control goes on without the set-up: "Cancel" ends the
 * interaction, so an owed set-up's sign-in does not complete.
 *
 * - The QR code, the key and the first code's field are the set-up panel's
 *   (`setup-panel.tsx`), in one plain form that works without JavaScript; the
 *   page's script names the account, shows the key and sends the code as JSON
 *   once, so that a throttled answer shows its wait (`AnswerAlerts`). Without
 *   it, the key is a link to the auth server's key read.
 * - The secret is bound only once the first code is valid. A refused one
 *   comes back as `invalid_credentials` with the same secret, and the page
 *   says to check the key was added and to enter the code the app shows now.
 *   After a valid one the sign-in goes on to its first set of recovery codes
 *   (#650).
 * - The secret is in no URL: the QR and key reads' paths hold the
 *   interaction id alone, and the page and every read of it are `no-store`.
 *   This app's server never reads it, so it can neither log nor keep it.
 */
export function TotpSetupScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const digits = interaction.params[TOTP_SETUP_STEP]?.digits ?? TOTP_DIGITS;
  const errorId =
    interaction.error === undefined ? undefined : 'totp-setup-error';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.totp-setup.heading')}</Heading>
        <Text tone="muted">{t('ceremony.totp-setup.lead')}</Text>
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.sign-in.password.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
        {offers(interaction.alternatives, IDENTIFIER_STEP) ? (
          <PathForm
            interactionId={interactionId}
            interaction={interaction}
            step={IDENTIFIER_STEP}
          >
            {t('ceremony.sign-in.not-you')}
          </PathForm>
        ) : null}
        <AddAccountForm
          interactionId={interactionId}
          interaction={interaction}
        />
      </div>
      <StepError
        id="totp-setup-error"
        interaction={interaction}
        {...(interaction.error === 'invalid_credentials'
          ? { text: t('ceremony.totp-setup.error') }
          : {})}
      />
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-5"
        data-answer=""
      >
        <TotpSetupPanel
          qrSrc={qrCodePath(interactionId)}
          keyHref={totpKeyPath(interactionId)}
          digits={digits}
          idPrefix="setup-"
          {...(errorId === undefined ? {} : { errorId })}
        />
        <AnswerAlerts />
        <Button type="submit">{t('ceremony.totp-setup.submit')}</Button>
      </StepForm>
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.totp-setup.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}
