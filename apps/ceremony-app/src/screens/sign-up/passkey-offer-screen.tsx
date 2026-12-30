import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { AddressForm } from '../sign-in/identifier-screen';
import { PathForm, SignInHeading, StepError } from '../sign-in/parts';
import { SignInSlot } from '../sign-in/slots';
import { IDENTIFIER_STEP, offers, SIGN_IN_STEP } from '../sign-in/steps';
import { TermsLine } from './terms-line';

/**
 * The sign-up start of a realm with passkeys on (#644, #655): the
 * registration's first step is the passkey creation (`webauthn_create`,
 * preferred), with the address step (`identifier`) beside it. The page is
 * the sign-up start: "Create your account", the passkey control in the
 * `passkey` slot (#652), "Create account with a passkey", which creates the
 * account with a passkey and no address (#655), then the address form, which
 * answers the address step and works without JavaScript, the line that links
 * the realm's terms, and "I have an account" while the read offers it.
 *
 * Without JavaScript, or in a browser without WebAuthn, the page offers the
 * address alone, with a note that says so. A passkey the server refused
 * comes back as `invalid_credentials`, shown as the enrolment shows it: the
 * passkey could not be saved. The person gave no address or password here.
 *
 * A realm that allows no password (#1504) offers no address step: the page is
 * the passkey control alone, and its note then points at another browser.
 */
export function PasskeyOfferScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading
        variant="register"
        heading={t('ceremony.sign-in.register.heading')}
      />
      <StepError
        id="passkey-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? t('ceremony.passkey.create.error')
            : undefined
        }
      />
      <SignInSlot
        name="passkey"
        interactionId={interactionId}
        interaction={interaction}
      />
      {offers(alternatives, IDENTIFIER_STEP) ? (
        <AddressForm
          interactionId={interactionId}
          interaction={interaction}
          step={IDENTIFIER_STEP}
        />
      ) : null}
      <TermsLine interaction={interaction} />
      {offers(alternatives, SIGN_IN_STEP) ? (
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={SIGN_IN_STEP}
        >
          {t('ceremony.sign-in.sign-in')}
        </PathForm>
      ) : null}
    </div>
  );
}
