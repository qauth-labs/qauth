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
 * `passkey` slot, which the passkey screens fill (#652), the address form,
 * which answers the address step and works without JavaScript, the line that
 * links the realm's terms, and "I have an account" while the read offers it.
 *
 * Until the passkey screens fill the slot, the page offers the address alone;
 * a person without JavaScript, or a browser without WebAuthn, always has it.
 * A passkey the browser did not create comes back as `invalid_credentials`,
 * shown as the sign-in's generic message.
 */
export function PasskeyOfferScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading variant="register" heading={t('ceremony.sign-in.register.heading')} />
      <StepError id="passkey-error" interaction={interaction} />
      <SignInSlot name="passkey" interactionId={interactionId} interaction={interaction} />
      <AddressForm interactionId={interactionId} interaction={interaction} step={IDENTIFIER_STEP} />
      <TermsLine interaction={interaction} />
      {offers(alternatives, SIGN_IN_STEP) ? (
        <PathForm interactionId={interactionId} interaction={interaction} step={SIGN_IN_STEP}>
          {t('ceremony.sign-in.sign-in')}
        </PathForm>
      ) : null}
    </div>
  );
}
