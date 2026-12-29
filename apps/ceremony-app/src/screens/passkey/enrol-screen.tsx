import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { StepError } from '../sign-in/parts';
import { PasskeyOfferScreen } from '../sign-up/passkey-offer-screen';
import {
  isPasskeyFirstRegistration,
  WEBAUTHN_CREATE_STEP,
} from '../sign-up/steps';
import { PasskeyCreateControl } from './passkey-control';
import { creationParams } from './steps';

/**
 * The `webauthn_create` step's screens (#652): a registration's passkey-first
 * offer, with the address step beside it (`sign-up/passkey-offer-screen.tsx`,
 * #644, #655), and the enrolment page otherwise.
 */
export function PasskeyCreateScreen(props: ScreenProps) {
  return isPasskeyFirstRegistration(props.interaction) ? (
    <PasskeyOfferScreen {...props} />
  ) : (
    <PasskeyEnrolScreen {...props} />
  );
}

/**
 * The enrolment page (#651, #652; ADR-020 §3): a passkey for the account,
 * with an optional name for it.
 *
 * - Offered (`optional` true), after a sign-in that proved only a password:
 *   "Add a passkey" and "Not now". "Not now" is a plain form that answers the
 *   step with no response, which declines the offer for the rest of the
 *   sign-in; it works without JavaScript, and the sign-in then completes.
 * - Required (`optional` false), when the account cannot go on without one,
 *   as after a recovery code stood in for a lost passkey (#655): no control
 *   skips it. "Cancel sign-in" ends the interaction instead, so the page
 *   never leaves the person stuck where the passkey cannot be made.
 *
 * A passkey the server refused comes back as `invalid_credentials`: nothing
 * was saved, and the page asks again with a new ceremony.
 */
function PasskeyEnrolScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const optional = creationParams(interaction)?.optional === true;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>
          {optional
            ? t('ceremony.passkey.offer.heading')
            : t('ceremony.passkey.required.heading')}
        </Heading>
        <Text tone="muted">
          {optional
            ? t('ceremony.passkey.offer.lead')
            : t('ceremony.passkey.required.lead')}
        </Text>
      </div>
      <StepError
        id="passkey-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? t('ceremony.passkey.create.error')
            : undefined
        }
      />
      <PasskeyCreateControl
        interactionId={interactionId}
        interaction={interaction}
        way={optional ? 'not-now' : 'cancel'}
        submit={t('ceremony.passkey.create.submit')}
        nickname
      />
      {optional ? (
        <StepForm
          interactionId={interactionId}
          interaction={{ step: WEBAUTHN_CREATE_STEP, csrf: interaction.csrf }}
        >
          <Button type="submit" variant="ghost" className="w-full">
            {t('ceremony.passkey.offer.not-now')}
          </Button>
        </StepForm>
      ) : (
        <CancelForm interactionId={interactionId} interaction={interaction}>
          <Button type="submit" variant="ghost" className="w-full">
            {t('ceremony.passkey.cancel')}
          </Button>
        </CancelForm>
      )}
    </div>
  );
}
