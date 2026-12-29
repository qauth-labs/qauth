import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm } from '../../components/step-form';
import { PasskeyCreateControl } from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { StepError } from '../sign-in/parts';
import { ADMIN_ENROLMENT_STEP, enrolmentParams } from './steps';

/**
 * The admin enrolment's ceremony page (#622; ADR-019 Decision 7, ADR-020
 * §3): the `admin_enrolment` step, which the enrolment page
 * (`routes/admin-enrolment.tsx`) starts, and which registers the first
 * passkey of an admin account the break-glass CLI created (#621). The account
 * has no password and never gets one, so the step has no alternative and
 * cannot be declined.
 *
 * The page says what the passkey is for, and, before it is made, that the
 * account cannot approve another admin's request for 7 days once it is
 * stored (the two-admin rule's wait, ADR-019 Decision 7). "Register a
 * passkey" runs the registration with the read's options and the user entity
 * of the personal data (`enhance/passkey.js`); a passkey has no name here, as
 * the step's answer takes none. A refused registration comes back as
 * `invalid_credentials`, with new options. "Cancel" ends the interaction and
 * stores nothing: the enrolment link works until it expires.
 */
export function AdminEnrolmentScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t } = useTranslator();
  const params = enrolmentParams(interaction);
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>
          {t('ceremony.admin-enrolment.step.heading')}
        </Heading>
        <Text tone="muted">{t('ceremony.admin-enrolment.step.lead')}</Text>
      </div>
      <Alert variant="info" title={t('ceremony.admin-enrolment.wait.title')}>
        <span>{t('ceremony.admin-enrolment.wait.description')}</span>
      </Alert>
      <StepError
        id="enrolment-error"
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
        creation={{ step: ADMIN_ENROLMENT_STEP, options: params.options }}
        way="enrolment"
        submit={t('ceremony.admin-enrolment.step.submit')}
        nickname={false}
      />
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.admin-enrolment.step.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}
