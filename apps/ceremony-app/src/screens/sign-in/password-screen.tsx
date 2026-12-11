import { Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { TryAnotherWay } from './another-way';
import { PathForm, SignInHeading, signInVariant, StepError } from './parts';
import { PasswordForm } from './password-form';
import { ADD_ACCOUNT_STEP, IDENTIFIER_STEP, offers, PASSWORD_RESET_STEP } from './steps';

/**
 * The password step (ADR-020 §3): who is signing in, the password field, and
 * the ways out the read offers.
 *
 * The account is personal data, so the server renders the line that names it
 * hidden and the page's script fills it in and shows it; without JavaScript
 * the page cannot say who is signing in (ADR-020 §6, "Spike result").
 *
 * "Not you? Sign out" is the `identifier` step offered beside this one: the
 * account switch, which signs the browser out of the account the screen shows
 * and starts the sign-in again (#964). Its label says that it signs out.
 *
 * A refused password comes back as `invalid_credentials`, which says the same
 * for any account (ADR-017 Decision 4).
 */
export function PasswordScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const { alternatives } = interaction;
  const errorId = interaction.error === undefined ? undefined : 'password-error';
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading
        variant={signInVariant(interaction)}
        heading={t('ceremony.sign-in.password.heading')}
      />
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.sign-in.password.account', {
            account: () => <strong className="wrap-anywhere" data-personal="identifier" />,
          })}
        </Text>
        {offers(alternatives, IDENTIFIER_STEP) ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={IDENTIFIER_STEP}>
            {t('ceremony.sign-in.not-you')}
          </PathForm>
        ) : null}
      </div>
      <StepError id="password-error" interaction={interaction} />
      <PasswordForm
        interactionId={interactionId}
        interaction={interaction}
        idPrefix=""
        {...(errorId === undefined ? {} : { errorId })}
      />
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
      <div className="flex flex-col gap-1">
        {offers(alternatives, PASSWORD_RESET_STEP) ? (
          <PathForm
            interactionId={interactionId}
            interaction={interaction}
            step={PASSWORD_RESET_STEP}
          >
            {t('ceremony.sign-in.password-reset')}
          </PathForm>
        ) : null}
        {offers(alternatives, ADD_ACCOUNT_STEP) ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={ADD_ACCOUNT_STEP}>
            {t('ceremony.sign-in.add-account')}
          </PathForm>
        ) : null}
      </div>
    </div>
  );
}
