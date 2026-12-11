import { Button, FormField, Input } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { TryAnotherWay } from './another-way';
import {
  AnswerAlerts,
  PathForm,
  SignInHeading,
  SignInNotice,
  signInVariant,
  StepError,
} from './parts';
import { SignInSlot } from './slots';
import {
  ADD_ACCOUNT_STEP,
  offers,
  PASSWORD_RESET_STEP,
  REGISTER_STEP,
  SIGN_IN_STEP,
  UPSTREAM_STEP,
} from './steps';

/**
 * A password manager fills the field with the account's name, and the browser
 * may offer the passkeys it holds for the realm in the same list (#652).
 */
const IDENTIFIER_AUTOCOMPLETE = 'username webauthn';

/** The identifier step's pattern (`login_hint`): one `@`, no white space. */
const LOGIN_HINT_PATTERN = '[^@\\s]+@[^@\\s]+';

/**
 * The identifier step (ADR-020 §3): one field, the account's address, and the
 * same next screen for every address, known or unknown (ADR-017 Decision 4).
 *
 * The field is `autocomplete="username webauthn"`, so a password manager
 * fills it and the browser may offer the passkeys it holds (#652). The
 * authorization request's `login_hint` is personal data, so the page's script
 * fills it in from the personal read when the field is empty; on a sign-in
 * the app asked for again, that is the account already signed in.
 *
 * "Create account", "Forgot password?" and "Use another account" are shown
 * only while the read offers them (`register`, `password_reset`,
 * `add_account`), which it does only while those flows are on.
 */
export function IdentifierScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  const variant = signInVariant(interaction);
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading variant={variant} heading={t('ceremony.sign-in.identifier.heading')} />
      <SignInNotice notice={interaction.notice} held />
      <SignInSlot name="wallet" interactionId={interactionId} interaction={interaction} />
      <StepError id="identifier-error" interaction={interaction} />
      <StepForm
        interactionId={interactionId}
        interaction={interaction}
        className="flex flex-col gap-4"
        data-answer=""
      >
        <FormField label={t('ceremony.sign-in.identifier.label')} htmlFor="login-hint">
          <Input
            id="login-hint"
            name="login_hint"
            type="text"
            inputMode="email"
            autoComplete={IDENTIFIER_AUTOCOMPLETE}
            autoCapitalize="none"
            spellCheck={false}
            required
            minLength={3}
            maxLength={254}
            pattern={LOGIN_HINT_PATTERN}
            data-personal="login_hint"
            {...(interaction.error === undefined
              ? {}
              : { 'aria-invalid': true, 'aria-describedby': 'identifier-error' })}
          />
        </FormField>
        <AnswerAlerts />
        <Button type="submit">{t('ceremony.sign-in.identifier.submit')}</Button>
      </StepForm>
      {offers(alternatives, UPSTREAM_STEP) ? (
        <SignInSlot name="upstream" interactionId={interactionId} interaction={interaction} />
      ) : null}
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
        {offers(alternatives, REGISTER_STEP) ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={REGISTER_STEP}>
            {t('ceremony.sign-in.register')}
          </PathForm>
        ) : null}
        {offers(alternatives, SIGN_IN_STEP) ? (
          <PathForm interactionId={interactionId} interaction={interaction} step={SIGN_IN_STEP}>
            {t('ceremony.sign-in.sign-in')}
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
