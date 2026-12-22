import type { StepName } from '@qauth-labs/shared-interaction-client';
import { Button, FormField, Input } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { TermsLine } from '../sign-up/terms-line';
import { WALLET_STEP } from '../wallet/steps';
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
 *
 * At a registration's address step (`sign_in` beside it, #1079) it is the
 * sign-up start (#644): "Create your account", the address, the line that
 * links the realm's terms of service, and "I have an account". The engine
 * offers that step only while the realm and the client allow sign-up, which
 * is off by default (ADR-017 Decision 8), and answers a new address and one
 * an account holds with the same code step.
 */
export function IdentifierScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const { alternatives } = interaction;
  const variant = signInVariant(interaction);
  return (
    <div className="flex flex-col gap-6">
      <SignInHeading variant={variant} heading={t('ceremony.sign-in.identifier.heading')} />
      <SignInNotice notice={interaction.notice} held />
      {offers(alternatives, WALLET_STEP) ? (
        <SignInSlot name="wallet" interactionId={interactionId} interaction={interaction} />
      ) : null}
      <StepError id="identifier-error" interaction={interaction} />
      <AddressForm
        interactionId={interactionId}
        interaction={interaction}
        step={interaction.step}
        {...(interaction.error === undefined ? {} : { errorId: 'identifier-error' })}
      />
      {variant === 'register' ? <TermsLine interaction={interaction} /> : null}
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

/**
 * The identifier step's form: one field, the account's address, answering
 * `step`: the identifier step itself, or the address step a registration's
 * passkey-first offer has beside it (#655, `sign-up/passkey-offer-screen.tsx`).
 * `errorId` names the error the field is described by, when the step came
 * back with one.
 */
export function AddressForm({
  interactionId,
  interaction,
  step,
  errorId,
}: ScreenProps & { readonly step: StepName; readonly errorId?: string }) {
  const { t } = useTranslator();
  return (
    <StepForm
      interactionId={interactionId}
      interaction={{ step, csrf: interaction.csrf }}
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
          {...(errorId === undefined ? {} : { 'aria-invalid': true, 'aria-describedby': errorId })}
        />
      </FormField>
      <AnswerAlerts />
      <Button type="submit">{t('ceremony.sign-in.identifier.submit')}</Button>
    </StepForm>
  );
}
