import { Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { FactorScreen } from '../reset/factor-screen';
import { isFactorWithoutSwitch } from '../reset/steps';
import { TotpForm } from '../reset/totp-form';
import { TryAnotherWay } from '../sign-in/another-way';
import {
  AddAccountForm,
  PathForm,
  SignInHeading,
  signInVariant,
  StepError,
} from '../sign-in/parts';
import { IDENTIFIER_STEP } from '../sign-in/steps';

/**
 * The `totp` step's screens (#654): the page that asks a sign-in for the code
 * of the account's authenticator app, and the reset's factor page
 * (`reset/factor-screen.tsx`, #645) where the read offers no account switch.
 */
export function TotpScreen(props: ScreenProps) {
  return isFactorWithoutSwitch(props.interaction) ? (
    <FactorScreen {...props} />
  ) : (
    <TotpSignInScreen {...props} />
  );
}

/**
 * "Enter the code from your authenticator app" (#654; ADR-020 §3, ADR-017
 * Decisions 4 and 8): after the first factor of an account that holds a
 * TOTP. Nothing the sign-in shows before that factor succeeds says the
 * account has one: the engine offers this step only after it.
 *
 * - Who is signing in is personal data: the line that names the account is
 *   drawn hidden, and the sign-in script fills it in. "Not you? Sign out" is
 *   the `identifier` step offered beside this one, the account switch; a
 *   sign-in the app asked for again offers "Use another account" beside it.
 * - The code is six digits, `inputmode="numeric"`, `autocomplete=
 *   "one-time-code"` (`TotpForm`), in a plain form that works without
 *   JavaScript. "Try another way" lists what the read offers beside it: a
 *   recovery code (#650), the account's passkey (#652).
 * - A refused code comes back as `invalid_credentials`, the same for a wrong
 *   code and a code the TOTP accepted already (#653), so the message says
 *   what helps in both: enter the code the app shows now, and wait for the
 *   next one after a code that was just used. A throttled answer shows its
 *   wait where the script sent it (`AnswerAlerts`), and above the step
 *   after a form post without it (`StepNotice`, #1369).
 */
function TotpSignInScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const errorId = interaction.error === undefined ? undefined : 'totp-error';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <SignInHeading
          variant={signInVariant(interaction)}
          heading={t('ceremony.totp.heading')}
        />
        <Text tone="muted">{t('ceremony.totp.lead')}</Text>
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.sign-in.password.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
        <PathForm
          interactionId={interactionId}
          interaction={interaction}
          step={IDENTIFIER_STEP}
        >
          {t('ceremony.sign-in.not-you')}
        </PathForm>
        <AddAccountForm
          interactionId={interactionId}
          interaction={interaction}
        />
      </div>
      <StepError
        id="totp-error"
        interaction={interaction}
        {...(interaction.error === 'invalid_credentials'
          ? { text: t('ceremony.totp.error.refused') }
          : {})}
      />
      <TotpForm
        interactionId={interactionId}
        interaction={interaction}
        idPrefix=""
        {...(errorId === undefined ? {} : { errorId })}
      />
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
    </div>
  );
}
