import type { EmailCodeParams } from '@qauth-labs/shared-interaction-client';
import { Button, FormField, Heading, Input, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import {
  AddAccountForm,
  AnswerAlerts,
  PathForm,
  StepError,
} from '../sign-in/parts';
import { IDENTIFIER_STEP, offers } from '../sign-in/steps';
import { EMAIL_CODE_STEP } from './steps';

/**
 * The email-code step (ADR-020 §3, ADR-017 Decision 5): the code mailed to
 * the transaction's address, which proves the mailbox and is never a sign-in
 * factor. One screen for every purpose: a registration's code (#640, eight
 * digits), an unverified account's after its first right password (#638, six
 * digits), and a reset's (#645, eight digits). The read's params say which,
 * and how many digits the code has; every word of the page comes from them,
 * so a new address and one an account holds get the same page (#640: the
 * engine answers both with the same step, and only the mail differs). A
 * reset's lead says that a code went out only if an account uses the
 * address; a forced update's code (the same `recovery` purpose, after the
 * sign-in proved the account, with the account switch beside it) says that
 * it went out.
 *
 * The field is `autocomplete="one-time-code"`, numeric, with the length the
 * read names. The address the code went to is personal data: the page's
 * script fills it in from the personal read, and without JavaScript the page
 * says "your email address" alone.
 *
 * "Send a new code" is a second form that answers the step with no `otp`,
 * which asks for a new code. The read's `resend_after` says when one is due:
 * the page says so beside the button, and the page's script keeps the button
 * disabled until then (`data-resend-after`). Without JavaScript the button
 * stays enabled, and the engine answers a resend that is not due with the
 * same step and no mail, so the page shows the wait again.
 *
 * Both forms post without JavaScript; with it, the page's script sends them
 * as JSON once, so a throttled answer (the send caps, the email-code ladder)
 * shows its wait in place.
 */
export function CodeScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[EMAIL_CODE_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { alternatives, csrf } = interaction;
  const errorId = interaction.error === undefined ? undefined : 'code-error';
  const waits = params.resend_after > 0;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.code.heading')}</Heading>
        <Text tone="muted">
          {codeLead(t, params, offers(alternatives, IDENTIFIER_STEP))}
        </Text>
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.code.sent-to', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
        {offers(alternatives, IDENTIFIER_STEP) ? (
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
        id="code-error"
        interaction={interaction}
        text={
          interaction.error === 'invalid_credentials'
            ? t('ceremony.code.error.invalid')
            : interaction.error === 'code_expired'
              ? t('ceremony.code.error.expired')
              : undefined
        }
      />
      <StepForm
        interactionId={interactionId}
        interaction={{ step: EMAIL_CODE_STEP, csrf }}
        className="flex flex-col gap-4"
        data-answer=""
      >
        <FormField label={t('ceremony.code.label')} htmlFor="otp">
          <Input
            id="otp"
            name="otp"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            autoCapitalize="none"
            spellCheck={false}
            required
            minLength={params.length}
            maxLength={params.length}
            pattern={`[0-9]{${params.length}}`}
            aria-describedby={
              errorId === undefined ? 'otp-hint' : `otp-hint ${errorId}`
            }
            {...(errorId === undefined ? {} : { 'aria-invalid': true })}
          />
          <Text id="otp-hint" size="sm" tone="muted">
            {t('ceremony.code.hint', {
              length: params.length,
              minutes: Math.max(1, Math.ceil(params.expires_in / 60)),
            })}
          </Text>
        </FormField>
        <AnswerAlerts />
        <Button type="submit">{t('ceremony.code.submit')}</Button>
      </StepForm>
      <StepForm
        interactionId={interactionId}
        interaction={{ step: EMAIL_CODE_STEP, csrf }}
        className="flex flex-col gap-2"
        data-answer=""
      >
        {waits ? (
          <Text id="resend-wait" size="sm" tone="muted" data-resend-wait="">
            {resendWait(t, params.resend_after)}
          </Text>
        ) : null}
        <AnswerAlerts />
        <Button
          type="submit"
          variant="outline"
          data-resend-after={params.resend_after}
          {...(waits ? { 'aria-describedby': 'resend-wait' } : {})}
        >
          {t('ceremony.code.resend')}
        </Button>
      </StepForm>
    </div>
  );
}

/**
 * Why the code was sent, by its purpose. `verify_account` has eight digits at
 * a registration and six after a password (the contract's `length`).
 * `recovery` is a reset's, which offers no account switch and says the same
 * for every address, or a forced update's, whose account the sign-in proved
 * (`signedIn`: the switch is offered).
 */
function codeLead(
  t: Translator['t'],
  params: EmailCodeParams,
  signedIn: boolean
): string {
  switch (params.purpose) {
    case 'verify_account':
      return params.length === 8
        ? t('ceremony.code.lead.register')
        : t('ceremony.code.lead.verify');
    case 'recovery':
      return signedIn
        ? t('ceremony.code.lead.recovery')
        : t('ceremony.code.lead.reset');
    default:
      return t('ceremony.code.lead.confirm');
  }
}

/** When a new code is due: in seconds up to a minute and a half, in minutes past it. */
function resendWait(t: Translator['t'], seconds: number): string {
  return seconds > 90
    ? t('ceremony.code.resend-wait.minutes', {
        minutes: Math.ceil(seconds / 60),
      })
    : t('ceremony.code.resend-wait.seconds', { seconds });
}
