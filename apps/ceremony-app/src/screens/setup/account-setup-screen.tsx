import { Button, FormField, Heading, Input, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { CancelForm, StepForm } from '../../components/step-form';
import { OrDivider, PasskeyCreateControl } from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { AnswerAlerts, StepError } from '../sign-in/parts';
import { reasonText } from '../sign-up/new-password-screen';
import { ACCOUNT_SETUP_STEP } from './steps';

/**
 * The set-up of an account an admin created (#1388; ADR-019 Decision 7,
 * ADR-020 §3): the page its mailed or copied link opens, which sets the
 * account's first way to sign in. The read's params say what it offers: a
 * password (`password`, with the policy's length rule) when the link holds
 * the address the password signs in with, and a passkey (`options`) while
 * the realm has passkeys on. A page that offers both shows the passkey
 * first, then the password under "or".
 *
 * The password form works without JavaScript; the passkey needs it, as every
 * passkey control does, and in its place the page says so and points to the
 * password, or, with none, to opening the link again in a browser that can.
 * A refused password comes back as `password_rejected` with the engine's
 * reasons, each in words, as the new-password page says them; a refused
 * passkey as `invalid_credentials`, with a new ceremony. Nothing was saved
 * either time, and the link still works.
 *
 * A password manager saves the new password for the right account: the field
 * is `autocomplete="new-password"`, beside an unnamed, hidden
 * `autocomplete="username"` input that the page's script fills with the
 * address from the personal read. "Cancel" saves nothing and leaves the link
 * working until it expires. Once a password or a passkey is saved, the
 * browser goes on to sign in with it.
 */
export function AccountSetupScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[ACCOUNT_SETUP_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { password, options } = params;
  const { csrf } = interaction;
  const refused = interaction.error === 'password_rejected';
  const reasons = (refused ? (password?.reasons ?? []) : []).flatMap(
    (reason) => {
      const text =
        password === undefined ? null : reasonText(t, reason, password);
      return text === null ? [] : [{ reason, text }];
    }
  );
  const errorId = interaction.error === undefined ? undefined : 'setup-error';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.setup.heading')}</Heading>
        <Text tone="muted">
          {password !== undefined && options !== undefined
            ? t('ceremony.setup.lead.both')
            : options !== undefined
              ? t('ceremony.setup.lead.passkey')
              : t('ceremony.setup.lead.password')}
        </Text>
        <Text data-personal-line="" hidden>
          {rich('ceremony.new-password.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
      </div>
      {refused ? (
        <StepError
          id="setup-error"
          interaction={interaction}
          title={t('ceremony.new-password.refused')}
        >
          {reasons.length === 0 ? null : (
            <ul className="list-disc ps-5">
              {reasons.map(({ reason, text }) => (
                <li key={reason}>{text}</li>
              ))}
            </ul>
          )}
        </StepError>
      ) : (
        <StepError
          id="setup-error"
          interaction={interaction}
          text={
            interaction.error === 'invalid_credentials'
              ? t('ceremony.passkey.create.error')
              : undefined
          }
        />
      )}
      {options === undefined ? null : (
        <PasskeyCreateControl
          interactionId={interactionId}
          interaction={interaction}
          creation={{ step: ACCOUNT_SETUP_STEP, options }}
          way={password === undefined ? 'setup' : 'password'}
          submit={t('ceremony.setup.passkey.submit')}
          nickname
        />
      )}
      {options !== undefined && password !== undefined ? <OrDivider /> : null}
      {password === undefined ? null : (
        <StepForm
          interactionId={interactionId}
          interaction={{ step: ACCOUNT_SETUP_STEP, csrf }}
          className="flex flex-col gap-4"
          data-answer=""
        >
          <input
            type="text"
            autoComplete="username"
            readOnly
            hidden
            data-personal="identifier"
          />
          <FormField
            label={t('ceremony.new-password.label')}
            htmlFor="new-password"
          >
            <Input
              id="new-password"
              name="new_password"
              type="password"
              autoComplete="new-password"
              required
              maxLength={256}
              aria-describedby={
                refused && errorId !== undefined
                  ? `new-password-rule ${errorId}`
                  : 'new-password-rule'
              }
              {...(refused ? { 'aria-invalid': true } : {})}
            />
            <Text id="new-password-rule" size="sm" tone="muted">
              {t('ceremony.new-password.rule', {
                min: password.min_length,
                max: password.max_length,
              })}
            </Text>
          </FormField>
          <AnswerAlerts />
          <Button type="submit">{t('ceremony.setup.password.submit')}</Button>
        </StepForm>
      )}
      <CancelForm interactionId={interactionId} interaction={interaction}>
        <Button type="submit" variant="ghost" className="w-full">
          {t('ceremony.setup.cancel')}
        </Button>
      </CancelForm>
    </div>
  );
}
