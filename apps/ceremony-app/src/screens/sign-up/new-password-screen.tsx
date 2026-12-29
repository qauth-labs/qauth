import type { NewPasswordParams } from '@qauth-labs/shared-interaction-client';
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
import { NEW_PASSWORD_STEP } from './steps';

/** The reasons a new password may be refused for, as the contract names them. */
type RefusalReason = NonNullable<NewPasswordParams['reasons']>[number];

/**
 * The new-password step (ADR-020 §3, ADR-017 Decision 8): the one password
 * policy, at registration (#640), at the end of a reset and for a forced
 * update (#645, which reuses this screen). The read's `purpose` says which.
 * A reset link an admin mailed or copied (#1388) opens this step too, with
 * the purpose `reset`; once its password is saved, the browser goes on to a
 * sign-in with it.
 *
 * A forced update says why, from the read's `cause` (#645): the password the
 * person signed in with is on a breach list, an admin asked, or the person
 * reported a sign-in that was not theirs; with no cause, that a new password
 * is needed. Nothing on the page skips it: the step comes with no
 * alternative but the account switch, which signs out. A reset says, before
 * the password is saved, what saving it ends: the account's other sessions
 * and the apps it signed in to. Once it is saved the sign-in goes on to the
 * app, with no page of this app's between.
 *
 * The page shows the length rule from the read's `min_length` and
 * `max_length`, and, after a refused answer (`password_rejected`), the
 * engine's reasons from the read's `reasons`, each in words. It checks
 * nothing itself: the field has no `minlength`, so a short password goes to
 * the engine, which answers why it refused it. Its `maxlength` is the
 * answer's own limit (256), so nothing a person pastes is cut short below
 * what the engine would refuse as too long.
 *
 * A password manager saves the new password for the right account: the field
 * is `autocomplete="new-password"`, and an unnamed, hidden
 * `autocomplete="username"` input beside it holds the account the page's
 * script reads from the personal read. Being unnamed, it is never posted.
 * Works without JavaScript.
 */
export function NewPasswordScreen({ interactionId, interaction }: ScreenProps) {
  const { t, rich } = useTranslator();
  const params = interaction.params[NEW_PASSWORD_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const { alternatives, csrf } = interaction;
  const errorId =
    interaction.error === undefined ? undefined : 'new-password-error';
  const reasons = (
    interaction.error === 'password_rejected' ? (params.reasons ?? []) : []
  ).flatMap((reason) => {
    const text = reasonText(t, reason, params);
    return text === null ? [] : [{ reason, text }];
  });
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{heading(t, params)}</Heading>
        {params.purpose === 'update_required' ? (
          <Text tone="muted">{updateLead(t, params)}</Text>
        ) : params.purpose === 'reset' ? (
          <Text tone="muted">{t('ceremony.new-password.lead.reset')}</Text>
        ) : null}
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.new-password.account', {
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
      {interaction.error === 'password_rejected' ? (
        <StepError
          id="new-password-error"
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
        <StepError id="new-password-error" interaction={interaction} />
      )}
      <StepForm
        interactionId={interactionId}
        interaction={{ step: NEW_PASSWORD_STEP, csrf }}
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
              errorId === undefined
                ? 'new-password-rule'
                : `new-password-rule ${errorId}`
            }
            {...(errorId === undefined ? {} : { 'aria-invalid': true })}
          />
          <Text id="new-password-rule" size="sm" tone="muted">
            {t('ceremony.new-password.rule', {
              min: params.min_length,
              max: params.max_length,
            })}
          </Text>
        </FormField>
        <AnswerAlerts />
        <Button type="submit">
          {params.purpose === 'register'
            ? t('ceremony.new-password.submit.register')
            : t('ceremony.new-password.submit')}
        </Button>
      </StepForm>
    </div>
  );
}

function heading(t: Translator['t'], params: NewPasswordParams): string {
  switch (params.purpose) {
    case 'register':
      return t('ceremony.new-password.heading.register');
    case 'reset':
      return t('ceremony.new-password.heading.reset');
    default:
      return t('ceremony.new-password.heading.update');
  }
}

/** Why a forced update is due, from the read's `cause`; a cause this app does not know says none. */
function updateLead(t: Translator['t'], params: NewPasswordParams): string {
  switch (params.cause) {
    case 'breached':
      return t('ceremony.new-password.lead.update.breached');
    case 'admin':
      return t('ceremony.new-password.lead.update.admin');
    case 'user_report':
      return t('ceremony.new-password.lead.update.user-report');
    default:
      return t('ceremony.new-password.lead.update');
  }
}

/**
 * One reason of the engine's, in words; a reason this app does not know is
 * not listed. The account set-up's password (#1388) says its reasons alike.
 */
export function reasonText(
  t: Translator['t'],
  reason: RefusalReason,
  params: Pick<NewPasswordParams, 'min_length' | 'max_length'>
): string | null {
  switch (reason) {
    case 'too_short':
      return t('ceremony.new-password.reason.too-short', {
        min: params.min_length,
      });
    case 'too_long':
      return t('ceremony.new-password.reason.too-long', {
        max: params.max_length,
      });
    case 'blocklisted':
      return t('ceremony.new-password.reason.blocklisted');
    case 'too_weak':
      return t('ceremony.new-password.reason.too-weak');
    default:
      return null;
  }
}
