import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { ScreenProps } from '../registry';
import { TryAnotherWay } from '../sign-in/another-way';
import { AddAccountForm, PathForm, StepError } from '../sign-in/parts';
import { IDENTIFIER_STEP, offers } from '../sign-in/steps';
import { RecoveryCodeForm } from './recovery-code-form';

/**
 * "Use a recovery code" (#650; ADR-020 §3, ADR-017 Decision 8): the
 * `recovery_code` step, in place of a second factor the person lost, or of
 * the passkey of an account with no address (#655). It is current after a
 * refused code, or when the transport serves no step of that factor;
 * otherwise "Try another way" beside the step that offers it holds its form
 * (`RecoveryCodeForm`).
 *
 * - Who is signing in is personal data: the line that names the account is
 *   rendered hidden, and the page's script (`enhance/sign-in.js`) fills it in
 *   from the personal read. "Not you? Sign out" is the `identifier` step
 *   offered beside it, as on the password screen, with "Use another account"
 *   on a sign-in the app asked for again.
 * - Before the code is sent, the screen says what using it does: the code
 *   stops working, and an account with an email address is emailed that it
 *   was used. The engine then shows the set-up step under a policy that needs
 *   a second factor, or another step, which says above it that the code was
 *   used (`components/step-notice.tsx`), or completes the sign-in; a
 *   recovery code adds no `amr` value and never satisfies such a policy
 *   itself.
 * - A refused code comes back as `invalid_credentials`, the same for a wrong
 *   code, a used one or one of another set, with the trace id; nothing says
 *   how many codes are left. A throttled answer shows its wait when the
 *   script sent it, and above the step after a form post without it
 *   (`StepNotice`, #1369).
 * - The form works without JavaScript: a plain form post, as every screen's.
 */
export function RecoveryCodeScreen({
  interactionId,
  interaction,
}: ScreenProps) {
  const { t, rich } = useTranslator();
  const errorId =
    interaction.error === undefined ? undefined : 'recovery-code-error';
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.recovery-code.heading')}</Heading>
        <Text tone="muted">{t('ceremony.recovery-code.lead')}</Text>
      </div>
      <div className="flex flex-col gap-1">
        <Text data-personal-line="" hidden>
          {rich('ceremony.recovery-code.account', {
            account: () => (
              <strong className="wrap-anywhere" data-personal="identifier" />
            ),
          })}
        </Text>
        {offers(interaction.alternatives, IDENTIFIER_STEP) ? (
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
        id="recovery-code-error"
        interaction={interaction}
        {...(interaction.error === 'invalid_credentials'
          ? { text: t('ceremony.recovery-code.error') }
          : {})}
      />
      <Text size="sm">{t('ceremony.recovery-code.once')}</Text>
      <RecoveryCodeForm
        interactionId={interactionId}
        interaction={interaction}
        idPrefix=""
        {...(errorId === undefined ? {} : { errorId })}
      />
      <TryAnotherWay interactionId={interactionId} interaction={interaction} />
    </div>
  );
}
