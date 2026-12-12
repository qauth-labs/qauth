import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import type { ScreenProps } from '../registry';
import { StepError } from '../sign-in/parts';
import { CAPTCHA_STEP } from './steps';

/**
 * The bot challenge (the `captcha` step; ADR-017 Decision 7, ADR-019
 * Decision 5): offered alone, when a registration requires it or a soft
 * threshold of a sign-in does (#643), before the step it interrupts.
 *
 * The built-in proof of work (`provider` `pow`) is solved by the page's own
 * script (`enhance/challenge.js`), a file of the realm origin, so the strict
 * policy of the proxy needs no exception for it. The form carries the
 * puzzle's challenge and difficulty as data; the script finds the nonce, puts
 * it in the form's `captcha_token`, says it is done and enables Continue,
 * which the person presses. The answer posts as a plain form, and the auth
 * server answers with a `303` to the step the challenge interrupted.
 *
 * A required challenge needs JavaScript, and is never skipped: Continue is
 * disabled in the page the server draws, so without JavaScript nobody passes
 * it, and the page says the check needs JavaScript. A puzzle the script cannot
 * solve (no Web Crypto, an error) shows the error state and keeps Continue
 * disabled. A wrong answer comes back as `captcha_failed` with a new puzzle,
 * which the script solves the same way.
 *
 * A hosted provider (`provider` `hosted`) runs the operator's own script,
 * which the reference ceremony app does not ship: its page shows the error
 * state, so nobody passes it here either.
 */
export function ChallengeScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const params = interaction.params[CAPTCHA_STEP];
  // The registry shows no screen for a read without the step's params.
  if (params === undefined) return null;
  const pow = params.provider === 'pow' ? params : undefined;
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <Heading level={1}>{t('ceremony.challenge.heading')}</Heading>
        <Text tone="muted">{t('ceremony.challenge.lead')}</Text>
      </div>
      <StepError
        id="challenge-error"
        interaction={interaction}
        {...(interaction.error === 'captcha_failed'
          ? { text: t('ceremony.challenge.failed') }
          : {})}
      />
      {pow === undefined ? null : (
        <noscript>
          <Alert variant="warning">{t('ceremony.challenge.needs-script')}</Alert>
        </noscript>
      )}
      <Alert variant="error" data-challenge-broken="" hidden={pow !== undefined}>
        {t('ceremony.challenge.broken')}
      </Alert>
      <StepForm
        interactionId={interactionId}
        interaction={{ step: CAPTCHA_STEP, csrf: interaction.csrf }}
        className="flex flex-col gap-4"
        {...(pow === undefined
          ? {}
          : { 'data-pow': pow.challenge, 'data-difficulty': pow.difficulty })}
      >
        <input type="hidden" name="captcha_token" value="" />
        {pow === undefined ? null : (
          <Text
            role="status"
            data-challenge-status=""
            data-done={t('ceremony.challenge.done')}
            hidden
          >
            {t('ceremony.challenge.working')}
          </Text>
        )}
        <Button type="submit" disabled>
          {t('ceremony.challenge.submit')}
        </Button>
      </StepForm>
    </div>
  );
}
