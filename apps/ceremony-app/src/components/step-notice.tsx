import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { Alert } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactElement } from 'react';

import { SIGN_IN_SCRIPT_URL } from '../enhance/scripts';
import { DEVICE_CODE_STEP, DEVICE_CONFIRM_STEP } from '../screens/device/steps';
import { pageScripts } from '../screens/page-scripts';
import { RECOVERY_CODE_STEP } from '../screens/recovery/steps';
import {
  IDENTIFIER_STEP,
  PASSWORD_STEP,
  UPSTREAM_STEP,
} from '../screens/sign-in/steps';
import {
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
} from '../screens/wallet/steps';

/** The notice of a step after an answer that took a recovery code (#650). */
const RECOVERY_CODE_USED = 'recovery_code_used';

/**
 * `seconds` in the words of the page's `locale`, as the sign-in script words
 * a throttled answer's wait (#619): in seconds up to a minute and a half, in
 * whole minutes, rounded up, beyond it ("in 30 seconds", "in 15 minutes").
 */
export function waitInWords(locale: string, seconds: number): string {
  const inMinutes = seconds > 90;
  return new Intl.RelativeTimeFormat(locale, { numeric: 'auto' }).format(
    inMinutes ? Math.ceil(seconds / 60) : seconds,
    inMinutes ? 'minute' : 'second'
  );
}

/**
 * Why the server refused the form post that sent the person back to this
 * step (#1369), when the read says so: the same alerts the sign-in script
 * shows after a JSON answer (`AnswerAlerts`), drawn by the server, so a page
 * without JavaScript shows them too. `throttled` names the wait the read
 * carries, in the page's language, or "in a little while" without one;
 * `unavailable` says the service could not answer. Each names no account,
 * and the same answer gets the same alert for every identifier (ADR-017
 * Decision 4). `undefined` for any other notice.
 */
function refusalAlert(
  interaction: Interaction,
  { t, rich, locale }: Translator
): ReactElement | undefined {
  if (interaction.notice === 'unavailable') {
    return (
      <Alert variant="error" title={t('ceremony.sign-in.unavailable.title')}>
        <span>{t('ceremony.sign-in.unavailable.description')}</span>
      </Alert>
    );
  }
  if (interaction.notice !== 'throttled') return undefined;
  const seconds = interaction.retryAfter;
  const wait =
    typeof seconds === 'number' && Number.isInteger(seconds) && seconds > 0
      ? waitInWords(locale, seconds)
      : undefined;
  return (
    <Alert variant="warning" title={t('ceremony.sign-in.throttled.title')}>
      <span>
        {rich('ceremony.sign-in.throttled.wait', {
          wait: (chunks) => <span>{wait ?? chunks}</span>,
        })}
      </span>
    </Alert>
  );
}

/**
 * The steps before any recovery code, and the device grant's (#661), whose
 * interactions ask for none: no answer to a code reloads their pages, so they
 * hold no copy of its notice.
 */
const BEFORE_A_CODE: ReadonlySet<string> = new Set([
  IDENTIFIER_STEP,
  PASSWORD_STEP,
  UPSTREAM_STEP,
  RECOVERY_CODE_STEP,
  WALLET_PRESENTATION_STEP,
  WALLET_RESULT_STEP,
  DEVICE_CODE_STEP,
  DEVICE_CONFIRM_STEP,
]);

/**
 * "Recovery code used" (#650), above the step that follows the code: the
 * code no longer works, and the step may be the set-up of a new second
 * factor. A code that completed the sign-in has the consent after it say so. An `info` alert, so its role is `status`. The step read carries the
 * notice once, after a form post (ADR-017 Decision 8); the mail the code sent
 * says the same.
 *
 * A JSON answer, which the sign-in script sends, gets the notice in its
 * result instead, and the script reloads the page: so a page that loads that
 * script, past the steps before a code, holds the notice hidden
 * (`data-notice`) for the script to show. Every other page shows nothing
 * when the read carries no notice.
 *
 * After a form post the server refused with `429` or `503`, the read's
 * notice says why instead (#1369, `refusalAlert`), above whichever step
 * the form answered.
 */
export function StepNotice({
  interaction,
}: {
  readonly interaction: Interaction;
}) {
  const translator = useTranslator();
  const refusal = refusalAlert(interaction, translator);
  if (refusal !== undefined) return refusal;
  const { t } = translator;
  const text = t('ceremony.notice.recovery-code-used');
  if (interaction.notice === RECOVERY_CODE_USED)
    return <Alert variant="info">{text}</Alert>;
  const held =
    !BEFORE_A_CODE.has(interaction.step) &&
    pageScripts(interaction.step).some(
      (script) => script.src === SIGN_IN_SCRIPT_URL
    );
  if (!held) return null;
  return (
    <Alert variant="info" data-notice={RECOVERY_CODE_USED} hidden>
      {text}
    </Alert>
  );
}

/**
 * Which provider the sign-in links, above every step of the sign-in to the
 * account it joins (#670), as the read says (`upstreamLink`): the person
 * chose their own account at the `upstream_link` step and is asked for its
 * factors here. It names the provider alone, as text. Nothing on any other
 * interaction.
 */
export function UpstreamLinkNote({
  interaction,
}: {
  readonly interaction: Interaction;
}) {
  const { t } = useTranslator();
  const { upstreamLink } = interaction;
  if (upstreamLink === undefined) return null;
  return (
    <Alert variant="info">
      {t('ceremony.upstream.linking', { provider: upstreamLink.name })}
    </Alert>
  );
}
