import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { Alert } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { SIGN_IN_SCRIPT_URL } from '../enhance/scripts';
import { pageScripts } from '../screens/page-scripts';
import { RECOVERY_CODE_STEP } from '../screens/recovery/steps';
import { IDENTIFIER_STEP, PASSWORD_STEP } from '../screens/sign-in/steps';

/** The notice of a step after an answer that took a recovery code (#650). */
const RECOVERY_CODE_USED = 'recovery_code_used';

/**
 * The steps before any recovery code: a code never leads to them, so their
 * pages hold no copy of its notice.
 */
const BEFORE_A_CODE: ReadonlySet<string> = new Set([
  IDENTIFIER_STEP,
  PASSWORD_STEP,
  RECOVERY_CODE_STEP,
]);

/**
 * "Recovery code used" (#650), above the step that follows the code: the
 * code no longer works, and the step may be the set-up of a new second
 * factor. An `info` alert, so its role is `status`. The step read carries the
 * notice once, after a form post (ADR-017 Decision 8); the mail the code sent
 * says the same.
 *
 * A JSON answer, which the sign-in script sends, gets the notice in its
 * result instead, and the script reloads the page: so a page that loads that
 * script, past the steps before a code, holds the notice hidden
 * (`data-notice`) for the script to show. Every other page shows nothing
 * when the read carries no notice.
 */
export function StepNotice({ interaction }: { readonly interaction: Interaction }) {
  const { t } = useTranslator();
  const text = t('ceremony.notice.recovery-code-used');
  if (interaction.notice === RECOVERY_CODE_USED) return <Alert variant="info">{text}</Alert>;
  const held =
    !BEFORE_A_CODE.has(interaction.step) &&
    pageScripts(interaction.step).some((script) => script.src === SIGN_IN_SCRIPT_URL);
  if (!held) return null;
  return (
    <Alert variant="info" data-notice={RECOVERY_CODE_USED} hidden>
      {text}
    </Alert>
  );
}
