import type { Interaction } from '@qauth-labs/shared-interaction-client';
import type { MessageOverrides } from '@qauth-labs/ui/i18n';

import { APPROVAL_STEP } from './screens/approval/steps';
import { CONSENT_STEP } from './screens/consent/steps';
import { DEVICE_CONFIRM_STEP } from './screens/device/steps';
import { LOGOUT_CONFIRM_STEP } from './screens/logout/steps';

/**
 * The steps whose page always shows QAuth's own text (ADR-020 fork F): what
 * the person agrees to, signs out of, approves or confirms there is never the
 * realm's words. The contract sends such a step no `textOverrides`; the app holds the
 * rule itself too, so no answer of an API can change those pages.
 */
const FIXED_TEXT_STEPS: ReadonlySet<string> = new Set([
  CONSENT_STEP,
  LOGOUT_CONFIRM_STEP,
  APPROVAL_STEP,
  DEVICE_CONFIRM_STEP,
]);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * The realm's own texts for a page in `locale`, from the step read's
 * `textOverrides` (#1599): those of that locale alone, whose tag compares
 * without regard to case. None when the realm has none for it, and none on
 * the consent, sign-out, approval and device confirmation steps. What a text may hold, and when
 * QAuth's own message is shown in its place, `libs/ui` decides (`translatorFor`).
 */
export function pageTextOverrides(
  interaction: Pick<Interaction, 'step' | 'textOverrides'>,
  locale: string
): MessageOverrides | undefined {
  if (
    FIXED_TEXT_STEPS.has(interaction.step) ||
    !isObject(interaction.textOverrides)
  ) {
    return undefined;
  }
  for (const [tag, texts] of Object.entries(interaction.textOverrides)) {
    if (tag.toLowerCase() === locale.toLowerCase() && isObject(texts))
      return texts;
  }
  return undefined;
}
