import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';
import { PROTECTED_RESOURCE_LIMITS } from '@qauth-labs/shared-validation';

const DISPLAY_TEXT = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

/**
 * Whether a stored consent text is one the consent step can show: a
 * registered protected resource's (#1087) or the realm's scope catalog's
 * (#702). The admin API and the seed manifest store no other, but a row
 * written by hand is read too: such a text is left out, and the step shows
 * the scope's value, rather than the step refusing to render.
 */
export function isShowableConsentText(text: string): boolean {
  return (
    typeof text === 'string' &&
    text.length <= PROTECTED_RESOURCE_LIMITS.textMaxLength &&
    DISPLAY_TEXT.test(text)
  );
}
