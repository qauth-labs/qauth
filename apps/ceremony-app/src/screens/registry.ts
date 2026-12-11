import type { Interaction } from '@qauth-labs/shared-interaction-client';
import type { ComponentType } from 'react';

/** What a screen is given: the interaction id of the page's path and the step read. */
export interface ScreenProps {
  /** The interaction id, as the page's path carried it and the step read accepted it. */
  readonly interactionId: string;
  /** The interaction as its current step shows it: no personal data. */
  readonly interaction: Interaction;
}

/**
 * A screen: the part of a ceremony page that shows one step and holds its form
 * (`components/step-form.tsx`). It renders inside the page shell, which draws
 * the realm's brand around it, on the server only.
 */
export type CeremonyScreen = ComponentType<ScreenProps>;

/**
 * The screen of each step, by its full step name (`urn:qauth:ia:<name>:v1-rc.0`).
 * A step with no entry here, a step of another version of the contract or a
 * step the contract does not name, shows the error page (ADR-019 Decision 6,
 * "a page shows its error page for a step it does not know").
 *
 * Empty in the app's first version (#618): each screen registers itself here
 * in the pull request that builds it (#619 and the rest of the epic #584),
 * with its page, flow and budget in apps/ui-checks.
 */
export const SCREENS: ReadonlyMap<string, CeremonyScreen> = new Map<string, CeremonyScreen>([]);

/** The screen registered for `step`, or none. */
export function screenFor(step: string): CeremonyScreen | undefined {
  return SCREENS.get(step);
}
