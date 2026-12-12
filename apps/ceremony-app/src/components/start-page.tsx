import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { PageBrand } from '../brand';
import { screenFor } from '../screens/registry';
import { CeremonyError } from './ceremony-error';
import { CeremonyShell, stepShortName } from './ceremony-shell';

export interface StartPageProps {
  readonly interactionId: string;
  readonly interaction: Interaction;
  /** The brand the loader made of the step read's brand block. */
  readonly brand: PageBrand;
  /** The request's trace id, for the error page of a step with no screen. */
  readonly traceId: string;
}

/**
 * The start page, `/ui/interaction/{id}`: the ceremony page of one
 * interaction, where the authorization endpoint and every answer's `303`
 * send the browser (ADR-019 Decision 6). It renders from the step read alone:
 * the screen registered for the current step (`screens/registry.ts`) in the
 * realm's page shell, or the error page for a step the app has no screen for
 * (the contract: "a page shows its error page for a step it does not know").
 */
export function StartPage({ interactionId, interaction, brand, traceId }: StartPageProps) {
  const { t } = useTranslator();
  const Screen = screenFor(interaction.step, interaction.params, interaction.alternatives);
  if (Screen === undefined) {
    return (
      <CeremonyError
        kind="unknown-step"
        traceId={traceId}
        brand={brand}
        step={interaction.step}
        detail={t('ceremony.error.unknown-step.detail', { step: stepShortName(interaction.step) })}
      />
    );
  }
  return (
    <CeremonyShell brand={brand} step={interaction.step}>
      <Screen interactionId={interactionId} interaction={interaction} />
    </CeremonyShell>
  );
}
