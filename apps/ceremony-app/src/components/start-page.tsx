import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { useTranslator } from '@qauth-labs/ui/i18n';

import type { PageBrand } from '../brand';
import { RECOVERY_CODES_STEP } from '../screens/recovery/steps';
import { screenFor } from '../screens/registry';
import { CeremonyError } from './ceremony-error';
import { CeremonyShell, stepShortName } from './ceremony-shell';
import { StepNotice, UpstreamLinkNote } from './step-notice';

export interface StartPageProps {
  readonly interactionId: string;
  readonly interaction: Interaction;
  /** The brand the loader made of the step read's brand block. */
  readonly brand: PageBrand;
  /** The page's locale, which the language picker marks (`StepPageData.locale`). */
  readonly locale: string;
  /** The locales the app has installed, which the language picker offers. */
  readonly locales: readonly string[];
  /** The request's trace id, for the error page of a step with no screen. */
  readonly traceId: string;
  /** The hosted bot challenge's frame, for its screen (`ScreenProps`). */
  readonly challengeFrame?: string;
}

/**
 * The start page, `/ui/interaction/{id}`: the ceremony page of one
 * interaction, where the authorization endpoint and every answer's `303`
 * send the browser (ADR-019 Decision 6). It renders from the step read alone:
 * the screen registered for the current step (`screens/registry.ts`) in the
 * realm's page shell, or the error page for a step the app has no screen for
 * (the contract: "a page shows its error page for a step it does not know").
 * Above the screen, the notice of a recovery code the answer before took
 * (#650), when the read carries it, and the upstream provider the sign-in
 * links, when it links one (#670); below it, in the shell, the language
 * picker, which keeps a choice on this interaction (#1365). The page of a new
 * set of recovery codes has none: its script takes the codes, which are shown
 * once, so the page a choice reloads would have lost them.
 */
export function StartPage({
  interactionId,
  interaction,
  brand,
  locale,
  locales,
  traceId,
  challengeFrame,
}: StartPageProps) {
  const { t } = useTranslator();
  const Screen = screenFor(interaction.step, interaction.params);
  if (Screen === undefined) {
    return (
      <CeremonyError
        kind="unknown-step"
        traceId={traceId}
        brand={brand}
        step={interaction.step}
        detail={t('ceremony.error.unknown-step.detail', {
          step: stepShortName(interaction.step),
        })}
      />
    );
  }
  return (
    <CeremonyShell
      brand={brand}
      step={interaction.step}
      {...(interaction.step === RECOVERY_CODES_STEP
        ? {}
        : {
            language: {
              interactionId,
              csrf: interaction.csrf,
              current: locale,
              locales,
            },
          })}
    >
      <StepNotice interaction={interaction} />
      <UpstreamLinkNote interaction={interaction} />
      <Screen
        interactionId={interactionId}
        interaction={interaction}
        brand={brand}
        {...(challengeFrame === undefined ? {} : { challengeFrame })}
      />
    </CeremonyShell>
  );
}
