import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { StartPage } from '../components/start-page';
import { COPY_SCRIPT_URL } from '../enhance/scripts';
import { ADMIN_ENROLMENT_STEP } from '../screens/admin-enrolment/steps';
import { APPROVAL_STEP, approvesOwnChange } from '../screens/approval/steps';
import { CONSENT_STEP } from '../screens/consent/steps';
import { DEVICE_CODE_STEP, DEVICE_CONFIRM_STEP } from '../screens/device/steps';
import { LOGOUT_CONFIRM_STEP } from '../screens/logout/steps';
import { pageScripts } from '../screens/page-scripts';
import { PROFILE_STEP } from '../screens/profile/steps';
import { RECOVERY_CODES_STEP } from '../screens/recovery/steps';
import { screenFor } from '../screens/registry';
import { isResetStep } from '../screens/reset/steps';
import { SELECT_ACCOUNT_STEP } from '../screens/select-account/steps';
import { ACCOUNT_SETUP_STEP } from '../screens/setup/steps';
import { isRegistrationStep } from '../screens/sign-up/steps';
import { isWalletLink } from '../screens/wallet/steps';
import { loadStartPage, requestTranslator } from '../server/pages';

const startPageData = createServerOnlyFn((interactionId: string) =>
  loadStartPage(interactionId)
);
const translator = createServerOnlyFn(requestTranslator);

/**
 * The start page, `/ui/interaction/{id}`: the one URL the authorization
 * endpoint and every form post's `303` lead to (ADR-019 Decision 6). It reads
 * the opaque interaction id from its path and nothing else: the loader is
 * handed the path parameter alone, never the query.
 */
export const Route = createFileRoute('/interaction/$interactionId')({
  loader: ({ params }) => startPageData(params.interactionId),
  head: ({ loaderData }) => ({
    meta: [
      {
        title:
          loaderData === undefined
            ? translator().t('ceremony.title')
            : loaderData.kind === 'error'
              ? errorTitle(translator(), loaderData.error)
              : !showsScreen(loaderData.interaction)
                ? errorTitle(translator(), 'unknown-step')
                : loaderData.interaction.step === CONSENT_STEP
                  ? translator().t('ceremony.consent.title')
                  : loaderData.interaction.step === LOGOUT_CONFIRM_STEP
                    ? translator().t('ceremony.logout.title')
                    : loaderData.interaction.step === SELECT_ACCOUNT_STEP
                      ? translator().t('ceremony.select-account.title')
                      : loaderData.interaction.step === RECOVERY_CODES_STEP
                        ? translator().t('ceremony.recovery-codes.title')
                        : loaderData.interaction.step === ACCOUNT_SETUP_STEP
                          ? translator().t('ceremony.setup.title')
                          : loaderData.interaction.step === PROFILE_STEP
                            ? translator().t('ceremony.profile.title')
                            : loaderData.interaction.step === APPROVAL_STEP
                              ? approvesOwnChange(loaderData.interaction)
                                ? translator().t(
                                    'ceremony.approval.account.title'
                                  )
                                : translator().t('ceremony.approval.title')
                              : loaderData.interaction.step ===
                                  ADMIN_ENROLMENT_STEP
                                ? translator().t(
                                    'ceremony.admin-enrolment.title'
                                  )
                                : loaderData.interaction.step ===
                                    DEVICE_CODE_STEP
                                  ? translator().t('ceremony.device.code.title')
                                  : loaderData.interaction.step ===
                                      DEVICE_CONFIRM_STEP
                                    ? translator().t(
                                        'ceremony.device.confirm.title'
                                      )
                                    : isRegistrationStep(loaderData.interaction)
                                      ? translator().t('ceremony.sign-up.title')
                                      : isResetStep(loaderData.interaction)
                                        ? translator().t('ceremony.reset.title')
                                        : isWalletLink(loaderData.interaction)
                                          ? translator().t(
                                              'ceremony.wallet.link.title'
                                            )
                                          : translator().t('ceremony.title'),
      },
    ],
    // The realm's colours (`server/brand-stylesheet.ts`). Its rules lead with
    // `html`, so they win over the app's stylesheet wherever the link lands.
    links:
      loaderData?.kind === 'step' && loaderData.brand.stylesheet !== undefined
        ? [{ rel: 'stylesheet', href: loaderData.brand.stylesheet }]
        : [],
    // The screen's own script (`screens/page-scripts.ts`): the sign-in script on the sign-in,
    // consent and sign-up pages, with the passkey script where a passkey control is (#652), the
    // bot challenge's on its page (a hosted one's when it frames one, #1021), the sign-out script
    // on the sign-out page, the account chooser's on its page (#658), the recovery codes script on theirs (#650), the wallet script on the
    // pages that wait for a wallet (#620), the device code's and the device confirmation's on
    // theirs (#661); the copy script on an error page (#708).
    scripts:
      loaderData === undefined
        ? []
        : loaderData.kind === 'step' && showsScreen(loaderData.interaction)
          ? [
              ...pageScripts(
                loaderData.interaction.step,
                loaderData.interaction.alternatives,
                loaderData.challengeFrame !== undefined
              ),
            ]
          : [{ src: COPY_SCRIPT_URL, defer: true }],
  }),
  component: StartRoute,
});

/** Whether the app has a screen for the read, rather than its error page. */
function showsScreen(interaction: Interaction): boolean {
  return screenFor(interaction.step, interaction.params) !== undefined;
}

function StartRoute() {
  const data = Route.useLoaderData();
  return data.kind === 'step' ? (
    <StartPage
      interactionId={data.interactionId}
      interaction={data.interaction}
      brand={data.brand}
      locale={data.locale}
      locales={data.locales}
      traceId={data.traceId}
      {...(data.challengeFrame === undefined
        ? {}
        : { challengeFrame: data.challengeFrame })}
    />
  ) : (
    <CeremonyError
      kind={data.error}
      traceId={data.traceId}
      {...(data.continueTo === undefined
        ? {}
        : { continueTo: data.continueTo })}
    />
  );
}
