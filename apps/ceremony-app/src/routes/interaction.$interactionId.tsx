import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { StartPage } from '../components/start-page';
import { SIGN_IN_SCRIPT_URL } from '../enhance/scripts';
import { CONSENT_STEP } from '../screens/consent/steps';
import { screenFor } from '../screens/registry';
import { SIGN_IN_SCRIPT_STEPS } from '../screens/sign-in/steps';
import { loadStartPage, requestTranslator } from '../server/pages';

const startPageData = createServerOnlyFn((interactionId: string) => loadStartPage(interactionId));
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
              : screenFor(loaderData.interaction.step, loaderData.interaction.params) === undefined
                ? errorTitle(translator(), 'unknown-step')
                : loaderData.interaction.step === CONSENT_STEP
                  ? translator().t('ceremony.consent.title')
                  : translator().t('ceremony.title'),
      },
    ],
    // The realm's colours (`server/brand-stylesheet.ts`). Its rules lead with
    // `html`, so they win over the app's stylesheet wherever the link lands.
    links:
      loaderData?.kind === 'step' && loaderData.brand.stylesheet !== undefined
        ? [{ rel: 'stylesheet', href: loaderData.brand.stylesheet }]
        : [],
    // The sign-in screens' script (`enhance/sign-in.js`), on their pages and the consent's alone.
    scripts:
      loaderData?.kind === 'step' && SIGN_IN_SCRIPT_STEPS.has(loaderData.interaction.step)
        ? [{ src: SIGN_IN_SCRIPT_URL, defer: true }]
        : [],
  }),
  component: StartRoute,
});

function StartRoute() {
  const data = Route.useLoaderData();
  return data.kind === 'step' ? (
    <StartPage
      interactionId={data.interactionId}
      interaction={data.interaction}
      brand={data.brand}
      traceId={data.traceId}
    />
  ) : (
    <CeremonyError kind={data.error} traceId={data.traceId} />
  );
}
