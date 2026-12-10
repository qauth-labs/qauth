import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { StartPage } from '../components/start-page';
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
          loaderData === undefined || loaderData.kind === 'step'
            ? translator().t('ceremony.title')
            : errorTitle(translator(), loaderData.error),
      },
    ],
  }),
  component: StartRoute,
});

function StartRoute() {
  const data = Route.useLoaderData();
  return data.kind === 'step' ? (
    <StartPage interaction={data.interaction} />
  ) : (
    <CeremonyError kind={data.error} traceId={data.traceId} />
  );
}
