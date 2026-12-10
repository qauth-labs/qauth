import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { loadErrorPage, requestTranslator } from '../server/pages';

const errorPageData = createServerOnlyFn(loadErrorPage);
const translator = createServerOnlyFn(requestTranslator);

/**
 * The error page, `/ui/error`: the page a realm may name in its
 * `ceremonyApp.errorPage` policy, which the auth server sends the browser to
 * for an ending that leaves no interaction to show (the contract's
 * `ERROR_PAGE_CODES`). It shows the `trace_id` the auth server sent, as text;
 * nothing in its query becomes a link or a redirect.
 */
export const Route = createFileRoute('/error')({
  loader: ({ location }) => errorPageData(location.searchStr),
  head: () => ({ meta: [{ title: errorTitle(translator(), 'nothing-to-continue') }] }),
  component: ErrorRoute,
});

function ErrorRoute() {
  const data = Route.useLoaderData();
  return <CeremonyError kind={data.error} traceId={data.traceId} />;
}
