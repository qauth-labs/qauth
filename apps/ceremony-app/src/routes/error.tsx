import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { CeremonyError, errorTitle } from '../components/ceremony-error';
import { COPY_SCRIPT_URL } from '../enhance/scripts';
import { loadErrorPage, requestTranslator } from '../server/pages';

const errorPageData = createServerOnlyFn(loadErrorPage);
const translator = createServerOnlyFn(requestTranslator);

/**
 * The error page, `/ui/error`: the page a realm may name in its
 * `ceremonyApp.errorPage` policy, which the auth server sends the browser to
 * for an ending that leaves no interaction to show (the contract's
 * `ERROR_PAGE_CODES`). Its `code` and facts choose the page (#708): an
 * expired sign-in, a refused authorization request or sign-out, signed out,
 * signed out of all accounts, still signed in, how an approval, an admin
 * enrolment, a device's code entry or an account ceremony no app started
 * (#709) ended, or the general page for a code
 * it has no page of its own for. It shows the `trace_id` the auth server
 * sent, and a signed-out page the app's `host`, as text; nothing in its query
 * becomes a link, a form or a redirect. Its one script copies the trace id.
 */
export const Route = createFileRoute('/error')({
  loader: ({ location }) => errorPageData(location.searchStr),
  head: ({ loaderData }) => ({
    meta: [
      {
        title: errorTitle(
          translator(),
          loaderData?.error ?? 'nothing-to-continue'
        ),
      },
    ],
    scripts: [{ src: COPY_SCRIPT_URL, defer: true }],
  }),
  component: ErrorRoute,
});

function ErrorRoute() {
  const data = Route.useLoaderData();
  return (
    <CeremonyError
      kind={data.error}
      traceId={data.traceId}
      {...(data.host === undefined ? {} : { host: data.host })}
    />
  );
}
