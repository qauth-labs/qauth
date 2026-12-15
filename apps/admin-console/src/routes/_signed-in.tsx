import { createFileRoute, getRouteApi } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { type ConsoleView, loadConsoleView } from '../server/console-data';

const consoleView = createServerOnlyFn(loadConsoleView);

/**
 * Every page of the console that needs a signed-in admin sits under this
 * route. Its loader, which runs on the server alone, reads the admin the
 * request's session cookie names and their realm (`server/console-data.ts`);
 * with no session, or one that ended, it sends the browser to the signed-out
 * page: the route fails closed. The browser keeps what the server loaded
 * (`shouldReload: false`), and the console's links load whole pages, so the
 * loader never runs in the browser.
 */
export const Route = createFileRoute('/_signed-in')({
  loader: () => consoleView(),
  shouldReload: false,
});

const signedIn = getRouteApi('/_signed-in');

/** The console view the signed-in route loaded, for its pages. */
export function useConsoleView(): ConsoleView {
  return signedIn.useLoaderData();
}
