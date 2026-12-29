import {
  createFileRoute,
  getRouteApi,
  Outlet,
  useRouterState,
} from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { ResumedAction } from '../components/account-action';
import { ConsoleShell, sectionOf } from '../components/console-shell';
import { type ConsoleView, loadConsoleView } from '../server/console-data';

const consoleView = createServerOnlyFn(loadConsoleView);

/**
 * Every page of the console that needs a signed-in person sits under this
 * route. Its loader, which runs on the server alone, reads the person the
 * request's session cookie names (`server/console-data.ts`); with no
 * session, or one that ended, it sends the browser to the signed-out page:
 * the route fails closed. The browser keeps what the server loaded
 * (`shouldReload: false`), and the console's links load whole pages, so the
 * loader never runs in the browser.
 *
 * It draws the shell around every signed-in page: the navigation, who is
 * signed in and the sign-out, and the outcome of an action that a new sign-in
 * came back to finish (`components/account-action.tsx`), save a refusal the
 * page under it says on its own form. A section's own loading and error
 * states render inside it, so the navigation stays.
 */
export const Route = createFileRoute('/_signed-in')({
  loader: () => consoleView(),
  shouldReload: false,
  component: SignedInLayout,
});

const signedIn = getRouteApi('/_signed-in');

/** The console view the signed-in route loaded, for its pages. */
export function useConsoleView(): ConsoleView {
  return signedIn.useLoaderData();
}

function SignedInLayout() {
  const view = useConsoleView();
  const pathname = useRouterState({
    select: (state) => state.location.pathname,
  });
  return (
    <ConsoleShell view={view} current={sectionOf(pathname)}>
      <div className="flex flex-col gap-6">
        <ResumedAction csrf={view.csrf}>
          <Outlet />
        </ResumedAction>
      </div>
    </ConsoleShell>
  );
}
