import { redirect } from '@tanstack/react-router';

import { SIGNED_OUT_PATH, type SignedInPerson } from './console-auth';
import { currentRequest, type RequestContext } from './request-context';

/**
 * WHAT THE SIGNED-IN PAGES LOAD (#684), on the server only: each page is
 * rendered there, and the browser keeps what was loaded (the routes never
 * load again in the browser, and the console's links load whole pages). A
 * loader answers plain data: a name and the check value of the page's posts.
 * No token and no API client leaves the server, since the page carries what a
 * loader answers to the browser.
 */

/** What every signed-in page knows. */
export interface ConsoleView {
  /** What the console calls the person, from the ID token; `null` when it gives no name. */
  readonly displayName: string | null;
  /** The check value of the page's posts: the sign-out form and the actions. */
  readonly csrf: string;
}

/**
 * The signed-in person of the request, or a redirect to the signed-out page.
 * A session whose refresh token was refused has ended: it reads as none.
 */
export async function requireSignedIn(): Promise<SignedInPerson> {
  const { signedIn } = currentRequest();
  const person = signedIn === undefined ? undefined : await signedIn();
  if (person === undefined) throw redirect({ to: SIGNED_OUT_PATH });
  return person;
}

/** The view of each request, loaded once however many routes ask. */
const views = new WeakMap<RequestContext, Promise<ConsoleView>>();

/** What every signed-in page shows: who is signed in, and the check value of its posts. */
export function loadConsoleView(): Promise<ConsoleView> {
  const context = currentRequest();
  let view = views.get(context);
  if (view === undefined) {
    view = requireSignedIn().then((person) => ({
      displayName: person.displayName,
      csrf: person.csrf,
    }));
    views.set(context, view);
  }
  return view;
}
