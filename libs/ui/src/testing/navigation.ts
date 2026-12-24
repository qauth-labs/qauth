import { onTestFinished } from 'vitest';

/** A page the code under test sent the browser to. */
export interface HeldNavigation {
  /** The path and query, or the whole address of another origin. */
  readonly url: string;
  /** What a form posted; `null` for a link, a script's `location.assign()` or a GET form. */
  readonly formData: FormData | null;
}

/**
 * Hold every navigation a browser test starts, and list them: a link pressed, a form posted, a
 * script's `location.assign()` or `reload()`. Followed, one would replace the test's own page and
 * end the run. A change of the address within the page (`history.replaceState()`, a hash) goes on.
 *
 * Call it at the start of a test; it ends with the test.
 */
export function holdNavigations(): readonly HeldNavigation[] {
  const held: HeldNavigation[] = [];
  const hold = (event: NavigateEvent) => {
    if (event.destination.sameDocument) return;
    event.preventDefault();
    const { href, origin, pathname, search } = new URL(event.destination.url);
    held.push({
      url: origin === window.location.origin ? `${pathname}${search}` : href,
      formData: event.formData,
    });
  };
  window.navigation.addEventListener('navigate', hold);
  onTestFinished(() => window.navigation.removeEventListener('navigate', hold));
  return held;
}
