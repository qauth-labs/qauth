import { ErrorPage, PageShell } from '@qauth-labs/ui';

/** The error pages of the ceremony app, each with its own text. */
export type CeremonyErrorKind =
  | 'qauth-cookie'
  | 'not-found'
  | 'ended'
  | 'rate-limited'
  | 'unavailable'
  | 'nothing-to-continue';

interface ErrorText {
  readonly title: string;
  readonly description: string;
  readonly action: string;
}

/**
 * What each error page says (ADR-020 §3: what happened, what to do, and the
 * trace id). None names a cause a visitor could use: no internal name, no
 * status of another service.
 */
export const ERROR_TEXTS: Readonly<Record<CeremonyErrorKind, ErrorText>> = {
  // A QAuth cookie reached the app: the proxy in front of it does not strip
  // them (ADR-019 Decision 5), so sign-in cannot work until the operator
  // fixes it.
  'qauth-cookie': {
    title: 'Sign-in is not available',
    description: 'This site is set up in a way that stops sign-in from working.',
    action: 'Tell the site’s operator, and give them the trace ID below.',
  },
  'not-found': {
    title: 'Page not found',
    description: 'There is no sign-in page at this address.',
    action: 'Go back to the app you came from and sign in from there.',
  },
  ended: {
    title: 'This sign-in has ended',
    description: 'It expired or was finished, or it was started in another browser.',
    action: 'Go back to the app you came from and sign in again.',
  },
  'rate-limited': {
    title: 'Too many attempts',
    description: 'This sign-in page was opened too many times in a short time.',
    action: 'Wait a minute, then reload this page.',
  },
  unavailable: {
    title: 'Sign-in is not available right now',
    description: 'The sign-in service did not answer.',
    action: 'Try again in a few minutes.',
  },
  // The realm's error page (`/ui/error`), for an ending that leaves no
  // interaction to show. The contract's codes get their own texts with the
  // sign-in screens; until then every code shows this general one, as the
  // contract allows for a code a page does not know.
  'nothing-to-continue': {
    title: 'There is nothing to continue here',
    description: 'The sign-in or sign-out that brought you here has ended.',
    action: 'Go back to the app you came from.',
  },
};

/** The page title of an error page: its heading. */
export function errorTitle(kind: CeremonyErrorKind): string {
  return ERROR_TEXTS[kind].title;
}

/** One error page of the ceremony app: `libs/ui`'s `ErrorPage` in a `PageShell`. */
export function CeremonyError({ kind, traceId }: { kind: CeremonyErrorKind; traceId: string }) {
  return (
    <PageShell>
      <ErrorPage {...ERROR_TEXTS[kind]} traceId={traceId} />
    </PageShell>
  );
}
