import { ErrorPage } from '@qauth-labs/ui';

import { ConsoleShell } from './console-shell';

/** The error pages of the account console, each with its own text. */
export type ConsoleErrorKind = 'not-found' | 'unavailable';

interface ErrorText {
  readonly title: string;
  readonly description: string;
  readonly action: string;
}

/**
 * What each error page says (ADR-020 §3: what happened, what to do, and the
 * trace id). None names a cause a visitor could use.
 */
export const ERROR_TEXTS: Readonly<Record<ConsoleErrorKind, ErrorText>> = {
  'not-found': {
    title: 'Page not found',
    description: 'There is no page of the account console at this address.',
    action: 'Check the address, or go back to the app you came from.',
  },
  unavailable: {
    title: 'Something went wrong',
    description: 'The account console could not show this page.',
    action:
      'Try again in a few minutes. If it keeps happening, give the trace ID below to support.',
  },
};

/** The page title of an error page: its heading. */
export function errorTitle(kind: ConsoleErrorKind): string {
  return ERROR_TEXTS[kind].title;
}

/** One error page of the console: `libs/ui`'s `ErrorPage` in the console's shell. */
export function ConsoleError({ kind, traceId }: { kind: ConsoleErrorKind; traceId: string }) {
  return (
    <ConsoleShell>
      <ErrorPage {...ERROR_TEXTS[kind]} traceId={traceId} />
    </ConsoleShell>
  );
}
