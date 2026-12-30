type ApiError = {
  code: string;
  message: string;
  details?: string | string[];
  status: number;
};

/**
 * Map an API error from a client-management call into a single user-facing
 * message. `UNAUTHENTICATED` is handled by the route (redirect to login), so
 * callers typically check `error.code === 'UNAUTHENTICATED'` first and only
 * pass other errors here.
 */
export function clientErrorMessage(error: ApiError): string {
  switch (error.code) {
    case 'UNAUTHENTICATED':
      return 'Your session has expired. Please log in again.';
    case 'NOT_FOUND':
      return 'This client was not found, or you do not have access to it.';
    case 'RATE_LIMITED':
      return 'Too many requests. Please wait a moment and try again.';
    case 'FORBIDDEN':
      // The static-API-key environment gate (ADR-008 §6): keys are a
      // development-only convenience; production uses OAuth client_credentials.
      return 'Static API keys are only available for development clients. Use the OAuth client_credentials grant for machine-to-machine access in staging and production.';
    case 'VALIDATION_ERROR': {
      if (Array.isArray(error.details) && error.details.length > 0) {
        return error.details.join(' ');
      }
      if (typeof error.details === 'string') return error.details;
      return (
        error.message || 'Some fields are invalid. Please review and try again.'
      );
    }
    case 'CONFLICT':
      // A client changed since the form read it (412 on its If-Match, #524).
      return 'This client was changed since you opened it. Reload the page and make your change again.';
    case 'NETWORK_ERROR':
      return 'Could not reach the server. Check your connection and try again.';
    default:
      // Do not echo the raw upstream message for unclassified errors (e.g. an
      // unexpected 5xx body) — show a generic message instead.
      return 'Something went wrong. Please try again.';
  }
}

/**
 * Whether a call that failed so may have done its work all the same: the portal's server got no
 * answer it can read, or a server error that names no cause, such as a gateway's timeout
 * (`auth-server-client.ts`).
 */
export function mayHaveRun(error: ApiError): boolean {
  return (
    error.code === 'NETWORK_ERROR' ||
    (error.code === 'UNKNOWN' && error.status >= 500)
  );
}
