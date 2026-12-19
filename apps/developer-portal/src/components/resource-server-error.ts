import { clientErrorMessage } from './client-error';

type ApiError = Parameters<typeof clientErrorMessage>[0];

/**
 * The message of a failed resource server call (#605). A refusal of the
 * developer API names its reason in its detail (a URL that is not https, one
 * with a fragment, the cap on a developer's servers), which is shown as it
 * is; the rest reads as for a client.
 */
export function resourceServerErrorMessage(error: ApiError): string {
  switch (error.code) {
    case 'NOT_FOUND':
      return 'This resource server was not found, or it is not yours.';
    case 'CONFLICT':
      // A 409: the realm already registers this resource indicator.
      return 'This realm already has a resource server at this URL. Each URL is registered once.';
    case 'FORBIDDEN':
      return error.message.length > 0 && error.message !== 'Forbidden'
        ? error.message
        : 'You cannot change resource servers with this sign-in. Log out and log in again.';
    default:
      return clientErrorMessage(error);
  }
}
