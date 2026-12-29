import {
  AdminApiError,
  type AdminClient,
  type AdminSchemas,
} from '@qauth-labs/admin';

import { failureOf, type ListFailure } from './administration';
import { loadConsoleView, requireSignedIn } from './console-data';
import {
  answerLogoImage,
  type LogoChange,
  logoChangeOf,
  type LogoResult,
  runLogoChange,
} from './logo-store';

/**
 * A CLIENT'S LOGO (#1511, ADR-020 Appendix "Clients"): one picture, which the
 * admin API's `clients.logo.*` stores apart from the client's settings. The
 * admin API checks an upload (a PNG of at most 256 KiB and 1024 by 1024
 * pixels), re-encodes it and stores only what it re-encoded. Uploading or
 * removing one is a write: no approval and no passkey.
 *
 * It shows on the client's page here, and on no page a person signs in on:
 * the realm serves it at its own address (`path`), and no sign-in or consent
 * page loads it.
 *
 * - The client's Settings tab loads what is stored ({@link loadClientLogo}).
 * - `GET /clients/<id>/logo` answers its PNG from the console's own origin
 *   ({@link answerClientLogoImage}).
 * - `POST /actions/client-logo` uploads or removes it
 *   ({@link runClientLogoAction}), with the session's check value.
 *
 * What the brand logo has in common is in `logo-store.ts`.
 */

/** A client's stored logo as the admin API shows it: never its bytes. */
export type ClientLogo = AdminSchemas.AdminClientLogo;

/** A client's logo, as its page loads it: `null` for none. */
export type ClientLogoView =
  | { readonly kind: 'shown'; readonly logo: ClientLogo | null }
  | ListFailure;

/** What the client `clientId` of the realm holds as its logo (`clients.logo.get`), without its bytes. */
export async function loadClientLogo(
  admin: AdminClient,
  realmId: string,
  clientId: string
): Promise<ClientLogoView> {
  try {
    const { image: _image, ...logo } = (
      await admin.clients.logo.get({ path: { realmId, clientId } })
    ).data;
    return { kind: 'shown', logo };
  } catch (error) {
    // The page read the client itself: a 404 here is a client with no logo.
    if (error instanceof AdminApiError && error.status === 404) {
      return { kind: 'shown', logo: null };
    }
    return failureOf(error, 'the console could not read the client’s logo');
  }
}

/**
 * Answer `GET /clients/<id>/logo`: the stored PNG of the client of the realm the pages act on
 * (`?realm=`), as `clients.logo.get` gives it, decoded.
 */
export async function answerClientLogoImage(
  request: Request,
  clientId: string,
  traceId: string,
  locale: string
): Promise<Response> {
  return answerLogoImage(
    request,
    async () => {
      const view = await loadConsoleView();
      const { admin } = await requireSignedIn();
      const answer = await admin.clients.logo.get({
        path: { realmId: view.selected.id, clientId },
      });
      return answer.data.image;
    },
    traceId,
    locale
  );
}

/** What a client's page posts to `/actions/client-logo`, besides its check value. */
export type ClientLogoInput = LogoChange & {
  readonly realmId: string;
  readonly clientId: string;
};

/** What `/actions/client-logo` answers. */
export type ClientLogoResult = LogoResult<ClientLogo>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The input `/actions/client-logo` takes, checked: `undefined` for anything else. */
export function clientLogoInputOf(value: unknown): ClientLogoInput | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const posted = value as Record<string, unknown>;
  const { realmId, clientId } = posted;
  if (typeof realmId !== 'string' || !UUID.test(realmId)) return undefined;
  if (typeof clientId !== 'string' || !UUID.test(clientId)) return undefined;
  const change = logoChangeOf(posted);
  return change === undefined ? undefined : { ...change, realmId, clientId };
}

/**
 * Upload or remove a client's logo with `admin`: `clients.logo.put` with the `If-Match` the page
 * sent, or `clients.logo.delete`. Each is a write, which the admin API answers at once.
 *
 * @throws what the admin SDK throws for an admin API it could not reach
 */
export function runClientLogoAction(
  admin: AdminClient,
  input: ClientLogoInput
): Promise<ClientLogoResult> {
  const path = { realmId: input.realmId, clientId: input.clientId };
  return runLogoChange(input, {
    put: async ({ ifMatch, image }) =>
      (
        await admin.clients.logo.put({
          path,
          headers: { 'if-match': ifMatch },
          body: { image },
        })
      ).data,
    remove: () => admin.clients.logo.delete({ path }),
  });
}
