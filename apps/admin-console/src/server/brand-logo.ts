import {
  AdminApiError,
  type AdminClient,
  AdminResponseError,
  type AdminSchemas,
  AdminTokenError,
} from '@qauth-labs/admin';
import { SessionError } from '@qauth-labs/node';
import { isRedirect } from '@tanstack/react-router';

import { failureOf, type ListFailure } from './administration';
import { BRAND_LOGO_MAX_BYTES, type BrandLogoScheme, hasPngSignature } from './brand-logo-path';
import { isSignedOut, loadConsoleView, logged, requireSignedIn } from './console-data';
import { errorResponse } from './error-document';

/**
 * THE BRAND LOGO (#695, ADR-020 fork C): the picture the realm's sign-in
 * pages show for each colour scheme, which the admin API's logo operations
 * store apart from the realm's policies (`realms.brand.logos.*`). The admin
 * API checks an upload (a PNG of at most 256 KiB and 2048 by 2048 pixels),
 * re-encodes it and stores only what it re-encoded. Uploading or removing one
 * is a write: no approval and no passkey.
 *
 * - The brand page loads the realm's logos ({@link loadBrandLogos}), their
 *   size and SHA-256 but not their bytes.
 * - `GET /settings/brand/logo/<scheme>` answers a stored logo's PNG from the
 *   console's own origin ({@link answerBrandLogoImage}): the console's policy
 *   allows `img-src 'self'` and nothing else, no `data:` and no `blob:`, so
 *   the page's `<img>` loads it here. It is served, as the account export is,
 *   only to a signed-in admin's request the browser made from the console's
 *   own pages or that the admin typed.
 * - `POST /actions/brand-logo` uploads or removes one
 *   ({@link runBrandLogoAction}), with the session's check value, as the step-up
 *   function takes its posts; it answers what the admin API answered, the
 *   message of a refused image among it, which the page shows under its input.
 */

/** A stored logo as the admin API shows it: never its bytes. */
export type BrandLogo = AdminSchemas.AdminBrandLogo;

/** The realm's logos, as the brand page loads them. */
export type BrandLogosView =
  | {
      readonly kind: 'shown';
      readonly light: BrandLogo | null;
      readonly dark: BrandLogo | null;
    }
  | ListFailure;

/** The logos of the realm the pages act on (`realms.brand.logos.list`). */
export async function loadBrandLogos(): Promise<BrandLogosView> {
  const view = await loadConsoleView();
  const { admin } = await requireSignedIn();
  try {
    const answer = await admin.realms.brand.logos.list({ path: { realmId: view.selected.id } });
    return { kind: 'shown', light: answer.data.light ?? null, dark: answer.data.dark ?? null };
  } catch (error) {
    return failureOf(error, 'the console could not read the brand logos');
  }
}

/** Whether the browser made `request` from the console's own pages, or the admin typed it. */
function fromOwnPagesOrTyped(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site');
  return site === 'same-origin' || site === 'none';
}

const plain = (status: number, body: string) =>
  new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  });

/**
 * Answer `GET /settings/brand/logo/<scheme>`: the stored PNG of the realm the
 * pages act on (`?realm=`), as `realms.brand.logos.get` gives it, decoded;
 * the not-found page when the scheme has none; `401` for a request with no
 * session. The page names the logo's SHA-256 in the address (`?v=`), so a new
 * upload is a new address; the answer is still `private, no-store`, so no
 * cache keeps a picture after a removal.
 */
export async function answerBrandLogoImage(
  request: Request,
  scheme: BrandLogoScheme,
  traceId: string,
  locale: string
): Promise<Response> {
  if (!fromOwnPagesOrTyped(request)) return plain(403, 'Forbidden.');
  try {
    const view = await loadConsoleView();
    const { admin } = await requireSignedIn();
    const answer = await admin.realms.brand.logos.get({
      path: { realmId: view.selected.id, scheme },
    });
    const bytes = new Uint8Array(Buffer.from(answer.data.image, 'base64'));
    // The admin API stores only a PNG it re-encoded itself: anything else is no answer to serve.
    if (!hasPngSignature(bytes)) {
      logged(new Error('not a PNG'), 'the admin API answered a brand logo that is not a PNG');
      return errorResponse('unavailable', 502, traceId, locale);
    }
    return new Response(bytes, {
      status: 200,
      headers: {
        'content-type': 'image/png',
        'content-length': String(bytes.length),
        'content-disposition': 'inline',
        'cache-control': 'private, no-store',
        'x-content-type-options': 'nosniff',
      },
    });
  } catch (error) {
    // No session, or one the admin API no longer takes: no picture.
    if (isRedirect(error) || isSignedOut(error)) return plain(401, 'Sign in to see the logo.');
    // No logo for the scheme, or a realm the admin may not read: the same not-found page.
    if (error instanceof AdminApiError && (error.status === 403 || error.status === 404)) {
      return errorResponse('not-found', 404, traceId, locale);
    }
    logged(error, 'the console could not read the brand logo');
    return errorResponse('unavailable', 502, traceId, locale);
  }
}

/** What the brand page posts to `/actions/brand-logo`, besides its check value. */
export type BrandLogoInput =
  | {
      readonly action: 'put';
      readonly realmId: string;
      readonly scheme: BrandLogoScheme;
      /** The logo it replaces, as the page loaded it: `"<sha256>"`, or `"none"` for none. */
      readonly ifMatch: string;
      /** The PNG, as base64. */
      readonly image: string;
    }
  | {
      readonly action: 'delete';
      readonly realmId: string;
      readonly scheme: BrandLogoScheme;
    };

/** What `/actions/brand-logo` answers. */
export type BrandLogoResult =
  /** The logo as stored, or `null` once removed. */
  | { readonly kind: 'done'; readonly logo: BrandLogo | null }
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string;
      /** Why the admin API refused the image (`422`, `/image`), in its own words. */
      readonly refusal?: string;
      readonly traceId?: string;
    }
  | { readonly kind: 'signedOut' };

/** The longest base64 of an upload: four characters for every three bytes, padded. */
export const MAX_BRAND_LOGO_BASE64_LENGTH = Math.ceil(BRAND_LOGO_MAX_BYTES / 3) * 4;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The logo an upload names: the stored one's SHA-256, or none, each quoted. */
const IF_MATCH = /^"(?:none|[0-9a-f]{64})"$/;

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** The input `/actions/brand-logo` takes, checked: `undefined` for anything else. */
export function brandLogoInputOf(value: unknown): BrandLogoInput | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { action, realmId, scheme, ifMatch, image } = value as Record<string, unknown>;
  if (typeof realmId !== 'string' || !UUID.test(realmId)) return undefined;
  if (scheme !== 'light' && scheme !== 'dark') return undefined;
  if (action === 'delete') return { action, realmId, scheme };
  if (action !== 'put') return undefined;
  if (typeof ifMatch !== 'string' || !IF_MATCH.test(ifMatch)) return undefined;
  if (
    typeof image !== 'string' ||
    image.length === 0 ||
    image.length > MAX_BRAND_LOGO_BASE64_LENGTH ||
    image.length % 4 !== 0 ||
    !BASE64.test(image)
  ) {
    return undefined;
  }
  return { action, realmId, scheme, ifMatch, image };
}

/**
 * Upload or remove a logo with `admin`: `realms.brand.logos.put` with the
 * `If-Match` the page sent, or `realms.brand.logos.delete`. Each is a write,
 * which the admin API answers at once.
 *
 * @throws what the admin SDK throws for an admin API it could not reach
 */
export async function runBrandLogoAction(
  admin: AdminClient,
  input: BrandLogoInput
): Promise<BrandLogoResult> {
  const path = { realmId: input.realmId, scheme: input.scheme };
  try {
    if (input.action === 'delete') {
      await admin.realms.brand.logos.delete({ path });
      return { kind: 'done', logo: null };
    }
    const answer = await admin.realms.brand.logos.put({
      path,
      headers: { 'if-match': input.ifMatch },
      body: { image: input.image },
    });
    return { kind: 'done', logo: answer.data };
  } catch (error) {
    if (error instanceof SessionError || error instanceof AdminTokenError) {
      return { kind: 'signedOut' };
    }
    if (error instanceof AdminResponseError) {
      return { kind: 'refused', status: 502, code: 'bad_response' };
    }
    if (!(error instanceof AdminApiError)) throw error;
    if (error.status === 401) return { kind: 'signedOut' };
    const refusal =
      error.status === 422
        ? error.errors.find((field) => field.pointer === '/image')?.message
        : undefined;
    return {
      kind: 'refused',
      status: error.status,
      code: error.code ?? 'unknown',
      ...(refusal === undefined ? {} : { refusal }),
      ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
    };
  }
}
