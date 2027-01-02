import {
  AdminApiError,
  AdminResponseError,
  AdminTokenError,
} from '@qauth-labs/admin';
import { SessionError } from '@qauth-labs/node';
import { isRedirect } from '@tanstack/react-router';

import { isSignedOut, logged } from './console-data';
import { errorResponse } from './error-document';
import { hasPngSignature, LOGO_MAX_BYTES } from './logo-image';

/**
 * WHAT THE CONSOLE'S LOGO ROUTES SHARE, on the server only: a realm's brand
 * logos (`brand-logo.ts`, #695) and a client's logo (`client-logo.ts`, #1511).
 * An agent's picture (`agent-avatar.ts`, #1730) is answered here too, and never changed.
 * The admin API checks an upload, re-encodes it and stores only what it
 * re-encoded; uploading or removing one is a write, with no approval and no
 * passkey.
 *
 * - {@link answerLogoImage} answers a stored logo's PNG from the console's own
 *   origin: the console's policy allows `img-src 'self'` and nothing else, no
 *   `data:` and no `blob:`, so a page's `<img>` loads it here.
 * - {@link logoChangeOf} checks what a page posts, and {@link runLogoChange}
 *   runs it and says what the admin API answered.
 */

/** What a page asks of a logo: an upload, naming the logo it replaces, or its removal. */
export type LogoChange =
  | {
      readonly action: 'put';
      /** The logo it replaces, as the page loaded it: `"<sha256>"`, or `"none"` for none. */
      readonly ifMatch: string;
      /** The PNG, as base64. */
      readonly image: string;
    }
  | { readonly action: 'delete' };

/** What a logo route answers a page's change. */
export type LogoResult<Logo> =
  /** The logo as stored, or `null` once removed. */
  | { readonly kind: 'done'; readonly logo: Logo | null }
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
export const MAX_LOGO_BASE64_LENGTH = Math.ceil(LOGO_MAX_BYTES / 3) * 4;

/** The logo an upload names: the stored one's SHA-256, or none, each quoted. */
const IF_MATCH = /^"(?:none|[0-9a-f]{64})"$/;

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** The change a page posts, checked: `undefined` for anything else. */
export function logoChangeOf(
  value: Readonly<Record<string, unknown>>
): LogoChange | undefined {
  const { action, ifMatch, image } = value;
  if (action === 'delete') return { action };
  if (action !== 'put') return undefined;
  if (typeof ifMatch !== 'string' || !IF_MATCH.test(ifMatch)) return undefined;
  if (
    typeof image !== 'string' ||
    image.length === 0 ||
    image.length > MAX_LOGO_BASE64_LENGTH ||
    image.length % 4 !== 0 ||
    !BASE64.test(image)
  ) {
    return undefined;
  }
  return { action, ifMatch, image };
}

/**
 * Run a page's change: `put` uploads with the `If-Match` the page sent and answers the stored
 * logo, `remove` deletes it.
 *
 * @throws what the admin SDK throws for an admin API it could not reach
 */
export async function runLogoChange<Logo>(
  change: LogoChange,
  operations: {
    readonly put: (
      upload: Extract<LogoChange, { readonly action: 'put' }>
    ) => Promise<Logo>;
    readonly remove: () => Promise<unknown>;
  }
): Promise<LogoResult<Logo>> {
  try {
    if (change.action === 'delete') {
      await operations.remove();
      return { kind: 'done', logo: null };
    }
    return { kind: 'done', logo: await operations.put(change) };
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

/** Whether the browser made `request` from the console's own pages, or the admin typed it. */
function fromOwnPagesOrTyped(request: Request): boolean {
  const site = request.headers.get('sec-fetch-site');
  return site === 'same-origin' || site === 'none';
}

const plain = (status: number, body: string) =>
  new Response(body, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
    },
  });

/**
 * Answer a stored logo's PNG, which `read` gives as the admin API's base64; the not-found page
 * when there is none; `401` for a request with no session; `403` for one no page of the console
 * made. The page names the logo's SHA-256 in the address (`?v=`), so a new upload is a new
 * address; the answer is still `private, no-store`, so no cache keeps a picture after a removal,
 * unless `cacheControl` says otherwise.
 */
export async function answerLogoImage(
  request: Request,
  read: () => Promise<string>,
  traceId: string,
  locale: string,
  cacheControl = 'private, no-store'
): Promise<Response> {
  if (!fromOwnPagesOrTyped(request)) return plain(403, 'Forbidden.');
  try {
    const bytes = new Uint8Array(Buffer.from(await read(), 'base64'));
    // The admin API stores only a PNG it re-encoded itself: anything else is no answer to serve.
    if (!hasPngSignature(bytes)) {
      logged(
        new Error('not a PNG'),
        'the admin API answered a logo that is not a PNG'
      );
      return errorResponse('unavailable', 502, traceId, locale);
    }
    return new Response(bytes, {
      status: 200,
      headers: {
        'content-type': 'image/png',
        'content-length': String(bytes.length),
        'content-disposition': 'inline',
        'cache-control': cacheControl,
        'x-content-type-options': 'nosniff',
      },
    });
  } catch (error) {
    // No session, or one the admin API no longer takes: no picture.
    if (isRedirect(error) || isSignedOut(error))
      return plain(401, 'Sign in to see the logo.');
    // No such logo, or a realm the admin may not read: the same not-found page.
    if (
      error instanceof AdminApiError &&
      (error.status === 403 || error.status === 404)
    ) {
      return errorResponse('not-found', 404, traceId, locale);
    }
    logged(error, 'the console could not read a logo');
    return errorResponse('unavailable', 502, traceId, locale);
  }
}
