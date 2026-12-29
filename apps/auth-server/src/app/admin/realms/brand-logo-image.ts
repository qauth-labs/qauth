import { reencodePngAside } from '../images/png-reencoder';
import {
  decodePngUpload,
  type PngImageRules,
  type ReencodedPng,
  reencodePng,
} from '../images/png-upload';

/**
 * THE CHECK AND RE-ENCODING OF AN UPLOADED BRAND LOGO (#695, the theme tier of
 * ADR-019 Decision 5): the bounds of a logo over the check every uploaded
 * picture goes through (`../images/png-upload.ts`), so what the ceremony app
 * and the mails serve later carries nothing the uploader put beside the
 * pixels.
 */

/** The most bytes an uploaded logo may have once its base64 is decoded. */
export const BRAND_LOGO_MAX_UPLOAD_BYTES = 256 * 1024;

/** The largest width or height of a logo, in pixels, as the Interaction API's `Asset` bounds it. */
export const BRAND_LOGO_MAX_DIMENSION = 2048;

/** The most bytes a re-encoded logo may have; the database's CHECK holds the same. */
export const BRAND_LOGO_MAX_STORED_BYTES = 1024 * 1024;

const BRAND_LOGO_RULES: PngImageRules = Object.freeze({
  noun: 'logo',
  maxUploadBytes: BRAND_LOGO_MAX_UPLOAD_BYTES,
  maxDimension: BRAND_LOGO_MAX_DIMENSION,
  maxStoredBytes: BRAND_LOGO_MAX_STORED_BYTES,
});

/**
 * Decode an upload's base64.
 *
 * @throws PngImageError `too_large` over {@link BRAND_LOGO_MAX_UPLOAD_BYTES}
 */
export const decodeLogoUpload = (base64: string): Buffer =>
  decodePngUpload(base64, BRAND_LOGO_RULES);

/** {@link reencodeLogo} off the event loop, in `realmId`'s turn: what a request runs. */
export const reencodeLogoAside = (
  realmId: string,
  bytes: Buffer
): Promise<ReencodedPng> => reencodePngAside(realmId, bytes, BRAND_LOGO_RULES);

/**
 * Check an uploaded logo and re-encode it.
 *
 * @throws PngImageError naming why it is refused
 */
export const reencodeLogo = (bytes: Buffer): ReencodedPng =>
  reencodePng(bytes, BRAND_LOGO_RULES);
