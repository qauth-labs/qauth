import {
  OAUTH_CLIENT_LOGO_MAX_DIMENSION,
  OAUTH_CLIENT_LOGO_MAX_STORED_BYTES,
} from '@qauth-labs/fastify-plugin-db';

import { reencodePngAside } from '../images/png-reencoder';
import {
  decodePngUpload,
  type PngImageRules,
  type ReencodedPng,
  reencodePng,
} from '../images/png-upload';

/**
 * THE CHECK AND RE-ENCODING OF AN UPLOADED CLIENT LOGO (#1511): the bounds of
 * a logo over the check every uploaded picture goes through
 * (`../images/png-upload.ts`), so what the realm's origin serves carries
 * nothing the uploader put beside the pixels.
 */

/** The most bytes an uploaded logo may have once its base64 is decoded. */
export const CLIENT_LOGO_MAX_UPLOAD_BYTES = 256 * 1024;

/** The largest width or height of a logo, in pixels; the database's CHECK holds the same. */
export const CLIENT_LOGO_MAX_DIMENSION = OAUTH_CLIENT_LOGO_MAX_DIMENSION;

const CLIENT_LOGO_RULES: PngImageRules = Object.freeze({
  noun: 'logo',
  maxUploadBytes: CLIENT_LOGO_MAX_UPLOAD_BYTES,
  maxDimension: CLIENT_LOGO_MAX_DIMENSION,
  maxStoredBytes: OAUTH_CLIENT_LOGO_MAX_STORED_BYTES,
});

/**
 * The logo the server keeps of an uploaded one: a PNG it encoded itself.
 *
 * @throws PngImageError naming why it is refused
 */
export const reencodedClientLogo = (base64: string): ReencodedPng =>
  reencodePng(decodePngUpload(base64, CLIENT_LOGO_RULES), CLIENT_LOGO_RULES);

/** {@link reencodedClientLogo} off the event loop, in `realmId`'s turn: what a request runs. */
export const reencodedClientLogoAside = async (
  realmId: string,
  base64: string
): Promise<ReencodedPng> =>
  reencodePngAside(
    realmId,
    decodePngUpload(base64, CLIENT_LOGO_RULES),
    CLIENT_LOGO_RULES
  );
