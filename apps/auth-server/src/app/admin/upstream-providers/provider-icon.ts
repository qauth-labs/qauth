import {
  UPSTREAM_PROVIDER_ICON_MAX_DIMENSION,
  UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES,
} from '@qauth-labs/fastify-plugin-db';

import {
  decodePngUpload,
  PngImageError,
  type PngImageRules,
  type ReencodedPng,
  reencodePng,
} from '../images/png-upload';

/**
 * THE CHECK AND RE-ENCODING OF AN UPLOADED PROVIDER ICON (#714): the bounds of
 * an icon over the check every uploaded picture goes through
 * (`../images/png-upload.ts`), so what the sign-in page serves carries nothing
 * the uploader put beside the pixels.
 */

/** The most bytes an uploaded icon may have once its base64 is decoded. */
export const PROVIDER_ICON_MAX_UPLOAD_BYTES = 64 * 1024;

/** The largest width or height of an icon, in pixels; the database's CHECK holds the same. */
export const PROVIDER_ICON_MAX_DIMENSION = UPSTREAM_PROVIDER_ICON_MAX_DIMENSION;

/** The base64 of the largest upload: four characters for every three bytes, padded. */
export const PROVIDER_ICON_MAX_BASE64_LENGTH = Math.ceil(PROVIDER_ICON_MAX_UPLOAD_BYTES / 3) * 4;

const PROVIDER_ICON_RULES: PngImageRules = Object.freeze({
  noun: 'icon',
  maxUploadBytes: PROVIDER_ICON_MAX_UPLOAD_BYTES,
  maxDimension: PROVIDER_ICON_MAX_DIMENSION,
  maxStoredBytes: UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES,
});

/**
 * The icon the server keeps of an uploaded one: a PNG it encoded itself. The
 * same upload always gives the same icon, so the one an approver was shown by
 * its digest is the one stored.
 *
 * @throws PngImageError naming why it is refused
 */
export const reencodedIcon = (base64: string): ReencodedPng =>
  reencodePng(decodePngUpload(base64, PROVIDER_ICON_RULES), PROVIDER_ICON_RULES);

/** Why an uploaded icon is refused, or `undefined` when it is taken. */
export function iconUploadProblem(base64: string): string | undefined {
  try {
    reencodedIcon(base64);
    return undefined;
  } catch (error) {
    if (error instanceof PngImageError) return error.message;
    throw error;
  }
}
