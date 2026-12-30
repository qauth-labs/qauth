import { createHash } from 'node:crypto';

import {
  UPSTREAM_PROVIDER_ICON_MAX_DIMENSION,
  UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES,
} from '@qauth-labs/fastify-plugin-db';

import { reencodePngAside } from '../images/png-reencoder';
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
export const PROVIDER_ICON_MAX_BASE64_LENGTH =
  Math.ceil(PROVIDER_ICON_MAX_UPLOAD_BYTES / 3) * 4;

const PROVIDER_ICON_RULES: PngImageRules = Object.freeze({
  noun: 'icon',
  maxUploadBytes: PROVIDER_ICON_MAX_UPLOAD_BYTES,
  maxDimension: PROVIDER_ICON_MAX_DIMENSION,
  maxStoredBytes: UPSTREAM_PROVIDER_ICON_MAX_STORED_BYTES,
});

/** What an upload came to: the picture, or its refusal. */
type IconOutcome =
  | { readonly picture: ReencodedPng }
  | { readonly refusal: PngImageError };

/** The outcomes kept, each an icon of at most {@link PROVIDER_ICON_RULES}' stored bytes. */
const MAX_KEPT_OUTCOMES = 64;

/**
 * The latest uploads' outcomes, by the digest of their base64. A request reads
 * its icon several times (its schema, what its approver is shown, what it
 * stores), each without waiting; {@link prepareIconUpload} puts it here first.
 */
const outcomes = new Map<string, IconOutcome>();

const outcomeKey = (base64: string): string =>
  createHash('sha256').update(base64).digest('hex');

function keep(key: string, outcome: IconOutcome): IconOutcome {
  outcomes.delete(key);
  outcomes.set(key, outcome);
  for (const oldest of outcomes.keys()) {
    if (outcomes.size <= MAX_KEPT_OUTCOMES) break;
    outcomes.delete(oldest);
  }
  return outcome;
}

const refusalOf = (error: unknown): IconOutcome => {
  if (error instanceof PngImageError) return { refusal: error };
  throw error;
};

/** The base64 of the icon `body` uploads, a provider's body or a patch of one. */
function uploadIn(body: unknown): string | undefined {
  const icon = (
    body as { icon?: { image?: unknown } | null } | null | undefined
  )?.icon;
  const image = icon?.image;
  return typeof image === 'string' &&
    image.length <= PROVIDER_ICON_MAX_BASE64_LENGTH
    ? image
    : undefined;
}

/**
 * Re-encode the icon a request's body uploads, or the body an approval is
 * filed for, off the event loop and in `realmId`'s turn. The admin pipeline
 * runs it before the body's schema, which then finds the outcome.
 *
 * @throws TemporarilyUnavailableError when the realm has too many in work
 */
export async function prepareIconUpload(
  realmId: string,
  body: unknown
): Promise<void> {
  const image =
    uploadIn(body) ??
    uploadIn((body as { body?: unknown } | null | undefined)?.body);
  if (image === undefined) return;
  const key = outcomeKey(image);
  const known = outcomes.get(key);
  if (known !== undefined) {
    keep(key, known);
    return;
  }
  let outcome: IconOutcome;
  try {
    const bytes = decodePngUpload(image, PROVIDER_ICON_RULES);
    outcome = {
      picture: await reencodePngAside(realmId, bytes, PROVIDER_ICON_RULES),
    };
  } catch (error) {
    outcome = refusalOf(error);
  }
  keep(key, outcome);
}

/**
 * The icon the server keeps of an uploaded one: a PNG it encoded itself, the
 * one {@link prepareIconUpload} made where it ran. The same upload always
 * gives the same icon, so the one an approver was shown by its digest is the
 * one stored.
 *
 * @throws PngImageError naming why it is refused
 */
export function reencodedIcon(base64: string): ReencodedPng {
  const key = outcomeKey(base64);
  let outcome = outcomes.get(key);
  if (outcome === undefined) {
    try {
      outcome = {
        picture: reencodePng(
          decodePngUpload(base64, PROVIDER_ICON_RULES),
          PROVIDER_ICON_RULES
        ),
      };
    } catch (error) {
      outcome = refusalOf(error);
    }
    keep(key, outcome);
  }
  if ('refusal' in outcome) throw outcome.refusal;
  return outcome.picture;
}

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
