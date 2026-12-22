import { INTERACTION_API_PREFIX } from './identifiers';

/**
 * The QR code of a step (#654; ADR-019 Decision 6, ADR-020 §5 criterion 5):
 * the `totp_setup` step's `otpauth://` URI, or the presentation request of a
 * `wallet_presentation` step for a wallet on another device (#620), drawn on
 * the server as an SVG image, for a page that runs no script. `GET
 * …/{interactionId}/qr-code` (`interactions.qrCode.get`) answers it with the
 * flow cookie, as it answers the personal read, so the ceremony app's server
 * never reads the secret.
 *
 * The image is typed data from the auth server's own record, as every answer
 * of the Interaction API is: a light square, the dark modules as one path of
 * unit squares, and the name the server gives it. Its pattern admits nothing
 * else: no text, no script, no style, no link. The page that shows it names
 * it in its own language, with the `<img>` that loads it.
 */

/** The image's own accessible name, inside the SVG, for the `totp_setup` step. */
export const QR_CODE_LABEL = 'QR code of an authenticator app key';

/** The image's own accessible name for the `wallet_presentation` step (#620). */
export const WALLET_QR_CODE_LABEL = 'QR code of a wallet request';

/** A coordinate or a side: the largest symbol is 121 modules and a quiet zone of 4 on each side. */
const NUMBER = '[0-9]{1,3}';

const HEAD = (side: string, label: string) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${side} ${side}" width="100%" height="100%" shape-rendering="crispEdges" role="img" aria-label="${label}"><rect width="${side}" height="${side}" fill="#ffffff"/><path d="`;
const TAIL = '" fill="#111111"/></svg>';

/** One dark module: a unit square at its column and row. */
const MODULE = `M${NUMBER},${NUMBER}h1v1h-1z`;

/** The whole image, as the auth server draws it, and nothing else. */
export const QR_CODE_IMAGE_PATTERN = `^${HEAD(
  NUMBER,
  `(?:${QR_CODE_LABEL}|${WALLET_QR_CODE_LABEL})`
).replaceAll('.', '\\.')}(?:${MODULE})*${TAIL}$`;

/**
 * The largest symbol the image draws, in modules a side: version 26, which
 * holds 1059 bytes in byte mode at error-correction level M. An `otpauth_uri`
 * has at most 1024 characters, so it always fits. A wallet request that needs
 * a larger symbol has no QR code: its step says `presentable: false` (#620).
 */
export const QR_CODE_LARGEST_SIDE = 121;

/** The longest image: the largest symbol with every module dark, each written with three-digit coordinates. */
export const QR_CODE_IMAGE_MAX_LENGTH =
  HEAD('999', QR_CODE_LABEL).length +
  TAIL.length +
  QR_CODE_LARGEST_SIDE * QR_CODE_LARGEST_SIDE * 'M999,999h1v1h-1z'.length;

/** The QR read of the interaction `interactionId`, on the realm origin. */
export function qrCodePath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/qr-code`;
}

/**
 * The same step's key as text (#654), for manual entry on a page without
 * JavaScript: `GET …/{interactionId}/totp-key` (`interactions.totpKey.get`)
 * answers it with the flow cookie, as the QR read does. The text is the key
 * alone, 160 bits in base32 (RFC 4648 §6), unpadded, then a line feed: typed
 * data, with no prose. The page that links to it says what it is for.
 */
export const TOTP_KEY_FILE_PATTERN = '^[A-Z2-7]{32}\\n$';

/** The key file's length: the 32 characters of the key and its line feed. */
export const TOTP_KEY_FILE_LENGTH = 33;

/** The key read of the interaction `interactionId`, on the realm origin. */
export function totpKeyPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/totp-key`;
}

/** The key file: the key, then a line feed. */
export function totpKeyFile(secret: string): string {
  return `${secret}\n`;
}
