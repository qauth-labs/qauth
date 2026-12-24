/**
 * What the admin API takes for a logo, a realm's brand logo (#695) or a client's (#1511), and what
 * a page checks before it sends one. Plain names, which the page's code takes too.
 */

/** The largest logo the admin API takes: 256 KiB of PNG, before it re-encodes it. */
export const LOGO_MAX_BYTES = 256 * 1024;

/** The one media type the admin API takes for a logo. */
export const LOGO_MEDIA_TYPE = 'image/png';

/** The eight bytes every PNG starts with (PNG §5.2). */
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

/** Whether `bytes` start as a PNG does: what the page checks before it sends a file. */
export function hasPngSignature(bytes: Uint8Array): boolean {
  return PNG_SIGNATURE.every((byte, index) => bytes[index] === byte);
}
