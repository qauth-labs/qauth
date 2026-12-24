/** The media type of every stored client logo. */
export const CLIENT_LOGO_MEDIA_TYPE = 'image/png';

/**
 * The path of a client's logo on its realm's origin (#1511), which
 * `routes/interaction-client-logo.ts` serves: the client by its row id, the
 * image by its SHA-256, so what a path answers never changes.
 */
export function clientLogoPath(clientId: string, digest: string): string {
  return `/interaction/v1-rc.0/client/${clientId}/logo/${digest}`;
}
