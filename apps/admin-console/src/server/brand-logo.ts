import type { AdminClient, AdminSchemas } from '@qauth-labs/admin';

import { failureOf, type ListFailure } from './administration';
import type { BrandLogoScheme } from './brand-logo-path';
import { loadConsoleView, requireSignedIn } from './console-data';
import {
  answerLogoImage,
  type LogoChange,
  logoChangeOf,
  type LogoResult,
  runLogoChange,
} from './logo-store';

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
 *   console's own origin ({@link answerBrandLogoImage}). It is served, as the
 *   account export is, only to a signed-in admin's request the browser made
 *   from the console's own pages or that the admin typed.
 * - `POST /actions/brand-logo` uploads or removes one
 *   ({@link runBrandLogoAction}), with the session's check value, as the step-up
 *   function takes its posts; it answers what the admin API answered, the
 *   message of a refused image among it, which the page shows under its input.
 *
 * What a client's logo has in common is in `logo-store.ts`.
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
    const answer = await admin.realms.brand.logos.list({
      path: { realmId: view.selected.id },
    });
    return {
      kind: 'shown',
      light: answer.data.light ?? null,
      dark: answer.data.dark ?? null,
    };
  } catch (error) {
    return failureOf(error, 'the console could not read the brand logos');
  }
}

/**
 * Answer `GET /settings/brand/logo/<scheme>`: the stored PNG of the realm the
 * pages act on (`?realm=`), as `realms.brand.logos.get` gives it, decoded.
 */
export async function answerBrandLogoImage(
  request: Request,
  scheme: BrandLogoScheme,
  traceId: string,
  locale: string
): Promise<Response> {
  return answerLogoImage(
    request,
    async () => {
      const view = await loadConsoleView();
      const { admin } = await requireSignedIn();
      const answer = await admin.realms.brand.logos.get({
        path: { realmId: view.selected.id, scheme },
      });
      return answer.data.image;
    },
    traceId,
    locale
  );
}

/** What the brand page posts to `/actions/brand-logo`, besides its check value. */
export type BrandLogoInput = LogoChange & {
  readonly realmId: string;
  readonly scheme: BrandLogoScheme;
};

/** What `/actions/brand-logo` answers. */
export type BrandLogoResult = LogoResult<BrandLogo>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The input `/actions/brand-logo` takes, checked: `undefined` for anything else. */
export function brandLogoInputOf(value: unknown): BrandLogoInput | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const posted = value as Record<string, unknown>;
  const { realmId, scheme } = posted;
  if (typeof realmId !== 'string' || !UUID.test(realmId)) return undefined;
  if (scheme !== 'light' && scheme !== 'dark') return undefined;
  const change = logoChangeOf(posted);
  return change === undefined ? undefined : { ...change, realmId, scheme };
}

/**
 * Upload or remove a logo with `admin`: `realms.brand.logos.put` with the
 * `If-Match` the page sent, or `realms.brand.logos.delete`. Each is a write,
 * which the admin API answers at once.
 *
 * @throws what the admin SDK throws for an admin API it could not reach
 */
export function runBrandLogoAction(
  admin: AdminClient,
  input: BrandLogoInput
): Promise<BrandLogoResult> {
  const path = { realmId: input.realmId, scheme: input.scheme };
  return runLogoChange(input, {
    put: async ({ ifMatch, image }) =>
      (
        await admin.realms.brand.logos.put({
          path,
          headers: { 'if-match': ifMatch },
          body: { image },
        })
      ).data,
    remove: () => admin.realms.brand.logos.delete({ path }),
  });
}
