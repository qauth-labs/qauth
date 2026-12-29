import { installedLocales, PSEUDO_LOCALE } from '@qauth-labs/ui/i18n';

/**
 * The locales the ceremony app shows its pages in, from
 * `CEREMONY_PSEUDO_LOCALE`: the catalogs libs/ui ships (English alone in
 * 1.0), and with `on` the test locale too (`en-XA`: English accented and 30%
 * longer), which only the browser checks of apps/ui-checks set, to show that
 * every text comes from the catalog and still fits a phone (#574). `off` or
 * unset leaves it out.
 *
 * @throws Error for any other value; `node-entry.ts` then stops before
 *   listening.
 */
export function parseCeremonyLocales(
  raw: string | undefined
): readonly string[] {
  const value = raw?.trim() ?? '';
  if (value === '' || value === 'off') return installedLocales();
  if (value === 'on') return installedLocales({ pseudo: true });
  throw new Error(
    `CEREMONY_PSEUDO_LOCALE must be on or off: on installs the test locale ${PSEUDO_LOCALE} beside the shipped ones.`
  );
}
