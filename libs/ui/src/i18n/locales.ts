import { type Catalog, SOURCE_CATALOG, SOURCE_LOCALE } from './catalog';

/**
 * The catalogs QAuth ships, by locale (ADR-020 fork F: 1.0 ships English only). To add a
 * language, put its catalog beside `en.json` in `libs/ui/locales` and register it here, keyed by
 * its BCP 47 tag; the docs' "Add a language" guide walks through it. Nothing else changes: every
 * page takes its text from the catalogs.
 */
const CATALOGS: Readonly<Record<string, Catalog>> = {
  [SOURCE_LOCALE]: SOURCE_CATALOG,
};

/**
 * The test locale: English with every letter accented and each message about 30% longer
 * (`pseudo.ts`), made from the English catalog when it is asked for. It is never a catalog of its
 * own, and an app installs it only for its checks, which use it to show that every string comes
 * from the catalog and that a longer language still fits the page. `XA` is a private-use region
 * of ISO 3166, the one platforms use for this pseudo-locale.
 */
export const PSEUDO_LOCALE = 'en-XA';

export interface InstalledLocalesOptions {
  /** Install the test locale, {@link PSEUDO_LOCALE}, after the shipped ones. Default false. */
  readonly pseudo?: boolean;
}

/** The locales a page can be shown in: every registered catalog, English first. */
export function installedLocales(
  options: InstalledLocalesOptions = {}
): readonly string[] {
  const shipped = Object.keys(CATALOGS);
  return options.pseudo === true ? [...shipped, PSEUDO_LOCALE] : shipped;
}

/** The registered catalog of `locale`, matched exactly; none for the test locale. */
export function catalogOf(locale: string): Catalog | undefined {
  return Object.hasOwn(CATALOGS, locale) ? CATALOGS[locale] : undefined;
}

/** Text direction, for the `dir` attribute of a page. */
export type TextDirection = 'ltr' | 'rtl';

/**
 * The scripts written right to left (Unicode's `Bidi_Class` R and AL scripts in common use),
 * by their ISO 15924 code.
 */
const RTL_SCRIPTS = new Set([
  'Adlm',
  'Arab',
  'Hebr',
  'Mand',
  'Mend',
  'Nkoo',
  'Rohg',
  'Samr',
  'Syrc',
  'Thaa',
  'Yezi',
]);

/**
 * The direction `locale` is written in: `rtl` when its likely script (`ar` → `Arab`, `he` →
 * `Hebr`, `ur` → `Arab`) runs right to left, `ltr` otherwise and for a tag that is not BCP 47. It
 * reads the script from the platform's likely-subtags data, which the server and every browser
 * share, so a page hydrates with the direction it was rendered with.
 */
export function textDirection(locale: string): TextDirection {
  try {
    const script = new Intl.Locale(locale).maximize().script;
    return script !== undefined && RTL_SCRIPTS.has(script) ? 'rtl' : 'ltr';
  } catch {
    return 'ltr';
  }
}
