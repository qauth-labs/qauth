import { SOURCE_LOCALE } from './catalog';
import { installedLocales } from './locales';

/** How much of an `Accept-Language` header is read: browsers send a few dozen characters. */
const MAX_HEADER_LENGTH = 1024;

/** How many language ranges of the header are read. */
const MAX_RANGES = 32;

/** A language range of RFC 9110 §12.5.4: `*`, or alphanumeric subtags joined by `-`. */
const LANGUAGE_RANGE = /^(?:\*|[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*)$/;

/** A weight of RFC 9110 §12.4.2: `q=` and a value from 0 to 1 with at most three decimals. */
const WEIGHT = /^[Qq]=(0(?:\.\d{0,3})?|1(?:\.0{0,3})?)$/;

/**
 * The language tags of an `Accept-Language` header (RFC 9110 §12.5.4), most preferred first:
 * by weight, then in the order sent. A range with a weight of 0 means "not this one" and is left
 * out, as are `*` and anything that is not a language range. Only the first 1,024 characters and
 * 32 ranges are read, so a long header costs no more than a short one.
 */
export function parseAcceptLanguage(
  header: string | null | undefined
): string[] {
  if (header === null || header === undefined) return [];
  const ranges: { tag: string; weight: number; order: number }[] = [];
  for (const part of header
    .slice(0, MAX_HEADER_LENGTH)
    .split(',')
    .slice(0, MAX_RANGES)) {
    const [range = '', ...parameters] = part
      .split(';')
      .map((piece) => piece.trim());
    if (range === '*' || !LANGUAGE_RANGE.test(range)) continue;
    let weight = 1;
    let valid = true;
    for (const parameter of parameters) {
      const match = WEIGHT.exec(parameter);
      if (match === null) {
        valid = false;
        break;
      }
      weight = Number(match[1]);
    }
    if (valid && weight > 0)
      ranges.push({ tag: range, weight, order: ranges.length });
  }
  return ranges
    .sort((a, b) => b.weight - a.weight || a.order - b.order)
    .map((range) => range.tag);
}

/**
 * The installed locale that serves `tag` by the lookup of RFC 4647 §3.4: the tag itself, then
 * the tag with its last subtag cut off, and so on (`de-CH-1996`, `de-CH`, `de`), compared without
 * regard to case. None when no prefix is installed.
 */
export function lookupLocale(
  tag: string,
  installed: readonly string[]
): string | undefined {
  const byLowerCase = new Map(
    installed.map((locale) => [locale.toLowerCase(), locale])
  );
  const subtags = tag.toLowerCase().split('-');
  while (subtags.length > 0) {
    const found = byLowerCase.get(subtags.join('-'));
    if (found !== undefined) return found;
    subtags.pop();
    // A singleton (`x` of a private use, `u` of an extension) never ends a prefix.
    if (subtags.at(-1)?.length === 1) subtags.pop();
  }
  return undefined;
}

export interface LocaleRequest {
  /**
   * The language the person chose, as the server keeps it: the `chosenLocale` an interaction's step
   * read returns (#1365), for that one interaction, or the choice the account console keeps for the
   * person signed in to it (#698). One language tag, never a cookie or a query parameter: a crafted address chooses nothing.
   */
  readonly chosen?: string | null;
  /** The request's `Accept-Language` header, as it came. */
  readonly acceptLanguage?: string | null;
  /** The realm's default locale, when the page knows the realm and the realm has one. */
  readonly realmDefault?: string | null;
  /** The locales the app can show its pages in. Default {@link installedLocales}. */
  readonly installed?: readonly string[];
}

/**
 * The locale of a page, chosen on the server from what the request says, with no cookie and no
 * query parameter: the language the person chose when an installed locale serves it, then the
 * first language of `Accept-Language` that an installed locale serves, then the realm's default
 * when it is installed, then English. A choice no installed locale serves changes nothing. It is
 * always one of `installed` (or English, when the list is empty), so the page can be rendered in
 * it and its `lang` names it.
 */
export function resolveLocale(request: LocaleRequest = {}): string {
  const installed = request.installed ?? installedLocales();
  const chosen = request.chosen?.trim();
  if (chosen) {
    const locale = lookupLocale(chosen, installed);
    if (locale !== undefined) return locale;
  }
  for (const tag of parseAcceptLanguage(request.acceptLanguage)) {
    const locale = lookupLocale(tag, installed);
    if (locale !== undefined) return locale;
  }
  const realmDefault = request.realmDefault?.trim();
  if (realmDefault) {
    const locale = lookupLocale(realmDefault, installed);
    if (locale !== undefined) return locale;
  }
  return (
    lookupLocale(SOURCE_LOCALE, installed) ?? installed[0] ?? SOURCE_LOCALE
  );
}
