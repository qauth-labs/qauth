import type {
  Asset,
  Brand,
  BrandStrings,
} from '@qauth-labs/shared-interaction-client';

/**
 * What a page shows of the realm's brand block (the step read's `brand`):
 * checked and reduced to what the page shell draws. Computed on the server,
 * from the step read alone; the page's URL chooses none of it.
 */
export interface PageBrand {
  /** The service's name, in the header and as the logo's text alternative. */
  readonly name?: string;
  /** The heading of the sign-in page, in place of "Sign in" (`SignInHeading`). */
  readonly title?: string;
  /** A short notice at the foot of every page. */
  readonly footer?: string;
  /**
   * The language of the name, the title and the footer, when the realm's strings are in
   * one other than the page's (the interaction's `uiLocales` chose them): the
   * shell marks them with `lang`, so a screen reader reads them in it (WCAG
   * 2.2 SC 3.1.2).
   */
  readonly stringsLang?: string;
  /** The realm's logo, served from the realm origin, for light and, optionally, dark mode. */
  readonly logo?: { readonly light: PageImage; readonly dark?: PageImage };
  /** The footer's links, in this order, each an `http` or `https` URL. */
  readonly links: readonly PageLink[];
  /** `false`: the realm turned dark mode off on its sign-in pages, which stay light. */
  readonly darkMode: boolean;
  /**
   * The stylesheet of the realm's brand colours, a path under `/ui/brand/`
   * the page links after the app's own; none when the realm set no colour.
   */
  readonly stylesheet?: string;
}

/**
 * `lang` and `dir="auto"` for the realm's strings when they are in a language
 * other than the page's, so a screen reader reads them in it and a
 * right-to-left one runs its own way.
 */
export function stringsLanguage(brand: Pick<PageBrand, 'stringsLang'>): {
  lang?: string;
  dir?: 'auto';
} {
  return brand.stringsLang === undefined
    ? {}
    : { lang: brand.stringsLang, dir: 'auto' };
}

/** An image of the realm origin: a root-relative path, so `img-src 'self'` allows it. */
export interface PageImage {
  readonly src: string;
  readonly width?: number;
  readonly height?: number;
}

export type PageLinkKind = 'terms' | 'privacy' | 'help';

export interface PageLink {
  readonly kind: PageLinkKind;
  readonly href: string;
}

/** Where the stylesheets of brand colours are, under the app's base (`server/brand-stylesheet.ts`). */
export const BRAND_STYLESHEET_PREFIX = '/ui/brand/';

/** A brand stylesheet's path: the light and the dark primary, each six hex digits or `default`. */
export const BRAND_STYLESHEET_PATTERN =
  /^\/ui\/brand\/(default|[0-9a-f]{6})-(default|[0-9a-f]{6})\.css$/;

/** A colour as the contract writes it: `#` and six lower-case hex digits. */
const HEX_COLOR = /^#[0-9a-f]{6}$/;

/**
 * The path of the stylesheet of these primaries, or none when neither is a
 * contract colour: the page then keeps the app's theme and loads no file.
 */
export function brandStylesheetPath(
  light: unknown,
  dark: unknown
): string | undefined {
  const segment = (value: unknown) =>
    typeof value === 'string' && HEX_COLOR.test(value)
      ? value.slice(1)
      : undefined;
  const lightSegment = segment(light);
  const darkSegment = segment(dark);
  if (lightSegment === undefined && darkSegment === undefined) return undefined;
  return `${BRAND_STYLESHEET_PREFIX}${lightSegment ?? 'default'}-${darkSegment ?? 'default'}.css`;
}

/** The brand of a page with no step read: the ceremony app's own defaults. */
export const DEFAULT_PAGE_BRAND: PageBrand = { links: [], darkMode: true };

/** The longest name or footer a page shows; the contract bounds them, this is a second fence. */
const MAX_TEXT_LENGTH = 500;

/** The largest image dimension the page passes on to `width` and `height`. */
const MAX_IMAGE_SIDE = 4096;

const LINK_KINDS: readonly PageLinkKind[] = ['terms', 'privacy', 'help'];

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

function text(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed === '' || trimmed.length > MAX_TEXT_LENGTH
    ? undefined
    : trimmed;
}

/**
 * The realm's strings for the page: those of the first of the interaction's
 * `uiLocales` the realm has strings for, then those of the page's own locale
 * (the contract's `BrandStrings` rule). Locale keys compare without regard to
 * case.
 */
function stringsFor(
  strings: unknown,
  candidates: readonly string[]
): { strings: Partial<Record<keyof BrandStrings, unknown>>; locale?: string } {
  if (!isObject(strings)) return { strings: {} };
  const byLowerCase = new Map(
    Object.keys(strings).map((key) => [key.toLowerCase(), key])
  );
  for (const locale of candidates) {
    // The client checks no body: a member the contract types as a string may not be one.
    if (typeof locale !== 'string') continue;
    const key = byLowerCase.get(locale.toLowerCase());
    const found = key === undefined ? undefined : strings[key];
    if (key !== undefined && isObject(found))
      return { strings: found, locale: key };
  }
  return { strings: {} };
}

/** A language tag fit for `lang`: letters, then subtags of letters and digits. */
const LANGUAGE_TAG = /^[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*$/;

function dimension(value: unknown): number | undefined {
  return typeof value === 'number' &&
    Number.isInteger(value) &&
    value > 0 &&
    value <= MAX_IMAGE_SIDE
    ? value
    : undefined;
}

/**
 * An image of the brand block as the page may load it: a URL on the page's own
 * host, written as a root-relative path, or none. The proxy's policy allows
 * images of the realm origin alone (`img-src 'self'`), and the contract serves
 * every brand image there; a URL of any other host, a protocol-relative one,
 * or one that is not `http` or `https`, is dropped rather than refused by the
 * browser on every page load.
 */
export function sameOriginImage(
  asset: unknown,
  host: string
): PageImage | undefined {
  if (!isObject(asset) || typeof asset['url'] !== 'string') return undefined;
  let url: URL;
  try {
    // The scheme of the base does not matter: only the host is compared, and
    // the page writes a path, which the browser resolves against its origin.
    url = new URL(asset['url'], `https://${host}/`);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined;
  if (url.host.toLowerCase() !== host.toLowerCase()) return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  // `//other.example/x` as a path would be read as another host's URL.
  if (url.pathname.startsWith('//')) return undefined;
  const width = dimension(asset['width']);
  const height = dimension(asset['height']);
  return {
    src: `${url.pathname}${url.search}`,
    ...(width === undefined ? {} : { width }),
    ...(height === undefined ? {} : { height }),
  };
}

/** A link of the brand block as the page may write it: an `http` or `https` URL, or none. */
export function safeLink(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  try {
    const url = new URL(value);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined;
    if (url.username !== '' || url.password !== '') return undefined;
    return url.href;
  } catch {
    return undefined;
  }
}

export interface PageBrandContext {
  /** The page's locale. */
  readonly locale: string;
  /** The interaction's `uiLocales`, in order. */
  readonly uiLocales?: readonly string[];
  /** The page's host (`realm.example`, with a port when it has one). */
  readonly host: string;
}

/**
 * The brand a page shows, from the step read's brand block (ADR-019 Decision
 * 5, the theme tier; the contract's `Brand`). A value the page cannot use is
 * left out, and the page shows its default for it: a missing name shows no
 * name, a logo of another host no logo, a link that is not `http` or `https`
 * no link, and a `darkMode` other than `disabled` keeps dark mode on.
 *
 * The brand primary of each mode becomes the page's stylesheet of brand
 * colours (`server/brand-stylesheet.ts`); a realm with dark mode off has no
 * dark one. Not applied yet: the page background, and the fonts the contract
 * lists beside `system`. The pages use the platform's interface font, which
 * the contract's `system` names and which a page that does not know a font
 * uses (`styles/app.css`).
 */
export function pageBrand(
  brand: Brand | undefined,
  context: PageBrandContext
): PageBrand {
  if (!isObject(brand)) return DEFAULT_PAGE_BRAND;
  const found = stringsFor(brand['strings'], [
    ...(context.uiLocales ?? []),
    context.locale,
  ]);
  const name = text(found.strings.name);
  const title = text(found.strings.title);
  const footer = text(found.strings.footer);
  const stringsLang =
    (name !== undefined || title !== undefined || footer !== undefined) &&
    found.locale !== undefined &&
    found.locale.length <= 35 &&
    LANGUAGE_TAG.test(found.locale) &&
    found.locale.toLowerCase() !== context.locale.toLowerCase()
      ? found.locale
      : undefined;

  const darkMode = brand['darkMode'] !== 'disabled';
  const logoBlock = isObject(brand['logo']) ? brand['logo'] : undefined;
  const light = sameOriginImage(
    logoBlock?.['light'] as Asset | undefined,
    context.host
  );
  // A page that stays light never shows the dark logo, so it does not load it.
  const dark =
    light && darkMode
      ? sameOriginImage(logoBlock?.['dark'] as Asset | undefined, context.host)
      : undefined;

  const linkBlock = isObject(brand['links']) ? brand['links'] : {};
  const links: PageLink[] = [];
  for (const kind of LINK_KINDS) {
    const href = safeLink(linkBlock[kind]);
    if (href !== undefined) links.push({ kind, href });
  }

  const colors = isObject(brand['colors']) ? brand['colors'] : {};
  const primaryOf = (mode: 'light' | 'dark') => {
    const set = colors[mode];
    return isObject(set) ? set['primary'] : undefined;
  };
  const stylesheet = brandStylesheetPath(
    primaryOf('light'),
    darkMode ? primaryOf('dark') : undefined
  );

  return {
    ...(name === undefined ? {} : { name }),
    ...(title === undefined ? {} : { title }),
    ...(stringsLang === undefined ? {} : { stringsLang }),
    ...(footer === undefined ? {} : { footer }),
    ...(light === undefined
      ? {}
      : { logo: dark === undefined ? { light } : { light, dark } }),
    links,
    darkMode,
    ...(stylesheet === undefined ? {} : { stylesheet }),
  };
}
