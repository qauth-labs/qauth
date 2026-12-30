import {
  BRAND_FONTS,
  DISPLAY_TEXT_PATTERN,
  LOCALE_TAG_MAX_LENGTH,
  LOCALE_TAG_PATTERN,
} from '@qauth-labs/shared-interaction-contract';
import { z } from 'zod';

import { groupDocsLink } from '../docs';
import { policyField } from '../field';

const link = groupDocsLink('brand');

/** A colour as the Interaction API's `Brand` writes it: `#` and six lower-case hex digits. */
export const BRAND_COLOR_PATTERN = /^#[0-9a-f]{6}$/;

/** The contrast WCAG 2.2 AA asks of text on its background (SC 1.4.3): 4.5:1. */
export const BRAND_MIN_CONTRAST = 4.5;

/** The most locales the brand's strings name: the Interaction API's `Brand.strings` holds 32. */
export const BRAND_STRINGS_MAX_LOCALES = 32;

/** One sRGB channel of a `#rrggbb` colour, linearised (WCAG 2.2, relative luminance). */
function linear(hex: string, offset: number): number {
  const channel = Number.parseInt(hex.slice(offset, offset + 2), 16) / 255;
  return channel <= 0.04045
    ? channel / 12.92
    : ((channel + 0.055) / 1.055) ** 2.4;
}

/** The WCAG 2.2 relative luminance of a `#rrggbb` colour. */
function luminance(hex: string): number {
  return (
    0.2126 * linear(hex, 1) + 0.7152 * linear(hex, 3) + 0.0722 * linear(hex, 5)
  );
}

/**
 * The WCAG 2.2 contrast ratio of two `#rrggbb` colours, from 1 to 21, the
 * same whichever is the text.
 *
 * @throws TypeError when either is not a `#rrggbb` colour in lower case
 */
export function brandContrastRatio(a: string, b: string): number {
  if (!BRAND_COLOR_PATTERN.test(a) || !BRAND_COLOR_PATTERN.test(b)) {
    throw new TypeError('a brand colour is written #rrggbb, in lower case');
  }
  const lighter = Math.max(luminance(a), luminance(b));
  const darker = Math.min(luminance(a), luminance(b));
  return (lighter + 0.05) / (darker + 0.05);
}

const color = z.string().regex(BRAND_COLOR_PATTERN, {
  message: 'is a colour written #rrggbb, in lower case',
});

/**
 * The brand colours of one colour scheme: the primary, which buttons and
 * links take, and the page background. The two are set together, so the
 * pair is always checked: the primary drawn as link text on the background
 * must reach {@link BRAND_MIN_CONTRAST} (WCAG 2.2 AA). `null` keeps the
 * ceremony app's own colours of the scheme.
 */
const colorPair = z
  .object({ primary: color, background: color })
  .strict()
  .refine(
    // Zod runs the refinement even when a colour failed its own check, which
    // has its issue already: only a pair of two colours is measured.
    (pair) =>
      !BRAND_COLOR_PATTERN.test(pair.primary) ||
      !BRAND_COLOR_PATTERN.test(pair.background) ||
      brandContrastRatio(pair.primary, pair.background) >= BRAND_MIN_CONTRAST,
    {
      message: `needs a primary and a background that reach ${BRAND_MIN_CONTRAST}:1 contrast (WCAG 2.2 AA)`,
    }
  )
  .nullable();

/**
 * Printable ASCII without space, `"`, `<`, `>` and `\`, after `https://`: the
 * Interaction API's `httpsUrl` (`Brand.links`), spelled class by class.
 */
const HTTPS_URL_PATTERN =
  /^https:\/\/[!#$%&'()*+,\-./0-9:;=?@A-Z[\]^_`a-z{|}~]+$/;

/** Whether `value` is an `https` URL with a host and no user or password. */
function isPlainHttpsUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      url.protocol === 'https:' &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === ''
    );
  } catch {
    return false;
  }
}

/** A footer link: an `https` URL of at most 2048 characters, or `null` for none. */
const footerLink = z
  .string()
  .max(2048)
  .regex(HTTPS_URL_PATTERN, { message: 'is an https URL' })
  .refine(isPlainHttpsUrl, {
    message: 'is an https URL with a host and no user or password',
  })
  .nullable();

/** A display string of the brand, as the Interaction API's `displayText` bounds it. */
const displayText = (maxLength: number) =>
  z
    .string()
    .min(1)
    .max(maxLength)
    .regex(new RegExp(DISPLAY_TEXT_PATTERN, 'u'), {
      message:
        'is one line of text with no <, >, control or format character, and no padding',
    });

/** A BCP 47 language tag, as the Interaction API carries one. */
export const POLICY_LOCALE_TAG = z
  .string()
  .min(2)
  .max(LOCALE_TAG_MAX_LENGTH)
  .regex(new RegExp(LOCALE_TAG_PATTERN), {
    message: 'is a BCP 47 language tag',
  });

/** The brand's strings for one locale: the Interaction API's `BrandStrings`. */
const brandStrings = z
  .object({
    name: displayText(64).optional(),
    title: displayText(120).optional(),
    footer: displayText(280).optional(),
  })
  .strict();

/** At most `max` members. */
const atMost = (max: number) => (record: Record<string, unknown>) =>
  Object.keys(record).length <= max;

/**
 * The brand (`brand`, #695; ADR-020 fork C, ADR-019 Decision 5's theme tier).
 *
 * The values the Interaction API's `Brand` carries to the ceremony app, and
 * the realm's mail takes its colours and strings from (ADR-019 Decision 7:
 * mail carries no brand link): colours per colour scheme, a font from the safe
 * list the ceremony app serves, footer links, per-locale strings, and whether
 * the sign-in pages offer dark mode. The logo is an image, not a policy: the
 * admin API's logo operations store it, re-encoded (`realms.brand.logos.*`).
 * There are no uploaded templates, CSS or script: each would weaken the strict
 * CSP and open a surface outside the stability promise (ADR-020 fork C).
 *
 * None of it changes who can sign in, what a token asserts or where a link
 * goes: the brand never forms a mail's link, code or pass, which the server
 * builds from the realm row, and a footer link is display data. So every
 * change is a write (`qauth:admin:write`), as ADR-019 Decision 7's list of
 * what is not a security operation says of brand strings and links.
 */
export const BRAND_POLICY_GROUP = {
  colors: {
    light: policyField(colorPair, {
      seedEnv: null,
      default: null,
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The primary and background colours of the sign-in pages in light mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own.',
        link,
      },
    }),
    dark: policyField(colorPair, {
      seedEnv: null,
      default: null,
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The primary and background colours of the sign-in pages in dark mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own.',
        link,
      },
    }),
  },
  font: policyField(z.enum(BRAND_FONTS), {
    seedEnv: null,
    default: 'system',
    direction: 'opaque',
    securityWhen: 'never',
    effects: [],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'The font of the sign-in pages, from the safe list the ceremony app serves from the realm origin; `system` loads none and uses the platform’s interface font.',
      link,
    },
  }),
  darkMode: policyField(z.boolean(), {
    seedEnv: null,
    default: true,
    direction: 'opaque',
    securityWhen: 'never',
    effects: [],
    secret: false,
    environmentBound: false,
    doc: {
      summary:
        'Whether the sign-in pages follow the system’s dark mode and offer a switch; off keeps them light.',
      link,
    },
  }),
  links: {
    terms: policyField(footerLink, {
      seedEnv: null,
      default: null,
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The https link to the terms of service the sign-in pages show in their footer.',
        link,
      },
    }),
    privacy: policyField(footerLink, {
      seedEnv: null,
      default: null,
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The https link to the privacy notice the sign-in pages show in their footer.',
        link,
      },
    }),
    help: policyField(footerLink, {
      seedEnv: null,
      default: null,
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The https link to help the sign-in pages show in their footer.',
        link,
      },
    }),
  },
  strings: policyField(
    z
      .record(POLICY_LOCALE_TAG, brandStrings)
      .refine(atMost(BRAND_STRINGS_MAX_LOCALES), {
        message: `names at most ${BRAND_STRINGS_MAX_LOCALES} locales`,
      }),
    {
      seedEnv: null,
      default: {},
      direction: 'opaque',
      securityWhen: 'never',
      effects: [],
      secret: false,
      environmentBound: false,
      doc: {
        summary:
          'The realm’s own service name, sign-in heading and footer notice, by locale, which the sign-in pages and the realm mail show in place of QAuth’s.',
        link,
      },
    }
  ),
} as const;
